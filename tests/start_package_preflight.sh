#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"${CXX:-c++}" -std=c++20 -Wall -Wextra -Werror -Iinclude \
  -ffunction-sections -fdata-sections -Wl,--gc-sections src/kernel/regf.cpp \
  -x c++ - -o "$work/read" <<'CPP'
#include "ntkernel/regf.hpp"
#include <cstdio>

int main(int argc, char** argv) {
    ntkernel::RegfHive hive;
    if (argc < 3 || !hive.load(argv[1])) return 1;
    std::string store = R"(Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\)";
    for (int i = 2; i < argc; ++i) {
        uint32_t cell;
        ntkernel::RegistryValue path;
        if (hive.find_key(hive.root_cell(), store + "InboxApplications\\" + argv[i], cell) &&
            hive.query_value(cell, "Path", path) && path.type == 1) {
            for (auto byte : path.data) std::printf("%02x", unsigned(byte));
        }
        bool machine = hive.find_key(hive.root_cell(), store + "Applications\\" + argv[i], cell);
        std::printf(":%d\n", int(machine));
    }
}
CPP
python3 -B - "$root" "$work/read" <<'PY'
import subprocess
import sys
from pathlib import Path, PureWindowsPath
from xml.etree import ElementTree as ET

sys.path.insert(0, 'scripts')
from appx_blocks import BlockMap

try:
    import pefile
except ImportError:
    sys.exit('[error] Start package inspection requires Python pefile.')

root = Path(sys.argv[1]).resolve()
if not root.is_dir():
    sys.exit('[error] Expected an extracted Windows root.')
apps = root / 'Windows/SystemApps'
ns = {'': 'http://schemas.microsoft.com/appx/manifest/foundation/windows10'}
xaml = 'Microsoft.UI.Xaml.CBS'
framework = '9.2311.10002.0'
suffix = ', O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
publisher = 'CN=Microsoft Corporation' + suffix
windows = 'CN=Microsoft Windows' + suffix
hosts = {
    'StartMenuExperienceHost': ('Microsoft.Windows.StartMenuExperienceHost', '2.62102.17002.0'),
    'ShellExperienceHost': ('ShellExperienceHost', '2.62101.13001.0'),
}
packages = {
    f'Microsoft.Windows.{exe}_10.0.26100.1_neutral_neutral_cw5n1h2txyewy':
    apps / f'{folder}_cw5n1h2txyewy' for exe, (folder, _) in hosts.items()
}
packages[f'{xaml}_{framework}_arm64__8wekyb3d8bbwe'] = apps / f'{xaml}_8wekyb3d8bbwe'
missing = []
wrong = []


def present(path, required=True):
    if root not in path.resolve().parents:
        raise ValueError(f'{path.name} outside selected root')
    if path.is_file() and path.stat().st_size:
        return True
    if required:
        missing.append(str(path.relative_to(root)))
    return False


def read(path, limit):
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'oversized {path.name}')
    return data


def check_store():
    hive = root / 'Windows/System32/config/SOFTWARE'
    if not present(hive):
        return
    data = subprocess.check_output([sys.argv[2], hive, *packages], text=True)
    for (name, folder), line in zip(packages.items(), data.splitlines(), strict=True):
        raw, found = line.split(':')
        path = PureWindowsPath(bytes.fromhex(raw).decode('utf-16le').rstrip('\0'))
        expected = PureWindowsPath((folder / 'AppxManifest.xml').relative_to(root))
        if not path.is_absolute() or PureWindowsPath(*path.parts[1:]) != expected:
            wrong.append(f'InboxApplications Path for {name}')
        else:
            print(f'[inbox] {name} Applications key={found}')


def check_pe(path):
    if not present(path):
        return
    with pefile.PE(data=read(path, 16 << 20), fast_load=True) as pe:
        pe.parse_data_directories(directories=[2])
        names = [t.entries.get(b'OriginalFilename', b'').lower() for group in getattr(pe, 'FileInfo', [])
                 for entry in group for t in getattr(entry, 'StringTable', [])]
        versions = [(s.FileVersionMS, s.FileVersionLS) for s in getattr(pe, 'VS_FIXEDFILEINFO', [])]
        if (pe.FILE_HEADER.Machine != 0xaa64 or pe.OPTIONAL_HEADER.Magic != 0x20b
                or bool(pe.FILE_HEADER.Characteristics & 0x2000) != (path.suffix == '.dll')
                or path.name.lower().encode() not in names or (10 << 16, 26100 << 16 | 1) not in versions):
            wrong.append(f'{path.name}: expected its 26100.1 ARM64 image')


def check_map(path, data, package):
    if not present(path):
        return
    table = BlockMap(read(path, 4 << 20))
    names = ['AppxManifest.xml']
    if package == xaml:
        names.extend(['resources.pri', 'Microsoft.UI.Xaml.dll', 'Microsoft.UI.Xaml.winmd',
                      'logo.png', r'Microsoft.UI.Xaml\Assets\NoiseAsset_256x256_PNG.png'])
    for name in names:
        try:
            payload = data
            if name != 'AppxManifest.xml':
                item = path.parent.joinpath(*PureWindowsPath(name).parts)
                if not present(item):
                    continue
                payload = read(item, 32 << 20)
            table.check(name, payload)
        except (OSError, ValueError) as e:
            wrong.append(f'{package}/{name}: {e}')


def check_package(name, folder):
    manifest = folder / 'AppxManifest.xml'
    if not present(manifest):
        return
    data = read(manifest, 1 << 20)
    tree = ET.fromstring(data)
    identity, = tree.findall('Identity', ns)
    package, version, arch, resource, _ = name.split('_')
    owner = publisher if package == xaml else windows
    if (tree.tag != '{' + ns[''] + '}Package' or identity.get('Name') != package
            or identity.get('Publisher') != owner or identity.get('Version') != version
            or identity.get('ProcessorArchitecture', 'neutral') != arch
            or identity.get('ResourceId', '') != resource):
        raise ValueError('package identity')
    check_map(folder / 'AppxBlockMap.xml', data, package)
    present(folder / 'AppxSignature.p7x')
    if package == xaml:
        if tree.findtext('Properties/Framework', namespaces=ns) != 'true':
            raise ValueError('expected a framework')
        print(f'[manifest] {xaml} {version} {arch}')
        return
    exe = package.split('.')[-1]
    app, = tree.findall('Applications/Application', ns)
    if (app.get('Id') != 'App' or app.get('Executable') != exe + '.exe'
            or app.get('EntryPoint') != exe + '.App'):
        raise ValueError('application entry point')
    dep, = tree.findall('Dependencies/PackageDependency', ns)
    minimum = hosts[exe][1]
    if (dep.get('Name') != xaml or dep.get('Publisher') != publisher
            or dep.get('MinVersion') != minimum
            or tuple(map(int, framework.split('.'))) < tuple(map(int, minimum.split('.')))):
        raise ValueError('framework dependency')
    present(folder / 'resources.pri')
    check_pe(folder / (exe + '.exe'))
    if exe == 'StartMenuExperienceHost':
        check_pe(folder / 'StartDocked.dll')
    print(f'[manifest] {package} {version} needs {xaml} >= {minimum}')


try:
    check_store()
except (OSError, ValueError, subprocess.CalledProcessError) as e:
    wrong.append(f'SOFTWARE: {e}')
for name, folder in packages.items():
    try:
        check_package(name, folder)
    except (OSError, ValueError, ET.ParseError, pefile.PEFormatError) as e:
        wrong.append(f'{name}: {e}')

for marker in ('ProgramData/Microsoft/Windows/AppRepository/StateRepository-Machine.srd',
               'Users/Administrator/NTUSER.DAT',
               'Users/Administrator/AppData/Local/Microsoft/Windows/UsrClass.dat'):
    try:
        print('[state]', marker, 'present' if present(root / marker, False) else 'absent')
    except (OSError, ValueError) as e:
        wrong.append(str(e))
for path in missing:
    print('[missing]', path)
for fault in wrong:
    print('[mismatch]', fault)
print('[offline] File and inbox checks only. Trust, user registration and activation unverified.')
sys.exit(1 if wrong else 77 if missing else 0)
PY
