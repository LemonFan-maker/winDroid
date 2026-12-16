#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
startup=0
if [[ ${1:-} == --startup ]]; then
    startup=1
    shift
fi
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
    if (argc < 4 || argc % 2 || !hive.load(argv[1])) return 1;
    for (int i = 2; i < argc; i += 2) {
        uint32_t cell;
        ntkernel::RegistryValue value;
        if (hive.find_key(hive.root_cell(), argv[i], cell) &&
            hive.query_value(cell, argv[i+1], value)) {
            std::printf("%u:", value.type);
            for (auto byte : value.data) std::printf("%02x", unsigned(byte));
        }
        std::putchar('\n');
    }
}
CPP
python3 - "$root" "$work/read" "$startup" <<'PY'
import hashlib
import struct
import subprocess
import sys
import uuid
from pathlib import Path

root = Path(sys.argv[1]).resolve()
startup = sys.argv[3] == '1'
system = root / 'Windows/System32'
missing = []
wrong = []
wnf = '07851E3FA3BC0875'
state = struct.pack('<Q', int(wnf, 16))
resolver = uuid.UUID('e60c73e6-88f9-11cf-9af1-0020af6e72f4').bytes_le + struct.pack('<HH', 2, 0)


def present(path):
    if not path.is_file() or not path.stat().st_size:
        missing.append(str(path.relative_to(root)))
        return False
    if root not in path.resolve().parents:
        wrong.append(f'{path.name} is outside the selected root')
        return False
    return True


def check_pe(path):
    if not present(path):
        return
    data = path.read_bytes()
    pe = int.from_bytes(data[60:64], 'little')
    version = struct.pack('<IIII', 0xfeef04bd, 0x10000, 10 << 16, 26100 << 16 | 1)
    start = data.find(version)
    dll = bool(int.from_bytes(data[pe+22:pe+24], 'little') & 0x2000)
    key = 'OriginalFilename\0'.encode('utf-16le')
    pos = data.find(key, start, start+8192)
    value = (pos + len(key) + 3) & ~3
    name = data[value:value+128].decode('utf-16le', 'replace').split('\0')[0]
    if (data[:2] != b'MZ' or data[pe:pe+6] != b'PE\0\0\x64\xaa' or
            data[pe+24:pe+26] != b'\x0b\x02' or start < 0 or pos < 0 or
            dll != (path.suffix.lower() == '.dll') or
            name.lower() not in (path.name.lower(), path.stem.lower())):
        wrong.append(f'{path.name}: expected its 26100.1 ARM64 image')
    if path.name in ('RpcEpMap.dll', 'rpcrt4.dll') and state not in data:
        wrong.append(f'{path.name}: missing WNF {wnf}')
    if path.name in ('rpcss.dll', 'combase.dll') and resolver not in data:
        wrong.append(f'{path.name}: missing the COM resolver v2.0 interface')


def read(path, pairs, *, ordered=False):
    args = [sys.argv[2], path]
    for key, name in pairs:
        args.extend([key, name])
    result = subprocess.run(args, stdout=subprocess.PIPE, text=True)
    lines = result.stdout.splitlines()
    if result.returncode or len(lines) != len(pairs):
        raise ValueError(f'unreadable {path.name} hive')
    values = {}
    for pair, line in zip(pairs, lines):
        kind, _, raw = line.partition(':')
        data = bytes.fromhex(raw)
        if ordered and kind in ('1', '2', '7'):
            text = data.decode('utf-16le')
            if pair[1] != 'ServiceMain':
                text = text.lower()
            if kind == '7':
                if text.endswith('\0\0'):
                    values[pair] = tuple(text[:-2].split('\0'))
            elif text.endswith('\0'):
                values[pair] = (int(kind), text[:-1])
        elif kind in ('1', '2', '7'):
            text = data.decode('utf-16le').rstrip('\0').lower()
            values[pair] = set(text.split('\0')) if kind == '7' else text
        elif kind == '4' and len(data) == 4:
            values[pair] = int.from_bytes(data, 'little')
        elif kind == '3':
            values[pair] = data
    return values


def sid(authority, *parts):
    header = bytes([1, len(parts)]) + authority.to_bytes(6, 'big')
    return header + struct.pack(f'<{len(parts)}I', *parts)


def mapper_acl(sd):
    if not isinstance(sd, bytes) or len(sd) != 188 or sd[:4] != b'\x01\x00\x04\x80':
        return False
    acl = int.from_bytes(sd[16:20], 'little')
    if acl != 20 or sd[acl] != 2:
        return False
    size, count = struct.unpack_from('<HH', sd, acl+2)
    end = acl + size
    pos = acl + 8
    if end != len(sd) - 4 or count != 6:
        return False
    digest = hashlib.sha1('RPCEPTMAPPER'.encode('utf-16le'), usedforsecurity=False).digest()
    service = sid(5, 80, *struct.unpack('<5I', digest))
    grants = {}
    for _ in range(count):
        if pos+16 > end:
            return False
        tag, flags, length, mask = struct.unpack_from('<BBHI', sd, pos)
        if tag or flags or length != 16 + 4*sd[pos+9] or pos+length > end:
            return False
        grants[sd[pos+8:pos+length]] = mask
        pos += length
    expected = {sid(1, 0): 1, sid(15, 2, 1): 1, service: 3}
    expected.update({sid(15, 3, n): 1 for n in (1, 2, 3)})
    return pos == end and grants == expected


def check_startup(path, expected):
    actual = read(path, expected, ordered=True)
    for key, name in expected:
        if actual.get((key, name)) != expected[key, name]:
            wrong.append(f'{key}\\{name}')


def check_system(path):
    current = read(path, [('Select', 'Current')]).get(('Select', 'Current'))
    if not isinstance(current, int) or not 1 <= current <= 999:
        raise ValueError('SYSTEM Select\\Current')
    control = f'ControlSet{current:03d}'
    services = control + r'\Services'
    if startup:
        sm = control + r'\Control\Session Manager'
        subsystems = sm + r'\SubSystems'
        broker = services + r'\BrokerInfrastructure'
        registrar = services + r'\CoreMessagingRegistrar'
        themes = services + r'\Themes'
        windows = (
            r'%systemroot%\system32\csrss.exe objectdirectory=\windows '
            'sharedsection=1024,20480,768 windows=on subsystemtype=windows '
            'serverdll=basesrv,1 serverdll=winsrv:userserverdllinitialization,3 '
            'serverdll=sxssrv,4 profilecontrol=off maxrequestthreads=16'
        )
        check_startup(path, {
            (sm, 'RunLevelExecute'): ('wininit', 'servicecontrolmanager'),
            (sm, 'RunLevelValidate'): ('servicecontrolmanager',),
            (sm, 'NumberOfInitialSessions'): 2,
            (sm, 'ObjectDirectories'): (r'\windows', r'\rpc control'),
            (subsystems, 'Required'): ('debug', 'windows'),
            (subsystems, 'Windows'): (2, windows),
            (registrar, 'Start'): 2,
            (registrar, 'Type'): 0x20,
            (registrar, 'ServiceSidType'): 3,
            (registrar, 'ObjectName'): (1, r'nt authority\localservice'),
            (registrar, 'DependOnService'): ('rpcss',),
            (registrar, 'ImagePath'): (
                2, r'%systemroot%\system32\svchost.exe -k localservicenonetwork -p',
            ),
            (registrar + r'\Parameters', 'ServiceDll'): (2, r'%systemroot%\system32\coremessaging.dll'),
            (themes, 'Start'): 2,
            (themes, 'Type'): 0x20,
            (themes, 'ServiceSidType'): 1,
            (themes, 'ObjectName'): (1, 'localsystem'),
            (themes, 'ImagePath'): (2, r'%systemroot%\system32\svchost.exe -k netsvcs -p'),
            (themes + r'\Parameters', 'ServiceDll'): (2, r'%systemroot%\system32\themeservice.dll'),
            (themes + r'\Parameters', 'ServiceMain'): (1, 'ThemeServiceMain'),
            (broker, 'DependOnService'): ('rpceptmapper', 'dcomlaunch', 'rpcss'),
            (broker, 'Start'): 2,
            (broker, 'Type'): 0x20,
            (broker, 'ServiceSidType'): 1,
            (broker, 'SvcHostSplitDisable'): 1,
            (broker, 'Group'): (1, 'com infrastructure'),
            (broker, 'ObjectName'): (1, 'localsystem'),
            (broker, 'ImagePath'): (2, r'%systemroot%\system32\svchost.exe -k dcomlaunch -p'),
            (broker + r'\Parameters', 'ServiceDll'): (2, r'%systemroot%\system32\psmsrv.dll'),
        })
    values = {(services + r'\RpcSs', 'DependOnService'): {'rpceptmapper', 'dcomlaunch'}}
    for name in ('RpcSs', 'RpcEptMapper', 'DcomLaunch'):
        key = services + '\\' + name
        group = 'dcomlaunch' if name == 'DcomLaunch' else 'rpcss'
        dll = 'rpcepmap' if name == 'RpcEptMapper' else 'rpcss'
        values[key, 'ImagePath'] = rf'%systemroot%\system32\svchost.exe -k {group} -p'
        values[key, 'ObjectName'] = 'localsystem' if name == 'DcomLaunch' else r'nt authority\networkservice'
        values[key, 'ServiceSidType'] = 1
        if startup:
            values[key, 'SvcHostSplitDisable'] = 1
        values[key, 'Start'] = 2
        values[key, 'Type'] = 0x20
        values[key + r'\Parameters', 'ServiceDll'] = rf'%systemroot%\system32\{dll}.dll'
    notification = (control + r'\Control\Notifications', wnf)
    actual = read(path, [*values, notification])
    bad = [f'{key}\\{name}' for (key, name), v in values.items() if actual.get((key, name)) != v]
    if bad:
        wrong.extend(bad)
    else:
        print('[offline] RpcSs depends on RpcEptMapper (both NetworkService) and DcomLaunch (LocalSystem)')
    if not mapper_acl(actual.get(notification)):
        wrong.append(f'{wnf}: missing or unexpected RpcEptMapper service SID grants')
    else:
        print(f'[offline] WNF RPCF {wnf}: only the RpcEptMapper service SID has mask 0x3')


def check_software(path):
    base = r'Microsoft\Windows NT\CurrentVersion'
    host = base + r'\Svchost'
    if startup:
        winlogon = base + r'\Winlogon'
        check_startup(path, {
            (winlogon, 'Shell'): (1, 'explorer.exe'),
            (winlogon, 'Userinit'): (1, 'userinit.exe'),
            (host, 'RPCSS'): ('rpceptmapper', 'rpcss'),
            (host, 'LocalServiceNoNetwork'): (
                'dps', 'pla', 'ncdautosetup', 'coremessagingregistrar',
            ),
            (host, 'DcomLaunch'): (
                'power', 'brokerinfrastructure', 'lsm', 'plugplay',
                'dcomlaunch', 'systemeventsbroker', 'deviceinstall',
            ),
        })
        group = (host, 'netsvcs')
        members = read(path, [group], ordered=True).get(group)
        if (not isinstance(members, tuple) or not all(isinstance(m, str) for m in members)
                or members.count('themes') != 1):
            wrong.append('Svchost netsvcs Themes membership')
    data = read(path, [(base, 'BuildLabEx'), (host, 'RPCSS'), (host, 'DcomLaunch')])
    if not str(data.get((base, 'BuildLabEx'))).startswith('26100.1.arm64fre.'):
        wrong.append('SOFTWARE BuildLabEx')
    if data.get((host, 'RPCSS')) != {'rpceptmapper', 'rpcss'}:
        wrong.append('Svchost RPCSS group')
    launch = data.get((host, 'DcomLaunch'))
    if not isinstance(launch, set) or 'dcomlaunch' not in launch:
        wrong.append('Svchost DcomLaunch group')


for file in ('services.exe', 'svchost.exe', 'RpcEpMap.dll', 'rpcss.dll', 'rpcrt4.dll',
             'sechost.dll', 'ntdll.dll', 'combase.dll', 'ole32.dll', 'kernel32.dll', 'KernelBase.dll',
             'user32.dll', 'win32u.dll', 'shell32.dll', 'ExplorerFrame.dll', 'windows.storage.dll'):
    check_pe(system / file)
check_pe(root / 'Windows/explorer.exe')
if startup:
    print('[offline] Checking session and service inputs only. No guest launched.')
    print('[offline] Service logons, assigned SIDs, ports and activation are not verified.')
    for file in (
        'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'userinit.exe',
        'sihost.exe', 'basesrv.dll', 'winsrv.dll', 'sxssrv.dll', 'psmsrv.dll',
        'CoreMessaging.dll', 'themeservice.dll',
    ):
        check_pe(system / file)
nls = root / 'Windows/Globalization/Sorting/SortDefault.nls'
nls_hash = '5710c47f5c5c745854e11fc06c8d349cd61d084f5a90937396e88ab762298b67'
if present(nls) and hashlib.sha256(nls.read_bytes()).hexdigest() != nls_hash:
    wrong.append('SortDefault.nls is not the 26100.1 sorting table')
for hive, check in [('SYSTEM', check_system), ('SOFTWARE', check_software)]:
    path = system / 'config' / hive
    if present(path):
        try:
            check(path)
        except ValueError as e:
            wrong.append(str(e))

if missing:
    print('[missing] ' + ', '.join(missing))
for issue in wrong:
    print('[mismatch] ' + issue)
if missing or wrong:
    print('[offline] Fix inputs before live GIT and This PC checks in a private service session.')
    sys.exit(1 if wrong else 77)
print('[offline] Inputs match. Service identity, listening ports and COM are not verified.')
print('[next] Only after genuine services start in a private session, verify GIT then This PC:')
print('WINDROID_SHELL_ACTIVATION_SOCKET=SOCKET bash tests/guest_shell_activation/run.sh PRIVATE_ROOT')
print('bash tests/explorer_this_pc.sh --private-session PRIVATE_ROOT SOCKET KERNEL FACTORY_TRACE')
PY
