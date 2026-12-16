import argparse
from pathlib import Path
import shutil
import subprocess
import sys

try:
    import pefile
except ImportError:
    sys.exit('[error] Donor inspection requires Python pefile.')

anchors = (
    'explorer.exe', 'System32/ntdll.dll', 'System32/rpcrt4.dll',
    'System32/RpcEpMap.dll', 'System32/rpcss.dll',
)
hosts = ('System32/services.exe', 'System32/svchost.exe')
startup_anchors = (
    'System32/basesrv.dll', 'System32/winsrv.dll', 'System32/sxssrv.dll', 'System32/psmsrv.dll',
)
startup_hosts = (
    'System32/smss.exe', 'System32/csrss.exe', 'System32/wininit.exe',
    'System32/winlogon.exe', 'System32/userinit.exe', 'System32/sihost.exe',
)
limit = 16 * 1024 * 1024


def load(source, name, index):
    source = source.resolve()
    if source.is_dir():
        path = (source / 'Windows' / name).resolve(strict=True)
        if source not in path.parents or not path.is_file():
            raise ValueError('not a regular file inside the selected root')
        with path.open('rb') as stream:
            data = stream.read(limit + 1)
    else:
        command = [
            'timeout', '60', 'wimextract', str(source), str(index),
            '/Windows/' + name, '--no-globs', '--to-stdout',
        ]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
            data = proc.stdout.read(limit + 1)
            proc.stdout.close()
            rc = proc.wait()
        if rc == 49:
            raise FileNotFoundError('missing in selected WIM index')
        if rc and len(data) <= limit:
            raise ValueError(f'wimextract exited with {rc}')
    if not data or len(data) > limit:
        raise ValueError('expected a nonempty image of at most 16 MiB')
    return data


def check_pe(name, data):
    path = Path(name)
    with pefile.PE(data=data, fast_load=True) as image:
        if image.FILE_HEADER.Machine != 0xaa64 or image.OPTIONAL_HEADER.Magic != 0x20b:
            raise ValueError('expected ARM64 PE32+')
        if not image.FILE_HEADER.Characteristics & 2 or image.is_dll() != (path.suffix == '.dll'):
            raise ValueError('wrong PE image type')
        if not image.sections or len(image.sections) != image.FILE_HEADER.NumberOfSections:
            raise ValueError('missing PE sections')
        if any(s.PointerToRawData + s.SizeOfRawData > len(data) for s in image.sections):
            raise ValueError('truncated PE section')
        dirs = image.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dirs) > 4 and dirs[4].VirtualAddress + dirs[4].Size > len(data):
            raise ValueError('truncated PE certificate table')
        resources = pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']
        image.parse_data_directories(directories=[resources])
        version = getattr(image, 'VS_FIXEDFILEINFO', [])
        if len(version) != 1 or version[0].Signature != 0xfeef04bd:
            raise ValueError('expected one VS_FIXEDFILEINFO resource')
        ms, ls = version[0].FileVersionMS, version[0].FileVersionLS
        actual = f'{ms >> 16}.{ms & 65535}.{ls >> 16}.{ls & 65535}'
        if actual != '10.0.26100.1':
            raise ValueError(f'file version {actual}, expected 10.0.26100.1')
        names = {
            table.entries.get(b'OriginalFilename', b'').lower()
            for group in getattr(image, 'FileInfo', []) for key in group
            for table in getattr(key, 'StringTable', [])
        }
        if not names or not names <= {path.name.lower().encode(), path.stem.lower().encode()}:
            raise ValueError('OriginalFilename mismatch')


def main():
    parser = argparse.ArgumentParser(description='Read-only RPC donor check against a desktop root')
    parser.add_argument('--startup', action='store_true', help='also inspect session startup images')
    parser.add_argument('source', type=Path, help='extracted root or install.wim/install.esd')
    parser.add_argument('reference', type=Path, help='existing desktop root')
    parser.add_argument('index', nargs='?', type=int, default=1)
    args = parser.parse_args()
    source = args.source.resolve()
    reference = args.reference.resolve()
    if not reference.is_dir() or args.index <= 0:
        parser.error('expected an existing reference root and positive image index')
    if source.is_dir() and args.index != 1:
        parser.error('only archives support selecting another index')
    if not source.is_dir():
        if not source.is_file() or source.suffix.lower() not in ('.wim', '.esd'):
            parser.error('expected a directory, WIM or ESD')
        if not all(shutil.which(tool) for tool in ('timeout', 'wimextract')):
            parser.error('expected timeout and wimextract')
    missing = False
    reference_files = anchors + startup_anchors if args.startup else anchors
    executables = hosts + startup_hosts if args.startup else hosts
    for name in reference_files + executables:
        try:
            image = load(source, name, args.index)
            check_pe(name, image)
            if name in reference_files and image != load(reference, name, 1):
                raise ValueError('bytes differ from the existing desktop root')
        except FileNotFoundError as error:
            print(f'[missing] {name}: {error}')
            missing = True
            continue
        except (ValueError, OSError, pefile.PEFormatError) as error:
            print(f'[mismatch] {name}: {error}')
            return 1
        suffix = ', byte-identical to reference' if name in reference_files else ''
        print(f'[offline] {name}: ARM64 10.0.26100.1{suffix}')
    if missing:
        return 77
    if args.startup:
        print('[offline] PE metadata only. Hives, packages, signatures and startup are not verified.')
    else:
        print('[offline] Metadata matches. Signatures and service startup are not verified.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
