#!/usr/bin/env python3
import argparse
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def manifest(folder):
    return next((p for p in folder.iterdir() if p.name.lower() == 'appxmanifest.xml'), None)


def version(value):
    return tuple(int(part) for part in value.split('.'))


def main():
    parser = argparse.ArgumentParser(description='Read-only modern shell activation inputs and trace evidence')
    parser.add_argument('root', type=Path)
    parser.add_argument('--profile', default='Administrator', help='Name of the installed user profile')
    parser.add_argument('--trace', action='append', default=[], type=Path)
    args = parser.parse_args()
    if args.profile in ('', '.', '..') or Path(args.profile).name != args.profile:
        parser.error('--profile needs a directory name under Users')
    root = args.root.resolve(strict=True)
    blockers = []
    packages = []
    for parent in (root / 'Windows/SystemApps', root / 'Program Files/WindowsApps'):
        folders = sorted(p for p in parent.iterdir() if p.is_dir()) if parent.is_dir() else []
        print(f'Package directory {parent}: {len(folders)} packages')
        for folder in folders:
            path = manifest(folder)
            if path is None:
                print(f'Package manifest missing: {folder}')
                continue
            try:
                tree = ET.parse(path)
            except ET.ParseError as error:
                print(f'Package manifest invalid: {path}: {error}')
                continue
            identity = tree.find('{*}Identity')
            if identity is not None:
                packages.append((folder, path, tree, identity.attrib))

    wanted = ('MicrosoftWindows.Client.FileExp', 'MicrosoftWindows.Client.Core',
              'MicrosoftWindows.Client.CBS', 'Microsoft.UI.Xaml.CBS', 'Microsoft.WindowsAppRuntime.CBS')
    for name in wanted:
        found = [p for p in packages if p[3].get('Name') == name]
        if not found:
            expected = root / 'Windows/SystemApps' / (name + '_*')
            blockers.append(('package/dependency', f'Missing {name} manifest; inspected {expected}'))
        for folder, path, tree, identity in found:
            print(f'Package present: {path} version={identity.get("Version")} arch={identity.get("ProcessorArchitecture")}')
            if name in ('MicrosoftWindows.Client.FileExp', 'MicrosoftWindows.Client.Core', 'Microsoft.UI.Xaml.CBS'):
                payload = {'MicrosoftWindows.Client.FileExp': 'FileExplorerExtensions.dll',
                           'MicrosoftWindows.Client.Core': 'Taskbar.View.dll',
                           'Microsoft.UI.Xaml.CBS': 'Microsoft.UI.Xaml.dll'}[name]
                if not (folder / payload).is_file():
                    blockers.append(('package/dependency', f'Missing payload {folder / payload}'))
            dependencies = tree.findall('.//{*}PackageDependency')
            print(f'Declared PackageDependency entries: {path}: {len(dependencies)}')
            for dependency in dependencies:
                attrs = dependency.attrib
                matches = [p for p in packages if p[3].get('Name') == attrs.get('Name')
                           and p[3].get('Publisher') == attrs.get('Publisher', p[3].get('Publisher'))
                           and p[3].get('ProcessorArchitecture', 'neutral') in
                           ('neutral', identity.get('ProcessorArchitecture', 'neutral'))
                           and version(p[3].get('Version', '0')) >= version(attrs.get('MinVersion', '0'))]
                print(f'Dependency {attrs}: {len(matches)} matching packages')
                if not matches:
                    blockers.append(('package/dependency', f'Unsatisfied {attrs} declared by {path}'))

    software = root / 'Windows/System32/config/SOFTWARE'
    if not software.is_file():
        blockers.append(('registration/input', f'Missing machine hive {software}'))
    elif not shutil.which('reged'):
        print(f'Registration unchecked: install reged to inspect {software}')
    else:
        with tempfile.TemporaryDirectory(prefix='windroid-shell-registry-') as temporary:
            registry = {}
            for key in ('Classes\\ActivatableClasses\\Package',
                        'Microsoft\\WindowsRuntime\\ActivatableClassId',
                        'Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications'):
                exported = Path(temporary) / 'export.reg'
                command = ['reged', '-x', str(software), 'HKEY_LOCAL_MACHINE\\SOFTWARE', key, str(exported)]
                result = subprocess.run(command, capture_output=True, text=True)
                print(f'Registry command: reged -x "{software}" HKEY_LOCAL_MACHINE\\SOFTWARE "{key}" <temporary.reg>')
                if result.returncode or not exported.exists():
                    print(f'Registration unchecked: {result.stdout.strip()} {result.stderr.strip()}')
                    continue
                text = exported.read_text(errors='replace')
                exported.unlink()
                sections = re.findall(r'^\[(.+)\]$', text, re.MULTILINE)
                print(f'Registry sections: {key}: {len(sections)}')
                registry[key] = sections
                if key.endswith('InboxApplications'):
                    for section in re.split(r'(?=^\[)', text, flags=re.MULTILINE):
                        if any(name.lower() in section.lower() for name in wanted):
                            print('Staged registration: ' + ' '.join(section.splitlines()))
            packaged = registry.get('Classes\\ActivatableClasses\\Package')
            global_classes = registry.get('Microsoft\\WindowsRuntime\\ActivatableClassId')
            if packaged is not None and global_classes is not None:
                targets = (('MicrosoftWindows.Client.FileExp', 'FileExplorerExtensions.AddressBarControlResources'),
                           ('Microsoft.UI.Xaml.CBS', 'Microsoft.UI.Xaml.Controls.BreadcrumbBar'))
                for name, class_name in targets:
                    if not any(p[3].get('Name') == name for p in packages):
                        continue
                    prefix = 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes\\ActivatableClasses\\Package\\' + name + '_'
                    package_key = any(s.lower().startswith(prefix.lower()) and
                                      s.lower().endswith('\\activatableclassid\\' + class_name.lower())
                                      for s in packaged)
                    global_key = any(s.lower().endswith('\\' + class_name.lower()) for s in global_classes)
                    print(f'Machine activation input: {class_name}: package_key={package_key} global_class_key={global_key}')

    for relative in (f'Users/{args.profile}/NTUSER.DAT',
        f'Users/{args.profile}/AppData/Local/Microsoft/Windows/UsrClass.dat',
        'ProgramData/Microsoft/Windows/AppRepository/StateRepository-Machine.srd'):
        path = root / relative
        present = path.is_file() and path.stat().st_size > 0
        print(f'Registration input {"present" if present else "missing"}: {path}')
        if not present:
            blockers.append(('registration/input', f'Missing {path}'))

    modern_seen = set()
    syscall_seen = False
    modern_failures = []
    activation_result = re.compile(r'(FileExp\.[\w.]+|WinUI\.[\w.]+|RoInitialize|IMMERSIVE_SHELL)=0x([0-9a-fA-F]{8})')
    for trace in args.trace:
        with trace.open(errors='replace') as stream:
            for number, line in enumerate(stream, 1):
                match = activation_result.search(line)
                if match:
                    modern_seen.add(match[1])
                    print(f'Modern activation result: {trace}:{number}: {line.strip()}')
                    if int(match[2], 16) & 0x80000000:
                        evidence = f'{trace}:{number}: {line.strip()}'
                        print(f'COM/WinRT activation failure: {evidence}')
                        modern_failures.append(('COM/WinRT activation', evidence))
                if '[UNIMPLEMENTED]' in line and not syscall_seen:
                    syscall_seen = True
                    print(f'Unimplemented syscall observed: {trace}:{number}: {line.strip()}')
    if not modern_seen:
        print('FileExp WinRT activation unchecked: run run.sh --modern ROOT KERNEL and retain its trace')
    if args.trace:
        expected = {'RoInitialize', 'FileExp.AddressBar', 'FileExp.Metadata',
            'FileExp.Navigation', 'WinUI.BreadcrumbBar', 'IMMERSIVE_SHELL'}
        missing = sorted(expected - modern_seen)
        if missing:
            blockers.append(('COM/WinRT activation', 'Missing trace results: ' + ', '.join(missing)))
    if not syscall_seen:
        print('Unimplemented syscall evidence: none supplied')
    blockers.extend(modern_failures)
    print('Ranked blockers from inspected inputs (up to three)')
    for rank, (kind, evidence) in enumerate(blockers[:3], 1):
        print(f'{rank}. {kind}: {evidence}')
    if not blockers:
        print('No input or activation blocker found in supplied evidence')
    return 1 if blockers else 0


if __name__ == '__main__':
    raise SystemExit(main())
