#!/usr/bin/env python3
import argparse
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path, PureWindowsPath


def manifest(folder):
    return next((p for p in folder.iterdir() if p.name.lower() == 'appxmanifest.xml'), None)


def version(value):
    return tuple(int(part) for part in value.split('.'))


def export_registry(hive, prefix, key, temporary):
    exported = Path(temporary) / 'export.reg'
    result = subprocess.run(['reged', '-x', str(hive), prefix, key, str(exported)],
        capture_output=True, text=True)
    try:
        if result.returncode or not exported.is_file():
            return None
        return exported.read_text(errors='replace')
    finally:
        exported.unlink(missing_ok=True)


def registry_sections(text):
    parts = re.split(r'^\[([^\n]+)\]$', text or '', flags=re.MULTILINE)
    return {key.casefold(): body for key, body in zip(parts[1::2], parts[2::2])}


def registry_values(sections, key):
    values = {}
    body = re.sub(r'\\\n[ \t]*', '', sections.get(key.casefold(), ''))
    for value, raw in re.findall(r'^"([^"]+)"=(.+)$', body, flags=re.MULTILINE):
        try:
            if raw.startswith('dword:'):
                decoded = int(raw[6:], 16)
            elif raw.startswith(('hex(2):', 'hex(7):')):
                decoded = bytes.fromhex(raw[7:].replace(',', ' ')).decode('utf-16le').rstrip('\0')
                if raw.startswith('hex(7):'):
                    decoded = decoded.split('\0') if decoded else []
            elif raw.startswith('"') and raw.endswith('"'):
                decoded = re.sub(r'\\([\\"])', r'\1', raw[1:-1])
            else:
                continue
        except ValueError:
            continue
        values[value.casefold()] = decoded
    return values


def windows_payload(root, value):
    match = re.fullmatch(r'(?:%systemroot%|%windir%|\\SystemRoot|[a-z]:\\Windows)\\(.+)',
        value, re.IGNORECASE)
    if not match:
        return None
    path = root / 'Windows'
    for part in PureWindowsPath(match[1]).parts:
        if part in ('.', '..') or '\\' in part or ':' in part:
            return None
        child = path / part
        if path.is_dir() and not child.exists():
            child = next((p for p in path.iterdir() if p.name.casefold() == part.casefold()), child)
        path = child
    return path


def inspect_state_repository(root, temporary, blockers):
    kind = 'StateRepository input'
    print('StateRepository RPC interface 78dcce84-7f13-4139-b8cd-ef222aa0408b v1.0')
    system = root / 'Windows/System32/config/SYSTEM'
    if not system.is_file():
        blockers.append((kind, f'Missing {system}'))
        return
    prefix = r'HKEY_LOCAL_MACHINE\SYSTEM'
    select = registry_sections(export_registry(system, prefix, 'Select', temporary))
    select = registry_values(select, prefix + r'\Select')
    current = select.get('current')
    if not isinstance(current, int) or not 1 <= current <= 999:
        blockers.append((kind, 'SYSTEM Select\\Current is missing or invalid'))
        return
    control = f'ControlSet{current:03d}'
    print(f'StateRepository control set {control} from SYSTEM Select\\Current')
    service_key = control + r'\Services'
    services = registry_sections(export_registry(system, prefix, service_key, temporary))

    software = root / 'Windows/System32/config/SOFTWARE'
    software_prefix = r'HKEY_LOCAL_MACHINE\SOFTWARE'
    host_key = r'Microsoft\Windows NT\CurrentVersion\Svchost'
    host_text = export_registry(software, software_prefix, host_key, temporary) if software.is_file() else None
    groups = registry_values(registry_sections(host_text), software_prefix + '\\' + host_key)
    if software.is_file() and host_text is None:
        blockers.append((kind, f'Cannot read SOFTWARE\\{host_key}'))
    for name in ('services.exe', 'rpcrt4.dll', 'Windows.StateRepositoryClient.dll'):
        path = windows_payload(root, '%SystemRoot%\\System32\\' + name)
        if not path.is_file() or not path.stat().st_size:
            blockers.append((kind, f'Missing {path}'))

    pending = ['StateRepository']
    seen = set()
    for name in pending:
        if name.casefold() in seen:
            continue
        seen.add(name.casefold())
        key = service_key + '\\' + name
        section = prefix + '\\' + key
        values = registry_values(services, section)
        if not values:
            blockers.append((kind, f'Missing or unreadable SYSTEM\\{key}'))
            continue
        dll = registry_values(services, section + r'\Parameters').get('servicedll')
        image = values.get('imagepath')
        start = values.get('start')
        service_type = values.get('type')
        account = values.get('objectname')
        depends = values.get('dependonservice', [])
        group_depends = values.get('dependongroup', [])
        if not isinstance(depends, list) or not isinstance(group_depends, list):
            blockers.append((kind, f'{name} dependencies are not REG_MULTI_SZ'))
            continue
        print(f'Service {key} Start={start} Type={service_type} ObjectName={account}')
        print(f'  ImagePath={image} ServiceDll={dll}')
        print(f'  DependOnService={", ".join(depends) or "none"} '
            f'DependOnGroup={", ".join(group_depends) or "none"}')
        pending.extend(depends)
        if start == 4:
            blockers.append((kind, f'{name} is disabled'))
        if not isinstance(start, int) or not isinstance(service_type, int) or not account:
            blockers.append((kind, f'{name} is missing Start, Type or ObjectName'))
        command = image if isinstance(image, str) else ''
        host = re.search(r'(?:^|\s)-k\s+([^\s"]+)', command, re.IGNORECASE)
        exe = re.match(r'"([^"]+)"|(\S+)', command)
        for label, value in (('ImagePath', (exe[1] or exe[2]) if exe else None),
            ('ServiceDll', dll)):
            if not value and label == 'ServiceDll' and not host:
                continue
            path = windows_payload(root, value) if isinstance(value, str) else None
            if path is None or not path.is_file() or not path.stat().st_size:
                blockers.append((kind, f'{name} {label} unavailable ({value})'))
        if host and host_text is not None:
            group = host[1]
            members = groups.get(group.casefold(), [])
            enrolled = isinstance(members, list) and any(member.casefold() == name.casefold()
                for member in members)
            print(f'  Svchost group {group} member={enrolled}')
            if not enrolled:
                blockers.append((kind, f'{name} missing from Svchost group {group}'))


def inspect_trace(trace, blockers):
    base = {'RoInitialize', 'FileExp.AddressBar', 'FileExp.Metadata',
        'FileExp.Navigation', 'IMMERSIVE_SHELL'}
    winui = ('WinUI.PackageDependencyApi', 'WinUI.TryCreatePackageDependency',
        'WinUI.AddPackageDependency', 'WinUI.BreadcrumbBar')
    expected = base | set(winui)
    result = re.compile(r'([\w.]+)=0x([0-9a-fA-F]{8})(?=\s|$)')
    statuses = {}
    unimplemented = False
    with trace.open(errors='replace') as stream:
        for number, line in enumerate(stream, 1):
            match = result.match(line)
            if match and match[1] in expected:
                label, code = match.groups()
                status = int(code, 16)
                statuses[label] = status
                evidence = f'{trace}:{number} {label}=0x{code}'
                detail = {0x800706d8: 'EPT_S_CANT_PERFORM_OP',
                    0x800706d9: 'EPT_S_NOT_REGISTERED'}.get(status)
                if detail and label.startswith('WinUI.'):
                    evidence += f' ({detail})'
                if status & 0x80000000:
                    blockers.append(('COM/WinRT activation', evidence))
                else:
                    print(f'Modern activation result: {evidence}')
            if '[UNIMPLEMENTED]' in line and not unimplemented:
                unimplemented = True
                print(f'Unimplemented syscall observed: {trace}:{number} {line.strip()}')

    expected = base | {winui[-1]}
    if statuses.get('RoInitialize', 0) & 0x80000000:
        expected = {'RoInitialize'}
    else:
        for stage in winui[:-1]:
            if statuses.get(stage, 0) & 0x80000000:
                expected.remove(winui[-1])
                if winui[-1] not in statuses:
                    print(f'{winui[-1]} skipped after {stage} in {trace}')
                break
        else:
            if winui[1] in statuses:
                expected.add(winui[2])
    missing = sorted(expected - statuses.keys())
    if missing:
        blockers.append(('COM/WinRT activation', 'Missing trace results: ' + ', '.join(missing) + f' ({trace})'))


def main():
    parser = argparse.ArgumentParser(description='Read-only modern shell activation inputs and trace evidence')
    parser.add_argument('root', type=Path)
    parser.add_argument('--profile', default='Administrator', help='Name of the installed user profile')
    parser.add_argument('--trace', action='append', default=[], type=Path, help='Output from --modern')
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
    if shutil.which('reged'):
        with tempfile.TemporaryDirectory(prefix='windroid-shell-registry-') as temporary:
            registry = {}
            inspect_state_repository(root, temporary, blockers)
            for key in ('Classes\\ActivatableClasses\\Package',
                        'Microsoft\\WindowsRuntime\\ActivatableClassId',
                        'Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\InboxApplications'):
                if not software.is_file():
                    break
                text = export_registry(software, r'HKEY_LOCAL_MACHINE\SOFTWARE', key, temporary)
                if text is None:
                    print(f'Registration unchecked: {key}')
                    continue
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
    else:
        print('Machine activation and StateRepository registry unchecked: install reged')

    for relative in (f'Users/{args.profile}/NTUSER.DAT',
        f'Users/{args.profile}/AppData/Local/Microsoft/Windows/UsrClass.dat',
        'ProgramData/Microsoft/Windows/AppRepository/StateRepository-Machine.srd'):
        path = root / relative
        present = path.is_file() and path.stat().st_size > 0
        print(f'Registration input {"present" if present else "missing"}: {path}')
        if not present:
            blockers.append(('registration/input', f'Missing {path}'))

    if not args.trace:
        print('WinRT activation unchecked: run run.sh --modern ROOT KERNEL and retain its trace')
    for trace in args.trace:
        inspect_trace(trace, blockers)
    for kind, evidence in blockers:
        print(f'{kind} blocker: {evidence}')
    if not blockers:
        print('No input or activation blocker found in supplied evidence')
    return 1 if blockers else 0


if __name__ == '__main__':
    raise SystemExit(main())
