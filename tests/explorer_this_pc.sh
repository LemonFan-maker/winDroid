#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
sock=
factory=
if [[ "${1:-}" == --private-session ]]; then
  if (( $# < 3 || $# > 5 )) || [[ -z "$2" || -z "$3" ]]; then
    echo "Usage: $0 --private-session ROOT SOCKET [KERNEL [FACTORY_TRACE]]" >&2
    exit 64
  fi
  sock="$(realpath "$3")"
  factory="${5:-}"
  set -- "$2" "${4:-}"
fi
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}")"
kernel="$(realpath "${2:-${WINDROID_EXPLORER_KERNEL:-build-arm64/ntkernel}}")"
limit="${WINDROID_THIS_PC_TIMEOUT:-90}"
[[ -x "$kernel" && "$limit" =~ ^[1-9][0-9]{0,2}$ ]]
umask 077
ulimit -c 0
unset WINDROID_SESSION
export WINDROID_COREMSG_TIMER="${WINDROID_COREMSG_TIMER:-1}"
exec python3 - "$root" "$kernel" "$limit" "$sock" "$factory" <<'PY'
import hashlib
import os
import platform
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from collections import deque
from contextlib import nullcontext
from pathlib import Path

source = Path(sys.argv[1]) / 'Windows'
kernel = sys.argv[2]
limit = int(sys.argv[3])
sock, factory = sys.argv[4:]


def skip(reason):
    print(f'[SKIP] {reason}', file=sys.stderr)
    sys.exit(77)


def required(name):
    path = source / name
    if not path.is_file() or not path.stat().st_size:
        skip(f'Missing {path}')
    return path


if sock:
    endpoint = Path(sock)
    if not endpoint.is_socket() or endpoint.stat().st_uid != os.getuid() or endpoint.parent.stat().st_mode & 0o077:
        skip('Expected an owned session socket in a private directory')
    if factory and not Path(factory).is_file():
        skip('Expected an existing per-factory --trace log in append mode')

nls = required('Globalization/Sorting/SortDefault.nls')
if hashlib.sha256(nls.read_bytes()).hexdigest() != '5710c47f5c5c745854e11fc06c8d349cd61d084f5a90937396e88ab762298b67':
    skip(f'Unexpected 26100.1 sorting table: {nls}')
for hive in ('SOFTWARE', 'SYSTEM'):
    required(f'System32/config/{hive}')
dlls = ('ntdll', 'kernel32', 'KernelBase', 'user32', 'win32u', 'combase',
        'ole32', 'rpcrt4', 'shell32', 'ExplorerFrame', 'windows.storage')
version = struct.pack('<IIII', 0xfeef04bd, 0x10000, 10 << 16, 26100 << 16 | 1)
for name in ['explorer.exe'] + [f'System32/{dll}.dll' for dll in dlls]:
    image = required(name).read_bytes()
    offset = int.from_bytes(image[60:64], 'little')
    if image[:2] != b'MZ' or image[offset:offset+6] != b'PE\0\0\x64\xaa' or version not in image:
        skip(f'Expected Windows 11 26100.1 ARM64: {name}')

runner = []
if platform.machine() != 'aarch64':
    runner = [shutil.which('qemu-aarch64-static') or shutil.which('qemu-aarch64')]
    if not runner[0]:
        skip('Missing qemu-aarch64')

windows = {}
created = set()
shown = set()
events = deque(maxlen=12)
host_seen = False
pending = False
first_alpc = None
titles = {'此电脑', 'This PC', '此电脑 - 文件资源管理器', 'This PC - File Explorer'}


def browse():
    for hwnd, (cls, _, parent) in windows.items():
        if cls != 'SHELLDLL_DefView' or hwnd not in created:
            continue
        seen = {hwnd}
        while parent in created and parent not in seen:
            seen.add(parent)
            kind, title, owner = windows[parent]
            if kind == 'CabinetWClass' and owner == '0x0' and parent in shown and title in titles:
                return f"{kind} hwnd={parent} title='{title}' DefView={hwnd}"
            parent = owner
    return None


def observe(line, watch):
    global host_seen, pending, first_alpc
    if not factory or not watch:
        if '[RegOpen]' in line and '75DFF2B7-6936-4C06-A8BB-676A7B00B24B' in line and '-> OK' in line:
            host_seen = True
        if pending and first_alpc is None:
            match = re.search(r'\[TRACE\] NtAlpcConnectPort \(SSN=\w+\) \(([^)]+)\) -> (0x[\da-f]+)', line)
            if match and len(args := match[1].split(', ')) == 8:
                code = int(match[2], 16) & 0xffffffff
                first_alpc = f'[THISPC] epmapper after host CLSID: flags={args[4]} status=0x{code:08x}'
        pending = host_seen and line.strip() == r"[AlpcConnectPort] name='\RPC Control\epmapper'"
    if re.search(r'\[CRASH\]|FailFast|\[ERROR\]', line):
        sys.exit(f'[FAIL] {line}')
    if re.search(r'AlpcConnectPort|NtTerminateProcess|CabinetWClass|SHELLDLL_DefView|75DFF2B7', line):
        events.append(line)
    if not watch:
        return
    if line.startswith('[ntkernel][TRACE] NtUserCreateWindowEx '):
        m = re.search(r' -> (0x[\da-f]+) ', line)
        if m and m[1] in windows:
            created.add(m[1])
    if line.startswith('[ntkernel][TRACE] NtUserDestroyWindow '):
        m = re.search(r'\) \((0x[\da-f]+),', line)
        if m:
            windows.pop(m[1], None)
            created.discard(m[1])
            shown.discard(m[1])
    if not line.startswith('[ntkernel][WIN32K] '):
        return
    m = re.search(r"CreateWindowEx hwnd=(\w+) class='([^']*)' title='(.*)' rect=.* parent=(\w+) ", line)
    if m:
        windows[m[1]] = (m[2], m[3], m[4])
        created.discard(m[1])
        shown.discard(m[1])
    m = re.search(r"ShowWindow hwnd=(\w+) cmd=(\d+) title='(.*)'$", line)
    if m and m[1] in windows:
        cls, _, parent = windows[m[1]]
        windows[m[1]] = (cls, m[3], parent)
        if int(m[2]) in (1, 3, 4, 5, 8, 9, 10):
            shown.add(m[1])
        else:
            shown.discard(m[1])
    m = re.search(r"WM_SETTEXT hwnd=(\w+) .* class='CabinetWClass'\) -> '(.*)'$", line)
    if m and m[1] in windows and windows[m[1]][0] == 'CabinetWClass':
        windows[m[1]] = ('CabinetWClass', m[2], windows[m[1]][2])


def collect(partial, data, watch):
    *lines, partial = (partial + data).split(b'\n')
    for line in lines:
        observe(line.decode('utf-8', errors='replace'), watch)
    return partial


stop = 0


def interrupt(sig, _frame):
    global stop
    stop = sig


def child_status(child):
    result = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    if result:
        return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status
    return None


def stop_child(child):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


def copy_windows(drive):
    copy = subprocess.Popen(['cp', '-RP', '--reflink=auto', source.resolve(), drive / 'Windows'],
                            start_new_session=True)
    try:
        while not stop:
            code = child_status(copy)
            if code is not None:
                return code
            time.sleep(.05)
    finally:
        stop_child(copy)


signal.signal(signal.SIGCHLD, signal.SIG_DFL)
signal.signal(signal.SIGINT, interrupt)
signal.signal(signal.SIGTERM, interrupt)
scratch = os.environ.get('WINDROID_EXPLORER_SCRATCH') or source.parent.parent
work = nullcontext(source.parent) if sock else tempfile.TemporaryDirectory(
    prefix='windroid-thispc-', dir=scratch)
with work as temp:
    drive = Path(temp)
    if not sock:
        result = copy_windows(drive) if not stop else None
        if stop:
            sys.exit(128 + stop)
        if result != 0:
            sys.exit('Private root copy failed. Set WINDROID_EXPLORER_SCRATCH to a directory with room for Windows.')
    paths = drive / 'Windows'
    if paths.is_symlink():
        skip('Use an extracted Windows tree without symlinks')
    for path in paths.rglob('*'):
        if stop:
            sys.exit(128 + stop)
        if path.is_symlink():
            skip('Use an extracted Windows tree without symlinks')
    args = ['--session', sock] if sock else []
    cmd = runner + [kernel, *args, '--root', drive, '--trap=patch', '--boot-ntdll', '--trace',
                    '--headless-frames', '0', '--cmdline', r'C:\Windows\explorer.exe shell:MyComputerFolder',
                    drive / 'Windows/explorer.exe']
    trace = guest = None
    try:
        if factory:
            trace = open(factory, 'rb', buffering=0)
            trace.seek(0, os.SEEK_END)
        if stop:
            sys.exit(128 + stop)
        guest = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + limit
        client = guest.stdout
        partial = tail = b''
        reason = f'timeout after {limit}s'
        while not stop and time.monotonic() < deadline:
            if not client:
                time.sleep(0.1)
            elif select.select([client], [], [], 0.1)[0]:
                data = os.read(client.fileno(), 65536)
                if data:
                    partial = collect(partial, data, not factory)
                elif factory:
                    client = None
                else:
                    code = child_status(guest)
                    reason = f'exit={code}' if code is not None else 'trace closed'
                    break
            if factory:
                tail = collect(tail, trace.read(65536), True)
            evidence = browse()
            if evidence:
                print(f'[PASS] Direct-launch This PC window smoke only: {evidence}; '
                      'desktop double-click and drive contents not verified')
                sys.exit(0)
        if stop:
            sys.exit(128 + stop)
        if first_alpc:
            print(first_alpc, file=sys.stderr)
        for line in events:
            print(line, file=sys.stderr)
        sys.exit(f'[FAIL] No shown This PC CabinetWClass with a child SHELLDLL_DefView ({reason})')
    finally:
        if guest:
            stop_child(guest)
        if trace:
            trace.close()
PY
