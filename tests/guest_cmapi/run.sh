#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$src/../.."
flags=()
if [[ "${1:-}" == --enum ]]; then
    flags=(-DCMAPI_ENUM_ONLY)
    shift
fi
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
unset WINDROID_SESSION
umask 077
ulimit -c 0
tmp=$(mktemp -d "$(dirname "$kernel")/cmapi.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp" TEMP="$tmp" TMP="$tmp"
cd "$tmp"
system=drive/Windows/System32
mkdir -p "$system/config"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll cfgmgr32.dll \
    ucrtbase.dll C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
    cp "$win/Windows/System32/$file" "$system/$file"
done
if (( ${#flags[@]} )); then
    python3 -B "$src/make_hive.py" "$system/config/SYSTEM"
else
    cp "$win/Windows/System32/config/SYSTEM" "$system/config/SYSTEM"
fi
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS ExitProcess GetStdHandle WriteFile >base.def
printf '%s\n' 'LIBRARY cfgmgr32.dll' EXPORTS CM_Get_Device_ID_ListW \
    CM_Get_Device_ID_List_SizeW >cm.def
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtCreateFile NtOpenFile NtDeviceIoControlFile \
    NtQueryVolumeInformationFile NtQueryInformationFile NtSetInformationFile \
    NtQuerySecurityObject NtSetSecurityObject NtQueryObject NtDuplicateObject \
    NtLockFile NtUnlockFile NtCreateEvent NtWaitForSingleObject NtClose >nt.def
for dll in base cm nt; do
    llvm-dlltool -m arm64 -d "$dll.def" -l "$dll.lib"
done
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 \
    "${flags[@]}" -c "$src/guest.c" -o guest.obj
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:guest.exe guest.obj base.lib cm.lib nt.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
ulimit -f 4096
probe=("${runner[@]}" "$kernel" --root "$tmp/drive" --trap=patch --boot-ntdll "$tmp/guest.exe")
timeout -k 1 6 "${probe[@]}" >ids.bin
python3 -B -c '
import hashlib
from pathlib import Path
import sys

data = Path("ids.bin").read_bytes().decode("utf-16le")
assert data.endswith("\0\0")
ids = data[:-2].split("\0")
assert len(ids) == len(set(ids)) and all(len(i.split("\\")) == 3 for i in ids)
if len(sys.argv) > 1:
    assert set(ids) == {r"ROOT\WDTEST\0000", r"ROOT\WDTEST\_??_Volume"}, ids
    print("[PASS] CMApi lists devices with HardwareID in a mixed hive")
    sys.exit(0)
digest = hashlib.sha256(Path("drive/Windows/System32/config/SYSTEM").read_bytes()).hexdigest()
if digest == "e85bcc9f33664828d9d681abf8e9791a544edbf42b884c5a88a9de6f6b6e28bf":
    devices = "CompositeBus KDNIC NdisVirtualBus RDPBUS SYSTEM UMBUS VID".split()
    assert set(ids) == {"ROOT\\" + name + "\\0000" for name in devices}
print(f"[PASS] cfgmgr32: {len(ids)} persisted IDs; size, retry, access and rejection checks")
' "${flags[@]}"
