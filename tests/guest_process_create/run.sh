#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
kernel=$(realpath "${1:-$src/../../build-arm64/ntkernel}")
if [[ $# -ge 2 ]]; then
    win=$(realpath "$2")
else
    win=$(realpath "${WINDROID_WIN11_ROOT:-rootfs}")
fi
unset WINDROID_SESSION
umask 077
ulimit -c 0
tmp=$(mktemp -d "$(dirname "$kernel")/proc-create.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp" TEMP="$tmp" TMP="$tmp"
cd "$tmp"
system=drive/Windows/System32
mkdir -p "$system"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll \
    C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
    cp "$win/Windows/System32/$file" "$system/$file"
done
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS \
    NtCreateUserProcess NtResumeThread NtSuspendThread NtTerminateProcess \
    NtClose NtWaitForSingleObject NtOpenProcess NtOpenThread \
    NtQueryInformationProcess NtQueryInformationThread NtCreateThreadEx \
    NtCreateFile NtOpenFile NtReadFile NtWriteFile >nt.def
llvm-dlltool -m arm64 -d nt.def -l nt.lib
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 \
    -c "$src/guest.c" -o guest.obj
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 \
    -c "$src/child.c" -o child.obj
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:drive/pcreate.exe guest.obj nt.lib
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:drive/pchild.exe child.obj nt.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
ulimit -f 4096
timeout -k 1 12 "${runner[@]}" "$kernel" --root "$tmp/drive" \
    --trap=patch --boot-ntdll "$tmp/drive/pcreate.exe"
