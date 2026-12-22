#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$src/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
unset WINDROID_SESSION
umask 077
ulimit -c 0
tmp=$(mktemp -d "$(dirname "$kernel")/imp.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export TMPDIR="$tmp" TEMP="$tmp" TMP="$tmp"
cd "$tmp"
system=drive/Windows/System32
mkdir -p "$system"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll \
    C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
    cp "$win/Windows/System32/$file" "$system/$file"
done
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtOpenProcessToken NtDuplicateToken \
    NtQueryInformationToken NtSetInformationThread NtQueryInformationThread NtOpenThread NtOpenThreadToken NtOpenThreadTokenEx \
    NtImpersonateAnonymousToken \
    NtAdjustPrivilegesToken NtAccessCheck NtAccessCheckByType NtSetSecurityObject NtPrivilegeCheck \
    NtClose NtTerminateProcess NtWriteFile >nt.def
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS CreateThread WaitForSingleObject \
    GetExitCodeThread CloseHandle TlsAlloc TlsSetValue TlsGetValue TlsFree \
    CheckTokenMembership ImpersonateSelf RevertToSelf OpenThreadToken \
    GetThreadPriority SetThreadPriority >base.def
for dll in base nt; do
    llvm-dlltool -m arm64 -d "$dll.def" -l "$dll.lib"
done
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 \
    -c "$src/guest.c" -o guest.obj
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:drive/impersonation.exe guest.obj base.lib nt.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
ulimit -f 4096
timeout -k 1 20 "${runner[@]}" "$kernel" --root "$tmp/drive" \
    --trap=patch --boot-ntdll "$tmp/drive/impersonation.exe"
