#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}")/Windows/System32
kernel=$(realpath "${2:-build-arm64/ntkernel}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sys="$tmp/drive/Windows/System32"
mkdir -p "$sys/config"
for file in ntdll.dll kernel32.dll KernelBase.dll gdi32.dll gdi32full.dll win32u.dll \
    user32.dll msvcp_win.dll ucrtbase.dll msvcrt.dll apisetschema.dll \
    C_1252.NLS C_437.NLS C_936.NLS locale.nls l_intl.nls config/{SOFTWARE,SYSTEM}; do
    cp "$win/$file" "$sys/$file"
done
lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib kernel32 ExitProcess GetCurrentThreadId GetThreadLocale GetLastError SetLastError \
    CreateThread WaitForSingleObject GetExitCodeThread CloseHandle
lib user32 GetKeyboardLayout GetKeyboardLayoutList GetKeyboardLayoutNameW \
    GetKeyboardLayoutNameA ActivateKeyboardLayout
lib win32u NtUserGetKeyboardLayoutName
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_layout/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout 60 "${runner[@]}" "$kernel" --root "$tmp/drive" --boot-ntdll \
    --trap=patch --trace "$tmp/guest.exe" 2>"$tmp/log" || rc=$?
if ((rc)); then
    tail -25 "$tmp/log" >&2
    exit "$rc"
fi
grep -qF '[TRACE] NtUserActivateKeyboardLayout ' "$tmp/log"
grep -qF '[TRACE] NtUserGetKeyboardLayoutName ' "$tmp/log"
echo "[PASS] Original USER32 single keyboard layout, previous HKL, W/A names, worker and errors"
