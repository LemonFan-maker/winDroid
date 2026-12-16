#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
test -x "$kernel"
unset WINDROID_SESSION
session=()
if [[ -n "${WINDROID_SHELL_ACTIVATION_SOCKET:-}" ]]; then
  socket="$(realpath "$WINDROID_SHELL_ACTIVATION_SOCKET")"
  [[ -S "$socket" ]]
  session=(--session "$socket")
fi
for dll in ntdll.dll combase.dll ole32.dll shell32.dll; do
  [[ -s "$root/Windows/System32/$dll" ]] || exit 77
done
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
lib() {
  local dll="$1"
  shift
  printf '%s\n' "LIBRARY $dll.dll" EXPORTS "$@" >"$tmp/$dll.def"
  llvm-dlltool -m arm64 -d "$tmp/$dll.def" -l "$tmp/$dll.lib"
}
lib kernel32 GetStdHandle WriteFile ExitProcess
lib ole32 CoInitializeEx CoUninitialize CoCreateInstance CreateStreamOnHGlobal
lib shell32 SHGetImageList SHCreateItemFromIDList SHCreateItemFromParsingName
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
  -Wall -Wextra -Werror -O2 -c tests/guest_shell_activation/guest.c -o "$tmp/guest.obj"
lld-link /entry:ProbeEntry /subsystem:console /machine:arm64 /nodefaultlib \
  /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
desktop="$tmp/drive/Users/Administrator/Desktop"
mkdir -p "$desktop"
printf 'winDroid original activation probe\n' >"$desktop/activation-probe.txt"
ln -s "$root/Windows" "$tmp/drive/Windows"
timeout 90 "${runner[@]}" "$kernel" --root "$tmp/drive" --trap=patch \
  --boot-ntdll "${session[@]}" "$tmp/guest.exe"
