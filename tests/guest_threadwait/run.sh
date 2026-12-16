#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
test -x "$kernel"
for dll in ntdll.dll KernelBase.dll; do
  [[ -s "$root/Windows/System32/$dll" ]] || exit 77
done
unset WINDROID_SESSION
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ln -s "$root/Windows" "$tmp/Windows"
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS CreateThread GetCurrentProcess GetCurrentThread \
  GetCurrentThreadId GetThreadId GetExitCodeThread DuplicateHandle CreateThreadpoolWait \
  SetThreadpoolWait WaitForThreadpoolWaitCallbacks CloseThreadpoolWait CreateEventW \
  SetEvent WaitForSingleObject CloseHandle GetStdHandle WriteFile ExitProcess >"$tmp/base.def"
lld-link /lib /machine:arm64 /def:"$tmp/base.def" /out:"$tmp/base.lib"
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
  -mno-stack-arg-probe -Wall -Wextra -Werror -O2 -c tests/guest_threadwait/guest.c -o "$tmp/guest.obj"
lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib /fixed:no \
  "$tmp/guest.obj" "$tmp/base.lib" /out:"$tmp/guest.exe"
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
timeout 45 "${runner[@]}" "$kernel" --root "$tmp" --trap=patch --boot-ntdll "$tmp/guest.exe"
