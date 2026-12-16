#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
[[ -s "$root/Windows/System32/ntdll.dll" && -s "$root/Windows/System32/config/SYSTEM" ]] || exit 77
test -x "$kernel"
unset WINDROID_SESSION
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
ln -s "$root/Windows" "$tmp/Windows"
guest=tests/guest_wnf/guest.c
{
  printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS
  sed -n 's/^NT(\([[:alnum:]]*\),.*/\1/p' "$guest"
} >"$tmp/nt.def"
lld-link /lib /machine:arm64 /def:"$tmp/nt.def" /out:"$tmp/nt.lib"
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
for mode in ntdll raw; do
  drive="$tmp"
  flags=()
  boot=(--boot-ntdll)
  if [[ "$mode" == raw ]]; then
    drive="$tmp/overlay"
    mkdir -p "$drive/Windows/System32/config"
    cp --reflink=auto -- "$root/Windows/System32/config/SYSTEM" "$drive/Windows/System32/config/SYSTEM"
    flags=(-DRAW)
    boot=()
  fi
  clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
    -mno-stack-arg-probe -Wall -Wextra -Werror -O2 "${flags[@]}" -c "$guest" -o "$tmp/guest.obj"
  lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib /fixed:no \
    "$tmp/guest.obj" "$tmp/nt.lib" /out:"$tmp/guest.exe"
  timeout 45 "${runner[@]}" "$kernel" --root "$drive" --trap=patch \
    "${boot[@]}" "$tmp/guest.exe"
  if [[ "$mode" == raw ]]; then
    cmp -s "$root/Windows/System32/config/SYSTEM" "$drive/Windows/System32/config/SYSTEM"
  fi
done
