#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
kernel="$(realpath "${1:-build-arm64/ntkernel}")"
tmp="$(mktemp -d "$(dirname "$kernel")/dirobj.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
unset WINDROID_SESSION
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
  -mno-stack-arg-probe -Wall -Wextra -Werror -O2 -c "$src/guest.c" -o "$tmp/guest.obj"
lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib /fixed:no \
  "$tmp/guest.obj" /out:"$tmp/guest.exe"
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
timeout -k 1s 10s "${runner[@]}" "$kernel" --root "$tmp" --trap=patch "$tmp/guest.exe"
echo "[PASS] NtQueryDirectoryObject enumeration, pagination, and access checks"
