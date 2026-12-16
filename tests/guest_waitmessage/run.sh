#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
kernel="$(realpath "${1:-build-arm64/ntkernel}")"
tmp="$(mktemp -d "$(dirname "$kernel")/waitmessage.XXXXXXXX")"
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
timeout -k 1s 5s "${runner[@]}" "$kernel" --root "$tmp" --trap=patch \
    --headless-frames 0 "$tmp/guest.exe"
echo "[PASS] Headless WaitMessage blocks for new input and retains old messages"
lld-link /subsystem:console /machine:arm64 /entry:ReturnFromMain /nodefaultlib /fixed:no \
    "$tmp/guest.obj" /out:"$tmp/return.exe"
status=0
timeout -k 1s 5s "${runner[@]}" "$kernel" --root "$tmp" --trap=patch \
    --headless-frames 0 "$tmp/return.exe" >"$tmp/return.log" 2>&1 || status=$?
if [[ "$status" -ne 17 ]]; then
    cat "$tmp/return.log" >&2
    printf 'Raw guest return: expected 17, got %s\n' "$status" >&2
    exit 1
fi
echo "[PASS] Raw guest return exits with an idle message waiter"
