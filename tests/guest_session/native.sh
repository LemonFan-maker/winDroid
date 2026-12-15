#!/usr/bin/env bash
# Optional native ARM64 check. The caller's own display never receives events.
set -euo pipefail
kernel=$(realpath "$1")
src=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -O2 -DNATIVE_INPUT -c "$src/window.c" -o test.obj
lld-link /subsystem:windows /machine:arm64 /entry:GuiTestEntry /nodefaultlib \
    /fixed:no test.obj /out:test.exe
cc "$src/native_input.c" -lX11 -lXtst -o input
SDL_VIDEODRIVER=x11 xvfb-run -a -s '-screen 0 1280x720x24' bash -es -- "$kernel" <<'SH'
"$1" --server "$PWD/native.sock" --native --timeout 10 &
server=$!
trap 'kill "$server" ${client:+"$client"} 2>/dev/null || true' EXIT
for i in {1..150}; do [[ -S native.sock ]] && break; sleep .02; done
timeout 9 "$1" --session "$PWD/native.sock" --trap=seccomp test.exe >guest.log &
client=$!
./input
wait "$client"
grep -F '[PASS] Native double-click and keyboard input' guest.log
SH
