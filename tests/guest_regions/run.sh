#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/drive"
ln -s "$win/Windows" "$tmp/drive/Windows"
lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}
lib kernel32 ExitProcess GetLastError VirtualAlloc VirtualProtect
lib gdi32 CreateDIBSection CreateCompatibleDC SelectObject SelectClipRgn \
    PatBlt GdiFlush DeleteDC ExtCreateRegion GetRegionData CreateRectRgn SetRectRgn GetRgnBox DeleteObject
lib win32u NtGdiExtCreateRegion NtGdiGetRegionData
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_regions/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
timeout 40 "${runner[@]}" "$kernel" --root "$tmp/drive" --boot-ntdll --trap=patch \
    --trace "$tmp/guest.exe"
echo "[PASS] Original GDI region import, export and range checks"
