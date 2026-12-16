#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/drive/Users/Administrator"
ln -s "$win/Windows" "$tmp/drive/Windows"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib ntdll NtCreateSection NtMapViewOfSection NtUnmapViewOfSection NtClose NtDuplicateObject
lib kernel32 ExitProcess
lib user32 GetWindowDC ReleaseDC
lib gdi32 CreateSessionMappedDIBSection GetObjectW GetDIBits GetObjectType \
    SetBitmapAttributes GetBitmapAttributes ClearBitmapAttributes DeleteObject \
    CreateCompatibleDC SelectObject PatBlt GdiFlush DeleteDC
lib win32u NtGdiCreateSessionMappedDIBSection NtGdiSetBitmapAttributes NtGdiClearBitmapAttributes
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_session_dib/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib

runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout 40 "${runner[@]}" "$kernel" --trap=patch --boot-ntdll --trace \
    --root "$tmp/drive" "$tmp/guest.exe" 2>"$tmp/log" || rc=$?
if ((rc)); then
    tail -20 "$tmp/log" >&2
    exit "$rc"
fi
for fn in NtUserGetWindowDC NtGdiCreateSessionMappedDIBSection NtGdiSetBitmapAttributes \
    NtGdiClearBitmapAttributes NtGdiDeleteObjectApp NtUserReleaseDC; do
    grep -Fq "[TRACE] $fn " "$tmp/log" || {
        echo "Missing original call: $fn" >&2
        exit 1
    }
done
echo "[PASS] Original GDI session DIB mapping and attributes"
