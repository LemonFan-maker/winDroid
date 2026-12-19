#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")/Windows
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sys="$tmp/drive/Windows/System32"
mkdir -p "$sys/config"
for f in ntdll.dll kernel32.dll KernelBase.dll gdi32.dll gdi32full.dll win32u.dll \
    user32.dll msvcp_win.dll ucrtbase.dll msvcrt.dll apisetschema.dll \
    C_1252.NLS C_437.NLS C_936.NLS locale.nls l_intl.nls; do
    cp "$win/System32/$f" "$sys"
done
cp "$win"/System32/config/{SOFTWARE,SYSTEM} "$sys/config"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib ntdll NtCreateSection NtClose
lib kernel32 ExitProcess
lib user32 CopyImage
lib gdi32 CreateCompatibleBitmap GetObjectW GdiAlphaBlend \
    CreateDIBSection CreateCompatibleDC SelectObject GetCurrentObject SelectClipRgn \
    CreateRectRgn GdiFlush DeleteObject DeleteDC CreateSessionMappedDIBSection \
    GetObjectType SetViewportOrgEx GetStockObject CreatePen \
    SetBkMode GetBkMode SetTextColor GetTextColor SetWindowOrgEx GetWindowOrgEx \
    SetBitmapBits CreateFontIndirectW IntersectClipRect
lib win32u NtGdiDrawStream NtGdiCreateDIBSection NtGdiTransformPoints NtGdiPolyPatBlt \
    NtGdiPolyPolyDraw
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_draw_stream/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout 60 "${runner[@]}" "$kernel" --trap=patch --boot-ntdll --trace \
    --root "$tmp/drive" "$tmp/guest.exe" 2>"$tmp/log" || rc=$?
if ((rc)); then
    tail -16 "$tmp/log" >&2
    exit "$rc"
fi
grep -qF '[TRACE] NtGdiDrawStream ' "$tmp/log"
echo "[PASS] Original win32u draw stream, premultiplied pixels, clipping and rejected requests"
