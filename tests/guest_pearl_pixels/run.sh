#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")/Windows
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
dpi=${3:-96}
case "$dpi" in
    96|120|144|192) ;;
    *) echo "Expected preview DPI 96, 120, 144 or 192" >&2; exit 2 ;;
esac
if ! python3 -B -c 'import pefile; from PIL import Image' 2>/dev/null; then
    echo "[SKIP] This optional comparison requires Python pefile and Pillow"
    exit 77
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sys="$tmp/drive/Windows/System32"
mkdir -p "$sys/config" "$tmp/drive/Users/Administrator"
for f in ntdll.dll kernel32.dll KernelBase.dll gdi32.dll gdi32full.dll win32u.dll \
    user32.dll msvcp_win.dll ucrtbase.dll msvcrt.dll apisetschema.dll \
    advapi32.dll uxtheme.dll WindowsCodecs.dll combase.dll rpcrt4.dll sechost.dll \
    cryptbase.dll bcrypt.dll bcryptprimitives.dll cryptsp.dll comctl32.dll \
    C_1252.NLS C_437.NLS C_936.NLS locale.nls l_intl.nls; do
    cp "$win/System32/$f" "$sys"
done
cp "$win"/System32/config/{SOFTWARE,SYSTEM} "$sys/config"
cp -R "$win"/{Globalization,resources} "$tmp/drive/Windows"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib kernel32 GetStdHandle WriteFile ExitProcess GetModuleHandleW GetProcAddress
lib gdi32 CreateDIBSection CreateCompatibleDC SelectObject GdiFlush DeleteObject DeleteDC
lib user32 CreateWindowExW DestroyWindow GetDpiForWindow
lib uxtheme OpenThemeDataForDpi GetThemePartSize DrawThemeBackground CloseThemeData
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -DPEARL_DPI="$dpi" -c tests/guest_pearl_pixels/probe.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /manifest:embed /manifestdependency:"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='arm64' publicKeyToken='6595b64144ccf1df' language='*'" \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout 300 "${runner[@]}" "$kernel" --trap=patch --boot-ntdll --trace \
    --root "$tmp/drive" "$tmp/guest.exe" 2>"$tmp/log" | \
    python3 -B tests/guest_pearl_pixels/compare.py "$win/resources/themes/aero/aero.msstyles" "$dpi" || rc=$?
if ((rc)); then
    tail -10 "$tmp/log" >&2
    exit "$rc"
fi
awk '
    /\[TRACE\] NtGdiDrawStream / {
        if ($5 != "0x60," || $13 != "0x1") failed = 1
        ++draws
    }
    END { exit failed || draws != 2 }
' "$tmp/log"
echo "[PASS] Two original TaskbarPearl preview draws at $dpi DPI, not Explorer activation"
