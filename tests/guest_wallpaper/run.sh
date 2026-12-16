#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}")/Windows
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
umask 077
ulimit -c 0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
drive="$tmp/drive"
mkdir -p "$drive/Users/Administrator" "$drive/Windows/System32/config"
photo=Web/Wallpaper/Windows/img0.jpg
mkdir -p "$drive/Windows/${photo%/*}"
for file in System32/{ntdll,apisetschema,kernel32,KernelBase,msvcp_win,msvcrt}.dll \
    System32/{ole32,oleaut32,combase,rpcrt4,rpcss,clbcatq,bcryptprimitives}.dll \
    System32/{user32,win32u,gdi32,gdi32full,kernel.appcore,WindowsCodecs,ucrtbase}.dll \
    System32/{C_1252.NLS,C_437.NLS,C_936.NLS,locale.nls,l_intl.nls,config/SOFTWARE,config/SYSTEM} \
    "$photo"; do
    if [[ ! -s "$win/$file" ]]; then
        echo "SKIP missing $file"
        exit 77
    fi
    cp "$win/$file" "$drive/Windows/$file"
done
expected=a37491a5e479e191cfe547b484426037455ce8aacff7ab15f91925330c24864f
if [[ $(sha256sum "$drive/Windows/$photo" | cut -d' ' -f1) != "$expected" ]]; then
    echo "SKIP expected original 26100.1 img0.jpg"
    exit 77
fi
cp -R "$win/Globalization" "$drive/Windows/"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib kernel32 GetStdHandle WriteFile ExitProcess CreateFileW CloseHandle
lib ole32 CoInitializeEx CoUninitialize CoCreateInstance
lib user32 SystemParametersInfoW
lib WindowsCodecs WICConvertBitmapSource
lib gdi32 CreateCompatibleDC CreateDIBSection SelectObject SetDIBitsToDevice \
    GdiFlush DeleteDC DeleteObject
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_wallpaper/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
rc=0
timeout 90 "${runner[@]}" "$kernel" --root "$drive" --trap=patch --boot-ntdll --trace \
    "$tmp/guest.exe" >"$tmp/out" 2>"$tmp/log" || rc=$?
if ((rc)); then
    cat "$tmp/out"
    tail -18 "$tmp/log" >&2
    exit "$rc"
fi
grep -qF '[TRACE] NtUserSystemParametersInfo ' "$tmp/log"
grep -iF 'Web\Wallpaper\Windows\img0.jpg' "$tmp/log" | grep -F '(fd=' >/dev/null
[[ $(grep -cE '\[TRACE\] NtGdiSetDIBitsToDeviceInternal .* -> 0x18 ' "$tmp/log") == 100 ]]
hash=5369a7e3245c0139912eae607aa658a4206aa9d4e9581e60ce21eab19fc304d1
if [[ $(sha256sum "$drive/wic-pixels.bin" | cut -d' ' -f1) != "$hash" ]]; then
    echo "[FAIL] WIC/GDI output differs from the reference BGRA pixels"
    exit 1
fi
grep -F '[PASS] Original WIC and GDI' "$tmp/out"
mv "$drive/Windows/$photo" "$tmp/img0.jpg"
rc=0
timeout 90 "${runner[@]}" "$kernel" --root "$drive" --trap=patch --boot-ntdll \
    "$tmp/guest.exe" >"$tmp/missing" 2>"$tmp/error" || rc=$?
if [[ $rc != 5 ]] || ! grep -qx 'Decoder=80070002' "$tmp/missing"; then
    cat "$tmp/missing"
    tail -18 "$tmp/error" >&2
    exit 1
fi
echo "[PASS] Original WIC reports a missing wallpaper file"
