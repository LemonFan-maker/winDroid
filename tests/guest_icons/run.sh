#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
repeat="${WINDROID_ICON_REPEAT:-1}"
[[ "$repeat" =~ ^[1-4]$ ]]
for file in System32/{shell32,imageres,windows.storage,comctl32}.dll \
    SystemResources/{imageres,shell32}.dll.mun; do
    if [[ ! -s "$win/Windows/$file" ]]; then
        printf 'SKIP missing %s\n' "$file"
        exit 77
    fi
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

cc=()
link=()
if [[ "${WINDROID_ICON_OWNERDATA:-0}" == 1 ]]; then
    cc=(-DICON_OWNERDATA)
    link=(/manifest:embed /manifestdependency:"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='arm64' publicKeyToken='6595b64144ccf1df' language='*'")
    lib comctl32 InitCommonControlsEx
fi
lib kernel32 GetStdHandle WriteFile ExitProcess CreateFileW CloseHandle GetModuleHandleW
lib ole32 CoInitializeEx CoUninitialize CoTaskMemFree
lib shell32 SHGetSpecialFolderLocation SHParseDisplayName SHGetImageList SHGetFileInfoW
lib user32 GetIconInfo DestroyIcon DefWindowProcW RegisterClassExW CreateWindowExW \
    SendMessageW DestroyWindow RedrawWindow UpdateWindow GetDC ReleaseDC
lib gdi32 CreateCompatibleDC DeleteDC DeleteObject GetObjectW GetDIBits \
    CreateDIBSection SelectObject GdiFlush BitBlt
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    "${cc[@]}" -Wall -Wextra -Werror -O2 -c tests/guest_icons/guest.c -o "$tmp/guest.obj"
lld-link /entry:ProbeEntry /subsystem:console /machine:arm64 /nodefaultlib \
    "${link[@]}" /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib

runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
mkdir -p "$tmp/drive/Users/Administrator/AppData/Local/Microsoft/Windows/Caches"
mkdir -p "$tmp/drive/Users/Administrator/Desktop"
printf 'winDroid icon test\n' > "$tmp/drive/Users/Administrator/Desktop/check.txt"
ln -s "$win/Windows" "$tmp/drive/Windows"
cache="$tmp/drive/Users/Administrator/AppData/Local/Microsoft/Windows/Explorer"
for ((i=1; i<=repeat; i++)); do
  echo "[test] Icon process $i/$repeat"
  WINDROID_DEVICE_MAP=1 timeout 90 "${runner[@]}" "$kernel" --root "$tmp/drive" \
      --trap=patch --boot-ntdll "$tmp/guest.exe"
  mv "$tmp/drive/windroid-icons.bin" "$tmp/$i.bin"
  cp "$cache/iconcache_32.db" "$tmp/$i.db"
done
python3 tests/guest_icons/cache.py "$tmp" "$repeat"
