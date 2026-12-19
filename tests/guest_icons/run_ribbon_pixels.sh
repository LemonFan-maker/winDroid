#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs-26100-inspection}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
evidence=${3:-$(mktemp -d /tmp/windroid-ribbon-pixels.XXXXXX)}
mkdir -p "$evidence"
evidence=$(realpath "$evidence")
case "$evidence" in
  /tmp/*) ;;
  *) printf 'ERROR output directory must be under /tmp\n' >&2; exit 2 ;;
esac
mode=${4:-atlas}
compile_flags=()
case "$mode" in
  atlas) ;;
  bitmap-paths) compile_flags=(-DRIBBON_BITMAP_PATHS=1) ;;
  *) printf 'ERROR unknown mode %s\n' "$mode" >&2; exit 2 ;;
esac
test -x "$kernel"
for file in System32/{UIRibbonRes,ExplorerFrame,user32,gdi32,kernel32}.dll; do
  if [[ ! -s "$win/Windows/$file" ]]; then
    printf 'SKIP missing %s\n' "$file"
    exit 77
  fi
done
tmp=$(mktemp -d /tmp/windroid-ribbon-pixels-root.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
lib() {
  local name=$1
  shift
  printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
  llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}
lib kernel32 GetStdHandle WriteFile ExitProcess GetLastError SetLastError \
  CreateFileW CloseHandle LoadLibraryExW FreeLibrary EnumResourceNamesW \
  FindResourceW SizeofResource LoadResource LockResource
lib user32 LoadImageW LoadBitmapW CreateIconFromResourceEx GetIconInfo DestroyIcon
lib gdi32 GetObjectW GetDIBits CreateDIBitmap CreateCompatibleDC DeleteObject DeleteDC
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
  "${compile_flags[@]}" -Wall -Wextra -Werror -O2 -c tests/guest_icons/ribbon_pixels.c -o "$tmp/guest.obj"
lld-link /entry:ProbeEntry /subsystem:console /machine:arm64 /nodefaultlib \
  /out:"$tmp/ribbon_pixels.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
mkdir -p "$tmp/drive/Users/Administrator/AppData/Local/Microsoft/Windows/Caches"
ln -s "$win/Windows" "$tmp/drive/Windows"
ln -s "$evidence" "$tmp/drive/Atlas"
status=0
WINDROID_DEVICE_MAP=1 timeout 30 "${runner[@]}" "$kernel" --root "$tmp/drive" \
  --trap=patch --boot-ntdll "$tmp/ribbon_pixels.exe" > "$evidence/guest.log" 2>&1 || status=$?
awk '/^(SUMMARY |ERROR )/' "$evidence/guest.log"
if [[ -f "$evidence/atlas.bgra32" && ! -s "$evidence/atlas.bgra32" ]]; then
  rm "$evidence/atlas.bgra32"
fi
printf 'ATLAS %s\nGUEST_EXIT %s\n' "$evidence" "$status"
exit "$status"
