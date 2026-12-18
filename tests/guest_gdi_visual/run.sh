#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -x "$kernel"
tmp=$(mktemp -d "$(dirname "$kernel")/guest-gdi-visual.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/Windows/System32" "$root/Windows/Fonts"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll user32.dll \
  win32u.dll gdi32.dll gdi32full.dll ucrtbase.dll msvcrt.dll msvcp_win.dll \
  C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
  test -s "$win/Windows/System32/$file"
  cp --reflink=auto "$win/Windows/System32/$file" "$root/Windows/System32/$file"
done
for file in segoeui.ttf msyh.ttc simhei.ttf; do
  if [[ -s "$win/Windows/Fonts/$file" ]]; then
    cp --reflink=auto "$win/Windows/Fonts/$file" "$root/Windows/Fonts/$file"
  fi
done

printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtWriteFile NtTerminateProcess >"$tmp/ntdll.def"
printf '%s\n' 'LIBRARY win32u.dll' EXPORTS \
  NtGdiCreateCompatibleDC NtGdiCreateDIBSection NtGdiCreateBitmap \
  NtGdiSelectBitmap NtGdiHfontCreate NtGdiSelectFont \
  NtGdiExtTextOutW NtGdiGetTextExtentExW NtGdiGetCharWidthW \
  NtGdiBitBlt NtGdiAlphaBlend >"$tmp/win32u.def"
llvm-dlltool -m arm64 -d "$tmp/ntdll.def" -l "$tmp/ntdll.lib"
llvm-dlltool -m arm64 -d "$tmp/win32u.def" -l "$tmp/win32u.lib"
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
  -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 \
  -DGUEST_DYNAMIC -c "$src/guest.c" -o "$tmp/guest.obj"
lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib \
  /fixed:no "$tmp/guest.obj" "$tmp/ntdll.lib" "$tmp/win32u.lib" \
  /out:"$tmp/guest.exe"

runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
  trap_mode=--trap=seccomp
else
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
  export QEMU_CPU=cortex-a76
fi
timeout -k 1 20 "${runner[@]}" "$kernel" --root "$root" "$trap_mode" \
  --boot-ntdll "$tmp/guest.exe"
