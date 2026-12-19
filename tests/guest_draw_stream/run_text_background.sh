#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$src/../.."
if (($# > 2)); then
  printf 'usage: %s [windows-root] [kernel]\n' "$0" >&2
  exit 2
fi
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root="$tmp/drive"
sys="$root/Windows/System32"
mkdir -p "$sys/config" "$root/Windows/Fonts"
for file in ntdll.dll kernel32.dll KernelBase.dll gdi32.dll gdi32full.dll win32u.dll \
    user32.dll msvcp_win.dll ucrtbase.dll msvcrt.dll apisetschema.dll \
    C_1252.NLS C_437.NLS C_936.NLS locale.nls l_intl.nls; do
  test -s "$win/Windows/System32/$file"
  cp --reflink=auto "$win/Windows/System32/$file" "$sys/$file"
done
for file in SOFTWARE SYSTEM; do
  cp --reflink=auto "$win/Windows/System32/config/$file" "$sys/config/$file"
done
fonts=()
for file in segoeui.ttf msyh.ttc; do
  if [[ -s "$win/Windows/Fonts/$file" ]]; then
    cp --reflink=auto "$win/Windows/Fonts/$file" "$root/Windows/Fonts/$file"
    fonts+=("$file")
  fi
done

printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS GetStdHandle WriteFile GetLastError ExitProcess \
  >"$tmp/KernelBase.def"
printf '%s\n' 'LIBRARY gdi32.dll' EXPORTS CreateCompatibleDC CreateDIBSection CreateFontW \
  SelectObject DeleteObject DeleteDC SetBkMode SetTextColor SetBkColor ExtTextOutW \
  GetTextExtentPoint32W GdiFlush >"$tmp/gdi32.def"
llvm-dlltool -m arm64 -d "$tmp/KernelBase.def" -l "$tmp/KernelBase.lib"
llvm-dlltool -m arm64 -d "$tmp/gdi32.def" -l "$tmp/gdi32.lib"
cc=(-ffixed-x18)
if [[ " ${fonts[*]} " == *' msyh.ttc '* && " ${fonts[*]} " == *' segoeui.ttf '* ]]; then
  cc+=(-DGUEST_MIXED_TEXT)
fi
runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
  trap_mode=--trap=seccomp
else
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
  export QEMU_CPU=cortex-a76
fi
overall_rc=0
names=(TRANSPARENT OPAQUE TRANSPARENT+ETO_OPAQUE OPAQUE+ETO_OPAQUE)
for case_index in 0 1 2 3; do
  clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
    -mno-stack-arg-probe "${cc[@]}" -DTEXT_CASE="$case_index" -Wall -Wextra -Werror -O2 \
    -c tests/guest_draw_stream/text_background.c -o "$tmp/text_background.obj"
  lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/text_background.exe" "$tmp/text_background.obj" "$tmp/KernelBase.lib" \
    "$tmp/gdi32.lib"
  rc=0
  timeout -k 1 60 "${runner[@]}" "$kernel" --root "$root" "$trap_mode" \
    --boot-ntdll "$tmp/text_background.exe" >"$tmp/output" 2>"$tmp/log" || rc=$?
  printf '[run] %s\n' "${names[$case_index]}"
  cat "$tmp/output"
  if ((rc)); then
    tail -16 "$tmp/log" >&2
    overall_rc=1
  elif ! grep -Fxq 'SUMMARY text_background PASS' "$tmp/output"; then
    overall_rc=1
  fi
done
if ((overall_rc)); then
  printf 'SUMMARY text_background FAIL\n'
  exit 1
fi
printf 'SUMMARY text_background PASS\n'
