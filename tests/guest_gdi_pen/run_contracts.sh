#!/usr/bin/env bash
set -euo pipefail

mode=${1:-all}
case "$mode" in
  wide-pen|logpen-buffer|open-polyline) modes=("$mode") ;;
  all) modes=(wide-pen logpen-buffer open-polyline) ;;
  *)
    printf 'Usage: %s [wide-pen|logpen-buffer|open-polyline|all] [kernel] [Windows root]\n' "$0" >&2
    exit 2
    ;;
esac
src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${2:-build-arm64/ntkernel}")
win=$(realpath "${3:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -x "$kernel"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/guest-gdi-pen-contracts.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll user32.dll \
  win32u.dll gdi32.dll gdi32full.dll ucrtbase.dll msvcrt.dll msvcp_win.dll \
  C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
  test -s "$win/Windows/System32/$file"
  cp --reflink=auto "$win/Windows/System32/$file" "$root/Windows/System32/$file"
done

printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtWriteFile NtTerminateProcess >"$tmp/ntdll.def"
printf '%s\n' 'LIBRARY kernel32.dll' EXPORTS LoadLibraryW >"$tmp/kernel32.def"
for library in ntdll kernel32; do
  llvm-dlltool -m arm64 -d "$tmp/$library.def" -l "$tmp/$library.lib"
done
for contract in "${modes[@]}"; do
  gdi_exports=(CreateCompatibleDC CreatePen GetCurrentObject SelectObject DeleteObject DeleteDC)
  libraries=("$tmp/ntdll.lib" "$tmp/kernel32.lib" "$tmp/gdi32.lib")
  case "$contract" in
    wide-pen)
      define=CONTRACT_WIDE_PEN
      gdi_exports+=(GetObjectW)
      ;;
    logpen-buffer)
      define=CONTRACT_LOGPEN_BUFFER
      gdi_exports+=(GetObjectW)
      ;;
    open-polyline)
      define=CONTRACT_OPEN_POLYLINE
      gdi_exports+=(CreateDIBSection GdiFlush)
      printf '%s\n' 'LIBRARY win32u.dll' EXPORTS NtGdiPolyPolyDraw >"$tmp/win32u.def"
      llvm-dlltool -m arm64 -d "$tmp/win32u.def" -l "$tmp/win32u.lib"
      libraries+=("$tmp/win32u.lib")
      ;;
  esac
  printf '%s\n' 'LIBRARY gdi32.dll' EXPORTS "${gdi_exports[@]}" >"$tmp/gdi32.def"
  llvm-dlltool -m arm64 -d "$tmp/gdi32.def" -l "$tmp/gdi32.lib"
  clang --target=aarch64-windows-msvc -ffreestanding -ffixed-x18 \
    -fno-stack-protector -fno-builtin -mno-stack-arg-probe \
    -Wall -Wextra -Werror -O2 -DGUEST_DYNAMIC -D"$define" \
    -c "$src/contracts.c" -o "$tmp/$contract.obj"
  lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib \
    /fixed:no "$tmp/$contract.obj" "${libraries[@]}" /out:"$tmp/$contract.exe"
done

runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
  trap_mode=--trap=seccomp
else
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
  export QEMU_CPU=cortex-a76
fi
status=0
for contract in "${modes[@]}"; do
  set +e
  timeout -k 1 20 "${runner[@]}" "$kernel" --root "$root" "$trap_mode" \
    --boot-ntdll "$tmp/$contract.exe" | tee "$tmp/$contract.output"
  pipeline_status=("${PIPESTATUS[@]}")
  set -e
  result=${pipeline_status[0]}
  printf 'guest_gdi_pen %s child-exit=%s\n' "$contract" "$result"
  if [[ $result -eq 0 ]]; then
    if [[ ${pipeline_status[1]} -ne 0 ]]; then
      result=${pipeline_status[1]}
    elif ! grep -Fq "SUMMARY guest_gdi_pen $contract PASS " "$tmp/$contract.output"; then
      printf 'Missing successful contract summary for %s\n' "$contract" >&2
      result=1
    fi
  fi
  if [[ $status -eq 0 && $result -ne 0 ]]; then
    status=$result
  fi
done
exit "$status"
