#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -x "$kernel"
test -s "$win/Windows/System32/ntdll.dll"
test -s "$win/Windows/System32/win32u.dll"
tmp=$(mktemp -d "$(dirname "$kernel")/guest-dcomp-surface.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll win32u.dll \
  C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
  if [[ -s "$win/Windows/System32/$file" ]]; then
    cp --reflink=auto "$win/Windows/System32/$file" "$root/Windows/System32/$file"
  fi
done

printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtWriteFile NtTerminateProcess \
  NtMapViewOfSection NtUnmapViewOfSection NtClose NtCreateEvent \
  NtWaitForSingleObject NtClearEvent >"$tmp/ntdll.def"
printf '%s\n' 'LIBRARY win32u.dll' EXPORTS \
  NtDCompositionCreateChannel NtDCompositionDestroyChannel \
  NtDCompositionProcessChannelBatchBuffer NtDCompositionCommitChannel \
  NtDCompositionCreateSharedResourceHandle \
  NtDCompositionGetBatchId NtDCompositionReleaseAllResources \
  NtDCompositionSetChannelConnectionId NtDCompositionSetChannelCommitCompletionEvent \
  NtDCompositionWaitForChannel \
  NtDCompositionCreateAndBindSharedSection \
  NtDCompositionWaitForCompositorClock NtDCompositionGetFrameId \
  NtCreateCompositionSurfaceHandle NtBindCompositionSurface \
  NtUnBindCompositionSurface >"$tmp/win32u.def"
llvm-dlltool -m arm64 -d "$tmp/ntdll.def" -l "$tmp/ntdll.lib"
llvm-dlltool -m arm64 -d "$tmp/win32u.def" -l "$tmp/win32u.lib"
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding -fno-stack-protector \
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
  export QEMU_CPU=cortex-a76
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
frame="$tmp/frame.bmp"
timeout -k 1 20 "${runner[@]}" "$kernel" --root "$root" "$trap_mode" \
  --dump-bmp "$frame" --boot-ntdll "$tmp/guest.exe"
python3 - "$frame" <<'PY'
import struct
import sys

data = open(sys.argv[1], "rb").read()
assert data[:2] == b"BM", "missing BMP header"
w, h = struct.unpack_from("<ii", data, 18)
off = struct.unpack_from("<I", data, 10)[0]
bpp = struct.unpack_from("<H", data, 28)[0]
assert (w, h, bpp) == (1280, -720, 32), (w, h, bpp)
def px(x, y):
    i = off + (y * w + x) * 4
    b, g, r, a = data[i:i + 4]
    return (r, g, b, a)
assert px(0, 0) == (0x40, 0x50, 0x60, 0xFF), px(0, 0)
assert px(10, 10) == (0x11, 0x22, 0x33, 0xFF), px(10, 10)
assert px(100, 100) == (0x10, 0x20, 0x30, 0xFF), px(100, 100)
assert px(640, 360) == (0x77, 0x88, 0x99, 0xFF), px(640, 360)
assert px(1279, 719) == (0xA1, 0xB2, 0xC3, 0xFF), px(1279, 719)
print("PASS DComposition shared section surface BMP pixels")
PY
