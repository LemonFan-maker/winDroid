#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -x "$kernel"
tmp=$(mktemp -d "$(dirname "$kernel")/guest-dxgk.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll win32u.dll \
  C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
  test -s "$win/Windows/System32/$file"
  cp --reflink=auto "$win/Windows/System32/$file" "$root/Windows/System32/$file"
done

printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtWriteFile NtTerminateProcess \
  NtAllocateVirtualMemory NtFreeVirtualMemory NtCreateThreadEx \
  NtTerminateThread NtWaitForSingleObject NtClose NtDelayExecution \
  NtYieldExecution >"$tmp/ntdll.def"
printf '%s\n' 'LIBRARY win32u.dll' EXPORTS \
  NtDxgkEnumAdapters3 NtGdiDdDDIEnumAdapters2 \
  NtGdiDdDDIOpenAdapterFromLuid NtGdiDdDDIQueryAdapterInfo \
  NtGdiDdDDICloseAdapter NtDxgkGetProperties \
  NtDxgkIsFeatureEnabled NtGdiDdDDICreateDevice \
  NtGdiDdDDIDestroyDevice NtGdiDdDDICreateContext \
  NtGdiDdDDIDestroyContext NtGdiDdDDICreateAllocation \
  NtGdiDdDDIDestroyAllocation NtGdiDdDDIDestroyAllocation2 \
  NtGdiDdDDILock NtGdiDdDDIUnlock NtGdiDdDDIGetDeviceState \
  NtGdiDdDDIRender NtGdiDdDDIEscape NtGdiDdDDIPresent \
  NtGdiDdDDIConfigureSharedResource \
  NtGdiDdDDICreateSynchronizationObject \
  NtGdiDdDDIDestroySynchronizationObject NtGdiDdDDIShareObjects \
  NtGdiDdDDICreatePagingQueue NtGdiDdDDIDestroyPagingQueue \
  NtGdiDdDDICreateContextVirtual \
  NtGdiDdDDISignalSynchronizationObjectFromGpu2 \
  NtGdiDdDDISignalSynchronizationObjectFromCpu \
  NtGdiDdDDIWaitForSynchronizationObjectFromCpu \
  NtCreateCompositionSurfaceHandle NtNotifyPresentToCompositionSurface \
  NtUserCreateWindowEx NtUserDestroyWindow NtUserRegisterClassExWOW \
  NtUserShowWindow >"$tmp/win32u.def"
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
assert px(10, 10) == (0x12, 0xAB, 0x34, 0xFF), px(10, 10)
assert px(99, 100) == (0x12, 0xAB, 0x34, 0xFF), px(99, 100)
assert px(100, 100) == (0xFE, 0xDC, 0xBA, 0xFF), px(100, 100)
assert px(259, 199) == (0xFE, 0xDC, 0xBA, 0xFF), px(259, 199)
assert px(260, 200) == (0x12, 0xAB, 0x34, 0xFF), px(260, 200)
assert px(599, 408) == (0x12, 0xAB, 0x34, 0xFF), px(599, 408)
assert px(600, 400) == (0x55, 0xAA, 0x77, 0xFF), px(600, 400)
assert px(615, 415) == (0x55, 0xAA, 0x77, 0xFF), px(615, 415)
assert px(616, 408) == (0x12, 0xAB, 0x34, 0xFF), px(616, 408)
assert px(705, 29) == (0x11, 0x22, 0x33, 0xFF), px(705, 29)
assert px(740, 29) == (0x44, 0x55, 0x66, 0xFF), px(740, 29)
assert px(705, 60) == (0x77, 0x88, 0x99, 0xFF), px(705, 60)
assert px(740, 60) == (0xAA, 0xBB, 0xCC, 0xFF), px(740, 60)
assert px(800, 24) == (0x33, 0x66, 0xCC, 0xFF), px(800, 24)
assert px(831, 55) == (0x33, 0x66, 0xCC, 0xFF), px(831, 55)
assert px(910, 30) == (0x10, 0x20, 0x30, 0xFF), px(910, 30)
assert px(930, 30) == (0x40, 0x50, 0x60, 0xFF), px(930, 30)
assert px(910, 60) == (0x70, 0x80, 0x90, 0xFF), px(910, 60)
assert px(930, 60) == (0xA0, 0xB0, 0xC0, 0xFF), px(930, 60)
print("PASS DXGK Present framebuffer BMP RGBA/BGRA, rect and windowed Blt/ColorFill checks")
PY
