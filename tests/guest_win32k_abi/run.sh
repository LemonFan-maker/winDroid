#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -x "$kernel"
test -s "$win/Windows/System32/win32u.dll"
tmp=$(mktemp -d "$(dirname "$kernel")/guest-win32k-abi.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding \
  -fno-stack-protector -fno-builtin -mno-stack-arg-probe \
  -Wall -Wextra -Werror -O2 -c "$src/abi_guest.c" -o "$tmp/abi_guest.obj"
lld-link /subsystem:console /machine:arm64 /entry:AbiGuestEntry /nodefaultlib \
  /fixed:no "$tmp/abi_guest.obj" /out:"$tmp/abi_guest.exe"

mkdir -p "$tmp/rawroot"
mkdir -p "$tmp/dynroot/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll win32u.dll \
  C_1252.NLS C_437.NLS C_936.NLS l_intl.nls locale.nls; do
  test -s "$win/Windows/System32/$file"
  cp --reflink=auto "$win/Windows/System32/$file" "$tmp/dynroot/Windows/System32/$file"
done
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtWriteFile NtTerminateProcess \
  NtAllocateVirtualMemory NtProtectVirtualMemory NtFreeVirtualMemory >"$tmp/ntdll.def"
printf '%s\n' 'LIBRARY win32u.dll' EXPORTS NtUserProcessConnect \
  NtUserRegisterClassExWOW NtUserCreateWindowEx NtUserGetWindowPlacement \
  NtGdiInit NtGdiCreateCompatibleDC NtGdiGetTransform >"$tmp/win32u.def"
llvm-dlltool -m arm64 -d "$tmp/ntdll.def" -l "$tmp/ntdll.lib"
llvm-dlltool -m arm64 -d "$tmp/win32u.def" -l "$tmp/win32u.lib"
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding \
  -fno-stack-protector -fno-builtin -mno-stack-arg-probe \
  -Wall -Wextra -Werror -O2 -DGUEST_DYNAMIC \
  -c "$src/dynamic_guest.c" -o "$tmp/dynamic_guest.obj"
lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib \
  /fixed:no "$tmp/dynamic_guest.obj" "$tmp/ntdll.lib" "$tmp/win32u.lib" \
  /out:"$tmp/dynamic_guest.exe"

runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
  trap_mode=--trap=seccomp
else
  export QEMU_CPU="${QEMU_CPU:-cortex-a76}"
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi

rc=0
timeout -k 1 30 "${runner[@]}" "$kernel" --root "$tmp/rawroot" "$trap_mode" \
  "$tmp/abi_guest.exe" >"$tmp/raw.out" 2>"$tmp/raw.log" || rc=$?
cat "$tmp/raw.out"
if ((rc)); then
  tail -40 "$tmp/raw.log" >&2
  exit "$rc"
fi
grep -Fq '[PASS] guest_win32k_abi raw contracts verified' "$tmp/raw.out"

rc=0
timeout -k 1 30 "${runner[@]}" "$kernel" --root "$tmp/dynroot" "$trap_mode" \
  --boot-ntdll "$tmp/dynamic_guest.exe" >"$tmp/dynamic.out" 2>"$tmp/dynamic.log" || rc=$?
cat "$tmp/dynamic.out"
if ((rc)); then
  tail -40 "$tmp/dynamic.log" >&2
  exit "$rc"
fi
grep -Fq 'PASS dynamic 0xffff Win32k registration contracts verified' "$tmp/dynamic.out"

echo '[PASS] guest_win32k_abi raw and dynamic Win32k ABI tests'
