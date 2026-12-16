#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -s "$win/Windows/System32/KernelBase.dll"
test -x "$kernel"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/drive"
ln -s "$win/Windows" "$tmp/drive/Windows"
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS CreateFileW WriteFile FlushFileBuffers \
    GetLastError GetStdHandle CloseHandle ExitProcess > "$tmp/base.def"
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtFlushBuffersFile NtDuplicateObject \
    NtCreateEvent > "$tmp/nt.def"
llvm-dlltool -m arm64 -d "$tmp/base.def" -l "$tmp/base.lib"
llvm-dlltool -m arm64 -d "$tmp/nt.def" -l "$tmp/nt.lib"
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c tests/guest_flush/guest.c -o "$tmp/guest.obj"
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp/base.lib" "$tmp/nt.lib"
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
timeout 60 "${runner[@]}" "$kernel" --root "$tmp/drive" \
    --trap=patch --boot-ntdll "$tmp/guest.exe"
printf 'flush' | cmp - "$tmp/drive/flush.bin"
echo '[PASS] FlushFileBuffers, NtFlushBuffersFile, access and invalid handles'
