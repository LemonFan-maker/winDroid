#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/Desktop"
: > "$dir/Desktop/a-note-é桌面-🌍"
: > "$dir/Desktop/"$'b-\xff'
"${CXX:-c++}" -std=c++20 -Wall -Wextra -Werror -Iinclude -pthread \
    -ffunction-sections -Wl,--gc-sections tests/host_directory.cpp \
    src/kernel/{object,vfs,vm,regf,cng,syscall_dispatch}.cpp src/syscalls/nt_file.cpp \
    -o "$dir/test"
"$dir/test" "$dir/Desktop"

if [[ -z "${WINDROID_WIN11_ROOT:-}" ]]; then exit 0; fi
repo="$PWD"
win="$(realpath "$WINDROID_WIN11_ROOT")"
kernel="$(realpath "${WINDROID_DIRECTORY_KERNEL:-build-arm64/ntkernel}")"
[[ -s "$win/Windows/System32/ntdll.dll" && -x "$kernel" ]]
mkdir -p "$dir/drive/Desktop"
ln -s "$win/Windows" "$dir/drive/Windows"
printf 'true\n' > "$dir/drive/Desktop/a-note-é桌面-🌍"
cd "$dir"
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS CreateFileW ReadFile CloseHandle ExitProcess > base.def
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtQueryInformationFile NtQueryObject > nt.def
llvm-dlltool -m arm64 -d base.def -l base.lib
llvm-dlltool -m arm64 -d nt.def -l nt.lib
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
    -fno-strict-aliasing -Wall -Wextra -Werror -O2 -c "$repo/tests/guest_directory.c" -o guest.obj
lld-link /entry:Entry /subsystem:console /machine:arm64 /nodefaultlib /out:guest.exe guest.obj base.lib nt.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
"${runner[@]}" "$kernel" --root "$dir/drive" --trap=patch --boot-ntdll "$dir/guest.exe"
echo "[PASS] Original Windows CreateFileW and ntdll queried the same Unicode path"
