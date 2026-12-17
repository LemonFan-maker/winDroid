#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
win=$(realpath "${2:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -s "$win/Windows/System32/ntdll.dll"
tmp=$(mktemp -d "$(dirname "$kernel")/service-syscalls.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/drive/Windows/System32"
for file in ntdll.dll kernel32.dll KernelBase.dll apisetschema.dll C_1252.NLS \
    C_437.NLS C_936.NLS l_intl.nls locale.nls; do
    cp --reflink=auto "$win/Windows/System32/$file" "$tmp/drive/Windows/System32/$file"
done

runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
    trap_mode=--trap=seccomp
else
    runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi

build_guest() {
    local name=$1
    shift
    local libs=()
    if [[ -s "$tmp/$name.lib" ]]; then
        libs=("$tmp/$name.lib")
    fi
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
        -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2 "$@" \
        -c "$src/$name.c" -o "$tmp/$name.obj"
    lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib \
        /fixed:no "$tmp/$name.obj" "${libs[@]}" /out:"$tmp/$name.exe"
}

build_dynamic_guest() {
    local name=$1
    local symbols=$2
    printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS $symbols >"$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
    build_guest "$name" -DGUEST_DYNAMIC
}

run_guest() {
    local name=$1
    shift
    local boot=()
    if [[ "$1" == dynamic ]]; then
        boot=(--boot-ntdll)
    fi
    timeout -k 1 15 "${runner[@]}" "$kernel" --root "$tmp/drive" "$trap_mode" \
        "${boot[@]}" "$tmp/$name.exe"
}

for guest in files queries wnf; do
    build_guest "$guest"
    run_guest "$guest" raw
done

build_dynamic_guest token 'NtWriteFile NtClose NtQueryInformationThread NtTerminateProcess NtCreateToken NtCreateTokenEx NtAdjustGroupsToken NtQueryInformationToken'
run_guest token dynamic
python3 "$src/run_alpc.py" "$kernel" "$win"
printf '%s\n' '[PASS] guest_service_syscalls: files, token, object/thread/system, WNF and ALPC'
