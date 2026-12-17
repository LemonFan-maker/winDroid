#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
win=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
kernel=$(realpath "${2:-build-arm64/ntkernel}")
test -x "$kernel"
test -f "$win/Windows/System32/propsys.dll"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
src=tests/guest_properties
"${CXX:-c++}" -std=c++20 -Wall -Wextra -Werror -Iinclude -pthread \
    -ffunction-sections -Wl,--gc-sections "$src/host.cpp" \
    src/kernel/{object,vfs,vm,regf,cng,syscall_dispatch}.cpp -o "$tmp/host"
mkdir "$tmp/absent"
"$tmp/host" "$win" "$tmp/absent"

lib() {
    local name=$1
    shift
    printf '%s\n' "LIBRARY $name.dll" EXPORTS "$@" > "$tmp/$name.def"
    llvm-dlltool -m arm64 -d "$tmp/$name.def" -l "$tmp/$name.lib"
}

lib kernel32 GetStdHandle WriteFile ExitProcess GetLastError
lib advapi32 CryptAcquireContextW CryptCreateHash CryptHashData \
    CryptGetHashParam CryptDestroyHash CryptReleaseContext SystemFunction036
lib bcrypt BCryptOpenAlgorithmProvider BCryptGetProperty BCryptCreateHash \
    BCryptHashData BCryptFinishHash BCryptDestroyHash BCryptCloseAlgorithmProvider \
    BCryptGenerateKeyPair BCryptFinalizeKeyPair BCryptSignHash BCryptVerifySignature \
    BCryptDestroyKey BCryptRegisterConfigChangeNotify BCryptUnregisterConfigChangeNotify
lib ole32 CoInitializeEx CoUninitialize CoTaskMemFree
lib propsys PSGetPropertyDescriptionListFromString PSGetPropertyDescriptionByName \
    PSGetPropertyDescription PSGetPropertyKeyFromName PSGetNameFromPropertyKey
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -Wall -Wextra -Werror -O2 -c "$src/guest.c" -o "$tmp/guest.obj"
lld-link /entry:ProbeEntry /subsystem:console /machine:arm64 /nodefaultlib \
    /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib

runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
mkdir -p "$tmp/drive/Users/Administrator/AppData/Local/Microsoft/Windows/Caches"
ln -s "$win/Windows" "$tmp/drive/Windows"
timeout 90 "${runner[@]}" "$kernel" --root "$tmp/drive" \
    --trap=patch --boot-ntdll "$tmp/guest.exe"
