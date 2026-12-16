#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
[[ -x "$kernel" && -s "$root/Windows/System32/KernelBase.dll" ]] || exit 77
tmp="$(mktemp -d)"
peer=
broker=
cleanup() {
    if [[ -n "$peer" ]]; then
        kill "$peer" 2>/dev/null || :
        wait "$peer" || :
    fi
    if [[ -n "$broker" ]]; then
        kill "$broker" 2>/dev/null || :
        wait "$broker" || :
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
unset WINDROID_SESSION
ln -s "$root/Windows" "$tmp/Windows"
cd "$tmp"
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS CreateMutexW OpenMutexW GetLastError \
    GetCurrentProcess DuplicateHandle CloseHandle CreateEventW SetEvent WaitForSingleObject ExitProcess > base.def
llvm-dlltool -m arm64 -d base.def -l base.lib
for test in SINGLE DUP PEER SHARED; do
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
        -Wall -Wextra -Werror -O2 -D"$test" -c "$src/guest.c" -o guest.obj
    lld-link /entry:Start /subsystem:console /machine:arm64 /nodefaultlib /out:"$test.exe" guest.obj base.lib
done
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
guest=(timeout -k 2 28 "${runner[@]}" "$kernel" --root "$tmp" --trap=patch --boot-ntdll)
for test in SINGLE DUP; do
    "${guest[@]}" "$tmp/$test.exe"
    echo "[PASS] Original local mutex $test"
done
for test in SINGLE DUP SHARED; do
    socket="$test.sock"
    timeout -k 2 35 "${runner[@]}" "$kernel" --server "$socket" --timeout 33 &
    broker=$!
    for i in {1..150}; do
        [[ ! -S "$socket" ]] || break
        sleep .03
    done
    [[ -S "$socket" ]]
    if [[ "$test" == SHARED ]]; then
        "${guest[@]}" --session "$socket" "$tmp/PEER.exe" &
        peer=$!
    fi
    "${guest[@]}" --session "$socket" "$tmp/$test.exe"
    if [[ -n "$peer" ]]; then
        wait "$peer"
        peer=
    fi
    kill "$broker" 2>/dev/null || :
    wait "$broker" || :
    broker=
    echo "[PASS] Original session mutex $test"
done
