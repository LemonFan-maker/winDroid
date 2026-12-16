#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:?Set WINDROID_WIN11_ROOT}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
[[ -s "$root/Windows/System32/ntdll.dll" && -x "$kernel" ]]
tmp="$(mktemp -d)"
cleanup() {
    if [[ -n "$sender" ]]; then
        kill "$sender" 2>/dev/null || :
        wait "$sender" || :
    fi
    if [[ -n "$broker" ]]; then
        kill "$broker" 2>/dev/null || :
        wait "$broker" || :
    fi
    rm -rf "$tmp"
}
broker=
sender=
trap cleanup EXIT
mkdir "$tmp/drive"
ln -s "$root/Windows" "$tmp/drive/Windows"
cd "$tmp"
printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS ExitProcess CreateThreadpoolWait SetThreadpoolWait \
    CloseThreadpoolWait WaitForThreadpoolWaitCallbacks CreateEventW OpenEventW SetEvent ResetEvent \
    CreateThreadpoolTimer SetThreadpoolTimer CloseThreadpoolTimer WaitForThreadpoolTimerCallbacks \
    WaitForSingleObject GetCurrentThreadId CloseHandle > base.def
printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtCreateEvent NtSetEvent NtClearEvent NtCreateIoCompletion \
    NtCreateWaitCompletionPacket NtAssociateWaitCompletionPacket NtCancelWaitCompletionPacket \
    NtQueryPerformanceCounter NtQuerySystemTime NtCreateTimer2 NtSetTimer2 NtCancelTimer2 \
    NtCreateTimer NtSetTimer NtCancelTimer NtCreateWorkerFactory \
    NtRemoveIoCompletion NtRemoveIoCompletionEx NtWaitForSingleObject NtClose > nt.def
llvm-dlltool -m arm64 -d base.def -l base.lib
llvm-dlltool -m arm64 -d nt.def -l nt.lib
runner=()
if [[ $(uname -m) != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
build() {
    local test="$1"
    shift
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
        -Wall -Wextra -Werror -O2 -c "$@" -o guest.obj
    lld-link /entry:Start /subsystem:console /machine:arm64 /nodefaultlib /out:"$test.exe" \
        guest.obj base.lib nt.lib
}
for test in raw threadpool timer timer_raw; do
    build "$test" "$src/$test.c"
    timeout -k 2 20 "${runner[@]}" "$kernel" --root "$tmp/drive" --trap=patch --boot-ntdll "$tmp/$test.exe"
    printf '[PASS] Original wait completion %s\n' "$test"
done
build sender -DSENDER "$src/session.c"
build receiver "$src/session.c"
socket="$tmp/session.sock"
timeout -k 2 32 "${runner[@]}" "$kernel" --server "$socket" --timeout 30 &
broker=$!
for i in {1..100}; do
    [[ ! -S "$socket" ]] || break
    sleep .03
done
[[ -S "$socket" ]]
guest=(timeout -k 2 24 "${runner[@]}" "$kernel" --root "$tmp/drive" --session "$socket" --trap=patch --boot-ntdll)
"${guest[@]}" "$tmp/sender.exe" &
sender=$!
"${guest[@]}" "$tmp/receiver.exe"
wait "$sender"
sender=
printf '[PASS] Original cross-process event wait packets and threadpool callbacks\n'
