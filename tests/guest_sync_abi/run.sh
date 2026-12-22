#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
test -x "$kernel"
for dll in ntdll.dll KernelBase.dll; do
    [[ -s "$root/Windows/System32/$dll" ]] || exit 77
done
unset WINDROID_SESSION
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/drive"
ln -s "$root/Windows" "$tmp/drive/Windows"
cat >"$tmp/base.def" <<'DEF'
LIBRARY KernelBase.dll
EXPORTS
CreateThread
GetCurrentProcess
GetCurrentThreadId
GetCurrentProcessId
DuplicateHandle
GetStdHandle
WriteFile
ExitProcess
DEF
cat >"$tmp/nt.def" <<'DEF'
LIBRARY ntdll.dll
EXPORTS
NtCreateEvent
NtOpenEvent
NtSetEvent
NtResetEvent
NtClearEvent
NtPulseEvent
NtQueryEvent
NtCreateMutant
NtReleaseMutant
NtQueryMutant
NtCreateSemaphore
NtReleaseSemaphore
NtQuerySemaphore
NtCreateTimer
NtCreateTimer2
NtSetTimer
NtSetTimer2
NtSetTimerEx
NtCancelTimer
NtCancelTimer2
NtQueryTimer
NtQueryTimerResolution
NtSetTimerResolution
NtWaitForSingleObject
NtWaitForMultipleObjects
NtDelayExecution
NtAlertThread
NtAlertThreadByThreadId
NtWaitForAlertByThreadId
NtCreateIoCompletion
NtSetIoCompletion
NtRemoveIoCompletion
NtRemoveIoCompletionEx
NtQueryIoCompletion
NtCreateWorkerFactory
NtQueryInformationWorkerFactory
NtSetInformationWorkerFactory
NtReleaseWorkerFactoryWorker
NtWorkerFactoryWorkerReady
NtShutdownWorkerFactory
NtWaitForWorkViaWorkerFactory
NtAllocateReserveObject
NtClose
DEF
llvm-dlltool -m arm64 -d "$tmp/base.def" -l "$tmp/base.lib"
llvm-dlltool -m arm64 -d "$tmp/nt.def" -l "$tmp/nt.lib"
clang --target=aarch64-windows-msvc -ffixed-x18 -ffreestanding -fno-stack-protector -fno-builtin \
    -mno-stack-arg-probe -Wall -Wextra -Werror -O2 -c tests/guest_sync_abi/guest.c -o "$tmp/guest.obj"
lld-link /entry:Start /subsystem:console /machine:arm64 /nodefaultlib /out:"$tmp/guest.exe" \
    "$tmp/guest.obj" "$tmp/base.lib" "$tmp/nt.lib"
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
timeout -k 2 60 "${runner[@]}" "$kernel" --root "$tmp/drive" \
    --trap=patch --boot-ntdll "$tmp/guest.exe"
echo '[PASS] guest_sync_abi full sync/wait ABI suite'
