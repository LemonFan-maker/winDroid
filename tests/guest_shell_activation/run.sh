#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
mode=classic
case "${1:-}" in
  --inspect)
    shift
    exec python3 -B tests/guest_shell_activation/inspect.py "$@"
    ;;
  --modern) mode=modern; shift ;;
  --state-repository) mode=repository; shift ;;
  --wait-state-repository) mode=wait; shift ;;
esac
root="$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")"
kernel="$(realpath "${2:-build-arm64/ntkernel}")"
test -x "$kernel"
unset WINDROID_SESSION
session=()
if [[ -n "${WINDROID_SHELL_ACTIVATION_SOCKET:-}" ]]; then
  socket="$(realpath "$WINDROID_SHELL_ACTIVATION_SOCKET")"
  [[ -S "$socket" ]]
  session=(--session "$socket")
fi
if [[ "$mode" == wait ]]; then
  wait_timeout="${WINDROID_SHELL_ACTIVATION_TIMEOUT:-120}"
  if [[ ! "$wait_timeout" =~ ^[0-9]{1,9}$ || ! "$wait_timeout" =~ [1-9] ]]; then
    printf 'WINDROID_SHELL_ACTIVATION_TIMEOUT must be a positive integer\n' >&2
    exit 2
  fi
  wait_timeout=$((10#$wait_timeout))
fi
dlls=(ntdll.dll)
if [[ "$mode" == repository || "$mode" == wait ]]; then
  dlls+=(advapi32.dll rpcrt4.dll)
else
  dlls+=(combase.dll ole32.dll shell32.dll)
fi
for dll in "${dlls[@]}"; do
  [[ -s "$root/Windows/System32/$dll" ]] || exit 77
done
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
lib() {
  local dll="$1"
  shift
  printf '%s\n' "LIBRARY $dll.dll" EXPORTS "$@" >"$tmp/$dll.def"
  llvm-dlltool -m arm64 -d "$tmp/$dll.def" -l "$tmp/$dll.lib"
}
kernel32=(GetStdHandle WriteFile ExitProcess)
source=tests/guest_shell_activation/guest.c
flags=()
if [[ "$mode" == repository || "$mode" == wait ]]; then
  source=tests/guest_shell_activation/modern.c
  if [[ "$mode" == wait ]]; then
    flags=(-DSTATE_REPOSITORY_WAIT "-DSTATE_REPOSITORY_TIMEOUT_SECONDS=$wait_timeout")
    kernel32+=(GetLastError Sleep)
    lib ntdll NtQueryPerformanceCounter
  else
    flags=(-DSTATE_REPOSITORY_ONLY)
    kernel32+=(GetLastError)
  fi
  lib advapi32 OpenSCManagerW OpenServiceW QueryServiceStatus CloseServiceHandle
  lib rpcrt4 RpcBindingFromStringBindingW RpcBindingFree RpcMgmtEpEltInqBegin \
    RpcMgmtEpEltInqNextW RpcMgmtEpEltInqDone
elif [[ "$mode" == modern ]]; then
  source=tests/guest_shell_activation/modern.c
  kernel32+=(GetModuleHandleW GetProcAddress GetProcessHeap HeapFree)
  lib combase RoInitialize RoUninitialize WindowsCreateString WindowsDeleteString RoGetActivationFactory
  lib advapi32 RegOpenKeyExW RegCloseKey
fi
lib kernel32 "${kernel32[@]}"
if [[ "$mode" != repository && "$mode" != wait ]]; then
  lib ole32 CoInitializeEx CoUninitialize CoCreateInstance CreateStreamOnHGlobal
  lib shell32 SHGetImageList SHCreateItemFromIDList SHCreateItemFromParsingName
fi
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
  -Wall -Wextra -Werror -O2 "${flags[@]}" -c "$source" -o "$tmp/guest.obj"
lld-link /entry:ProbeEntry /subsystem:console /machine:arm64 /nodefaultlib \
  /out:"$tmp/guest.exe" "$tmp/guest.obj" "$tmp"/*.lib
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
desktop="$tmp/drive/Users/Administrator/Desktop"
mkdir -p "$desktop"
printf 'winDroid original activation probe\n' >"$desktop/activation-probe.txt"
ln -s "$root/Windows" "$tmp/drive/Windows"
if [[ -d "$root/Program Files" ]]; then
  ln -s "$root/Program Files" "$tmp/drive/Program Files"
fi
repository=ProgramData/Microsoft/Windows/AppRepository
if [[ "$mode" == modern && -d "$root/$repository" ]]; then
  mkdir -p "$tmp/drive/${repository%/*}"
  cp -a --reflink=auto -- "$root/$repository" "$tmp/drive/$repository"
fi
limit=90
if [[ "$mode" == wait ]]; then
  limit=$((wait_timeout + 30))
fi
cd "$tmp"
timeout "$limit" "${runner[@]}" "$kernel" --root "$tmp/drive" --trap=patch \
  --boot-ntdll "${session[@]}" "$tmp/guest.exe"
