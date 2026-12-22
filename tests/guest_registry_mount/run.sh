#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd -P)"
project="$(cd "$src/../.." && pwd -P)"
kernel="$(realpath "${1:-$project/build-arm64/ntkernel}")"
test -x "$kernel"
winroot=""
if [[ -n "${WINDROID_WIN11_ROOT:-}" && -d "${WINDROID_WIN11_ROOT}" ]]; then
    winroot="$(realpath "${WINDROID_WIN11_ROOT}")"
fi
unset WINDROID_SESSION
umask 077
mkdir -p "$project/build-arm64"
scratch="$(mktemp -d "$project/build-arm64/registry-mount.XXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch" TMP="$scratch" TEMP="$scratch"
cd "$scratch"
mkdir drive
python3 -B "$src/make_hives.py"
sha256sum parent.hive nested.hive >hashes
chmod a-w parent.hive nested.hive
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -Wno-unused-parameter \
    -O2 -c "$src/guest.c" -o guest.obj
lld-link /entry:ProbeEntry /subsystem:native /machine:arm64 /nodefaultlib \
    /out:guest.exe guest.obj
clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -Wno-unused-parameter \
    -O2 -c "$src/abi.c" -o abi.obj
lld-link /entry:ProbeEntry /subsystem:native /machine:arm64 /nodefaultlib \
    /out:abi.exe abi.obj
runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
    runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
parent='\Registry\Machine\WinDroidMountProbe=parent.hive'
nested='\REGISTRY\MACHINE\WINDROIDMOUNTPROBE\ControlSet001=nested.hive'
run() {
    local name="$1"
    shift
    (
        ulimit -f 512
        timeout --kill-after=1s 5s "${runner[@]}" "$kernel" --root drive --trap=patch \
            "$@" guest.exe >"$name.out" 2>"$name.log"
    ) || {
        cat "$name.out" "$name.log" >&2
        return 1
    }
    printf '%s: ' "$name"
    grep -F '[PASS] Nested hive resolution, normalized handles and registry overlay' "$name.out"
}
failed=0
run parent-first --hive "$parent" --hive "$nested" || failed=1
run nested-first --hive "$nested" --hive "$parent" || failed=1
(
    ulimit -f 512
    timeout --kill-after=1s 10s "${runner[@]}" "$kernel" --root drive --trap=patch \
        abi.exe >abi.out 2>abi.log
) || {
    cat abi.out abi.log >&2
    failed=1
}
if [[ "$failed" -eq 0 ]]; then
    printf 'abi: '
    grep -F '[PASS] NT registry ABI contracts' abi.out || failed=1
fi
if [[ -n "$winroot" && -s "$winroot/Windows/System32/ntdll.dll" ]]; then
    mkdir -p drive/Windows/System32
    ln -s "$winroot/Windows/System32/ntdll.dll" drive/Windows/System32/ntdll.dll
    cp parent.hive drive/app.hive
    cp nested.hive drive/other.hive
    python3 -B -c "open('drive/corrupt.hive','wb').write(b'bad!'*1050)"
    printf '%s\n' "LIBRARY ntdll.dll" EXPORTS NtWriteFile NtClose NtOpenKey \
        NtCreateKey NtQueryKey NtEnumerateKey NtQueryValueKey NtSetValueKey \
        NtLoadKeyEx NtRenameKey NtTerminateProcess >ntdll.def
    llvm-dlltool -m arm64 -d ntdll.def -l ntdll.lib
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
        -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -Wno-unused-parameter \
        -O2 -c "$src/load_key.c" -o load_key.obj
    lld-link /entry:ProbeEntry /subsystem:native /machine:arm64 /nodefaultlib \
        /out:load_key.exe load_key.obj ntdll.lib
    (
        ulimit -f 512
        timeout --kill-after=1s 5s "${runner[@]}" "$kernel" --root drive --trap=patch \
            --boot-ntdll load_key.exe >load_key.out 2>load_key.log
    ) || {
        cat load_key.out load_key.log >&2
        failed=1
    }
    if [[ "$failed" -eq 0 ]]; then
        printf 'load-key: '
        grep -F '[PASS] NtLoadKeyEx app hive load, reuse, and error checks' load_key.out || failed=1
        printf 'rename-key: '
        grep -F '[PASS] NtRenameKey validation, access, and subtree checks' load_key.out || failed=1
    fi
fi
sha256sum -c hashes
exit "$failed"
