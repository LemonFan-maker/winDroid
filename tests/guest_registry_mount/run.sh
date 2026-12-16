#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd -P)"
project="$(cd "$src/../.." && pwd -P)"
kernel="$(realpath "${1:-$project/build-arm64/ntkernel}")"
test -x "$kernel"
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
sha256sum -c hashes
exit "$failed"
