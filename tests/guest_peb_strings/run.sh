#!/usr/bin/env bash
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd -P)"
kernel="$(realpath "${1:-$src/../../build-arm64/ntkernel}")"
test -x "$kernel"
unset WINDROID_SESSION

runner=()
if [[ "$(uname -m)" != aarch64 ]]; then
    if ! qemu="$(command -v qemu-aarch64-static ||
        command -v qemu-aarch64)"; then
        echo "[test] qemu-aarch64 not found" >&2
        exit 1
    fi
    runner=("$qemu")
fi

umask 077
scratch="$(mktemp -d "$(dirname "$kernel")/peb-strings.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch" TMP="$scratch" TEMP="$scratch"
mkdir "$scratch/drive"

clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector \
    -fno-builtin -mno-stack-arg-probe -O2 -Wall -Wextra -Werror \
    -c "$src/guest.c" -o "$scratch/guest.obj"
lld-link /machine:arm64 /subsystem:console /entry:Entry /nodefaultlib \
    /fixed:no /Brepro /threads:1 "$scratch/guest.obj" \
    /out:"$scratch/drive/guest.exe"

passed=0
run_case() {
    local name="$1" expected="$2" line="$3" exe="${4:-$scratch/drive/guest.exe}" status=0
    (
        ulimit -c 0 && ulimit -f 64 || exit 2
        exec timeout -k 1s 6s "${runner[@]}" "$kernel" \
            --root "$scratch/drive" --trap=patch --headless-frames 0 \
            --cmdline "$line" "$exe"
    ) >"$scratch/$name.log" 2>&1 || status=$?
    if [[ "$status" == "$expected" ]]; then
        printf '[PASS] PEB command line: %s\n' "$name"
        passed=$((passed + 1))
    else
        printf '[FAIL] PEB %s: expected guest return %s, got %s\n' \
            "$name" "$expected" "$status" >&2
        cat -- "$scratch/$name.log" >&2
    fi
}

mkdir -p "$scratch/outside" "$scratch/drive/Windows"
cp "$scratch/drive/guest.exe" "$scratch/outside/guest.exe"
ln -s "$scratch/outside/guest.exe" "$scratch/drive/Windows/guest.exe"

run_case ascii 65 'A  "one two" '
run_case unicode 85 'U  "é桌面🌍" '
printf -v fill '%509s' ''
run_case truncation 88 "X${fill// /a}🌍!"
run_case symlink_image 73 'I' "$scratch/drive/Windows/guest.exe"
printf '[test] PEB command line: %s/4 passed\n' "$passed"
[[ "$passed" == 4 ]]
