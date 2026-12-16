#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
compiler="${CXX:-c++}"
runner=()
flags=()
case "${1:-}" in
    "") ;;
    --arm64)
        compiler="${WINDROID_ARM64_CXX:-aarch64-linux-gnu-g++}"
        runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
        flags=(-static)
        ;;
    *) exit 2 ;;
esac
"$compiler" -std=c++20 -O2 -Wall -Wextra -Werror -Iinclude -ffunction-sections \
    -fdata-sections -Wl,--gc-sections "${flags[@]}" src/kernel/vm.cpp \
    tests/host_vm_maps.cpp -o "$work/test"
"${runner[@]}" "$work/test"
