#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$(dirname "$0")")
repo=$(realpath "$src/../..")
cd "$repo"
root=$(realpath "${1:-${WINDROID_WIN11_ROOT:-rootfs}}")
test -s "$root/Windows/Fonts/segoeui.ttf"
test -s "$root/Windows/Fonts/msyh.ttc"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/windroid-font-metrics.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

g++ -std=c++20 -Wall -Wextra -I"$repo/include" \
    "$src/font_metrics_test.cpp" "$repo/src/win32k/ttf_font.cpp" \
    -o "$tmp/font_metrics_test"
"$tmp/font_metrics_test" "$root"
