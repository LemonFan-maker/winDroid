#!/usr/bin/env bash
set -euo pipefail
src=$(realpath "$(dirname "$0")")
cd "$src/../.."
kernel=$(realpath "${1:-build-arm64/ntkernel}")
test -x "$kernel"
unset WINDROID_SESSION
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/Windows/System32"
flags=(--target=aarch64-windows-msvc -ffreestanding -ffixed-x18
  -fno-stack-protector -fno-builtin -mno-stack-arg-probe -Wall -Wextra -Werror -O2)
clang "${flags[@]}" -c "$src/fixture.c" -o "$tmp/fixture.obj"
# automatic image base
lld-link /dll /machine:arm64 /entry:ImageSectionPing /nodefaultlib /fixed:no /base:0 \
  "$tmp/fixture.obj" /out:"$root/image_fixture.dll"
python3 - "$root/image_fixture.dll" "$root/image_invalid.dll" <<'PY'
import struct
import sys
from pathlib import Path

image = bytearray(Path(sys.argv[1]).read_bytes())
pe_offset = struct.unpack_from("<I", image, 0x3c)[0]
optional_offset = pe_offset + 24
section_offset = optional_offset + struct.unpack_from("<H", image, pe_offset + 20)[0]
image_size = struct.unpack_from("<I", image, optional_offset + 56)[0]
struct.pack_into("<I", image, section_offset + 12, image_size)
Path(sys.argv[2]).write_bytes(image)
PY
clang "${flags[@]}" -c "$src/guest.c" -o "$tmp/guest.obj"
lld-link /subsystem:native /machine:arm64 /entry:NtProcessStartup /nodefaultlib /fixed:no \
  "$tmp/guest.obj" /out:"$root/guest.exe"
runner=()
trap_mode=--trap=patch
if [[ $(uname -m) == aarch64 ]]; then
  trap_mode=--trap=seccomp
else
  runner+=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
  export QEMU_CPU=cortex-a76
fi
rc=0
timeout -k 1 20 "${runner[@]}" "$kernel" --root "$root" "$trap_mode" \
  "$root/guest.exe" >"$tmp/log" 2>&1 || rc=$?
if ((rc)) || ! grep -Fxq 'PASS guest_image_section' "$tmp/log"; then
  tail -20 "$tmp/log" >&2
  exit 1
fi
printf '[PASS] guest_image_section, 48 image cycles, fixture=%s bytes\n' \
  "$(wc -c < "$root/image_fixture.dll")"
