#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

CC_BIN="aarch64-linux-gnu-gcc"
OBJCOPY_BIN="aarch64-linux-gnu-objcopy"
if [[ "$(uname -m)" == "aarch64" ]] && ! command -v "${CC_BIN}" >/dev/null 2>&1; then
  CC_BIN="gcc"
fi
if [[ "$(uname -m)" == "aarch64" ]] && ! command -v "${OBJCOPY_BIN}" >/dev/null 2>&1; then
  OBJCOPY_BIN="objcopy"
fi

cat > link_mt.lds << 'LDS'
ENTRY(WinMainCRTStartup)
SECTIONS {
  . = 0x140001000;
  .text : {
    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }
  . = 0x140005000;
  .data : {
    *(.data*)
    __bss_start = .;
    *(.bss*)
    *(COMMON)
    __bss_end = .;
  }
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.comment*) }
}
LDS

"${CC_BIN}" -fno-pie -no-pie -ffixed-x18 -fshort-wchar -ffreestanding -fno-stack-protector \
  -fno-builtin -nostdlib -mgeneral-regs-only -O2 \
  -Wl,--no-warn-rwx-segments -Wl,--build-id=none -Wl,-T,link_mt.lds \
  win32_mt_regedit.c -o win32_mt_regedit.elf

"${OBJCOPY_BIN}" -O binary --only-section=.text win32_mt_regedit.elf mt_text.bin
"${OBJCOPY_BIN}" -O binary --only-section=.data win32_mt_regedit.elf mt_data.bin
python3 make_pe64_mt.py mt_text.bin mt_data.bin win32_mt_regedit.exe
rm -f link_mt.lds win32_mt_regedit.elf mt_text.bin mt_data.bin
