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

cat > link_pe.lds << 'LDS'
ENTRY(WorkbenchEntry)
SECTIONS {
  . = 0x140001000;
  .text : {
    *(.text.entry)
    *(.text*)
    *(.rodata*)
  }
  . = 0x140004000;
  .data : {
    *(.data*)
    *(.bss*)
    *(COMMON)
  }
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.comment*) }
}
LDS

"${CC_BIN}" -fno-pie -no-pie -ffixed-x18 -fshort-wchar -ffreestanding -fno-stack-protector \
  -fno-builtin -nostdlib -O2 -Wl,--no-warn-rwx-segments -Wl,--build-id=none -Wl,-T,link_pe.lds \
  win32_workbench.c -o win32_workbench.elf

"${OBJCOPY_BIN}" -O binary --only-section=.text win32_workbench.elf win32_text.bin
"${OBJCOPY_BIN}" -O binary --only-section=.data win32_workbench.elf win32_data.bin
python3 make_pe64_imports.py win32_text.bin win32_data.bin win32_workbench.exe
rm -f link_pe.lds win32_workbench.elf win32_text.bin win32_data.bin
