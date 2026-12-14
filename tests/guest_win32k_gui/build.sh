#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "[build] Compiling clean-room Windows ARM64 PE32+ Win32k GUI test (win32k_gui_test.exe)..."
if command -v clang >/dev/null 2>&1 && command -v lld-link >/dev/null 2>&1; then
  clang --target=aarch64-windows-msvc \
    -ffreestanding -fno-stack-protector -fno-builtin -mno-stack-arg-probe -O2 \
    -c win32k_gui_test.c -o win32k_gui_test.obj
  lld-link /subsystem:windows /machine:arm64 /entry:GuiTestEntry /nodefaultlib /fixed:no \
    win32k_gui_test.obj /out:win32k_gui_test.exe
else
  CC_BIN="aarch64-linux-gnu-gcc"
  OBJCOPY_BIN="aarch64-linux-gnu-objcopy"
  if [[ "$(uname -m)" == "aarch64" ]] && ! command -v "${CC_BIN}" >/dev/null 2>&1; then
    CC_BIN="gcc"
    OBJCOPY_BIN="objcopy"
  fi
  cat > link_flat.lds << 'EOF'
ENTRY(GuiTestEntry)
SECTIONS {
  . = 0x0;
  .text : {
    *(.text.entry)
    *(.text.syscalls)
    *(.text*)
    *(.rodata*)
    *(.data*)
    *(.bss*)
  }
  /DISCARD/ : { *(.note*) *(.eh_frame*) *(.comment*) }
}
EOF
  "${CC_BIN}" -fPIC -fno-pie -no-pie -ffreestanding -fno-stack-protector -fno-builtin -nostdlib -O2 \
    -Wl,--build-id=none -Wl,-N -Wl,-T,link_flat.lds win32k_gui_test.c -o win32k_gui_test.elf
  "${OBJCOPY_BIN}" -O binary win32k_gui_test.elf win32k_gui_test.bin
  python3 make_pe64.py win32k_gui_test.bin win32k_gui_test.exe
  rm -f link_flat.lds win32k_gui_test.elf win32k_gui_test.bin
fi

file win32k_gui_test.exe || true
