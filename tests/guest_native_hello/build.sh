#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "[build] Compiling real Windows ARM64 PE32+ native executable (hello_nt.exe)..."
clang --target=aarch64-windows-msvc \
  -ffreestanding \
  -fno-stack-protector \
  -fno-builtin \
  -mno-stack-arg-probe \
  -O2 \
  -c hello_nt.c -o hello_nt.obj

lld-link /subsystem:native \
  /machine:arm64 \
  /entry:NtProcessStartup \
  /nodefaultlib \
  /fixed:no \
  hello_nt.obj \
  /out:hello_nt.exe

echo "[build] Built $(pwd)/hello_nt.exe:"
file hello_nt.exe || true
