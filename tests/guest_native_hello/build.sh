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

echo "[build] Compiling real Windows ARM64 PE32+ dynamic DLL (test_dll.dll)..."
clang --target=aarch64-windows-msvc \
  -ffreestanding \
  -fno-stack-protector \
  -fno-builtin \
  -mno-stack-arg-probe \
  -O2 \
  -c test_dll.c -o test_dll.obj

lld-link /dll \
  /machine:arm64 \
  /noentry \
  /nodefaultlib \
  /fixed:no \
  test_dll.obj \
  /out:test_dll.dll

echo "[build] Generating synthetic clean-room Windows regf Registry Hive (test_system.hive)..."
python3 make_test_hive.py test_system.hive

file hello_nt.exe test_dll.dll || true
