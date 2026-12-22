#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
NTKERNEL="${ROOT_DIR}/build-arm64/ntkernel"
GUEST_DIR="${ROOT_DIR}/tests/guest_native_hello"
GUEST_EXE="${GUEST_DIR}/hello_nt.exe"
GUEST_DLL="${GUEST_DIR}/test_dll.dll"
GUEST_HIVE="${GUEST_DIR}/test_system.hive"

GUI_DIR="${ROOT_DIR}/tests/guest_win32k_gui"
GUI_EXE="${GUI_DIR}/win32k_gui_test.exe"

WB_DIR="${ROOT_DIR}/tests/guest_win32_workbench"
WB_EXE="${WB_DIR}/win32_workbench.exe"

MT_DIR="${ROOT_DIR}/tests/guest_win32_mt_regedit"
MT_EXE="${MT_DIR}/win32_mt_regedit.exe"

SANDBOX_DIR="$(mktemp -d)"
trap 'rm -rf "${SANDBOX_DIR}"' EXIT

if [[ ! -x "${NTKERNEL}" ]]; then
  echo "[test] ntkernel binary not found at ${NTKERNEL}. Run scripts/build_arm64.sh first."
  exit 1
fi

ensure_guest() {
  local dir="$1" output src
  shift
  for output in "$@"; do
    for src in "$dir"/build.sh "$dir"/*.c "$dir"/*.h "$dir"/*.py; do
      if [[ ! -s "$output" || "$src" -nt "$output" ]]; then
        bash --norc --noprofile "$dir/build.sh"
        return
      fi
    done
  done
}

ensure_guest "$GUEST_DIR" "$GUEST_EXE" "$GUEST_DLL" "$GUEST_HIVE"
ensure_guest "$GUI_DIR" "$GUI_EXE"
ensure_guest "$WB_DIR" "$WB_EXE"
ensure_guest "$MT_DIR" "$MT_EXE"

mkdir -p "${SANDBOX_DIR}/Windows/System32/config"
cp "${GUEST_DLL}" "${SANDBOX_DIR}/test_dll.dll"
cp "${GUEST_HIVE}" "${SANDBOX_DIR}/Windows/System32/config/SYSTEM"

RUNNER=""
if [[ "$(uname -m)" != "aarch64" ]]; then
  if command -v qemu-aarch64-static >/dev/null 2>&1; then
    RUNNER="qemu-aarch64-static"
  elif command -v qemu-aarch64 >/dev/null 2>&1; then
    RUNNER="qemu-aarch64"
  else
    echo "[test] Host is $(uname -m) and qemu-aarch64 is not installed."
    exit 1
  fi
fi

python3 -B "${ROOT_DIR}/tests/host_appx_blocks.py"

echo "[1/5] Running winDroid Milestone-1 Core NT test (${RUNNER:-native aarch64})"
${RUNNER} "${NTKERNEL}" --root "${SANDBOX_DIR}" "${GUEST_EXE}"

if [[ "$(uname -m)" == "aarch64" ]]; then
  echo ""
  echo "Native ARM64 detected: verifying inverted zero-patch --trap=seccomp mode"
  ${RUNNER} "${NTKERNEL}" --root "${SANDBOX_DIR}" --trap=seccomp "${GUEST_EXE}"
fi
bash "${ROOT_DIR}/tests/guest_peb_strings/run.sh" "${NTKERNEL}"

echo ""
echo "[test] Verifying sandbox file created by Windows guest:"
cat "${SANDBOX_DIR}/windroid_test.txt"
echo ""

echo "[2/5] Running winDroid Milestone-2, 3A, and 3B raw Win32k/GDI/Thread/Registry test"
bash "${ROOT_DIR}/tests/guest_registry_mount/run.sh" "$NTKERNEL"
bash "${ROOT_DIR}/tests/guest_waitmessage/run.sh" "${NTKERNEL}"
bash "${ROOT_DIR}/tests/guest_directory_object/run.sh" "${NTKERNEL}"
OUT_PPM="${SANDBOX_DIR}/gui_out.ppm"
OUT_BMP="${SANDBOX_DIR}/gui_out.bmp"
${RUNNER} "${NTKERNEL}" --root "${SANDBOX_DIR}" \
  --dump-ppm "${OUT_PPM}" \
  --dump-bmp "${OUT_BMP}" \
  "${GUI_EXE}"

python3 - "${OUT_PPM}" "${OUT_BMP}" << 'EOF'
import sys

ppm_path, bmp_path = sys.argv[1], sys.argv[2]
with open(ppm_path, "rb") as f:
    raw = f.read()
hdr_end = raw.index(b"\n255\n") + 5
header = raw[:hdr_end].decode("ascii").splitlines()
assert header[0] == "P6" and header[1] == "1280 720", f"Unexpected PPM header: {header}"
pixels = raw[hdr_end:]
assert len(pixels) == 1280 * 720 * 3

idx_blue = (190 * 1280 + 250) * 3
rgb_blue = tuple(pixels[idx_blue:idx_blue + 3])
assert rgb_blue == (0x00, 0x78, 0xD4), f"Expected FillRect blue (0, 120, 212), got {rgb_blue}"

idx_grn = (190 * 1280 + 460) * 3
rgb_grn = tuple(pixels[idx_grn:idx_grn + 3])
assert rgb_grn == (0x10, 0xB0, 0x50), f"Expected BitBlt green (16, 176, 80), got {rgb_grn}"

def ppm_px(x, y):
    i = (y * 1280 + x) * 3
    return tuple(pixels[i:i + 3])

assert ppm_px(820, 500) == (0x10, 0x20, 0x40), f"Overhang top background mismatch: {ppm_px(820, 500)}"
assert ppm_px(940, 540) == (0xE0, 0x00, 0x00), f"Overhang intermediate child mismatch: {ppm_px(940, 540)}"
assert ppm_px(990, 620) == (0x00, 0xE0, 0x00), f"Overhanging descendant clipped at parent: {ppm_px(990, 620)}"
assert ppm_px(1004, 600) == (0x1E, 0x1E, 0x1E), f"Descendant not clipped at top-level right edge: {ppm_px(1004, 600)}"
assert ppm_px(990, 686) == (0x1E, 0x1E, 0x1E), f"Descendant not clipped at top-level bottom edge: {ppm_px(990, 686)}"

with open(bmp_path, "rb") as f:
    bmp = f.read()
assert bmp[:2] == b"BM" and len(bmp) == 54 + 1280 * 720 * 4, "Invalid 32-bit BMP output"
print("[PASS] Verified 1280x720 PPM and 32-bit BMP pixel accuracy (FillRect=#0078D4, BitBlt=#10B050, overhang clip)")
EOF

WIN11_ROOT="${WINDROID_WIN11_ROOT:-}"
if [[ -z "${WIN11_ROOT}" && -f "${ROOT_DIR}/rootfs/Windows/System32/user32.dll" ]]; then
  WIN11_ROOT="${ROOT_DIR}/rootfs"
fi
echo ""
if [[ -n "${WIN11_ROOT}" && -f "${WIN11_ROOT}/Windows/System32/ntdll.dll" ]]; then
  echo "[test] Running ARM64 process creation svc test"
  bash "${ROOT_DIR}/tests/guest_process_create/run.sh" "${NTKERNEL}" "${WIN11_ROOT}"
  echo "[test] Running ARM64 service syscall svc regression"
  bash "${ROOT_DIR}/tests/guest_service_syscalls/run.sh" "${NTKERNEL}" "${WIN11_ROOT}"
  if [[ -f "${WIN11_ROOT}/Windows/System32/win32u.dll" ]]; then
    echo "[test] Running ARM64 DComposition shared section surface svc test"
    bash "${ROOT_DIR}/tests/guest_dcomp_surface/run.sh" "${NTKERNEL}" "${WIN11_ROOT}"
    echo "[test] Running ARM64 Win32k ABI contract svc test"
    bash "${ROOT_DIR}/tests/guest_win32k_abi/run.sh" "${NTKERNEL}" "${WIN11_ROOT}"
  fi
  if [[ -f "${WIN11_ROOT}/Windows/System32/cfgmgr32.dll" && -f "${WIN11_ROOT}/Windows/System32/ucrtbase.dll" ]]; then
    bash "${ROOT_DIR}/tests/guest_cmapi/run.sh" --enum "${WIN11_ROOT}" "${NTKERNEL}"
  fi
else
  echo "[SKIP] service syscall suite needs an extracted Windows ntdll.dll"
fi

echo ""
echo "[3/5] Checking winDroid Milestone-3A Win32 Workbench PE32+ suite"
if [[ -n "${WIN11_ROOT}" && -f "${WIN11_ROOT}/Windows/System32/ntdll.dll" ]]; then
  (
    mkdir "$SANDBOX_DIR/token-root"
    ln -s "$(realpath "$WIN11_ROOT/Windows")" "$SANDBOX_DIR/token-root/Windows"
    printf 'not a pe image\n' > "$SANDBOX_DIR/token-root/bad.exe"
    cd "${SANDBOX_DIR}"
    printf '%s\n' 'LIBRARY ntdll.dll' EXPORTS NtQueryInformationToken NtOpenProcessTokenEx \
      NtOpenProcessToken NtDuplicateObject NtDuplicateToken \
      NtCreateUserProcess NtSetInformationProcess \
      NtClose NtAllocateVirtualMemory NtProtectVirtualMemory NtFreeVirtualMemory NtWriteFile \
      NtTerminateProcess RtlQueryPackageIdentity RtlQueryTokenHostIdAsUlong64 >nt.def
    printf '%s\n' 'LIBRARY KernelBase.dll' EXPORTS GetCurrentApplicationUserModelId \
      GetCurrentPackageFullName GetApplicationUserModelIdFromToken GetPackageFullNameFromToken \
      CreateProcessAsUserW GetLastError >base.def
    lld-link /lib /machine:arm64 /def:nt.def /out:nt.lib
    lld-link /lib /machine:arm64 /def:base.def /out:base.lib
    clang --target=aarch64-windows-msvc -ffreestanding -fno-stack-protector -fno-builtin \
      -mno-stack-arg-probe -Wall -Wextra -Werror -O2 -c "${ROOT_DIR}/tests/guest_token.c" -o token.obj
    lld-link /subsystem:console /machine:arm64 /entry:Entry /nodefaultlib /fixed:no \
      token.obj nt.lib base.lib /out:token-root/token.exe
  )
  ${RUNNER} "${NTKERNEL}" --root "$SANDBOX_DIR/token-root" --boot-ntdll \
    "$SANDBOX_DIR/token-root/token.exe"
  bash "${ROOT_DIR}/tests/guest_token_privileges/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_impersonation/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_process_abi/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_sync_abi/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_wait_packet/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_threadwait/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  bash "${ROOT_DIR}/tests/guest_flush/run.sh" "$WIN11_ROOT" "$NTKERNEL"
  python3 "${ROOT_DIR}/tests/guest_directory_watch/run.py" "$WIN11_ROOT" "$NTKERNEL"
fi
if [[ -n "${WIN11_ROOT}" && -f "${WIN11_ROOT}/Windows/System32/user32.dll" ]]; then
  rm -f "${WIN11_ROOT}/stage2_verified.txt"
  WB_BMP="${SANDBOX_DIR}/workbench.bmp"
  ${RUNNER} "${NTKERNEL}" --root "${WIN11_ROOT}" --boot-ntdll \
    --dump-bmp "${WB_BMP}" "${WB_EXE}"
  grep -q "Verification=PASS" "${WIN11_ROOT}/stage2_verified.txt"
  rm -f "${WIN11_ROOT}/stage2_verified.txt"
  echo "[PASS] Verified Win32 Workbench against real Windows 11 ARM64 user32/gdi32/win32u/ntdll"
else
  test -s "${WB_EXE}"
  echo "[PASS] Built win32_workbench.exe (set WINDROID_WIN11_ROOT to run live user32.dll check)"
fi

echo ""
echo "[4/5] Checking winDroid Milestone-3B Multi-Threaded COW Registry Editor suite"
if [[ -n "${WIN11_ROOT}" && -f "${WIN11_ROOT}/Windows/System32/advapi32.dll" ]]; then
  rm -f "${WIN11_ROOT}/m3b1_verified.txt"
  MT_BMP="${SANDBOX_DIR}/mt_regedit.bmp"
  ${RUNNER} "${NTKERNEL}" --root "${WIN11_ROOT}" --boot-ntdll \
    --dump-bmp "${MT_BMP}" "${MT_EXE}"
  grep -q "Milestone-3B1=PASS" "${WIN11_ROOT}/m3b1_verified.txt"
  rm -f "${WIN11_ROOT}/m3b1_verified.txt"
  echo "[PASS] Verified Multi-Threaded COW Registry against Windows 11 ARM64 kernel32/advapi32/user32"
else
  test -s "${MT_EXE}"
  echo "[PASS] Built win32_mt_regedit.exe (set WINDROID_WIN11_ROOT to run live advapi32.dll check)"
fi

echo ""
echo "[5/5] Checking multi-process desktop sessions with ARM64 Win32k guests"
python3 "${ROOT_DIR}/tests/guest_session/run.py" "${NTKERNEL}" "${WIN11_ROOT}"
python3 "${ROOT_DIR}/tests/guest_alpc/run.py" "${NTKERNEL}" raw
if [[ -n "${WIN11_ROOT}" && -f "${WIN11_ROOT}/Windows/System32/ntdll.dll" ]]; then
  for mode in ntdll-iocp ntdll-iocp-ex ntdll-iocp-late ntdll-iocp-queue ntdll-alpc-wait; do
    python3 "${ROOT_DIR}/tests/guest_alpc/run.py" "${NTKERNEL}" "$mode" "${WIN11_ROOT}"
  done
  if [[ -f "${WIN11_ROOT}/Windows/System32/rpcrt4.dll" &&
        -f "${WIN11_ROOT}/Windows/System32/config/SYSTEM" &&
        -f "${WIN11_ROOT}/Windows/System32/config/SOFTWARE" ]]; then
    python3 "${ROOT_DIR}/tests/guest_alpc/run.py" "${NTKERNEL}" ntdll-rpc "${WIN11_ROOT}"
  else
    echo "[SKIP] ncalrpc needs rpcrt4.dll and the guest SYSTEM and SOFTWARE hives"
  fi
fi
echo "[test] All Milestone 1, 2, 3A, 3B and session tests passed."
