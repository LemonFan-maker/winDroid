#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <Win11_ARM64.iso> <output_rootfs_dir> [wim_index=1]"
  exit 1
fi

ISO_PATH="$1"
OUT_DIR="$2"
WIM_INDEX="${3:-1}"

if ! command -v 7z >/dev/null 2>&1; then
  echo "Error: '7z' (p7zip) is required. Install with: sudo pacman -S 7zip  (or apt install p7zip-full)"
  exit 1
fi

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

mkdir -p "${OUT_DIR}/Windows/System32/config"

echo "[1/3] Extracting sources/install.wim (or install.esd) from ISO..."
if 7z l "${ISO_PATH}" sources/install.wim | grep -q "install.wim"; then
  7z e -y "${ISO_PATH}" sources/install.wim -o"${WORK_TMP}" >/dev/null
  WIM_FILE="${WORK_TMP}/install.wim"
elif 7z l "${ISO_PATH}" sources/install.esd | grep -q "install.esd"; then
  7z e -y "${ISO_PATH}" sources/install.esd -o"${WORK_TMP}" >/dev/null
  WIM_FILE="${WORK_TMP}/install.esd"
else
  echo "Error: Could not find sources/install.wim or sources/install.esd inside ISO."
  exit 1
fi

echo "[2/3] Extracting core Windows ARM64 System32 DLLs, cmd.exe, winver.exe, and Registry Hives..."
if command -v wimextract >/dev/null 2>&1; then
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/ntdll.dll \
    /Windows/System32/kernel32.dll \
    /Windows/System32/KernelBase.dll \
    /Windows/System32/apisetschema.dll \
    /Windows/System32/ucrtbase.dll \
    /Windows/System32/msvcrt.dll \
    /Windows/System32/msvcp_win.dll \
    /Windows/System32/sechost.dll \
    /Windows/System32/rpcrt4.dll \
    /Windows/System32/advapi32.dll \
    /Windows/System32/bcrypt.dll \
    /Windows/System32/bcryptprimitives.dll \
    /Windows/System32/cryptbase.dll \
    /Windows/System32/user32.dll \
    /Windows/System32/win32u.dll \
    /Windows/System32/gdi32.dll \
    /Windows/System32/gdi32full.dll \
    /Windows/System32/shell32.dll \
    /Windows/System32/shlwapi.dll \
    /Windows/System32/combase.dll \
    /Windows/System32/cmd.exe \
    /Windows/System32/winver.exe \
    /Windows/System32/l_intl.nls \
    /Windows/System32/locale.nls \
    /Windows/System32/C_1252.NLS \
    /Windows/System32/C_936.NLS \
    /Windows/System32/C_437.NLS \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/config/SYSTEM \
    /Windows/System32/config/SOFTWARE \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/config" --no-acls
  mkdir -p "${OUT_DIR}/Windows/System32/zh-CN" "${OUT_DIR}/Windows/System32/en-US"
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/zh-CN/cmd.exe.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/zh-CN" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/en-US/cmd.exe.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/en-US" --no-acls
else
  echo "Tip: 'wimtools' (wimextract) is faster; using 7z fallback..."
  7z x -y "${WIM_FILE}" \
    "${WIM_INDEX}/Windows/System32/ntdll.dll" \
    "${WIM_INDEX}/Windows/System32/kernel32.dll" \
    "${WIM_INDEX}/Windows/System32/kernelbase.dll" \
    "${WIM_INDEX}/Windows/System32/apisetschema.dll" \
    "${WIM_INDEX}/Windows/System32/ucrtbase.dll" \
    "${WIM_INDEX}/Windows/System32/msvcrt.dll" \
    "${WIM_INDEX}/Windows/System32/cmd.exe" \
    "${WIM_INDEX}/Windows/System32/winver.exe" \
    "${WIM_INDEX}/Windows/System32/config/SYSTEM" \
    "${WIM_INDEX}/Windows/System32/config/SOFTWARE" \
    -o"${WORK_TMP}/wim" >/dev/null
  cp -a "${WORK_TMP}/wim/${WIM_INDEX}/Windows/." "${OUT_DIR}/Windows/"
fi

echo "[3/3] Done! Minimal Windows ARM64 rootfs extracted to: ${OUT_DIR}"
echo "Try running:"
echo "  ./build-arm64/ntkernel --root ${OUT_DIR} --ntdll ${OUT_DIR}/Windows/System32/ntdll.dll --boot-ntdll --trace ${OUT_DIR}/Windows/System32/cmd.exe"
