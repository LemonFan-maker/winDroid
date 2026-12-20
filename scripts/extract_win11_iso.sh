#!/usr/bin/env bash
set -euo pipefail

DESKTOP=0
CHECK_RPC=0
STARTUP=0
donor_options=()
profile=${1:-}
case $profile in
  --desktop) DESKTOP=1; shift ;;
  --startup) DESKTOP=1; STARTUP=1; shift ;;
  --check-rpc) CHECK_RPC=1; shift ;;
  --check-startup) CHECK_RPC=1; donor_options=(--startup); shift ;;
esac
if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 [--desktop] <Win11_ARM64.iso|install.wim|install.esd> <output_rootfs_dir> [wim_index=1]"
  echo "       $0 --check-rpc <iso|wim|esd> <existing_desktop_root> [wim_index=1]"
  echo "       $0 --startup <iso|wim|esd> <new_root> [wim_index=1]"
  echo "       $0 --check-startup <iso|wim|esd|root> <existing_desktop_root> [wim_index=1]"
  exit 1
fi

SOURCE="$(realpath -e -- "$1")"
OUT_DIR="$2"
WIM_INDEX="${3:-1}"
if [[ $profile == --check-startup && -d "$SOURCE" ]]; then
  exec python3 -B "$(dirname "$0")/check_rpc_donor.py" --startup "$SOURCE" "$OUT_DIR" "$WIM_INDEX"
fi
if [[ ! -f "$SOURCE" || ! -s "$SOURCE" || ! "$WIM_INDEX" =~ ^[1-9][0-9]*$ ]]; then
  echo "Expected a Windows image and a positive WIM index." >&2
  exit 1
fi

if (( CHECK_RPC )); then
  if [[ ! -d "$OUT_DIR" ]] || ! command -v wimextract >/dev/null; then
    echo "RPC inspection requires an existing reference root and wimextract." >&2
    exit 1
  fi
fi

if (( DESKTOP )); then
  if ! command -v wimextract >/dev/null || ! command -v wimdir >/dev/null; then
    echo "The desktop profile requires wimlib (wimextract and wimdir)." >&2
    exit 1
  fi
  if (( STARTUP )); then
    parent="$(realpath -e -- "$(dirname -- "$OUT_DIR")")"
    publish="$parent/$(basename -- "$OUT_DIR")"
    if [[ -z "$OUT_DIR" || -e "$publish" || -L "$publish" ]]; then
      echo "Startup extraction requires a new directory." >&2
      exit 1
    fi
    ancestor="$parent"
    while [[ "$ancestor" != / ]]; do
      if [[ -d "$ancestor/Windows" || -L "$ancestor/Windows" ]]; then
        echo "Choose a destination outside existing Windows roots." >&2
        exit 1
      fi
      ancestor="$(dirname -- "$ancestor")"
    done
    if ! command -v "${CXX:-c++}" >/dev/null || ! python3 -B -c 'import pefile' 2>/dev/null; then
      echo "Startup extraction requires a host C++20 compiler and Python pefile." >&2
      exit 1
    fi
  fi
  if [[ -e "$OUT_DIR" && ( ! -d "$OUT_DIR" || -n "$(ls -A -- "$OUT_DIR")" ) ]]; then
    echo "Choose a new or empty desktop root to avoid mixing Windows builds." >&2
    exit 1
  fi
fi

case "${SOURCE,,}" in
  *.wim|*.esd) WIM_FILE="$SOURCE" ;;
  *) WIM_FILE= ;;
esac
if [[ -z "$WIM_FILE" ]] || ! command -v wimextract >/dev/null 2>&1; then
  if ! command -v 7z >/dev/null 2>&1; then
    echo "Error: '7z' is required for ISO input or the fallback extractor." >&2
    exit 1
  fi
fi

if (( STARTUP )); then
  umask 077
  WORK_TMP="$(mktemp -d "$parent/.windroid-startup.XXXXXXXX")"
  export TMPDIR="$WORK_TMP"
  OUT_DIR="$WORK_TMP/rootfs"
elif [[ -z "$WIM_FILE" ]]; then
  stage="${TMPDIR:-$(dirname -- "$(realpath -e -- "$0")")/..}"
  stage="$(realpath -e -- "$stage")"
  kind="$(stat -f -c %T -- "$stage")"
  case "$kind" in
    tmpfs|ramfs)
      echo "Set TMPDIR to a disk-backed directory for ISO staging." >&2
      exit 1
      ;;
  esac
  WORK_TMP="$(mktemp -d -- "$stage/.windroid-iso.XXXXXXXX")"
  export TMPDIR="$WORK_TMP"
else
  WORK_TMP="$(mktemp -d)"
fi
trap 'rm -rf -- "$WORK_TMP"' EXIT

if [[ -z "$WIM_FILE" ]]; then
  echo "[1/3] Extracting sources/install.wim (or install.esd) from ISO..."
  7z l -slt -- "$SOURCE" sources/install.wim sources/install.esd >"$WORK_TMP/list"
  for entry in sources/install.wim sources/install.esd; do
    if grep -Fqx "Path = $entry" "$WORK_TMP/list"; then
      7z e -y "$SOURCE" "$entry" -o"$WORK_TMP" >/dev/null
      WIM_FILE="$WORK_TMP/${entry##*/}"
      break
    fi
  done
  if [[ -z "$WIM_FILE" || ! -s "$WIM_FILE" ]]; then
    echo "Error: Could not find sources/install.wim or sources/install.esd inside ISO." >&2
    exit 1
  fi
else
  echo "[1/3] Using $SOURCE..."
fi

if (( CHECK_RPC )); then
  python3 -B "$(dirname "$0")/check_rpc_donor.py" "${donor_options[@]}" "$WIM_FILE" "$OUT_DIR" "$WIM_INDEX"
  exit 0
fi

mkdir -p "${OUT_DIR}/Windows/System32/config"

echo "[2/3] Extracting Windows ARM64 System32 DLLs, cmd/winver/notepad/regedit, Branding, Fonts, and Hives..."
if command -v wimextract >/dev/null 2>&1; then
  if (( DESKTOP )); then
    # Keep the package layout and resources. The common-controls v6
    # selection below must run after the System32 wildcard.
    echo "Extracting Explorer, shell packages and service hosts..."
    hosts=(/Windows/System32/{services,svchost,sihost}.exe)
    if (( STARTUP )); then
      hosts+=(/Windows/System32/{smss,csrss,wininit,winlogon,userinit}.exe)
      wimextract "$WIM_FILE" "$WIM_INDEX" "${hosts[@]}" \
        --nullglob --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
      missing=0
      for image in "${hosts[@]}"; do
        if [[ ! -f "$OUT_DIR$image" || ! -s "$OUT_DIR$image" || -L "$OUT_DIR$image" ]]; then
          echo "[missing] $image" >&2
          missing=1
        fi
      done
      if (( missing )); then exit 77; fi
      hosts=()
    fi
    wimextract "$WIM_FILE" "$WIM_INDEX" \
      /Windows/explorer.exe /Windows/ImmersiveControlPanel \
      "${hosts[@]}" \
      /Windows/resources/themes/aero /Windows/Web/Wallpaper/Windows \
      '/Windows/SystemApps/Microsoft.Windows.StartMenuExperienceHost_*' \
      '/Windows/SystemApps/ShellExperienceHost_*' \
      '/Windows/SystemApps/Microsoft.UI.Xaml.CBS_*' \
      /Windows/Registration /Windows/SystemResources '/Windows/System32/*.dll' \
      /Windows/System32/winspool.drv /Windows/Globalization/Sorting/SortDefault.nls \
      --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
    wimextract "$WIM_FILE" "$WIM_INDEX" /Windows/System32/lsass.exe \
      /Windows/System32/config/{SAM,SECURITY} \
      /ProgramData/Microsoft/Windows/AppRepository \
      --nullglob --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
    shell_packages="$(WIMLIB_IMAGEX_IGNORE_CASE=0 wimdir "$WIM_FILE" "$WIM_INDEX" --path=/ \
      | LC_ALL=C awk '
        /^\/Windows\/SystemApps\/MicrosoftWindows\.Client\.(CBS|Core|FileExp)_[^\/]+$/ ||
        /^\/Windows\/SystemApps\/Microsoft\.WindowsAppRuntime\.[^\/]+$/ ||
        /^\/Program Files\/WindowsApps\/Microsoft\.(VCLibs\.|UI\.Xaml\.|WindowsAppRuntime\.|NET\.Native\.(Framework|Runtime)\.)[^\/]+$/ ||
        /^\/Program Files\/WindowsApps\/(Microsoft|MicrosoftCorporationII)\.WinAppRuntime\.[^\/]+$/ {
          print
        }')"
    if [[ -n "$shell_packages" ]]; then
      mapfile -t packages <<<"$shell_packages"
      WIMLIB_IMAGEX_IGNORE_CASE=0 wimextract "$WIM_FILE" "$WIM_INDEX" "${packages[@]}" \
        --no-globs --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
    fi
    wimextract "$WIM_FILE" "$WIM_INDEX" \
      /Windows/zh-CN /Windows/en-US /Windows/System32/zh-CN /Windows/System32/en-US \
      --nullglob --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
    for target in "$OUT_DIR/Windows/explorer.exe" \
        "$OUT_DIR"/Windows/SystemApps/Microsoft.Windows.StartMenuExperienceHost_*/StartMenuExperienceHost.exe \
        "$OUT_DIR"/Windows/SystemApps/ShellExperienceHost_*/ShellExperienceHost.exe \
        "$OUT_DIR"/Windows/SystemApps/Microsoft.UI.Xaml.CBS_*/AppxManifest.xml \
        "$OUT_DIR"/Windows/SystemApps/MicrosoftWindows.Client.Core_*/Taskbar.View.dll \
        "$OUT_DIR"/Windows/SystemApps/MicrosoftWindows.Client.FileExp_*/FileExplorerExtensions.dll \
        "$OUT_DIR"/Windows/SystemApps/MicrosoftWindows.Client.FileExp_*/appxmanifest.xml \
        "$OUT_DIR"/Windows/SystemApps/MicrosoftWindows.Client.Core_*/appxmanifest.xml \
        "$OUT_DIR"/Windows/SystemApps/MicrosoftWindows.Client.CBS_*/appxmanifest.xml \
        "$OUT_DIR"/Windows/SystemApps/Microsoft.WindowsAppRuntime.CBS_*/AppxManifest.xml \
        "$OUT_DIR/Windows/ImmersiveControlPanel/SystemSettings.exe" \
        "$OUT_DIR/Windows/System32/services.exe" "$OUT_DIR/Windows/System32/svchost.exe" \
        "$OUT_DIR/Windows/System32/sihost.exe"; do
      [[ -s "$target" ]] || { echo "Missing desktop component: $target" >&2; exit 1; }
    done
  fi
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
    /Windows/System32/SHCore.dll \
    /Windows/System32/shcore.dll \
    /Windows/System32/combase.dll \
    /Windows/System32/imm32.dll \
    /Windows/System32/uxtheme.dll \
    /Windows/System32/comctl32.dll \
    /Windows/System32/comdlg32.dll \
    /Windows/System32/winbrand.dll \
    /Windows/System32/WindowsCodecs.dll \
    /Windows/System32/msimg32.dll \
    /Windows/System32/dwmapi.dll \
    /Windows/System32/ole32.dll \
    /Windows/System32/oleaut32.dll \
    /Windows/System32/ntmarta.dll \
    /Windows/System32/authz.dll \
    /Windows/System32/windows.storage.dll \
    /Windows/System32/ulib.dll \
    /Windows/System32/kernel.appcore.dll \
    /Windows/System32/propsys.dll \
    /Windows/System32/aclui.dll \
    /Windows/System32/cmd.exe \
    /Windows/System32/winver.exe \
    /Windows/System32/notepad.exe \
    /Windows/System32/regedt32.exe \
    /Windows/System32/l_intl.nls \
    /Windows/System32/locale.nls \
    /Windows/System32/C_1252.NLS \
    /Windows/System32/C_936.NLS \
    /Windows/System32/C_437.NLS \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/notepad.exe \
    /Windows/regedit.exe \
    --nullglob --dest-dir="${OUT_DIR}/Windows" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/config/SYSTEM \
    /Windows/System32/config/SOFTWARE \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/config" --no-acls
  mkdir -p "${OUT_DIR}/Windows/System32/zh-CN" "${OUT_DIR}/Windows/System32/en-US" \
    "${OUT_DIR}/Windows/zh-CN" "${OUT_DIR}/Windows/en-US" \
    "${OUT_DIR}/Windows/Branding/Basebrd/zh-CN" "${OUT_DIR}/Windows/Branding/Basebrd/en-US" \
    "${OUT_DIR}/Windows/Globalization/Sorting" "${OUT_DIR}/Windows/Fonts"
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/Globalization/Sorting/SortDefault.nls \
    --nullglob --dest-dir="${OUT_DIR}/Windows/Globalization/Sorting" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/Fonts/segoeui.ttf \
    /Windows/Fonts/msyh.ttc \
    /Windows/Fonts/SegoeIcons.ttf \
    /Windows/Fonts/segmdl2.ttf \
    /Windows/Fonts/marlett.ttf \
    --nullglob --dest-dir="${OUT_DIR}/Windows/Fonts" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/zh-CN/cmd.exe.mui \
    /Windows/System32/zh-CN/winver.exe.mui \
    /Windows/System32/zh-CN/notepad.exe.mui \
    /Windows/System32/zh-CN/shell32.dll.mui \
    /Windows/System32/zh-CN/user32.dll.mui \
    /Windows/System32/zh-CN/comctl32.dll.mui \
    /Windows/System32/zh-CN/comdlg32.dll.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/zh-CN" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/System32/en-US/cmd.exe.mui \
    /Windows/System32/en-US/winver.exe.mui \
    /Windows/System32/en-US/notepad.exe.mui \
    /Windows/System32/en-US/shell32.dll.mui \
    /Windows/System32/en-US/user32.dll.mui \
    /Windows/System32/en-US/comctl32.dll.mui \
    /Windows/System32/en-US/comdlg32.dll.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/System32/en-US" --no-acls
  COMCTL_V6="$(wimdir "${WIM_FILE}" "${WIM_INDEX}" --path=/Windows/WinSxS 2>/dev/null \
    | grep -E 'arm64_microsoft\.windows\.common-controls_.*_6\..*/comctl32\.dll$' | head -n 1 || true)"
  if [[ -n "${COMCTL_V6}" ]]; then
    wimextract "${WIM_FILE}" "${WIM_INDEX}" "${COMCTL_V6}" \
      --dest-dir="${OUT_DIR}/Windows/System32" --no-acls
  fi
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/zh-CN/regedit.exe.mui \
    /Windows/zh-CN/notepad.exe.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/zh-CN" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/en-US/regedit.exe.mui \
    /Windows/en-US/notepad.exe.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/en-US" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/Branding/Basebrd/basebrd.dll \
    --nullglob --dest-dir="${OUT_DIR}/Windows/Branding/Basebrd" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/Branding/Basebrd/zh-CN/basebrd.dll.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/Branding/Basebrd/zh-CN" --no-acls
  wimextract "${WIM_FILE}" "${WIM_INDEX}" \
    /Windows/Branding/Basebrd/en-US/basebrd.dll.mui \
    --nullglob --dest-dir="${OUT_DIR}/Windows/Branding/Basebrd/en-US" --no-acls
  if (( DESKTOP )); then
    shell_assets="$(WIMLIB_IMAGEX_IGNORE_CASE=0 wimdir "$WIM_FILE" "$WIM_INDEX" --path=/Windows \
      | LC_ALL=C awk '
        $0 == "/Windows/WindowsShell.Manifest" { print }
        /^\/Windows\/Branding\// &&
          tolower($0) == "/windows/branding/shellbrd/shellbrd.dll" {
          if (found++) {
            print "[ambiguous] ShellBrd paths in source" > "/dev/stderr"
            exit 1
          }
          print
        }')"
    if [[ -n "$shell_assets" ]]; then
      mapfile -t assets <<<"$shell_assets"
      for asset in "${assets[@]}"; do
        if [[ -e "$OUT_DIR$asset" || -L "$OUT_DIR$asset" ]]; then
          echo "[exists] $asset" >&2
          exit 1
        fi
      done
      WIMLIB_IMAGEX_IGNORE_CASE=0 wimextract "$WIM_FILE" "$WIM_INDEX" "${assets[@]}" \
        --no-globs --dest-dir="$OUT_DIR" --preserve-dir-structure --no-acls
    fi
  else
    mkdir -p "$OUT_DIR/Windows/Branding/ShellBrd"
    wimextract "$WIM_FILE" "$WIM_INDEX" \
      /Windows/Branding/ShellBrd/shellbrd.dll \
      --nullglob --dest-dir="$OUT_DIR/Windows/Branding/ShellBrd" --no-acls
  fi
else
  echo "Tip: 'wimtools' (wimextract) is faster; using 7z fallback..."
  7z x -y "${WIM_FILE}" \
    "${WIM_INDEX}/Windows/System32/ntdll.dll" \
    "${WIM_INDEX}/Windows/System32/kernel32.dll" \
    "${WIM_INDEX}/Windows/System32/kernelbase.dll" \
    "${WIM_INDEX}/Windows/System32/apisetschema.dll" \
    "${WIM_INDEX}/Windows/System32/ucrtbase.dll" \
    "${WIM_INDEX}/Windows/System32/msvcrt.dll" \
    "${WIM_INDEX}/Windows/System32/comdlg32.dll" \
    "${WIM_INDEX}/Windows/System32/cmd.exe" \
    "${WIM_INDEX}/Windows/System32/winver.exe" \
    "${WIM_INDEX}/Windows/System32/notepad.exe" \
    "${WIM_INDEX}/Windows/regedit.exe" \
    "${WIM_INDEX}/Windows/System32/config/SYSTEM" \
    "${WIM_INDEX}/Windows/System32/config/SOFTWARE" \
    -o"${WORK_TMP}/wim" >/dev/null
  cp -a "${WORK_TMP}/wim/${WIM_INDEX}/Windows/." "${OUT_DIR}/Windows/"
fi

if (( STARTUP )); then
  tests="$(dirname "$0")/../tests"
  bash "$tests/rpc_service_preflight.sh" --startup "$OUT_DIR"
  bash "$tests/start_package_preflight.sh" "$OUT_DIR"
  mv -nT -- "$OUT_DIR" "$publish"
  if [[ -d "$OUT_DIR" ]]; then
    echo "Destination appeared during extraction. Nothing published." >&2
    exit 1
  fi
  echo "[3/3] Offline desktop and startup inputs extracted to: $publish"
  echo "No services started or applications registered."
  exit 0
fi
if (( DESKTOP )); then
  echo "[3/3] Desktop files extracted to: $OUT_DIR"
  echo "Explorer is experimental. See README.md for native display setup."
  exit 0
fi
mkdir -p "${OUT_DIR}/Users/Administrator/Desktop" \
  "${OUT_DIR}/Users/Administrator/Documents" \
  "${OUT_DIR}/Users/Administrator/Downloads" \
  "${OUT_DIR}/Users/Administrator/AppData/Roaming/Microsoft/Windows/Start Menu/Programs" \
  "${OUT_DIR}/Users/Administrator/AppData/Local/Microsoft/Windows/Themes" \
  "${OUT_DIR}/Users/Public/Desktop" \
  "${OUT_DIR}/Users/Default/Desktop" \
  "${OUT_DIR}/ProgramData/Microsoft/Windows/Start Menu/Programs" \
  "${OUT_DIR}/Windows/Temp"
echo "[3/3] Done. Minimal Windows ARM64 rootfs extracted to: ${OUT_DIR}"
echo "Try running:"
echo "  ./build-arm64/ntkernel --root ${OUT_DIR} --ntdll ${OUT_DIR}/Windows/System32/ntdll.dll --boot-ntdll --dump-bmp winver.bmp ${OUT_DIR}/Windows/System32/winver.exe"
