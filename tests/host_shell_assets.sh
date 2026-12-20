#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in wimcapture wimextract wimdir; do
  command -v "$tool" >/dev/null || exit 77
done
base="$(pwd -P)"
case "$(stat -f -c %T -- "$base")" in tmpfs|ramfs) exit 77 ;; esac
tmp="$(mktemp -d -- "$base/.windroid-assets.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
export TMPDIR="$tmp"
src="$tmp/source/Windows"
mkdir -p "$src"/{resources/themes/aero,Web/Wallpaper/Windows,Registration,SystemResources}
files=(explorer.exe ImmersiveControlPanel/SystemSettings.exe)
files+=(System32/{services.exe,svchost.exe,sihost.exe,SHCore.dll,winspool.drv})
files+=(System32/lsass.exe System32/config/{SAM,SECURITY})
files+=(Globalization/Sorting/SortDefault.nls)
files+=(SystemApps/Microsoft.Windows.StartMenuExperienceHost_fixture/StartMenuExperienceHost.exe)
files+=(SystemApps/ShellExperienceHost_fixture/ShellExperienceHost.exe)
files+=(SystemApps/Microsoft.UI.Xaml.CBS_fixture/AppxManifest.xml)
files+=(SystemApps/MicrosoftWindows.Client.CBS_fixture/appxmanifest.xml)
files+=(SystemApps/MicrosoftWindows.Client.Core_fixture/{appxmanifest.xml,Taskbar.View.dll})
files+=(SystemApps/MicrosoftWindows.Client.FileExp_fixture/{appxmanifest.xml,FileExplorerExtensions.dll})
files+=(SystemApps/Microsoft.WindowsAppRuntime.CBS_fixture/{AppxManifest.xml,Microsoft.WindowsAppRuntime.dll})
for file in "${files[@]}"; do
  mkdir -p "$(dirname -- "$src/$file")"
  printf '%s\n' "$file" >"$src/$file"
done
runtime='Program Files/WindowsApps/Microsoft.WindowsAppRuntime.1.5_fixture'
mkdir -p "$tmp/source/$runtime"
printf 'runtime fixture\n' >"$tmp/source/$runtime/AppxManifest.xml"
repository=ProgramData/Microsoft/Windows/AppRepository/Packages
mkdir -p "$tmp/source/$repository"
printf '<Package />\n' >"$tmp/source/$repository/fixture.xml"
printf 'manifest fixture\n' >"$src/WindowsShell.Manifest"
mkdir -p "$src/Branding/shellbrd"
printf 'branding fixture\n' >"$src/Branding/shellbrd/shellbrd.dll"

capture() {
  wimcapture "$tmp/source" "$tmp/$1.wim" Fixture --compress=none >/dev/null 2>&1
}

extract() {
  local rc=0
  WIMLIB_IMAGEX_IGNORE_CASE=1 bash scripts/extract_win11_iso.sh --desktop \
    "$tmp/$1.wim" "$tmp/$1.out" >"$tmp/$1.log" 2>&1 || rc=$?
  if [[ "$rc" != "$2" ]]; then cat "$tmp/$1.log"; exit 1; fi
}

capture lower
extract lower 0
cmp "$src/WindowsShell.Manifest" "$tmp/lower.out/Windows/WindowsShell.Manifest"
cmp "$src/Branding/shellbrd/shellbrd.dll" "$tmp/lower.out/Windows/Branding/shellbrd/shellbrd.dll"
[[ ! -e "$tmp/lower.out/Windows/Branding/ShellBrd" ]]
for file in "${files[@]}"; do
  cmp "$src/$file" "$tmp/lower.out/Windows/$file"
done
cmp "$tmp/source/$runtime/AppxManifest.xml" "$tmp/lower.out/$runtime/AppxManifest.xml"
cmp "$tmp/source/$repository/fixture.xml" "$tmp/lower.out/$repository/fixture.xml"
extract lower 1
grep -Fqx 'Choose a new or empty desktop root to avoid mixing Windows builds.' "$tmp/lower.log"
cmp "$src/WindowsShell.Manifest" "$tmp/lower.out/Windows/WindowsShell.Manifest"

mv "$src/Branding/shellbrd" "$src/Branding/ShellBrD"
mv "$src/Branding/ShellBrD/shellbrd.dll" "$src/Branding/ShellBrD/ShellBrD.DLL"
capture mixed
extract mixed 0
cmp "$src/Branding/ShellBrD/ShellBrD.DLL" "$tmp/mixed.out/Windows/Branding/ShellBrD/ShellBrD.DLL"
[[ ! -e "$tmp/mixed.out/Windows/Branding/ShellBrd" ]]

mkdir -p "$src/Branding/shellbrd"
printf 'decoy\n' >"$src/Branding/shellbrd/shellbrd.dll"
capture ambiguous
extract ambiguous 1
grep -Fxq '[ambiguous] ShellBrd paths in source' "$tmp/ambiguous.log"
[[ ! -e "$tmp/ambiguous.out/Windows/WindowsShell.Manifest" ]]
[[ ! -e "$tmp/ambiguous.out/Windows/Branding/shellbrd" ]]
[[ ! -e "$tmp/ambiguous.out/Windows/Branding/ShellBrD" ]]

rm -r -- "$src/Branding"
rm -- "$src/WindowsShell.Manifest"
capture absent
extract absent 0
[[ ! -e "$tmp/absent.out/Windows/WindowsShell.Manifest" ]]
[[ ! -e "$tmp/absent.out/Windows/Branding/ShellBrd" ]]
rm -r -- "$src/SystemApps/Microsoft.WindowsAppRuntime.CBS_fixture"
capture missing-runtime
extract missing-runtime 1
grep -Fq 'Missing desktop component:' "$tmp/missing-runtime.log"
grep -Fq 'Microsoft.WindowsAppRuntime.CBS_' "$tmp/missing-runtime.log"
echo 'Shell package and optional asset extraction passed'
