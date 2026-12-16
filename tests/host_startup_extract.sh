#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(realpath -e -- "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}")"
for tool in wimcapture wimappend wimextract wimexport wimdir timeout "${CXX:-c++}"; do
  command -v "$tool" >/dev/null || exit 77
done
python3 -B -c 'import pefile' || exit 77
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
src="$tmp/PE subset"
out="$tmp/new root"
mkdir -p "$src/Windows/System32" "$tmp/empty"
for file in explorer.exe System32/{ntdll,rpcrt4,rpcss,RpcEpMap}.dll; do
  cp "$root/Windows/$file" "$src/Windows/$file"
done
wimcapture "$src" "$tmp/test.wim" RPC --compress=none >/dev/null 2>&1
for file in basesrv winsrv sxssrv psmsrv; do
  cp "$root/Windows/System32/$file.dll" "$src/Windows/System32/"
done
wimappend "$src" "$tmp/test.wim" Startup >/dev/null 2>&1
wimexport "$tmp/test.wim" 2 "$tmp/test.esd" --solid --compress=LZMS --threads=1 >/dev/null 2>&1
sha256sum "$src"/Windows/*.exe "$src"/Windows/System32/*.dll "$tmp"/test.* >"$tmp/before"

expect() {
  local expected="$1" rc=0
  shift
  bash scripts/extract_win11_iso.sh "$@" >"$tmp/log" 2>&1 || rc=$?
  if [[ $rc != "$expected" ]]; then
    cat "$tmp/log"
    exit 1
  fi
}

for source in "$src" "$tmp/test.wim" "$tmp/test.esd"; do
  index=1
  if [[ "$source" == *.wim ]]; then index=2; fi
  expect 77 --check-startup "$source" "$src" "$index"
  [[ $(grep -c 'byte-identical to reference' "$tmp/log") == 9 ]]
  [[ $(grep -c '^\[missing\]' "$tmp/log") == 8 ]]
  for image in services svchost sihost smss csrss wininit winlogon userinit; do
    grep -Fq "[missing] System32/$image.exe:" "$tmp/log"
  done
  if [[ -f "$source" ]]; then
    expect 77 --startup "$source" "$out" "$index"
    for image in services svchost sihost smss csrss wininit winlogon userinit; do
      grep -Fxq "[missing] /Windows/System32/$image.exe" "$tmp/log"
    done
    [[ ! -e "$out" && ! -L "$out" ]]
  fi
done

ln -s "$src" "$tmp/alias"
ln -s "$out" "$tmp/dangling"
for dest in "$src" "$tmp/empty" "$tmp/alias" "$tmp/dangling"; do
  expect 1 --startup "$tmp/test.wim" "$dest"
  grep -Fq 'requires a new directory' "$tmp/log"
done
expect 1 --startup "$tmp/test.wim" "$tmp/alias/Windows/System32/child"
grep -Fq 'outside existing Windows roots' "$tmp/log"
[[ ! -e "$src/Windows/System32/child" && -L "$tmp/dangling" && ! -e "$out" ]]
[[ -z $(ls -A "$tmp/empty") ]]
if compgen -G "$tmp/.windroid-startup.*" >/dev/null; then exit 1; fi
sha256sum --check --status "$tmp/before"
echo "[PASS] Startup PE inventory, missing originals, private staging and existing root guards"
