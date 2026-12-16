#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in wimcapture wimextract wimdir 7z xorriso; do
  command -v "$tool" >/dev/null || { echo "[SKIP] Missing $tool"; exit 77; }
done
REAL_WIMEXTRACT="$(command -v wimextract)"
export REAL_WIMEXTRACT
base="$(realpath -e -- "${TMPDIR:-$PWD}")"
kind="$(stat -f -c %T -- "$base")"
if [[ "$kind" == tmpfs || "$kind" == ramfs ]]; then
  base="$(pwd -P)"
  kind="$(stat -f -c %T -- "$base")"
fi
if [[ "$kind" == tmpfs || "$kind" == ramfs ]]; then
  echo '[SKIP] Test requires disk-backed TMPDIR'
  exit 77
fi
tmp="$(mktemp -d -- "$base/.windroid-input-test.XXXXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
export TMPDIR="$tmp"
mkdir -p "$tmp"/{content,wim/sources,esd/sources,empty/sources,bin}
printf 'input-selection test\n' >"$tmp/content/fixture.bin"
wimcapture "$tmp/content" "$tmp/fixture wim.wim" Fixture --compress=none >/dev/null 2>&1
cp "$tmp/fixture wim.wim" "$tmp/fixture esd.esd"
cp "$tmp/fixture wim.wim" "$tmp/wim/sources/install.wim"
cp "$tmp/fixture wim.wim" "$tmp/esd/sources/install.esd"
for dir in wim esd empty; do
  xorriso -as mkisofs -quiet -J -R -o "$tmp/$dir input.iso" "$tmp/$dir" 2>/dev/null
done
cat >"$tmp/bin/wimextract" <<'INPUT'
#!/usr/bin/env bash
set -euo pipefail
cmp "$WIM_EXPECT" "$1"
[[ "$2" == 1 ]]
printf '%s\n' "$1" >"$INPUT_PATH"
"$REAL_WIMEXTRACT" "$1" "$2" /fixture.bin --dest-dir="$PROBE_DIR" --no-acls >/dev/null
grep -Fxq 'input-selection test' "$PROBE_DIR/fixture.bin"
exit 37
INPUT
chmod +x "$tmp/bin/wimextract"
mkdir "$tmp/probe"
export PATH="$tmp/bin:$PATH"
export WIM_EXPECT="$tmp/fixture wim.wim" PROBE_DIR="$tmp/probe" INPUT_PATH="$tmp/input"
for input in "fixture wim.wim" "fixture esd.esd" "wim input.iso" "esd input.iso"; do
  rc=0
  bash scripts/extract_win11_iso.sh --desktop "$tmp/$input" "$tmp/$input.out" 1 >"$tmp/test.log" 2>&1 || rc=$?
  if [[ "$rc" != 37 ]]; then cat "$tmp/test.log"; exit 1; fi
  if [[ "$input" != *.iso ]]; then
    [[ "$(cat "$INPUT_PATH")" == "$tmp/$input" ]]
  fi
  cmp "$tmp/content/fixture.bin" "$tmp/probe/fixture.bin"
  rm "$tmp/probe/fixture.bin"
done
rc=0
bash scripts/extract_win11_iso.sh --desktop "$tmp/empty input.iso" "$tmp/empty.out" 1 >"$tmp/missing.log" 2>&1 || rc=$?
[[ "$rc" == 1 && ! -e "$tmp/empty.out" ]]
grep -Fq "Could not find sources/install.wim or sources/install.esd" "$tmp/missing.log"
mkdir "$tmp/not-an-image.wim"
rc=0
bash scripts/extract_win11_iso.sh --desktop "$tmp/not-an-image.wim" "$tmp/invalid.out" 1 >"$tmp/invalid.log" 2>&1 || rc=$?
[[ "$rc" == 1 && ! -e "$tmp/invalid.out" ]]
mkdir -p "$tmp"/{"project copy/scripts","disk stage",deny}
cp scripts/extract_win11_iso.sh "$tmp/project copy/scripts/"
cd "$tmp"
ln -s 'project copy/scripts/extract_win11_iso.sh' extract
ln -s 'disk stage' 'disk alias'

check_stage() {
  local out="$1" expected="$2" rc=0 dir
  shift 2
  env "$@" bash ./extract --desktop 'wim input.iso' "$out" 1 >test.log 2>&1 || rc=$?
  if [[ "$rc" != 37 ]]; then cat test.log; exit 1; fi
  dir="$(dirname -- "$(cat "$INPUT_PATH")")"
  if [[ "${dir%/*}" != "$expected" || "${dir##*/}" != .windroid-iso.* || -e "$dir" ]]; then
    printf 'Unexpected ISO stage or staging not cleaned: %s\n' "$dir" >&2
    exit 1
  fi
  cmp content/fixture.bin probe/fixture.bin
  rm -- probe/fixture.bin
}

check_stage default.out "$tmp/project copy" -u TMPDIR
check_stage disk.out "$tmp/disk stage" TMPDIR='disk alias'
for mount in /dev/shm /tmp; do
  [[ -d "$mount" ]] || continue
  kind="$(stat -f -c %T -- "$mount")"
  [[ "$kind" == tmpfs || "$kind" == ramfs ]] || continue
  ln -s "$mount" 'ram alias'
  export ISO_7Z_MARKER="$tmp/7z.called"
  printf '#!/usr/bin/env bash\n: >"$ISO_7Z_MARKER"\nexit 98\n' >deny/7z
  chmod +x deny/7z
  rc=0
  PATH="$tmp/deny:$PATH" TMPDIR='ram alias' \
    bash ./extract --desktop 'wim input.iso' ram.out 1 >test.log 2>&1 || rc=$?
  [[ "$rc" == 1 && ! -e 7z.called && ! -e ram.out ]]
  grep -Fq 'Set TMPDIR to a disk-backed directory for ISO staging.' test.log
  echo '[PASS] ISO refuses a TMPDIR symlink to RAM before invoking 7z'
  break
done
[[ -L 'ram alias' ]] || echo '[SKIP] No tmpfs or ramfs for the TMPDIR guard test'
echo '[PASS] Archive selection, disk staging and cleanup'
