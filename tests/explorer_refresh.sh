#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
source="$(realpath "${WINDROID_WIN11_ROOT:?Set WINDROID_WIN11_ROOT to the ARM64 desktop root}")"
kernel="$(realpath "${WINDROID_EXPLORER_KERNEL:-build-arm64/ntkernel}")"
port="${WINDROID_EXPLORER_PORT:-18289}"
pixels="${WINDROID_REFRESH_PIXELS:-0}"
[[ "$pixels" == 0 || "$pixels" == 1 ]]
minimum="${WINDROID_MIN_FOLDER_ITEMS:-5}"
[[ "$port" =~ ^[0-9]{1,5}$ && "$minimum" =~ ^[1-9][0-9]{0,3}$ ]]
(( 10#$port > 0 && 10#$port <= 65535 ))
[[ -x "$kernel" && -f "$source/Windows/explorer.exe" ]]
url="http://127.0.0.1:$port"
if curl --noproxy '*' -s --max-time 1 "$url/" >/dev/null; then
  echo "[FAIL] Port $port already has a listener"
  exit 1
fi
runner=()
if [[ $(uname -m) != aarch64 ]]; then
  runner=("$(command -v qemu-aarch64-static || command -v qemu-aarch64)")
fi
umask 077
ulimit -c 0
scratch="$(realpath "${WINDROID_REFRESH_SCRATCH:-$(dirname "$source")}")"
work="$(mktemp -d "$scratch/explorer-refresh.XXXXXX")"
guest=
logs=
stop_simulator() {
  if [[ -n "$logs" ]]; then
    rm -f -- "$logs/guest.run"
  fi
  wait
  guest=
}
cleanup() {
  trap '' INT TERM
  stop_simulator
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset WINDROID_SESSION
logs="$(mktemp -d "$scratch/explorer-refresh-logs.XXXXXX")"
echo "[test] Logs: $logs"
cp -a --reflink=auto "$source/." "$work/"
user="$work/Users/Administrator/Desktop"
[[ -d "$user" && ! -L "$user" && "$(realpath "$user")" == "$user" ]]
log="$logs/explorer.log"

: >"$logs/guest.run"
WINDROID_COREMSG_TIMER="${WINDROID_COREMSG_TIMER:-0}" WINDROID_TRACE_WNDPROC=1 WINDROID_TRACE_SHELLFLOW=1 \
WINDROID_TRACE_DESKTOP=1 python3 -B "$repo/tests/explorer_guard.py" "$logs/guest.run" 340 "${runner[@]}" "$kernel" --root "$work" \
  --trap=patch --boot-ntdll --headless-frames 0 --listen "127.0.0.1:$port" \
  "$work/Windows/explorer.exe" 2>"$log" &
guest=$!

guest_active() {
  [[ -e "$logs/guest.run" ]] && kill -0 "$guest" 2>/dev/null
}

latest_count() {
  awk '/role=FolderView phase=(paint|click)-count/ {
    split($NF, fields, "="); n = fields[2] + 0; hwnd = $5
  } END { if (hwnd) print n }' "$log"
}

wait_for_count() {
  local deadline=$((SECONDS+38))
  while guest_active && (( SECONDS < deadline )); do
    if tail -n "+$2" "$log" | grep -E "role=FolderView phase=paint-count .* count=$1$" >/dev/null; then
      return 0
    fi
    sleep .5
  done
  return 1
}

deadline=$((SECONDS+230))
count=0
while guest_active && (( SECONDS < deadline )); do
  if grep -qF "server listening on $url" "$log" &&
      grep -q 'DESKTOPDIR.*status=0x00000000' "$log"; then
    count="$(latest_count)"
    if (( ${count:-0} >= minimum )); then break; fi
    if [[ "$pixels" == 0 ]]; then
      curl --noproxy '*' -m 4 -fsS -X POST -H 'X-WinDroid-Viewer: 1' \
        "$url/input?op=click&x=1100&y=400" >/dev/null
    fi
  fi
  sleep 1
done
if (( ${count:-0} < minimum )); then
  echo "[FAIL] Original Explorer never established an initial desktop count"
  tail -12 "$log"
  exit 1
fi

capture() {
  if [[ "$pixels" == 0 ]]; then return; fi
  sleep 4
  for sample in 1 2; do
    curl --noproxy '*' -m 5 -fsS "$url/frame.bmp" -o "$logs/$1-$sample.bmp"
    if [[ $sample == 1 ]]; then sleep 1; fi
  done
}

if [[ "$pixels" == 0 ]]; then sleep 4; fi
capture before
count="$(latest_count)"
offset=$(( $(wc -l <"$log") + 1 ))
probe="$(mktemp "$user/windroid-probe-watch-XXXXXX.txt")"
printf 'Original desktop change probe\n' >"$probe"
if ! wait_for_count "$((count+1))" "$offset"; then
  echo "[FAIL] Live file creation did not trigger original FolderView paint without input"
  grep -E 'DESKTOPWATCH|role=FolderView' "$log" | tail -14
  exit 1
fi
capture inserted
offset=$(( $(wc -l <"$log") + 1 ))
rm -- "$probe"
if ! wait_for_count "$count" "$offset"; then
  echo "[FAIL] Live file removal did not trigger original FolderView paint without input"
  grep -E 'DESKTOPWATCH|role=FolderView' "$log" | tail -14
  exit 1
fi
capture restored
if ! guest_active || grep -E '\[CRASH\]|FailFast|\[HARD_ERROR\]' "$log"; then
  echo "[FAIL] Explorer exited or reported a process error"
  exit 1
fi
stop_simulator
if [[ "$pixels" == 1 ]]; then
  if grep -qF '[SHELLINPUT]' "$log"; then
    echo "[FAIL] Unexpected viewer input"
    exit 1
  fi
  python3 - "$logs" <<'PY'
from pathlib import Path
from struct import unpack_from
from sys import argv


def frame(name):
    data = (Path(argv[1]) / name).read_bytes()
    if len(data) < 54 or data[:2] != b"BM":
        raise SystemExit(f"[FAIL] {name}: invalid BMP header")
    start, info, width, height, planes, bpp, mode = unpack_from("<IIiiHHI", data, 10)
    if info < 40 or (width, abs(height), planes, bpp, mode) != (1280, 720, 1, 24, 0):
        raise SystemExit(f"[FAIL] {name}: unsupported viewer frame")
    stride = width * 3
    if start < 14 + info or start + stride * abs(height) > len(data):
        raise SystemExit(f"[FAIL] {name}: truncated viewer frame")
    return [data[i:i + stride] for y in range(682)
            for i in [start + stride * (y if height < 0 else height - 1 - y)]]


def settled(stage):
    first = frame(f"{stage}-1.bmp")
    if first != frame(f"{stage}-2.bmp"):
        raise SystemExit(f"[FAIL] {stage} desktop still changing")
    return first


before = settled("before")
inserted = settled("inserted")
if settled("restored") != before:
    raise SystemExit("[FAIL] Removing the file did not restore desktop pixels")
changes = sum(a[x:x+3] != b[x:x+3] for a, b in zip(before, inserted)
              if a != b for x in range(0, len(a), 3))
if not changes:
    raise SystemExit("[FAIL] Adding the file did not change any desktop pixels")
print(f"[PASS] {changes} desktop pixels changed and were restored without viewer input")
PY
fi
echo "[PASS] Original FolderView $count → $((count+1)) → $count without viewer input"
