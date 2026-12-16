#!/usr/bin/env bash
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
root="$(realpath "${WINDROID_WIN11_ROOT:?Set WINDROID_WIN11_ROOT to the ARM64 desktop root}")"
kernel="$(realpath "${WINDROID_EXPLORER_KERNEL:-$repo/build-arm64/ntkernel}")"
session="${WINDROID_EXPLORER_SESSION_SMOKE:-0}"
[[ "$session" == 0 || "$session" == 1 ]]
min_items="${WINDROID_MIN_FOLDER_ITEMS:-0}"
check_pixels="${WINDROID_EXPECT_DESKTOP_PIXELS:-0}"
[[ "$check_pixels" == 0 || "$check_pixels" == 1 ]]
[[ "$min_items" =~ ^(0|[1-9][0-9]{0,3})$ ]]
if [[ "${WINDROID_EXPECT_FOLDER_ITEMS:-0}" == 1 && "$min_items" == 0 ]]; then
  min_items=1
fi
if (( session )); then
  [[ ! -L "$root/Windows" && ! -L "$root/Windows/explorer.exe" ]]
  port="${WINDROID_EXPLORER_PORT:-18752}"
  boot_timeout="${WINDROID_EXPLORER_BOOT_TIMEOUT:-320}"
  count_timeout=90
  extra_time=300
  if (( min_items < 5 )); then min_items=5; fi
  WINDROID_COREMSG_TIMER="${WINDROID_COREMSG_TIMER:-0}"
  check_pixels=1
else
  port="${WINDROID_EXPLORER_PORT:-8099}"
  boot_timeout="${WINDROID_EXPLORER_BOOT_TIMEOUT:-150}"
  count_timeout=48
  extra_time=75
fi
[[ "$boot_timeout" =~ ^[1-9][0-9]{0,2}$ ]]
lifetime=$((boot_timeout+extra_time))
[[ -x "$kernel" && -f "$root/Windows/explorer.exe" ]]
[[ "$port" =~ ^[0-9]{1,5}$ ]]
(( 10#$port > 0 && 10#$port <= 65535 ))
url="http://127.0.0.1:$port"
if (( !session )) && curl --noproxy '*' --silent --max-time 1 "$url/" >/dev/null; then
  echo "[FAIL] Port $port already has a listener"
  exit 1
fi

runner=()
if [[ "$(uname -m)" != "aarch64" ]]; then
  if command -v qemu-aarch64-static >/dev/null; then
    runner=(qemu-aarch64-static)
  else
    runner=(qemu-aarch64)
  fi
fi

umask 077
ulimit -c 0
scratch="$(realpath "${WINDROID_EXPLORER_SCRATCH:-$(dirname "$root")}")"
out="$(mktemp -d "$scratch/explorer-smoke.XXXXXX")"
log="$out/explorer.log"
echo "[test] Logs: $out"
guest=
broker=
drive=
stop_simulators() {
  rm -f -- "$out/guest.run" "$out/broker.run"
  wait
  guest=
  broker=
}
cleanup() {
  trap '' INT TERM
  stop_simulators
  if [[ -n "$drive" ]]; then
    rm -rf -- "$drive"
    rm -f -- "$out/session.sock"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset WINDROID_SESSION

guest_active() {
  [[ -e "$out/guest.run" ]] && kill -0 "$guest" 2>/dev/null
}
broker_active() {
  [[ -e "$out/broker.run" ]] && kill -0 "$broker" 2>/dev/null
}

if (( session )); then
  broker_port=$((10#$port+1))
  if (( broker_port > 65535 || broker_port == 8099 || 10#$port == 8099 )); then
    echo "[FAIL] Set WINDROID_EXPLORER_PORT to start a pair of ports excluding 8099"
    exit 1
  fi
  broker_url="http://127.0.0.1:$broker_port"
  cd "$out"
  export WINDROID_SESSION=session.sock
  python3 - "$port" "$broker_port" <<'PY_PORTS'
import socket
from sys import argv

for port in map(int, argv[1:]):
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
            probe.listen(1)
        except OSError as error:
            raise SystemExit(f"[FAIL] Cannot listen on 127.0.0.1:{port}: {error}")
PY_PORTS
  drive="$(mktemp -d "$scratch/explorer-session.XXXXXX")"
  cp -a --reflink=auto "$root/." "$drive"
  root="$drive"
  special="$(find "$root" ! -type f ! -type d -print -quit)"
  if [[ -n "$special" ]]; then
    echo "[FAIL] Session fixture requires regular files and directories only"
    exit 1
  fi
  : >"$out/broker.run"
  python3 -B "$repo/tests/explorer_guard.py" "$out/broker.run" "$((lifetime+15))" "${runner[@]}" "$kernel" --server "$WINDROID_SESSION" \
    --listen "127.0.0.1:$broker_port" --timeout "$((lifetime+10))" 2>"$out/broker.log" &
  broker=$!
  deadline=$((SECONDS+10))
  until [[ -S "$WINDROID_SESSION" ]] && grep -qF "server listening on $broker_url" "$out/broker.log"; do
    if ! broker_active || (( SECONDS >= deadline )); then
      echo "[FAIL] Session broker did not start"
      tail -10 "$out/broker.log"
      exit 1
    fi
    sleep .1
  done
fi
: >"$out/guest.run"
WINDROID_COREMSG_TIMER="${WINDROID_COREMSG_TIMER:-1}" WINDROID_TRACE_WNDPROC=1 \
WINDROID_TRACE_DESKTOP=1 WINDROID_TRACE_SHELLFLOW=1 \
python3 -B "$repo/tests/explorer_guard.py" "$out/guest.run" "$lifetime" "${runner[@]}" "$kernel" --root "$root" --trap=patch --boot-ntdll \
  --headless-frames 0 --listen "127.0.0.1:$port" "$root/Windows/explorer.exe" 2>"$log" &
guest=$!

deadline=$((SECONDS+boot_timeout))
while guest_active && (( SECONDS < deadline )); do
  if grep -qF "server listening on $url" "$log" &&
     grep -q 'role=FolderView phase=paint-count' "$log" &&
     grep -q 'DESKTOPDIR.*status=0x00000000' "$log"; then
    break
  fi
  sleep .5
done

if ! grep -qF "server listening on $url" "$log" ||
   ! grep -q 'role=FolderView phase=paint-count' "$log" ||
   ! grep -q 'DESKTOPDIR.*status=0x00000000' "$log" ||
   ! guest_active; then
  echo "[FAIL] Original Explorer did not reach Desktop enumeration and FolderView paint"
  tail -20 "$log"
  exit 1
fi
echo "[PASS] Original Explorer enumerated Desktop and painted FolderView"
if ! grep -Eq "CreateWindowEx hwnd=[^ ]+ class='TrayButton'" "$log"; then
  echo "[FAIL] Original task-view button was not created"
  grep -E "class='Shell_TrayWnd'|class='TrayButton'|WM_CREATE returned" "$log" | tail -12
  exit 1
fi

if (( min_items > 0 )); then
  folder_count() {
    awk -v min="$min_items" '
      /role=FolderView phase=(paint|click)-count .* count=[0-9]+$/ {
        split($NF, count, "=")
        if (count[2] + 0 >= min) { print; found = 1; exit }
      }
      END { exit !found }
    ' "$log"
  }
  deadline=$((SECONDS+count_timeout))
  while guest_active && (( SECONDS < deadline )); do
    if folder_count >/dev/null; then break; fi
    if (( !session )); then
      curl --noproxy '*' -m 5 -fsS -X POST -H 'X-WinDroid-Viewer: 1' \
        "$url/input?op=click&x=1100&y=400" >/dev/null
    fi
    sleep 1
  done
  if ! folder_count; then
    echo "[FAIL] Original FolderView did not reach $min_items items"
    grep -E 'role=FolderView|DESKTOPDIR' "$log" | tail -20
    exit 1
  fi
  echo "[PASS] Original FolderView contains at least $min_items items; icon pixels are not verified"
fi

start_releases() {
  awk '/op=start-release/{n++} END{print n+0}' "$log"
}

frame_pixels() {
  python3 - "$@" <<'PY_BMP'
from collections import Counter
from pathlib import Path
from struct import unpack_from
from sys import argv

for name in argv[2:]:
    bmp = Path(name).read_bytes()
    if len(bmp) < 54 or bmp[:2] != b"BM":
        raise SystemExit(f"[FAIL] {name}: invalid BMP")
    offset, header, width, height, planes, bpp, compression = unpack_from("<IIiiHHI", bmp, 10)
    if header < 40 or width < 1 or not height or planes != 1 or bpp != 24 or compression:
        raise SystemExit(f"[FAIL] {name}: invalid viewer frame format")
    rows = abs(height)
    stride = (width * 3 + 3) & ~3
    if offset < 14 + header or offset + stride * rows > len(bmp):
        raise SystemExit(f"[FAIL] {name}: incomplete viewer frame")

    def variation(top, bottom, columns):
        colors = Counter()
        for y in range(top, bottom):
            start = offset + stride * (y if height < 0 else rows - 1 - y)
            colors.update(bmp[i:i + 3] for i in range(start, start + columns * 3, 3))
        return sum(colors.values()) - max(colors.values(), default=0)

    if argv[1] == "labels":
        if (width, rows) != (1280, 720):
            raise SystemExit("[FAIL] Expected 1280x720 desktop fixture")
        counts = [variation(top, top + 21, 72) for top in range(5, 5 * 108, 108)]
        print("[test] Label rows:", counts)
        if min(counts) < 32:
            raise SystemExit(1)
        continue
    varied = variation(0, rows * 3 // 4, width)
    if varied < 32:
        raise SystemExit(f"[FAIL] {name}: desktop portion of viewer frame is nearly uniform")
    print(f"[PASS] {Path(name).name}: desktop contains {varied} pixels differing from its main color")
PY_BMP
}

capture() {
  local client="$out/$1.bmp" server="$out/broker-$1.bmp"
  if (( !session )); then
    curl --noproxy '*' -m 5 -fsS "$url/frame.bmp" -o "$client"
    return
  fi
  local deadline=$((SECONDS+105)) paired=0
  if [[ "$1" == after ]]; then deadline=$((SECONDS+30)); fi
  while guest_active && broker_active && (( SECONDS < deadline )); do
    if curl --noproxy '*' -m 10 -fsS "$url/frame.bmp" -o "$client" &&
        curl --noproxy '*' -m 10 -fsS "$broker_url/frame.bmp" -o "$server" &&
        cmp -s "$client" "$server"; then
      if (( paired )) && cmp -s "$client" "$out/previous-$1.bmp" &&
          { [[ "$1" == after ]] || frame_pixels labels "$client"; }; then
        echo "[PASS] $1: stable matching Explorer and broker frames"
        return
      fi
      mv "$client" "$out/previous-$1.bmp"
      paired=1
    else
      paired=0
    fi
    sleep 1
  done
  echo "[FAIL] $1: session frames did not settle"
  exit 1
}

capture before
if (( session )); then
  grep -qF "[SESSION] Connected to '$WINDROID_SESSION'" "$log"
  if grep -qF '[SHELLINPUT]' "$log"; then
    echo "[FAIL] Unexpected input before desktop settled"
    exit 1
  fi
fi
prior_releases="$(start_releases)"
curl --noproxy '*' -m 5 -fsS -X POST -H 'X-WinDroid-Viewer: 1' \
  "$url/input?op=click&x=24&y=700" >/dev/null
deadline=$((SECONDS+12))
while guest_active && (( SECONDS < deadline )); do
  if (( $(start_releases) > prior_releases )); then break; fi
  sleep .25
done
sleep 3
if ! guest_active || (( $(start_releases) <= prior_releases )); then
  echo "[FAIL] Start release was not delivered or Explorer exited"
  tail -20 "$log"
  exit 1
fi
capture after
if (( session )); then
  if ! guest_active || ! broker_active ||
      [[ "$(grep -cF '[SHELLINPUT]' "$log")" != 1 ]] || (( $(start_releases) != 1 )) ||
      grep -E '\[CRASH\]|FailFast|\[HARD_ERROR\]|Unhandled second-chance' "$log" "$out/broker.log"; then
    echo "[FAIL] Expected one Start release and no session errors"
    exit 1
  fi
fi
stop_simulators
echo "[PASS] Original Start handled button release without a process exit"
if [[ "$check_pixels" == 1 ]]; then
  frame_pixels desktop "$out/before.bmp" "$out/after.bmp"
fi
if cmp -s "$out/before.bmp" "$out/after.bmp"; then
  echo "[test] The frame did not change; opening Start is not verified"
else
  echo "[test] The frame changed; opening Start is not verified by this test"
fi
grep -E 'paint-count|DESKTOPDIR|SHELLFLOW.*alpc-connect' "$log" | tail -16
