#!/usr/bin/env bash
# Start the actual Windows shell with no folder argument or host launcher.
set -euo pipefail
if (( $# != 1 )); then
    echo "Usage: $0 <desktop-rootfs>" >&2
    exit 2
fi
base=$(cd "$(dirname "$0")/.." && pwd)
kernel=${WINDROID_NTKERNEL:-"$base/build-native/ntkernel"}
root=$(cd "$1" && pwd)
if [[ ! -x "$kernel" ]]; then
    echo "Build the SDL2-enabled ntkernel first (see README.md)." >&2
    exit 1
fi
for file in Windows/explorer.exe Windows/System32/{ntdll,win32u,CoreMessaging}.dll; do
    if [[ ! -s "$root/$file" ]]; then
        echo "Missing $file. Prepare a desktop root with extract_win11_iso.sh --desktop." >&2
        exit 1
    fi
done

dir=$(mktemp -d)
socket=$dir/session.sock
server=
shell=
cleanup() {
    for pid in "$shell" "$server"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$socket"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$kernel" --server "$socket" --native &
server=$!
for i in {1..250}; do
    [[ -S "$socket" ]] && break
    kill -0 "$server" 2>/dev/null || break
    sleep 0.02
done
if [[ ! -S "$socket" ]]; then
    echo "Native session did not start." >&2
    exit 1
fi
options=()
if [[ ${WINDROID_TRACE:-0} == 1 ]]; then options+=(--trace); fi
"$kernel" --session "$socket" --root "$root" --trap=seccomp --boot-ntdll \
    "${options[@]}" "$root/Windows/explorer.exe" &
shell=$!
status=0
wait -n -p finished "$server" "$shell" || status=$?
if [[ $finished == "$shell" ]]; then
    shell=
    echo "Explorer exited with status $status." >&2
else
    server=
fi
exit "$status"
