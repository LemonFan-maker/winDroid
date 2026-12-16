#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(realpath "${1:-${WINDROID_WIN11_ROOT:-build-desktop/rootfs}}")
command -v wimcapture >/dev/null || exit 77
command -v wimextract >/dev/null || exit 77
python3 -B -c 'import pefile' || exit 77
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/source/Windows/System32"
for file in explorer.exe System32/{ntdll,rpcrt4,rpcss,RpcEpMap}.dll; do
    cp "$root/Windows/$file" "$tmp/source/Windows/$file"
done
wimcapture "$tmp/source" "$tmp/test.wim" Subset --compress=none >/dev/null 2>&1
rc=0
bash scripts/extract_win11_iso.sh --check-rpc "$tmp/test.wim" "$root" >"$tmp/log" 2>&1 || rc=$?
if [[ $rc != 77 ]] || [[ $(grep -c 'byte-identical to reference' "$tmp/log") != 5 ]]; then
    cat "$tmp/log"
    exit 1
fi
grep -q '^\[missing\] System32/services.exe:' "$tmp/log"
grep -q '^\[missing\] System32/svchost.exe:' "$tmp/log"
python3 -B - "$tmp/source" "$root" <<'PY'
from pathlib import Path
import struct
import sys
import pefile

sys.path.insert(0, 'scripts')
from check_rpc_donor import check_pe, load

source, root = map(Path, sys.argv[1:])
image = load(source, 'explorer.exe', 1)
check_pe('explorer.exe', image)
with pefile.PE(data=image) as pe:
    machine = pe.FILE_HEADER.get_file_offset()
    resource = pe.OPTIONAL_HEADER.DATA_DIRECTORY[2].get_file_offset()
    revision = pe.VS_FIXEDFILEINFO[0].get_file_offset() + 12


def reject(data, reason, name='explorer.exe'):
    try:
        check_pe(name, data)
    except ValueError as error:
        if reason in str(error):
            return
        raise
    raise SystemExit(f'Expected rejection: {reason}')


reject(image, 'OriginalFilename', 'System32/services.exe')
reject(image[:-1], 'truncated')
reject(image[:machine] + b'\x64\x86' + image[machine+2:], 'ARM64')
reject(image[:resource] + bytes(8) + image[resource+8:], 'VS_FIXEDFILEINFO')
edit = image[:revision] + struct.pack('<I', 26100 << 16 | 2) + image[revision+4:]
reject(edit, '10.0.26100.2')
if load(root, 'explorer.exe', 1) != image:
    raise SystemExit('reference changed')
(source / 'Windows/explorer.exe').write_bytes(image[:-1] + bytes([image[-1] ^ 1]))
PY
rc=0
python3 -B scripts/check_rpc_donor.py "$tmp/source" "$root" >"$tmp/changed" 2>&1 || rc=$?
[[ $rc == 1 ]]
grep -q 'bytes differ from the existing desktop root' "$tmp/changed"
echo "[PASS] WIM anchors, missing hosts, name, length, architecture, resource, version and byte match"
