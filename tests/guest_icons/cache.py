import re
import struct
import sys
from pathlib import Path

root = Path(sys.argv[1])


def images(path):
    data = path.read_bytes()
    result = []
    for tag in re.finditer(b"BM", data):
        pos = tag.start()
        if len(data) - pos < 138:
            continue
        size, _, offset = struct.unpack_from("<III", data, pos + 2)
        header = struct.unpack_from("<IiiHHI", data, pos + 14)
        if (header != (124, 32, 32, 1, 32, 3) or size != offset + 4096
                or offset < 138 or size > len(data) - pos):
            continue
        masks = struct.unpack_from("<4I", data, pos + 54)
        if masks != (0xff0000, 0xff00, 0xff, 0xff000000):
            raise SystemExit("Unexpected icon channel masks")
        pixels = struct.unpack_from("<1024I", data, pos + offset)
        result.append([pixels[y * 32 + x] for y in reversed(range(32)) for x in range(32)])
    if len(result) != 3:
        raise SystemExit(f"Found {len(result)} cached 32px BMPs instead of three")
    return result


def premultiply(pixel):
    alpha = pixel >> 24
    value = alpha << 24
    for shift in (0, 8, 16):
        channel = (pixel >> shift) & 255
        value |= ((channel * alpha + 128) // 255) << shift
    return value


sources = images(root / "1.db")
icons = []
for run in range(1, int(sys.argv[2]) + 1):
    phase = "cold" if run == 1 else "hot"
    if run > 1 and images(root / f"{run}.db") != sources:
        raise SystemExit("Cached BMPs changed on reload")
    data = (root / f"{run}.bin").read_bytes()
    if len(data) != 6 * 8192:
        raise SystemExit(f"Short {phase} pixel capture")
    expected = sources if run == 1 else icons
    for index, pixels in enumerate(expected):
        for route in range(2):
            offset = (index * 2 + route) * 8192
            tile = struct.unpack_from("<1024I", data, offset)
            icon = struct.unpack_from("<1024I", data, offset + 4096)
            if not route:
                first = icon
            elif icon != first:
                raise SystemExit(f"{phase} HICON mismatch for item {index}")
            if tile != tuple(map(premultiply, pixels)):
                raise SystemExit(f"{phase} source mismatch for item {index}")
        if run == 1:
            icons.append(first)
    print(f"PASS {phase} source, atlas, both icons: 3 x 1024 ARGB pixels")
