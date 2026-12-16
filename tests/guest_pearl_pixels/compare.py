from io import BytesIO
from struct import unpack_from
from sys import argv, stdin

import pefile
from PIL import Image


def read(entry):
    leaf = entry.directory.entries[0].data.struct
    return pe.get_data(leaf.OffsetToData, leaf.Size)


def image_ids(dpi):
    cmap, variant = read(directories["CMAP"].directory.entries[0]), read(
        directories["VARIANT"].directory.entries[0])
    classes = [name for name in cmap.decode("utf-16le").split("\0") if name]
    pearl = classes.index("TaskbarPearl")
    offset = 0
    slots = {}
    assets = {}
    while offset + 32 <= len(variant):
        prop, kind, cls, part, state, resource, _, length = unpack_from("<8I", variant, offset)
        if cls == pearl and part in (1, 2) and not state:
            if 2420 <= prop <= 2423 and kind == 202 and not resource and length == 4:
                if unpack_from("<I", variant, offset + 32)[0] == dpi:
                    slots[part] = prop - 2420
            elif 3002 <= prop <= 3005 and kind == 206 and resource:
                assets[part, prop - 3002] = resource
        offset += 32
        if not resource:
            offset += (length + 7) & ~7
    if offset != len(variant) or set(slots) != {1, 2}:
        raise ValueError(f"Expected both TaskbarPearl parts at {dpi} DPI")
    return {part: assets[part, slot] for part, slot in slots.items()}


pe = pefile.PE(argv[1])
directories = {str(e.name or e.id): e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries}
images = {e.id: e for e in directories["IMAGE"].directory.entries}
data = stdin.buffer.read()
position = 0
ok = True
for part, key in sorted(image_ids(int(argv[2])).items()):
    with Image.open(BytesIO(read(images[key]))) as image:
        if image.mode != "RGBA":
            raise ValueError("Expected RGBA resource")
        w, h = image.size
        original = image.tobytes("raw", "BGRA")
    if position + 8 > len(data) or unpack_from("<II", data, position) != (w, h):
        raise SystemExit(f"[FAIL] part {part} size or framing")
    position += 8
    actual = data[position:position + w * h * 4]
    position += len(actual)
    count = sum(actual[i:i+4] != original[i:i+4] for i in range(0, len(original), 4))
    if count:
        ok = False
        print(f"[FAIL] TaskbarPearl {part}, IMAGE {key}: {count}/{w*h} pixels differ")
    else:
        print(f"[PASS] TaskbarPearl {part}, IMAGE {key}: all {w*h} BGRA pixels match")
if position != len(data) or not ok:
    raise SystemExit(1)
