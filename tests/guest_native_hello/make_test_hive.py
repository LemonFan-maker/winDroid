#!/usr/bin/env python3
import struct
import sys

def align8(n: int) -> int:
    return (n + 7) & ~7

class HiveBuilder:
    def __init__(self):
        self.bin = bytearray(b"hbin" + struct.pack("<IIIIII", 0, 0x1000, 0, 0, 0, 0) + b"\x00" * 4)
        assert len(self.bin) == 0x20

    def alloc_cell(self, payload: bytes) -> int:
        total = align8(4 + len(payload))
        off = len(self.bin)
        self.bin.extend(struct.pack("<i", -total))
        self.bin.extend(payload)
        self.bin.extend(b"\x00" * (total - 4 - len(payload)))
        return off

    def make_vk_dword(self, name: str, value: int) -> int:
        name_b = name.encode("ascii")
        payload = struct.pack(
            "<2sHIIIHH",
            b"vk",
            len(name_b),
            0x80000004,
            value,
            4,
            0x0001,
            0,
            ) + name_b
        return self.alloc_cell(payload)

    def make_li(self, subkey_cells: list[int]) -> int:
        payload = struct.pack("<2sH", b"li", len(subkey_cells))
        for c in subkey_cells:
            payload += struct.pack("<I", c)
        return self.alloc_cell(payload)

    def make_value_list(self, vk_cells: list[int]) -> int:
        payload = b"".join(struct.pack("<I", c) for c in vk_cells)
        return self.alloc_cell(payload)

    def make_nk(self, name: str, subkey_cells: list[int] | None = None, vk_cells: list[int] | None = None) -> int:
        subkey_cells = subkey_cells or []
        vk_cells = vk_cells or []
        sub_list_off = self.make_li(subkey_cells) if subkey_cells else 0xFFFFFFFF
        val_list_off = self.make_value_list(vk_cells) if vk_cells else 0xFFFFFFFF

        name_b = name.encode("ascii")
        nk = bytearray(0x4C)
        nk[0x00:0x02] = b"nk"
        struct.pack_into("<H", nk, 0x02, 0x0020)
        struct.pack_into("<I", nk, 0x14, len(subkey_cells))
        struct.pack_into("<I", nk, 0x1C, sub_list_off)
        struct.pack_into("<I", nk, 0x24, len(vk_cells))
        struct.pack_into("<I", nk, 0x28, val_list_off)
        struct.pack_into("<H", nk, 0x48, len(name_b))
        return self.alloc_cell(bytes(nk) + name_b)

    def finalize(self, root_cell: int) -> bytes:
        if len(self.bin) < 0x1000:
            self.bin.extend(b"\x00" * (0x1000 - len(self.bin)))
        struct.pack_into("<I", self.bin, 8, len(self.bin))

        hdr = bytearray(0x1000)
        hdr[0:4] = b"regf"
        struct.pack_into("<I", hdr, 0x24, root_cell)
        struct.pack_into("<I", hdr, 0x28, len(self.bin))
        return bytes(hdr) + bytes(self.bin)

def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <out_hive_path>")
        sys.exit(1)
    hb = HiveBuilder()
    vk_magic = hb.make_vk_dword("WinDroidMagic", 0x20261214)
    nk_sm = hb.make_nk("Session Manager", vk_cells=[vk_magic])
    nk_ctrl = hb.make_nk("Control", subkey_cells=[nk_sm])
    nk_cs001 = hb.make_nk("ControlSet001", subkey_cells=[nk_ctrl])
    nk_root = hb.make_nk("ROOT", subkey_cells=[nk_cs001])
    with open(sys.argv[1], "wb") as f:
        f.write(hb.finalize(nk_root))

if __name__ == "__main__":
    main()
