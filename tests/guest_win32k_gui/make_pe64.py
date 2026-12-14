#!/usr/bin/env python3
import struct
import sys

def build_pe64_arm64(raw_code: bytes, out_path: str, subsystem: int = 2) -> None:
    file_align = 0x200
    sec_align = 0x1000
    image_base = 0x140000000
    text_rva = 0x1000

    raw_size = (len(raw_code) + file_align - 1) & ~(file_align - 1)
    virt_size = max(len(raw_code), 4)
    aligned_vsize = (virt_size + sec_align - 1) & ~(sec_align - 1)
    size_of_headers = 0x200
    size_of_image = text_rva + aligned_vsize + sec_align

    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff_hdr = struct.pack("<HHIIIHH", 0xAA64, 1, 0x20261214, 0, 0, 0xF0, 0x0022)

    opt = bytearray(0xF0)
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        opt, 0,
        0x020B,
        14, 0,
        raw_size,
        0, 0,
        text_rva,
        text_rva,
        image_base,
        sec_align,
        file_align,
        10, 0,
        0, 0,
        10, 0,
        0,
        size_of_image,
        size_of_headers,
        0,
        subsystem,
        0x8140,
        0x100000, 0x10000,
        0x100000, 0x10000,
        0,
        16)

    sec_hdr = struct.pack("<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        aligned_vsize,
        text_rva,
        raw_size,
        size_of_headers,
        0, 0, 0, 0,
        0xE0000020)

    headers = dos_hdr + pe_sig + coff_hdr + opt + sec_hdr
    assert len(headers) <= size_of_headers
    headers += b"\x00" * (size_of_headers - len(headers))

    body = raw_code + b"\x00" * (raw_size - len(raw_code))
    with open(out_path, "wb") as f:
        f.write(headers)
        f.write(body)

if __name__ == "__main__":
    with open(sys.argv[1], "rb") as fin:
        code = fin.read()
    build_pe64_arm64(code, sys.argv[2])
