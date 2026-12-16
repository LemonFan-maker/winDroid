#!/usr/bin/env python3
import struct
import sys

IMAGE_BASE = 0x140000000
IDATA_RVA = 0x6000
FILE_ALIGN = 0x200
SEC_ALIGN = 0x1000

IMPORTS = [
    ("ntdll.dll", [
        "RtlWaitOnAddress",
        "RtlWakeAddressAll",
        "RtlAcquireSRWLockExclusive",
        "RtlReleaseSRWLockExclusive",
    ]),
    ("kernel32.dll", [
        "GetModuleHandleW",
        "CreateThread",
        "GetCurrentThreadId",
        "WaitForMultipleObjects",
        "GetExitCodeThread",
        "CreateEventW",
        "SetEvent",
        "WaitForSingleObject",
        "CreateFileW",
        "WriteFile",
        "CloseHandle",
        "ExitProcess",
    ]),
    ("advapi32.dll", [
        "RegCreateKeyExW",
        "RegSetValueExW",
        "RegOpenKeyExW",
        "RegQueryValueExW",
        "RegEnumKeyExW",
        "RegEnumValueW",
        "RegDeleteValueW",
        "RegDeleteKeyW",
        "RegCloseKey",
    ]),
    ("user32.dll", [
        "LoadCursorW",
        "RegisterClassExW",
        "CreateMenu",
        "CreatePopupMenu",
        "AppendMenuW",
        "CreateWindowExW",
        "SetWindowLongPtrW",
        "GetWindowLongPtrW",
        "SendMessageW",
        "PostMessageW",
        "SetWindowTextW",
        "ShowWindow",
        "UpdateWindow",
        "BeginPaint",
        "EndPaint",
        "FillRect",
        "GetMessageW",
        "TranslateMessage",
        "DispatchMessageW",
        "PostQuitMessage",
        "DefWindowProcW",
        "InvalidateRect",
        "WindowFromDC",
        "DestroyWindow",
        "EnumDisplayDevicesW",
        "EnumDisplayMonitors",
        "GetMonitorInfoW",
        "GetUpdateRgn",
    ]),
    ("gdi32.dll", [
        "CreateSolidBrush",
        "DeleteObject",
        "SetBkMode",
        "SetTextColor",
        "ExtTextOutW",
        "GetBoundsRect",
        "CreateDCW",
        "GetDeviceCaps",
        "DeleteDC",
        "CreateRectRgn",
        "SetRectRgn",
        "GetRgnBox",
        "GetClipRgn",
        "GetRandomRgn",
        "ExcludeClipRect",
        "GetClipBox",
        "CreateCompatibleDC",
        "CreateDIBSection",
        "SelectObject",
        "GetStockObject",
        "SetDCBrushColor",
        "PatBlt",
        "SelectClipRgn",
        "GdiFlush",
        "PolyPatBlt",
        "SetBkColor",
        "CreateBitmap",
        "BitBlt",
    ]),
    ("win32u.dll", [
        "NtGdiFlush",
    ]),
]


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def build_idata_section() -> tuple[bytes, int, int, int]:
    total_slots = sum(len(fns) + 1 for _, fns in IMPORTS)
    iat_bytes_len = total_slots * 8
    ilt_offset = iat_bytes_len
    desc_offset = ilt_offset + iat_bytes_len
    desc_bytes_len = (len(IMPORTS) + 1) * 20
    str_offset = desc_offset + desc_bytes_len

    buf = bytearray(str_offset)
    cur_slot = 0

    for dll_idx, (dll_name, fns) in enumerate(IMPORTS):
        dll_name_rva = IDATA_RVA + len(buf)
        buf += dll_name.encode("ascii") + b"\x00"
        if len(buf) & 1:
            buf += b"\x00"

        first_thunk_rva = IDATA_RVA + cur_slot * 8
        orig_thunk_rva = IDATA_RVA + ilt_offset + cur_slot * 8

        for fn in fns:
            ibn_rva = IDATA_RVA + len(buf)
            buf += struct.pack("<H", 0) + fn.encode("ascii") + b"\x00"
            if len(buf) & 1:
                buf += b"\x00"
            struct.pack_into("<Q", buf, cur_slot * 8, ibn_rva)
            struct.pack_into("<Q", buf, ilt_offset + cur_slot * 8, ibn_rva)
            cur_slot += 1

        cur_slot += 1
        d_off = desc_offset + dll_idx * 20
        struct.pack_into("<IIIII", buf, d_off,
            orig_thunk_rva, 0, 0, dll_name_rva, first_thunk_rva)

    return bytes(buf), IDATA_RVA + desc_offset, desc_bytes_len, iat_bytes_len


def build_pe64(raw_text: bytes, raw_data: bytes, out_path: str) -> None:
    assert len(raw_text) <= 0x4000, f".text too large ({len(raw_text)} bytes)"
    if len(raw_data) < 0x800:
        raw_data = raw_data + b"\x00" * (0x800 - len(raw_data))
    idata_raw, import_dir_rva, import_dir_size, iat_size = build_idata_section()
    reloc_raw = struct.pack("<II", 0x1000, 8)

    size_of_headers = 0x400
    text_rva = 0x1000
    text_vsize = 0x4000
    text_rsz = align_up(max(len(raw_text), 16), FILE_ALIGN)

    data_rva = 0x5000
    data_vsize = 0x1000
    data_rsz = align_up(len(raw_data), FILE_ALIGN)

    idata_rva = 0x6000
    idata_vsize = 0x1000
    idata_rsz = align_up(len(idata_raw), FILE_ALIGN)

    reloc_rva = 0x7000
    reloc_vsize = len(reloc_raw)
    reloc_rsz = align_up(reloc_vsize, FILE_ALIGN)

    size_of_image = 0x8000

    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff_hdr = struct.pack("<HHIIIHH", 0xAA64, 4, 0x20261215, 0, 0, 0xF0, 0x0022)

    opt = bytearray(0xF0)
    # subsystem 6.0 avoids mandatory LOAD_CONFIG /GS cookie check in ntdll
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        opt, 0,
        0x020B, 14, 0,
        text_rsz, data_rsz + idata_rsz + reloc_rsz, 0,
        text_rva, text_rva, IMAGE_BASE, SEC_ALIGN, FILE_ALIGN,
        6, 0, 0, 0, 6, 0, 0,
        size_of_image, size_of_headers, 0,
        2, 0x8160,
        0x200000, 0x20000, 0x200000, 0x20000,
        0, 16)

    struct.pack_into("<II", opt, 112 + 1 * 8, import_dir_rva, import_dir_size)
    struct.pack_into("<II", opt, 112 + 5 * 8, reloc_rva, reloc_vsize)
    struct.pack_into("<II", opt, 112 + 12 * 8, idata_rva, iat_size)

    p_text = size_of_headers
    p_data = p_text + text_rsz
    p_idata = p_data + data_rsz
    p_reloc = p_idata + idata_rsz

    secs = (
        struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", text_vsize, text_rva, text_rsz, p_text, 0, 0, 0, 0, 0x60000020) +
        struct.pack("<8sIIIIIIHHI", b".data\x00\x00\x00", data_vsize, data_rva, data_rsz, p_data, 0, 0, 0, 0, 0xC0000040) +
        struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", len(idata_raw), idata_rva, idata_rsz, p_idata, 0, 0, 0, 0, 0x40000040) +
        struct.pack("<8sIIIIIIHHI", b".reloc\x00\x00", reloc_vsize, reloc_rva, reloc_rsz, p_reloc, 0, 0, 0, 0, 0x42000040)
    )

    headers = dos_hdr + pe_sig + coff_hdr + opt + secs
    headers += b"\x00" * (size_of_headers - len(headers))

    with open(out_path, "wb") as f:
        f.write(headers)
        f.write(raw_text + b"\x00" * (text_rsz - len(raw_text)))
        f.write(raw_data + b"\x00" * (data_rsz - len(raw_data)))
        f.write(idata_raw + b"\x00" * (idata_rsz - len(idata_raw)))
        f.write(reloc_raw + b"\x00" * (reloc_rsz - len(reloc_raw)))


if __name__ == "__main__":
    build_pe64(open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read(), sys.argv[3])
