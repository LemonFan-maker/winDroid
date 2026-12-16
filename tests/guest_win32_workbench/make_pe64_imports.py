#!/usr/bin/env python3
import struct
import sys

IMAGE_BASE = 0x140000000
IDATA_RVA = 0x5000
FILE_ALIGN = 0x200
SEC_ALIGN = 0x1000

IMPORTS = [
    ("ntdll.dll", [
        "NtCreateIoCompletion",
        "NtSetIoCompletion",
        "NtRemoveIoCompletion",
        "NtCreateWorkerFactory",
        "NtSetInformationWorkerFactory",
        "NtQueryInformationWorkerFactory",
        "NtShutdownWorkerFactory",
        "NtOpenEvent",
    ]),
    ("kernel32.dll", [
        "GetModuleHandleW",
        "GlobalAlloc",
        "GlobalLock",
        "GlobalUnlock",
        "CreateEventW",
        "OpenEventW",
        "SetEvent",
        "WaitForSingleObject",
        "CreateWaitableTimerW",
        "SetWaitableTimer",
        "CreateFileW",
        "WriteFile",
        "CloseHandle",
        "ExitProcess",
        "CreateSemaphoreW",
        "ReleaseSemaphore",
        "GetLastError",
    ]),
    ("user32.dll", [
        "LoadCursorW",
        "RegisterClassExW",
        "GetClassInfoExW",
        "CreateMenu",
        "CreatePopupMenu",
        "AppendMenuW",
        "CreateWindowExW",
        "SetWindowLongPtrW",
        "GetWindowLongPtrW",
        "SetPropW",
        "GetPropW",
        "SendMessageW",
        "PostMessageW",
        "SetWindowTextW",
        "GetWindowTextW",
        "ShowWindow",
        "UpdateWindow",
        "CreateCaret",
        "SetCaretPos",
        "ShowCaret",
        "SetScrollInfo",
        "OpenClipboard",
        "EmptyClipboard",
        "SetClipboardData",
        "IsClipboardFormatAvailable",
        "GetClipboardData",
        "CloseClipboard",
        "BeginPaint",
        "EndPaint",
        "FillRect",
        "GetMessageW",
        "TranslateMessage",
        "DispatchMessageW",
        "PostQuitMessage",
        "DefWindowProcW",
        "SetCapture",
        "GetCapture",
        "ReleaseCapture",
        "SystemParametersInfoW",
        "InvalidateRect",
        "GetUpdateRect",
        "GetUpdateRgn",
        "GetDC",
        "ReleaseDC",
        "WindowFromDC",
    ]),
    ("gdi32.dll", [
        "CreateSolidBrush",
        "DeleteObject",
        "SetBkMode",
        "SetTextColor",
        "ExtTextOutW",
        "GetStockObject",
        "CreateRectRgn",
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
    assert len(raw_text) <= 0x3000, f".text too large ({len(raw_text)} bytes)"
    if len(raw_data) == 0:
        raw_data = b"\x00" * 64
    idata_raw, import_dir_rva, import_dir_size, iat_size = build_idata_section()
    reloc_raw = struct.pack("<II", 0x1000, 8)

    size_of_headers = 0x400
    text_rva = 0x1000
    text_vsize = 0x3000
    text_rsz = align_up(max(len(raw_text), 16), FILE_ALIGN)

    data_rva = 0x4000
    data_vsize = max(len(raw_data), 64)
    data_rsz = align_up(data_vsize, FILE_ALIGN)

    idata_rva = 0x5000
    idata_vsize = len(idata_raw)
    idata_rsz = align_up(idata_vsize, FILE_ALIGN)

    reloc_rva = 0x6000
    reloc_vsize = len(reloc_raw)
    reloc_rsz = align_up(reloc_vsize, FILE_ALIGN)

    size_of_image = 0x7000

    dos_hdr = bytearray(0x80)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff_hdr = struct.pack("<HHIIIHH", 0xAA64, 4, 0x20261214, 0, 0, 0xF0, 0x0022)

    opt = bytearray(0xF0)
    # subsystem 6.0 avoids mandatory LOAD_CONFIG /GS cookie check in ntdll
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        opt, 0,
        0x020B,
        14, 0,
        text_rsz,
        data_rsz + idata_rsz + reloc_rsz, 0,
        text_rva,
        text_rva,
        IMAGE_BASE,
        SEC_ALIGN,
        FILE_ALIGN,
        6, 0,
        0, 0,
        6, 0,
        0,
        size_of_image,
        size_of_headers,
        0,
        2,
        0x8160,
        0x200000, 0x20000,
        0x200000, 0x20000,
        0,
        16)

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
        struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", idata_vsize, idata_rva, idata_rsz, p_idata, 0, 0, 0, 0, 0x40000040) +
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
    t = open(sys.argv[1], "rb").read()
    d = open(sys.argv[2], "rb").read()
    build_pe64(t, d, sys.argv[3])
