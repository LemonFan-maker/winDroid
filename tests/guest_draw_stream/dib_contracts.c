#include "../guest_service_syscalls/guest.h"
#include <stddef.h>

__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);
__declspec(dllimport) H CreateDIBSection(H, const U*, U, volatile U**, H, U);
__declspec(dllimport) H CreateCompatibleDC(H);
__declspec(dllimport) H SelectObject(H, H);
__declspec(dllimport) int GetObjectW(H, int, void*);
__declspec(dllimport) int SetBitmapBits(H, U, const void*);
__declspec(dllimport) int GdiAlphaBlend(H, int, int, int, int, H, int, int, int, int, U);
__declspec(dllimport) int GdiFlush(void);
__declspec(dllimport) int DeleteObject(H);
__declspec(dllimport) int DeleteDC(H);

typedef struct {
    U type, width, height, stride;
    uint16_t planes, bpp;
    volatile U* bits;
    U header[10], masks[3];
    H section;
    U offset;
} Dib;

_Static_assert(sizeof(Dib) == 104, "ARM64 DIBSECTION size");
_Static_assert(offsetof(Dib, bits) == 24, "ARM64 DIBSECTION bits");
_Static_assert(offsetof(Dib, header) == 32, "ARM64 DIBSECTION header");
_Static_assert(offsetof(Dib, section) == 88, "ARM64 DIBSECTION section");

static U failures;

static void write_text(const char* text) {
    H io[2] = {0, 0};
    U length = 0;
    while (text[length])
        ++length;
    NtWriteFile(8, 0, 0, 0, io, text, length, 0, 0);
}

static void report(U passed, const char* name) {
    write_text(passed ? "PASS " : "FAIL ");
    write_text(name);
    write_text("\n");
    if (!passed)
        ++failures;
}

static H create_dib(
    H dc, U width, U height, volatile U** bits, U xppm, U yppm, U colors, U important) {
    U bmi[29] = {40, width, height, 0x00200001, 0, 0, xppm, yppm, colors, important};
    return CreateDIBSection(dc, bmi, 0, bits, 0, 0);
}

static void test_set_bitmap_bits(void) {
    H dc = CreateCompatibleDC(0);
    volatile U* bits = 0;
    H bitmap = create_dib(dc, 3, 3, &bits, 0, 0, 0, 0);
    if (!dc || !bitmap || !bits) {
        report(0, "SetBitmapBits DIB setup");
        return;
    }
    static const U initial[9] = {0x913579bd, 0x82468ace, 0x73579bdf, 0x6458ace0, 0x5569bdf1,
        0x467ac002, 0x378bd113, 0x289ce224, 0x19adf335};
    for (U i = 0; i < 9; ++i)
        bits[i] = initial[i];
    const U replacement = 0x7a91b2c3;
    int written = SetBitmapBits(bitmap, 4, &replacement);
    int flushed = GdiFlush();
    U other_pixels_match = 1;
    U other_alpha_match = 1;
    for (U i = 0; i < 9; ++i) {
        if (i == 6)
            continue;
        if (bits[i] != initial[i])
            other_pixels_match = 0;
        if ((bits[i] >> 24) != (initial[i] >> 24))
            other_alpha_match = 0;
    }
    report(written == 4 && flushed && bits[6] == replacement,
        "SetBitmapBits writes four bytes to the top row at the last DIB row");
    report(other_pixels_match, "Partial SetBitmapBits preserves all other user-written pixels");
    report(other_alpha_match, "Partial SetBitmapBits preserves all other user-written alpha bytes");
    DeleteObject(bitmap);
    DeleteDC(dc);
}

static void test_alpha_case(
    const char* name, U source_pixel, U destination_pixel, U expected_pixel) {
    H dst_dc = CreateCompatibleDC(0);
    H src_dc = CreateCompatibleDC(0);
    volatile U* dst_bits = 0;
    volatile U* src_bits = 0;
    H dst = create_dib(dst_dc, 1, (U)-1, &dst_bits, 0, 0, 0, 0);
    H src = create_dib(src_dc, 1, (U)-1, &src_bits, 0, 0, 0, 0);
    if (!dst_dc || !src_dc || !dst || !src || !dst_bits || !src_bits) {
        report(0, name);
        return;
    }
    dst_bits[0] = destination_pixel;
    src_bits[0] = source_pixel;
    H old_dst = SelectObject(dst_dc, dst);
    H old_src = SelectObject(src_dc, src);
    int blended =
        old_dst && old_src && GdiAlphaBlend(dst_dc, 0, 0, 1, 1, src_dc, 0, 0, 1, 1, 0x01ff0000);
    int flushed = GdiFlush();
    report(blended && flushed && dst_bits[0] == expected_pixel, name);
    if (old_dst)
        SelectObject(dst_dc, old_dst);
    if (old_src)
        SelectObject(src_dc, old_src);
    DeleteObject(src);
    DeleteObject(dst);
    DeleteDC(src_dc);
    DeleteDC(dst_dc);
}

static void test_alpha_blend(void) {
    test_alpha_case("GdiAlphaBlend leaves destination unchanged for zero source alpha", 0x00000000,
        0xff123456, 0xff123456);
    test_alpha_case(
        "GdiAlphaBlend blends premultiplied half-alpha source", 0x80402010, 0xff000000, 0xff402010);
    test_alpha_case("GdiAlphaBlend copies full-alpha source", 0xff345678, 0xff123456, 0xff345678);
}

static void test_dib_metadata(void) {
    static const U fields[4][4] = {{137, 0, 0, 0}, {0, 271, 0, 0}, {0, 0, 19, 0}, {0, 0, 0, 43}};
    static const char* names[4] = {
        "biXPelsPerMeter", "biYPelsPerMeter", "biClrUsed", "biClrImportant"};
    H dc = CreateCompatibleDC(0);
    if (!dc) {
        report(0, "DIB metadata DC setup");
        return;
    }
    for (U i = 0; i < 4; ++i) {
        volatile U* bits = 0;
        H bitmap =
            create_dib(dc, 2, (U)-2, &bits, fields[i][0], fields[i][1], fields[i][2], fields[i][3]);
        if (!bitmap || !bits) {
            report(0, names[i]);
            if (bitmap)
                DeleteObject(bitmap);
            continue;
        }
        Dib dib = {0};
        int size = GetObjectW(bitmap, sizeof(dib), &dib);
        write_text(names[i]);
        write_text("\n");
        report(size == sizeof(dib), "GetObjectW returns a 104-byte DIBSECTION");
        U preserved = size == sizeof(dib);
        for (U field = 0; field < 4; ++field) {
            if (dib.header[6 + field] != fields[i][field])
                preserved = 0;
        }
        report(preserved, "GetObjectW preserves all four DIB metadata fields");
        DeleteObject(bitmap);
    }
    DeleteDC(dc);
}

void Entry(void) {
    test_set_bitmap_bits();
    test_alpha_blend();
    test_dib_metadata();
    if (failures)
        ExitProcess(1);
    write_text("PASS All DIB contracts\n");
    ExitProcess(0);
}
