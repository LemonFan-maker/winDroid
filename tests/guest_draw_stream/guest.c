typedef unsigned U;
typedef void* H;
typedef struct {
    int left, top, right, bottom;
} Rect;

typedef struct {
    U magic, clip_op, dc;
    Rect clip;
    U bitmap_op, bitmap, draw_op;
    Rect dst, src;
    U flags, margins[4], key;
} Draw;

_Static_assert(sizeof(Draw) == 96, "ARM64 draw stream");

#define IMPORT __declspec(dllimport)
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT H CreateDIBSection(H, const U*, U, volatile U**, H, U);
IMPORT H CreateCompatibleDC(H);
IMPORT H CreateCompatibleBitmap(H, int, int);
IMPORT int GetObjectW(H, int, H);
IMPORT H CopyImage(H, U, int, int, U);
IMPORT int GdiAlphaBlend(H, int, int, int, int, H, int, int, int, int, U);
IMPORT U NtCreateSection(H*, U, H, unsigned long long*, U, U, H);
IMPORT U NtClose(H);
IMPORT H CreateSessionMappedDIBSection(H, const U*, U, H, U);
IMPORT U GetObjectType(H);
IMPORT H SelectObject(H, H);
IMPORT H CreateRectRgn(int, int, int, int);
IMPORT int SelectClipRgn(H, H);
IMPORT int GdiFlush(void);
IMPORT int DeleteObject(H);
IMPORT int DeleteDC(H);
IMPORT H NtGdiCreateDIBSection(H, H, U, const U*, U, U, U, H, volatile U**);
IMPORT U NtGdiDrawStream(H, U, const Draw*);

static U handle(H h) {
    return (U)(unsigned long long)h;
}

static const U pixels[12] = {
    0xff112233, 0, 0x80402010, 0xff445566,
    0xff030405, 0x80402010, 0xff123456, 0x40201008,
    0xff050403, 0x7f002000, 0xfffedcba, 0xff221100
};

static volatile U* out;

static void reset(U color) {
    for (U i = 0; i < 30; ++i) out[i] = color;
}

static void reject(H dc, Draw request, U len, U code) {
    reset(0xff800040);
    if (NtGdiDrawStream(dc, len, &request) || !GdiFlush()) ExitProcess(code);
    for (U i = 0; i < 30; ++i)
        if (out[i] != 0xff800040) ExitProcess(code + 32);
}

typedef struct {
    U type, width, height, stride;
    unsigned short planes, bpp;
    volatile U* bits;
    U header[10], masks[3];
    H section;
    U offset;
} Dib;

_Static_assert(sizeof(Dib) == 104, "ARM64 DIBSECTION");

static void test_dib_sizes(H dc, H target) {
    struct {
        Dib d;
        U guard;
    } buffer;
    buffer.d.header[0] = buffer.guard = 0x12345678;
    if (GetObjectW(target, 103, &buffer) != 32 || buffer.d.header[0] != 0x12345678
        || GetObjectW(target, sizeof(buffer), &buffer) != 104
        || buffer.d.width != 6 || buffer.d.height != 5 || buffer.d.bits != out
        || buffer.guard != 0x12345678) ExitProcess(73);
    U rgb[10] = {40, 3, (U)-2, 0x180001};
    volatile U* bits = 0;
    H bmp = CreateDIBSection(dc, rgb, 0, &bits, 0, 0);
    if (!bmp || !bits || GetObjectW(bmp, sizeof(Dib), &buffer) != sizeof(Dib)
        || buffer.d.stride != 12 || buffer.d.bits != bits || buffer.d.bpp != 24
        || buffer.d.header[3] != 0x180001 || buffer.d.header[5] != 24
        || !DeleteObject(bmp)) ExitProcess(74);
    for (U field = 6; field <= 9; ++field) {
        rgb[field] = 1;
        bmp = NtGdiCreateDIBSection(dc, 0, 0, rgb, 0, sizeof(rgb), 0, 0, &bits);
        buffer.d.header[0] = 0x12345678;
        if (!bmp || GetObjectW(bmp, sizeof(Dib), &buffer) != 32
            || buffer.d.header[0] != 0x12345678 || !DeleteObject(bmp)) ExitProcess(76);
        rgb[field] = 0;
    }
    U masked[] = {40, 3, 2, 0x200001, 3, 0, 0, 0, 0, 0, 0xff0000, 0xff00, 0xff};
    bmp = CreateDIBSection(dc, masked, 0, &bits, 0, 0);
    buffer.d.header[0] = 0x12345678;
    if (!bmp || GetObjectW(bmp, sizeof(Dib), &buffer) != 32
        || buffer.d.header[0] != 0x12345678 || !DeleteObject(bmp)) ExitProcess(75);
}

static void test_compatible(H dc, H target, Draw draw) {
    Dib info;
    info.header[0] = 0x12345678;
    if (GetObjectW(target, 32, &info) != 32 || info.bits != out
        || info.header[0] != 0x12345678) ExitProcess(65);
    H bitmap = CreateCompatibleBitmap(dc, 4, 3);
    if (!bitmap) ExitProcess(66);
    if (GetObjectW(bitmap, sizeof(info), &info) != sizeof(info)
        || info.width != 4 || info.height != 3 || info.stride != 16
        || info.planes != 1 || info.bpp != 32 || !info.bits || info.bits == out
        || info.header[0] != 40 || info.header[1] != 4 || info.header[2] != 3
        || info.header[3] != 0x200001 || info.header[4] || info.header[5] != 48
        || info.section || info.offset) ExitProcess(67);
    H src = CreateCompatibleDC(dc);
    H old = SelectObject(src, bitmap);
    draw.dc = handle(src);
    draw.clip = draw.dst = draw.src;
    if (!old || !NtGdiDrawStream(src, sizeof(draw), &draw) || !GdiFlush()) ExitProcess(68);
    H copy = CopyImage(bitmap, 0, 0, 0, 0x2000);
    volatile U* original = info.bits;
    if (!copy || copy == bitmap || GetObjectW(copy, 32, &info) != 32
        || info.width != 4 || info.height != 3 || info.stride != 16
        || info.bpp != 32 || !info.bits || info.bits == original) ExitProcess(69);
    for (U i = 0; i < 12; ++i) original[i] = 0;
    reset(0);
    if (SelectObject(src, copy) != bitmap
        || !GdiAlphaBlend(dc, 1, 1, 4, 3, src, 0, 0, 4, 3, 0x1ff0000)
        || !GdiFlush()) ExitProcess(70);
    for (U y = 0; y < 5; ++y) {
        for (U x = 0; x < 6; ++x) {
            U inside = x >= 1 && x < 5 && y >= 1 && y < 4;
            U expected = inside ? pixels[(y - 1) * 4 + x - 1] : 0;
            if (out[y * 6 + x] != expected) ExitProcess(71);
        }
    }
    if (SelectObject(src, old) != copy || !DeleteObject(bitmap)
        || !DeleteObject(copy) || !DeleteDC(src)) ExitProcess(72);
}

void Entry(void) {
    U bmi[10] = {40, 6, (U)-5, 0x200001};
    H dc = CreateCompatibleDC(0);
    H target = CreateDIBSection(dc, bmi, 0, &out, 0, 0);
    if (!dc || !target || !out) ExitProcess(1);
    H old = SelectObject(dc, target);
    if (!old) ExitProcess(2);
    bmi[1] = 4;
    bmi[2] = (U)-3;
    volatile U* src = 0;
    H bitmap = CreateDIBSection(dc, bmi, 0, &src, 0, 0);
    if (!bitmap || !src) ExitProcess(3);
    for (U i = 0; i < 12; ++i) src[i] = pixels[i];

    Draw draw = {
        0x44727753, 0, handle(dc), {1, 1, 5, 4},
        1, handle(bitmap), 9, {1, 1, 5, 4}, {0, 0, 4, 3}, 0x24, {0}, 0xa5f00d21
    };
    reset(0);
    if (NtGdiDrawStream(dc, sizeof(draw), &draw) != 1 || !GdiFlush()) ExitProcess(4);
    for (U y = 0; y < 5; ++y) {
        for (U x = 0; x < 6; ++x) {
            U inside = x >= 1 && x < 5 && y >= 1 && y < 4;
            U expected = inside ? pixels[(y - 1) * 4 + x - 1] : 0;
            if (out[y * 6 + x] != expected) ExitProcess(5);
        }
    }

    test_compatible(dc, target, draw);
    test_dib_sizes(dc, target);
    H region = CreateRectRgn(2, 1, 6, 3);
    if (!region || SelectClipRgn(dc, region) != 2 || !DeleteObject(region)) ExitProcess(6);
    draw.clip = (Rect){1, 2, 4, 4};
    reset(0xff0000ff);
    if (NtGdiDrawStream(dc, sizeof(draw), &draw) != 1 || !GdiFlush()) ExitProcess(7);
    for (U i = 0; i < 30; ++i) {
        U expected = i == 14 ? 0xff40208f : i == 15 ? 0xff123456 : 0xff0000ff;
        if (out[i] != expected) ExitProcess(8);
    }
    if (!SelectClipRgn(dc, 0)) ExitProcess(9);
    draw.clip = draw.dst;

    Draw crop = draw;
    crop.dst = (Rect){1, 1, 3, 3};
    crop.src = (Rect){1, 1, 3, 3};
    reset(0);
    if (NtGdiDrawStream(dc, sizeof(crop), &crop) != 1 || !GdiFlush()) ExitProcess(24);
    for (U y = 0; y < 5; ++y) {
        for (U x = 0; x < 6; ++x) {
            U inside = x >= 1 && x < 3 && y >= 1 && y < 3;
            U expected = inside ? pixels[y * 4 + x] : 0;
            if (out[y * 6 + x] != expected) ExitProcess(25);
        }
    }
    reject(dc, draw, sizeof(draw) - 1, 10);
    Draw bad = draw;
    bad.magic = 0;
    reject(dc, bad, sizeof(bad), 11);
    bad = draw;
    bad.dc = handle(target);
    reject(dc, bad, sizeof(bad), 12);
    bad = draw;
    bad.bitmap = 0;
    reject(dc, bad, sizeof(bad), 13);
    bad = draw;
    bad.bitmap = 0x105ffff;
    reject(dc, bad, sizeof(bad), 14);
    bad = draw;
    bad.bitmap = handle(dc);
    reject(dc, bad, sizeof(bad), 15);
    bad = draw;
    bad.clip_op = 3;
    reject(dc, bad, sizeof(bad), 16);
    bad = draw;
    bad.bitmap_op = 3;
    reject(dc, bad, sizeof(bad), 17);
    bad = draw;
    bad.draw_op = 3;
    reject(dc, bad, sizeof(bad), 18);
    bad = draw;
    bad.flags = 0x2c;
    reject(dc, bad, sizeof(bad), 19);
    bad = draw;
    bad.flags |= 0x80;
    reject(dc, bad, sizeof(bad), 20);
    bad = draw;
    bad.dc = 0;
    reject(0, bad, sizeof(bad), 21);
    bad = draw;
    bad.src.right = 5;
    bad.src.left = 1;
    reject(dc, bad, sizeof(bad), 26);
    bad = draw;
    bad.margins[2] = 1;
    reject(dc, bad, sizeof(bad), 27);
    bad = draw;
    bad.dst.bottom = bad.dst.top;
    reject(dc, bad, sizeof(bad), 28);

    unsigned long long length = 4096;
    H section = 0;
    if (NtCreateSection(&section, 7, 0, &length, 4, 0x8000000, 0)) ExitProcess(29);
    U mapped_bmi[] = {40, 4, 3, 0x200001, 3, 0, 0, 0, 0, 0, 0xff0000, 0xff00, 0xff};
    H stale = CreateSessionMappedDIBSection(dc, mapped_bmi, 0, section, 0);
    if (!stale || NtClose(section) || GetObjectType(stale) != 7 ||
        !DeleteObject(stale) || GetObjectType(stale)) ExitProcess(30);
    bad = draw;
    bad.bitmap = handle(stale);
    reject(dc, bad, sizeof(bad), 31);
    for (U i = 0; i < 12; ++i)
        if (src[i] != pixels[i]) ExitProcess(22);
    if (SelectObject(dc, old) != target || !DeleteObject(bitmap) ||
        !DeleteObject(target) || !DeleteDC(dc)) ExitProcess(23);
    ExitProcess(0);
}
