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

#define OBJ_PEN 1u
#define OBJ_BRUSH 2u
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
IMPORT H GetCurrentObject(H, U);
IMPORT H CreateRectRgn(int, int, int, int);
IMPORT int SelectClipRgn(H, H);
IMPORT int SetViewportOrgEx(H, int, int, void*);
IMPORT int SetBkMode(H, int);
IMPORT int GetBkMode(H);
IMPORT U SetTextColor(H, U);
IMPORT U GetTextColor(H);
IMPORT int SetWindowOrgEx(H, int, int, void*);
IMPORT int GetWindowOrgEx(H, int*);
IMPORT U SetBitmapBits(H, U, const void*);
IMPORT H CreateFontIndirectW(const void*);
IMPORT int IntersectClipRect(H, int, int, int, int);
IMPORT int GdiFlush(void);
IMPORT int DeleteObject(H);
IMPORT int DeleteDC(H);
IMPORT H NtGdiCreateDIBSection(H, H, U, const U*, U, U, U, H, volatile U**);
IMPORT U NtGdiDrawStream(H, U, const Draw*);
IMPORT int NtGdiTransformPoints(H, const int*, int*, int, int);
IMPORT int NtGdiPolyPatBlt(H, U, const void*, U, U);
IMPORT unsigned long long NtGdiPolyPolyDraw(H, const int*, const U*, U, int);
IMPORT H CreatePen(int, int, U);
IMPORT H GetStockObject(int);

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
        if (!bmp || GetObjectW(bmp, sizeof(Dib), &buffer) != 104
            || buffer.d.header[field] != 1 || !DeleteObject(bmp)) ExitProcess(76);
        rgb[field] = 0;
    }
    U masked[] = {40, 3, 2, 0x200001, 3, 0, 0, 0, 0, 0, 0xff0000, 0xff00, 0xff};
    bmp = CreateDIBSection(dc, masked, 0, &bits, 0, 0);
    buffer.d.header[0] = 0x12345678;
    if (!bmp || GetObjectW(bmp, sizeof(Dib), &buffer) != 32
        || buffer.d.header[0] != 0x12345678 || !DeleteObject(bmp)) ExitProcess(75);
    U dib32[10] = {40, 4, (U)-2, 0x200001};
    volatile U* dbits = 0;
    H d32 = CreateDIBSection(dc, dib32, 0, &dbits, 0, 0);
    if (!d32 || !dbits) ExitProcess(77);
    for (U i = 0; i < 8; ++i) dbits[i] = 0x80112233u + i;
    U patch = 0x000000ffu;
    if (SetBitmapBits(d32, 4, &patch) != 4 || dbits[0] != 0x000000ffu
        || dbits[1] != 0x80112234u || dbits[7] != 0x8011223au
        || !DeleteObject(d32)) ExitProcess(78);
    U lf[23] = {0};
    lf[0] = (U)-12;
    H font = CreateFontIndirectW(lf);
    if (!font) ExitProcess(79);
    int prev_mode = SetBkMode(dc, 1);
    U prev_fg = SetTextColor(dc, 0x00313131u);
    if (!SetWindowOrgEx(dc, -109, -31, 0)) ExitProcess(80);
    H old_font = SelectObject(dc, font);
    IntersectClipRect(dc, 0, 0, 200, 200);
    int wo[2] = {0, 0};
    if (GetBkMode(dc) != 1 || GetTextColor(dc) != 0x00313131u
        || !GetWindowOrgEx(dc, wo) || wo[0] != -109 || wo[1] != -31) ExitProcess(81);
    SelectObject(dc, old_font);
    SetWindowOrgEx(dc, 0, 0, 0);
    SetTextColor(dc, prev_fg);
    SetBkMode(dc, prev_mode);
    DeleteObject(font);
    H live[300];
    for (U i = 0; i < 300; ++i) {
        live[i] = CreateCompatibleDC(dc);
        if (!live[i]) ExitProcess(82);
        SetTextColor(live[i], 0x00010203u + i);
        SetBkMode(live[i], (i & 1u) ? 1 : 2);
    }
    for (U i = 0; i < 300; ++i) {
        if (GetTextColor(live[i]) != 0x00010203u + i
            || GetBkMode(live[i]) != ((i & 1u) ? 1 : 2)) ExitProcess(83);
    }
    for (U i = 0; i < 300; ++i) {
        if (!DeleteDC(live[i]) || GetObjectType(live[i])) ExitProcess(84);
    }
    U a_bmi[10] = {40, 2, (U)-1, 0x200001};
    volatile U* sbits = 0;
    volatile U* dbits2 = 0;
    H sb = CreateDIBSection(dc, a_bmi, 0, &sbits, 0, 0);
    H db = CreateDIBSection(dc, a_bmi, 0, &dbits2, 0, 0);
    H sdc = CreateCompatibleDC(dc);
    H ddc = CreateCompatibleDC(dc);
    if (!sb || !db || !sbits || !dbits2 || !sdc || !ddc) ExitProcess(85);
    H os = SelectObject(sdc, sb);
    H od = SelectObject(ddc, db);
    sbits[0] = 0x00000000u;
    sbits[1] = 0x00112233u;
    dbits2[0] = 0xffff0000u;
    dbits2[1] = 0xff00ff00u;
    if (!GdiAlphaBlend(ddc, 0, 0, 2, 1, sdc, 0, 0, 2, 1, 0x01ff0000u) || !GdiFlush())
        ExitProcess(86);
    if (dbits2[0] != 0xffff0000u || dbits2[1] != 0xff00ff00u) ExitProcess(87);
    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteObject(sb);
    DeleteObject(db);
    DeleteDC(sdc);
    DeleteDC(ddc);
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

    // 9-slice stretch (flags=0x01 opaque, 0x05 alpha) and tile (0x06)
    Draw slice = draw;
    slice.flags = 0x01;
    slice.clip = (Rect){0, 0, 6, 5};
    slice.dst = (Rect){0, 0, 6, 5};
    slice.src = (Rect){0, 0, 3, 3};
    slice.margins[0] = 1;
    slice.margins[1] = 1;
    slice.margins[2] = 1;
    slice.margins[3] = 1;
    reset(0xffffffffu);
    if (NtGdiDrawStream(dc, sizeof(slice), &slice) != 1 || !GdiFlush()) ExitProcess(33);
    if (out[0] != pixels[0] || out[2] != pixels[1] || out[5] != pixels[2]
        || out[14] != pixels[5] || out[29] != pixels[10]) ExitProcess(34);

    Draw bad_m = slice;
    bad_m.margins[0] = 2;
    bad_m.margins[1] = 2;
    reject(dc, bad_m, sizeof(bad_m), 35);

    slice.flags = 0x05;
    reset(0xff202020u);
    if (NtGdiDrawStream(dc, sizeof(slice), &slice) != 1 || !GdiFlush()) ExitProcess(36);
    if (out[0] != pixels[0] || out[1] != 0xff202020u) ExitProcess(37);

    Draw tiled = draw;
    tiled.flags = 0x06;
    tiled.clip = (Rect){0, 0, 6, 5};
    tiled.dst = (Rect){0, 0, 6, 5};
    tiled.src = (Rect){0, 0, 4, 3};
    tiled.margins[0] = 1;
    tiled.margins[1] = 1;
    tiled.margins[2] = 1;
    tiled.margins[3] = 1;
    reset(0xff101010u);
    if (NtGdiDrawStream(dc, sizeof(tiled), &tiled) != 1 || !GdiFlush()) ExitProcess(38);
    if (out[0] != pixels[0] || out[1] != 0xff101010u || out[3] != 0xff101010u || out[5] != pixels[3])
        ExitProcess(39);

    Draw shifted = slice;
    shifted.flags = 0x01;
    shifted.clip = (Rect){5, 5, 11, 10};
    shifted.dst = (Rect){5, 5, 11, 10};
    reset(0xffffffffu);
    if (!SetViewportOrgEx(dc, -5, -5, 0) || NtGdiDrawStream(dc, sizeof(shifted), &shifted) != 1
        || !SetViewportOrgEx(dc, 0, 0, 0) || !GdiFlush()) ExitProcess(40);
    if (out[0] != pixels[0] || out[5] != pixels[2] || out[29] != pixels[10]) ExitProcess(41);

    int pt[2] = {10, 20};
    if (!SetViewportOrgEx(dc, -7, 13, 0)) ExitProcess(42);
    if (!NtGdiTransformPoints(dc, pt, pt, 1, 1) || pt[0] != 3 || pt[1] != 33) ExitProcess(43);
    if (!NtGdiTransformPoints(dc, pt, pt, 1, 0) || pt[0] != 10 || pt[1] != 20) ExitProcess(44);
    if (NtGdiTransformPoints(dc, pt, pt, 1, 2) || NtGdiTransformPoints(dc, 0, pt, 1, 1)
        || !SetViewportOrgEx(dc, 0, 0, 0)) ExitProcess(45);

    struct {
        int x, y, w, h;
        H brush;
    } fill = {0, 0, 6, 5, GetStockObject(0)};
    if (!NtGdiPolyPatBlt(dc, 0xf00021u, &fill, 1, 0) || !GdiFlush()) ExitProcess(46);
    if (out[0] != 0x00ffffffu) ExitProcess(47);
    if (NtGdiDrawStream(dc, sizeof(draw), &draw) != 1 || !GdiFlush()) ExitProcess(48);
    if (out[8] != 0x00ffffffu || out[14] != 0x80402010u || out[15] != 0xff123456u) ExitProcess(49);

    int line_pts[6] = {0, 1, 4, 1, 0, 1};
    U line_cnt = 3;
    H pen = CreatePen(0, 1, 0x00332211u);
    U lp[4] = {0};
    if (!pen || GetObjectW(pen, sizeof(lp), lp) != sizeof(lp)
        || lp[0] != 0 || lp[1] != 1 || lp[3] != 0x00332211u) ExitProcess(50);
    H old_pen = SelectObject(dc, pen);
    if (!old_pen || GetCurrentObject(dc, OBJ_PEN) != pen) ExitProcess(50);
    if (!NtGdiPolyPolyDraw(dc, line_pts, &line_cnt, 1, 2) || !GdiFlush()
        || GetCurrentObject(dc, OBJ_PEN) != pen) ExitProcess(51);
    if (out[6] != 0x00112233u || out[8] != 0x00112233u || out[10] != 0x00112233u) ExitProcess(52);
    if (out[11] != 0x00ffffffu) ExitProcess(53);

    int poly_pts[8] = {1, 1, 4, 1, 4, 4, 1, 4};
    U poly_cnt = 4;
    H null_pen = CreatePen(5, 1, 0x000000ffu);
    H black_brush = GetStockObject(4);
    H old_br = SelectObject(dc, black_brush);
    if (!null_pen || GetObjectW(null_pen, sizeof(lp), lp) != sizeof(lp) || lp[0] != 5
        || !old_br || GetCurrentObject(dc, OBJ_BRUSH) != black_brush) ExitProcess(54);
    if (SelectObject(dc, null_pen) != pen || GetCurrentObject(dc, OBJ_PEN) != null_pen)
        ExitProcess(61);
    reset(0x00ffffffu);
    if (!NtGdiPolyPolyDraw(dc, poly_pts, &poly_cnt, 1, 1) || !GdiFlush()
        || GetCurrentObject(dc, OBJ_PEN) != null_pen) ExitProcess(55);
    if (out[7] != 0x00000000u || out[14] != 0x00000000u || out[10] != 0x00ffffffu) ExitProcess(56);
    if (NtGdiPolyPolyDraw(dc, line_pts, &line_cnt, 1, 3)) ExitProcess(57);
    if (NtGdiPolyPolyDraw(dc, line_pts, 0, 1, 2)) ExitProcess(58);
    if (NtGdiPolyPolyDraw(dc, line_pts, &line_cnt, 0, 2)) ExitProcess(59);
    U bad_cnt = 1;
    if (NtGdiPolyPolyDraw(dc, line_pts, &bad_cnt, 1, 2)) ExitProcess(60);
    if (SelectObject(dc, old_br) != black_brush || GetCurrentObject(dc, OBJ_BRUSH) != old_br)
        ExitProcess(62);
    if (SelectObject(dc, old_pen) != null_pen || GetCurrentObject(dc, OBJ_PEN) != old_pen)
        ExitProcess(63);
    DeleteObject(null_pen);
    DeleteObject(pen);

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
