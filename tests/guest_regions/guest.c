typedef unsigned U;
typedef void* H;
typedef struct {
    int left, top, right, bottom;
} Rect;
typedef struct {
    U size, type, count, bytes;
    Rect box;
    Rect rects[4];
} Data;
#define IMPORT __declspec(dllimport)
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT U GetLastError(void);
IMPORT H CreateCompatibleDC(H);
IMPORT H CreateDIBSection(H, const U*, U, volatile U**, H, U);
IMPORT H SelectObject(H, H);
IMPORT int SelectClipRgn(H, H);
IMPORT int PatBlt(H, int, int, int, int, U);
IMPORT int GdiFlush(void);
IMPORT int DeleteDC(H);
IMPORT H VirtualAlloc(H, unsigned long long, U, U);
IMPORT int VirtualProtect(H, unsigned long long, U, U*);
IMPORT H ExtCreateRegion(const float*, U, const Data*);
IMPORT U GetRegionData(H, U, Data*);
IMPORT H CreateRectRgn(int, int, int, int);
IMPORT int SetRectRgn(H, int, int, int, int);
IMPORT int GetRgnBox(H, Rect*);
IMPORT int DeleteObject(H);
IMPORT H NtGdiExtCreateRegion(const float*, U, const Data*);
IMPORT U NtGdiGetRegionData(H, U, Data*);

static int same(Rect a, Rect b) {
    return a.left == b.left && a.top == b.top
        && a.right == b.right && a.bottom == b.bottom;
}

static void invalid(Data data, U code) {
    if (NtGdiExtCreateRegion(0, sizeof(data), &data)) ExitProcess(code);
}

void Entry(void) {
    Data input = {32, 1, 4, 64, {-3, -2, 5, 6}, {
        {-3, -2, 5, 0}, {-3, 0, 0, 4}, {2, 0, 5, 4}, {-3, 4, 5, 6}}};
    H rgn = ExtCreateRegion(0, sizeof(input), &input);
    Rect box;
    if (!rgn || GetRgnBox(rgn, &box) != 3 || !same(box, input.box)) ExitProcess(1);
    if (GetRegionData(rgn, 0, 0) != sizeof(input)
        || NtGdiGetRegionData(rgn, 0, 0) != sizeof(input)) ExitProcess(2);
    struct {
        Data data;
        U guard;
    } out = {{0}, 0x12345678};
    out.data.size = 42;
    if (GetRegionData(rgn, sizeof(input) - 1, &out.data)
        || GetLastError() != 87 || out.data.size != 42) ExitProcess(3);
    if (GetRegionData(rgn, sizeof(out), &out.data) != sizeof(input)
        || out.guard != 0x12345678 || out.data.size != 32 || out.data.type != 1
        || out.data.count != 4 || out.data.bytes != 64
        || !same(out.data.box, input.box)) ExitProcess(4);
    for (U i = 0; i < 4; ++i)
        if (!same(input.rects[i], out.data.rects[i])) ExitProcess(5);
    if (NtGdiGetRegionData(rgn, sizeof(input), (Data*)1)
        || NtGdiGetRegionData(0, 0, 0) || GetLastError() != 6) ExitProcess(6);
    unsigned char* block = VirtualAlloc(0, 0x20000, 0x3000, 4);
    if (!block) ExitProcess(30);
    Data* edge = (Data*)(block + 65536 - 48);
    *edge = input;
    U old;
    if (!VirtualProtect(block + 65536, 65536, 1, &old)) ExitProcess(31);
    if (NtGdiExtCreateRegion(0, sizeof(input), edge)) ExitProcess(32);
    edge->size = 42;
    if (NtGdiGetRegionData(rgn, sizeof(input), edge) || edge->size != 42)
        ExitProcess(33);
    if (!VirtualProtect(block + 65536, 65536, 2, &old)) ExitProcess(34);
    if (NtGdiGetRegionData(rgn, sizeof(input), edge) || edge->size != 42)
        ExitProcess(35);
    edge->size = 32;
    H check = NtGdiExtCreateRegion(0, sizeof(input), edge);
    if (!check || !DeleteObject(check)) ExitProcess(36);
    if (!VirtualProtect(block + 65536, 65536, 4, &old)) ExitProcess(37);
    if (NtGdiGetRegionData(rgn, sizeof(input), edge) != sizeof(input)) ExitProcess(38);
    if (!SetRectRgn(rgn, 2, 3, 4, 5)
        || GetRegionData(rgn, sizeof(input), &out.data) != 48
        || out.data.bytes != 16 || out.data.count != 1
        || !same(out.data.rects[0], (Rect){2, 3, 4, 5})) ExitProcess(7);
    H empty = CreateRectRgn(0, 0, 0, 0);
    if (!empty || GetRegionData(empty, 0, 0) != 32
        || GetRegionData(empty, 32, &out.data) != 32 || out.data.count
        || out.data.bytes || !same(out.data.box, (Rect){0})) ExitProcess(8);
    H copy = ExtCreateRegion(0, 32, &out.data);
    if (!copy || GetRgnBox(copy, &box) != 1 || !DeleteObject(copy)
        || !DeleteObject(empty) || !DeleteObject(rgn)) ExitProcess(9);
    float transform[] = {1, 0, 0, 1, 4, 5};
    if (NtGdiExtCreateRegion(transform, sizeof(input), &input)
        || NtGdiExtCreateRegion(0, sizeof(input) - 1, &input)
        || NtGdiExtCreateRegion(0, 31, &input)
        || NtGdiExtCreateRegion(0, sizeof(input), (Data*)1)) ExitProcess(10);
    Data bad = input;
    bad.type = 0;
    invalid(bad, 11);
    bad = input;
    bad.size = 33;
    invalid(bad, 12);
    bad = input;
    bad.count = 0xffffffff;
    invalid(bad, 13);
    bad = input;
    bad.bytes = 63;
    invalid(bad, 14);
    bad = input;
    bad.rects[1].right = 3;
    invalid(bad, 15);
    bad = input;
    bad.rects[0].left = bad.box.left = -(1 << 26) - 1;
    invalid(bad, 16);
    bad = input;
    bad.rects[0].right = bad.box.right = 1 << 26;
    invalid(bad, 17);
    input.bytes = 0;
    rgn = NtGdiExtCreateRegion(0, sizeof(input), &input);
    if (!rgn || NtGdiGetRegionData(rgn, sizeof(input), &out.data) != sizeof(input)
        || out.data.bytes != 64 || !DeleteObject(rgn)) ExitProcess(18);
    bad = input;
    bad.box.bottom = 5;
    invalid(bad, 19);
    bad = input;
    bad.rects[0].bottom = -2;
    invalid(bad, 20);
    Data rows = {32, 1, 4, 0, {0, 0, 7, 2}, {
        {0, 1, 3, 2}, {3, 1, 7, 2}, {4, 0, 7, 1}, {0, 0, 4, 1}}};
    rgn = ExtCreateRegion(0, sizeof(rows), &rows);
    if (!rgn || GetRegionData(rgn, 0, 0) != 48
        || GetRegionData(rgn, 48, &out.data) != 48 || out.data.count != 1
        || !same(out.data.rects[0], rows.box) || !DeleteObject(rgn)) ExitProcess(21);
    Data stair = {32, 1, 2, 0, {0, 0, 6, 4}, {{4, 1, 6, 4}, {0, 0, 2, 3}}};
    rgn = ExtCreateRegion(0, 64, &stair);
    if (!rgn || GetRegionData(rgn, sizeof(out.data), &out.data) != sizeof(out.data)
        || out.data.count != 4 || !same(out.data.rects[0], (Rect){0, 0, 2, 1})
        || !same(out.data.rects[1], (Rect){0, 1, 2, 3})
        || !same(out.data.rects[2], (Rect){4, 1, 6, 3})
        || !same(out.data.rects[3], (Rect){4, 3, 6, 4})
        || !DeleteObject(rgn)) ExitProcess(22);
    Data frame = {32, 1, 4, 0, {0, 0, 8, 8}, {
        {0, 6, 8, 8}, {6, 2, 8, 6}, {0, 2, 2, 6}, {0, 0, 8, 2}}};
    H dc = CreateCompatibleDC(0);
    U bmi[] = {40, 8, (U)-8, 0x200001, 0, 0, 0, 0, 0, 0};
    volatile U* bits = 0;
    H dib = CreateDIBSection(dc, bmi, 0, &bits, 0, 0);
    if (!dc || !dib || !bits) ExitProcess(40);
    H oldBmp = SelectObject(dc, dib);
    if (!oldBmp) ExitProcess(41);
    for (U i = 0; i < 64; ++i) bits[i] = 0xff123456;
    rgn = ExtCreateRegion(0, sizeof(frame), &frame);
    if (!rgn || SelectClipRgn(dc, rgn) != 3) ExitProcess(42);
    if (!DeleteObject(rgn)) ExitProcess(43);
    if (!PatBlt(dc, 0, 0, 8, 8, 0xff0062) || !GdiFlush()) ExitProcess(44);
    for (U y = 0; y < 8; ++y) {
        for (U x = 0; x < 8; ++x) {
            int hole = x >= 2 && x < 6 && y >= 2 && y < 6;
            if (bits[y * 8 + x] != (hole ? 0xff123456 : 0xffffffff)) ExitProcess(45);
        }
    }
    if (!SelectObject(dc, oldBmp) || !DeleteObject(dib) || !DeleteDC(dc)) ExitProcess(46);
    ExitProcess(0);
}
