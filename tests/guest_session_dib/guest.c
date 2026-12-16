typedef void* H;
typedef unsigned U;
typedef unsigned long long Size;
typedef struct {
    int type, width, height, stride;
    unsigned short planes, bpp;
    volatile U* bits;
} Bitmap;

#define IMPORT __declspec(dllimport)
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT U NtCreateSection(H*, U, H, Size*, U, U, H);
IMPORT U NtMapViewOfSection(H, H, H*, Size, Size, Size*, Size*, U, U, U);
IMPORT U NtUnmapViewOfSection(H, H);
IMPORT U NtDuplicateObject(H, H, H, H*, U, U, U);
IMPORT U NtClose(H);
IMPORT H GetWindowDC(H);
IMPORT int ReleaseDC(H, H);
IMPORT H CreateSessionMappedDIBSection(H, const U*, U, H, U);
IMPORT H SetBitmapAttributes(H, U);
IMPORT H ClearBitmapAttributes(H, U);
IMPORT U GetBitmapAttributes(H);
IMPORT U GetObjectType(H);
IMPORT int GetObjectW(H, int, H);
IMPORT int GetDIBits(H, H, U, U, H, U*, U);
IMPORT int DeleteObject(H);
IMPORT H CreateCompatibleDC(H);
IMPORT H SelectObject(H, H);
IMPORT int PatBlt(H, int, int, int, int, U);
IMPORT int GdiFlush(void);
IMPORT int DeleteDC(H);
IMPORT H NtGdiCreateSessionMappedDIBSection(H, H, U, U*, U, U, U, H);
IMPORT H NtGdiSetBitmapAttributes(H, U);
IMPORT H NtGdiClearBitmapAttributes(H, U);

static H section(Size size, U protect) {
    H s = 0;
    if (NtCreateSection(&s, 7, 0, &size, protect, 0x8000000, 0) || !s) ExitProcess(1);
    return s;
}

void Entry(void) {
    H self = (H)-1;
    H dc = GetWindowDC(0);
    if (!dc || GetObjectType(dc) != 3) ExitProcess(2);
    H s = section(0x14808, 4);
    Size size = 0;
    H view = 0;
    if (NtMapViewOfSection(s, self, &view, 0, 0, 0, &size, 1, 0, 4)
        || !view || size < 0x14808) ExitProcess(3);
    U offset = 0x147f4;
    volatile U* p = (volatile U*)((char*)view + offset);
    p[-1] = p[4] = 0x5a5a5a5a;
    p[0] = 0xff442211;
    p[1] = 0x00010203;
    p[2] = 0x80aabbcc;
    p[3] = 0xcc101010;
    U bmi[] = {40, 2, 2, 0x200001, 3, 0, 0, 0, 0, 0, 0xff0000, 0xff00, 0xff};
    H bmp = CreateSessionMappedDIBSection(dc, bmi, 0, s, offset);
    if (!bmp || GetObjectType(bmp) != 7 || GetBitmapAttributes(bmp)) ExitProcess(4);
    Bitmap desc;
    if (GetObjectW(bmp, sizeof(desc), &desc) != sizeof(desc)
        || desc.width != 2 || desc.height != 2 || desc.stride != 8
        || desc.planes != 1 || desc.bpp != 32 || !desc.bits) ExitProcess(5);
    for (U i = 0; i < 4; ++i) if (desc.bits[i] != p[i]) ExitProcess(6);
    desc.bits[1] = 0x30112233;
    if (p[1] != 0x30112233 || p[-1] != 0x5a5a5a5a || p[4] != 0x5a5a5a5a)
        ExitProcess(7);
    H mapped = SetBitmapAttributes(bmp, 1);
    if (!mapped || GetBitmapAttributes(mapped) != 1 || GetObjectType(mapped) != 7
        || GetObjectType(bmp) || GetObjectW(mapped, sizeof(desc), &desc) != sizeof(desc)
        || desc.bits[1] != p[1]) ExitProcess(8);
    if (NtGdiSetBitmapAttributes(dc, 1) || NtGdiSetBitmapAttributes(mapped, 2)
        || NtGdiClearBitmapAttributes(mapped, 3) || GetBitmapAttributes(mapped) != 1)
        ExitProcess(9);
    if (!DeleteObject(mapped) || GetObjectType(mapped) != 7) ExitProcess(10);
    H peer = CreateSessionMappedDIBSection(0, bmi, 0, s, offset);
    H mem = CreateCompatibleDC(dc);
    H old = SelectObject(mem, mapped);
    if (!peer || !mem || !old || ClearBitmapAttributes(mapped, 1)
        || !PatBlt(mem, 1, 1, 1, 1, 0x42) || !GdiFlush()
        || p[1] || p[0] != 0xff442211 || p[2] != 0x80aabbcc || p[3] != 0xcc101010
        || p[-1] != 0x5a5a5a5a || p[4] != 0x5a5a5a5a) ExitProcess(20);
    Bitmap other;
    if (GetObjectW(peer, sizeof(other), &other) != sizeof(other)
        || !other.bits || other.bits[1] || SelectObject(mem, old) != mapped
        || !DeleteDC(mem) || !DeleteObject(peer) || GetObjectType(peer)) ExitProcess(21);
    p[1] = 0x30112233;
    H reduced = 0;
    H small = section(offset + 15, 4);
    H readonly = section(offset + 16, 2);
    if (NtDuplicateObject(self, s, self, &reduced, 4, 0, 0) || !reduced
        || CreateSessionMappedDIBSection(dc, bmi, 0, reduced, offset)
        || CreateSessionMappedDIBSection(dc, bmi, 0, readonly, offset)
        || CreateSessionMappedDIBSection(dc, bmi, 0, small, offset)
        || CreateSessionMappedDIBSection(dc, bmi, 0, s, offset + 2)
        || CreateSessionMappedDIBSection(dc, bmi, 0, s, 0xfffffffc)) ExitProcess(11);
    if (NtGdiCreateSessionMappedDIBSection(dc, 0, 0, bmi, 0, 52, 0, 0)
        || NtGdiCreateSessionMappedDIBSection(dc, s, offset, bmi, 1, 52, 0, 0)
        || NtGdiCreateSessionMappedDIBSection(dc, s, offset, bmi, 0, 40, 0, 0)
        || NtGdiCreateSessionMappedDIBSection(dc, s, offset, bmi, 0, 52, 1, 0)
        || NtGdiCreateSessionMappedDIBSection(dc, s, offset, bmi, 0, 52, 0, dc)
        || NtGdiCreateSessionMappedDIBSection(mapped, s, offset, bmi, 0, 52, 0, 0))
        ExitProcess(12);
    bmi[10] = 0xff;
    if (NtGdiCreateSessionMappedDIBSection(dc, s, offset, bmi, 0, 52, 0, 0))
        ExitProcess(22);
    bmi[10] = 0xff0000;
    if (NtClose(reduced) || NtClose(small) || NtClose(readonly) || NtClose(s)
        || CreateSessionMappedDIBSection(dc, bmi, 0, s, offset)) ExitProcess(13);
    p[2] = 0x99123456;
    if (desc.bits[2] != p[2] || NtUnmapViewOfSection(self, view)) ExitProcess(14);
    U values[4] = {0};
    U query[] = {40, 2, 2, 0x200001, 0, 0, 0, 0, 0, 0};
    if (GetDIBits(dc, mapped, 0, 2, values, query, 0) != 2
        || values[0] != 0xff442211 || values[1] != 0x30112233
        || values[2] != 0x99123456 || values[3] != 0xcc101010) ExitProcess(15);
    H plain = ClearBitmapAttributes(mapped, 1);
    if (!plain || GetBitmapAttributes(plain) || GetObjectType(plain) != 7
        || GetObjectType(mapped)) ExitProcess(16);
    if (!DeleteObject(plain) || GetObjectType(plain)
        || GetObjectW(plain, sizeof(desc), &desc) || SetBitmapAttributes(plain, 1))
        ExitProcess(17);
    if (!ReleaseDC(0, dc) || GetObjectType(dc) || ReleaseDC(0, dc)) ExitProcess(18);
    for (U i = 0; i < 512; ++i) {
        H next = GetWindowDC(0);
        if (!next || !ReleaseDC(0, next)) ExitProcess(19);
    }
    ExitProcess(0);
}
