typedef unsigned U;
typedef unsigned short W;
typedef unsigned char Byte;
typedef void* H;

typedef struct {
    U a;
    W b, c;
    Byte d[8];
} Guid;

typedef struct {
    int x, y, w, h;
} Rect;

typedef U (*Release)(H);
typedef int (*FromFilename)(H, const W*, const Guid*, U, U, H*);
typedef int (*FrameCount)(H, U*);
typedef int (*Frame)(H, U, H*);
typedef int (*Size)(H, U*, U*);
typedef int (*PixelFormat)(H, Guid*);
typedef int (*CopyPixels)(H, const Rect*, U, U, Byte*);

#define SLOT(p, i, type) ((type)(*(H**)(p))[i])
#define IMPORT __declspec(dllimport)
IMPORT H GetStdHandle(U);
IMPORT H CreateFileW(const W*, U, U, H, U, U, H);
IMPORT int CloseHandle(H);
IMPORT int WriteFile(H, const void*, U, U*, H);
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT int CoInitializeEx(H, U);
IMPORT void CoUninitialize(void);
IMPORT int CoCreateInstance(const Guid*, H, U, const Guid*, H*);
IMPORT int SystemParametersInfoW(U, U, H, U);
IMPORT int WICConvertBitmapSource(const Guid*, H, H*);
IMPORT H CreateCompatibleDC(H);
IMPORT H CreateDIBSection(H, const U*, U, volatile U**, H, U);
IMPORT H SelectObject(H, H);
IMPORT int SetDIBitsToDevice(H, int, int, U, U, int, int, U, U, const void*, const U*, U);
IMPORT int GdiFlush(void);
IMPORT int DeleteDC(H);
IMPORT int DeleteObject(H);

static const Guid factory_clsid = {0xcacaf262, 0x9370, 0x4615,
    {0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a}};
static const Guid factory_iid = {0xec5ec8a9, 0xc395, 0x4314,
    {0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70}};
static const Guid bgra = {0x6fddc324, 0x4e03, 0x4bfe,
    {0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f}};
static const W expected[] = L"C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg";
static W path[260];
static U rows[3840 * 24];

static void say(const char* s) {
    U length = 0, written;
    while (s[length]) ++length;
    WriteFile(GetStdHandle((U)-11), s, length, &written, 0);
}

static void number(const char* name, U value) {
    char text[10];
    for (int i = 7; i >= 0; --i) {
        text[i] = "0123456789abcdef"[value & 15];
        value >>= 4;
    }
    text[8] = '\n';
    text[9] = 0;
    say(name);
    say(text);
}

static void check(const char* name, int hr, U code) {
    if (hr >= 0) return;
    number(name, (U)hr);
    ExitProcess(code);
}

void Entry(void) {
    if (!SystemParametersInfoW(0x73, 260, path, 0)) ExitProcess(1);
    for (U i = 0; i < sizeof(expected) / sizeof(*expected); ++i)
        if (path[i] != expected[i]) ExitProcess(2);
    check("CoInitializeEx=", CoInitializeEx(0, 2), 3);
    H factory = 0, decoder = 0, frame = 0, converted = 0;
    check("Factory=", CoCreateInstance(&factory_clsid, 0, 1, &factory_iid, &factory), 4);
    if (!factory) ExitProcess(4);
    FromFilename decode = SLOT(factory, 3, FromFilename);
    check("Decoder=", decode(factory, path, 0, 0x80000000, 0, &decoder), 5);
    if (!decoder) ExitProcess(5);
    U count = 0, width = 0, height = 0;
    check("FrameCount=", SLOT(decoder, 12, FrameCount)(decoder, &count), 6);
    if (count != 1) ExitProcess(6);
    check("Frame=", SLOT(decoder, 13, Frame)(decoder, 0, &frame), 7);
    if (!frame) ExitProcess(7);
    check("Size=", SLOT(frame, 3, Size)(frame, &width, &height), 8);
    if (width != 3840 || height != 2400) ExitProcess(8);
    Guid fmt;
    check("Format=", SLOT(frame, 4, PixelFormat)(frame, &fmt), 9);
    Guid bgr = bgra;
    bgr.d[7] = 12;
    for (U i = 0; i < sizeof(fmt); ++i)
        if (((Byte*)&fmt)[i] != ((Byte*)&bgr)[i]) ExitProcess(9);
    check("Converted=", WICConvertBitmapSource(&bgra, frame, &converted), 10);
    if (!converted) ExitProcess(10);
    H dc = CreateCompatibleDC(0);
    U bmi[10] = {40, width, (U)-24, 0x200001};
    volatile U* bits = 0;
    H bitmap = CreateDIBSection(dc, bmi, 0, &bits, 0, 0);
    if (!dc || !bitmap || !bits) ExitProcess(11);
    H old = SelectObject(dc, bitmap);
    if (!old) ExitProcess(12);

    H file = CreateFileW(L"C:\\wic-pixels.bin", 0x40000000, 0, 0, 2, 0, 0);
    if (!file || file == (H)-1) ExitProcess(13);
    CopyPixels copy = SLOT(converted, 7, CopyPixels);
    for (U y = 0; y < height; y += 24) {
        Rect r = {0, (int)y, (int)width, 24};
        check("CopyPixels=", copy(converted, &r, width * 4, sizeof(rows), (Byte*)rows), 14);
        for (U i = 0; i < width * 24; ++i) bits[i] = 0;
        int n = SetDIBitsToDevice(dc, 0, 0, width, 24, 0, 0, 0, 24, rows, bmi, 0);
        if (n != 24 || !GdiFlush()) ExitProcess(15);
        U written = 0;
        if (!WriteFile(file, (const void*)bits, sizeof(rows), &written, 0) || written != sizeof(rows))
            ExitProcess(16);
        for (U i = 0; i < width * 24; ++i) {
            U pixel = bits[i];
            if (pixel != rows[i] || (pixel >> 24) != 255) ExitProcess(17);
        }
    }
    if (!CloseHandle(file)) ExitProcess(18);
    if (SelectObject(dc, old) != bitmap || !DeleteObject(bitmap) || !DeleteDC(dc))
        ExitProcess(19);
    SLOT(converted, 2, Release)(converted);
    SLOT(frame, 2, Release)(frame);
    SLOT(decoder, 2, Release)(decoder);
    SLOT(factory, 2, Release)(factory);
    CoUninitialize();
    say("[PASS] Original WIC and GDI: 3840x2400, all 9216000 pixels match\n");
    ExitProcess(0);
}
