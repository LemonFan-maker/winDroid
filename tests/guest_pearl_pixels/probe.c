typedef void* H;
typedef unsigned U;
typedef unsigned short W;

#define IMPORT __declspec(dllimport)
IMPORT H GetStdHandle(U);
IMPORT int WriteFile(H, const void*, U, U*, H);
IMPORT __declspec(noreturn) void ExitProcess(U);
IMPORT H GetModuleHandleW(const W*);
IMPORT H GetProcAddress(H, const char*);
IMPORT H CreateWindowExW(U, const W*, const W*, U, int, int, int, int, H, H, H, H);
IMPORT int DestroyWindow(H);
IMPORT U GetDpiForWindow(H);
IMPORT H OpenThemeDataForDpi(H, const W*, U);
IMPORT int GetThemePartSize(H, H, int, int, H, int, int*);
IMPORT int DrawThemeBackground(H, H, int, int, const int*, const int*);
IMPORT int CloseThemeData(H);
IMPORT H CreateCompatibleDC(H);
IMPORT H CreateDIBSection(H, const U*, U, volatile U**, H, U);
IMPORT H SelectObject(H, H);
IMPORT int GdiFlush(void);
IMPORT int DeleteDC(H);
IMPORT int DeleteObject(H);

typedef struct {
    U size;
    const W* path;
    const W* color;
    const W* size_name;
    U reserved;
    U dpi;
    U scales[7];
    U options;
    U contrast;
    H file;
} Preview;

_Static_assert(sizeof(Preview) == 88, "ARM64 style preview");

static void write_bytes(const void* data, U size) {
    U written = 0;
    if (!WriteFile(GetStdHandle((U)-11), data, size, &written, 0) || written != size)
        ExitProcess(10);
}

static void draw(H theme, int part) {
    int xy[2] = {0, 0};
    if (GetThemePartSize(theme, 0, part, 0, 0, 1, xy)) ExitProcess(5);
    if (xy[0] <= 0 || xy[0] > 256 || xy[1] <= 0 || xy[1] > 256) ExitProcess(6);
    H dc = CreateCompatibleDC(0);
    U header[10] = {40, (U)xy[0], (U)-xy[1], 0x200001};
    volatile U* bits = 0;
    H bmp = CreateDIBSection(dc, header, 0, &bits, 0, 0);
    if (!dc || !bmp || !bits) ExitProcess(7);
    H old = SelectObject(dc, bmp);
    if (!old) ExitProcess(8);
    U count = (U)(xy[0] * xy[1]);
    for (U i = 0; i < count; ++i) bits[i] = 0;
    int rect[4] = {0, 0, xy[0], xy[1]};
    if (DrawThemeBackground(theme, dc, part, 0, rect, 0) || !GdiFlush()) ExitProcess(9);
    write_bytes(xy, sizeof(xy));
    write_bytes((const void*)bits, count * 4);
    if (SelectObject(dc, old) != bmp || !DeleteObject(bmp) || !DeleteDC(dc)) ExitProcess(11);
}

void Entry(void) {
    H module = GetModuleHandleW(L"uxtheme.dll");
    int (*load)(Preview*) = (int (*)(Preview*))GetProcAddress(module, (const char*)127);
    if (!module || !load) ExitProcess(1);
    Preview p = {.size = sizeof(p), .path = L"C:\\Windows\\resources\\themes\\Aero\\Aero.msstyles",
        .color = L"NormalColor", .size_name = L"NormalSize"};
    if (PEARL_DPI != 96) p.dpi = PEARL_DPI;
    if (load(&p) || !p.file) ExitProcess(2);
    H win = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 48, 40,
        0, 0, GetModuleHandleW(0), 0);
    if (!win || GetDpiForWindow(win) != 96) ExitProcess(3);
    H theme = OpenThemeDataForDpi(win, L"TaskbarPearl", PEARL_DPI);
    if (!theme) ExitProcess(4);
    draw(theme, 1);
    draw(theme, 2);
    if (CloseThemeData(theme) || !DestroyWindow(win)) ExitProcess(12);
    ExitProcess(0);
}
