#include "../guest_service_syscalls/guest.h"
#include <stddef.h>

__declspec(dllimport) H LoadLibraryW(const uint16_t *name);
__declspec(dllimport) H CreateCompatibleDC(H dc);
__declspec(dllimport) H CreatePen(int32_t style, int32_t width, U color);
__declspec(dllimport) H GetCurrentObject(H dc, U type);
__declspec(dllimport) H SelectObject(H dc, H object);
__declspec(dllimport) int32_t DeleteObject(H object);
__declspec(dllimport) int32_t DeleteDC(H dc);

typedef struct {
    int32_t x;
    int32_t y;
} Point;

#define OBJ_PEN 1u
#define OBJ_BRUSH 2u
#define OBJ_BITMAP 7u
#define PS_SOLID 0
#define PS_NULL 5
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

#if defined(CONTRACT_WIDE_PEN) || defined(CONTRACT_LOGPEN_BUFFER)
#if defined(CONTRACT_WIDE_PEN)
#define CONTRACT_NAME "wide-pen"
#else
#define CONTRACT_NAME "logpen-buffer"
#endif
__declspec(dllimport) int32_t GetObjectW(H object, int32_t size, void *buffer);

typedef struct {
    U style;
    Point width;
    U color;
} LogPen;

_Static_assert(sizeof(LogPen) == 16, "ARM64 LOGPEN size");
_Static_assert(offsetof(LogPen, style) == 0, "LOGPEN style offset");
_Static_assert(offsetof(LogPen, width) == 4, "LOGPEN width offset");
_Static_assert(offsetof(Point, y) == 4, "LOGPEN width.y offset");
_Static_assert(offsetof(LogPen, color) == 12, "LOGPEN COLORREF offset");
#elif defined(CONTRACT_OPEN_POLYLINE)
#define CONTRACT_NAME "open-polyline"
__declspec(dllimport) H CreateDIBSection(H dc, const U *bmi, U usage,
    volatile U **bits, H section, U offset);
__declspec(dllimport) int32_t GdiFlush(void);
__declspec(dllimport) unsigned long long NtGdiPolyPolyDraw(H dc, const Point *points,
    const U *counts, U polylines, int32_t function);

#define WIDTH 12u
#define HEIGHT 10u
_Static_assert(sizeof(Point) == 8, "ARM64 POINT size");
#else
#error Select CONTRACT_WIDE_PEN, CONTRACT_LOGPEN_BUFFER or CONTRACT_OPEN_POLYLINE
#endif

static U failures;

static void write_text(const char *text) {
    H io[2] = {0, 0};
    U length = 0;
    while (text[length])
        ++length;
    NtWriteFile(8, 0, 0, 0, io, text, length, 0, 0);
}

static void write_hex(H number) {
    static const char digits[] = "0123456789abcdef";
    char text[19];
    text[0] = '0';
    text[1] = 'x';
    for (U i = 0; i < 16; ++i)
        text[i + 2] = digits[(number >> ((15 - i) * 4)) & 15];
    text[18] = 0;
    write_text(text);
}

static void value(const char *name, H number) {
    write_text(" ");
    write_text(name);
    write_text("=");
    write_hex(number);
}

static void expect(const char *name, const char *field, H observed, H expected) {
    write_text(observed == expected ? "PASS " : "FAIL ");
    write_text(name);
    write_text(" ");
    write_text(field);
    value("observed", observed);
    value("expected", expected);
    write_text("\n");
    if (observed != expected)
        ++failures;
}

#if defined(CONTRACT_WIDE_PEN)
static void run_contract(void) {
    H dc = CreateCompatibleDC(0);
    expect("wide-pen", "CreateCompatibleDC valid", dc != 0, 1);
    if (!dc)
        return;

    H original_pen = GetCurrentObject(dc, OBJ_PEN);
    H original_brush = GetCurrentObject(dc, OBJ_BRUSH);
    expect("wide-pen", "initial pen valid", original_pen != 0, 1);
    expect("wide-pen", "initial brush valid", original_brush != 0, 1);
    static const struct {
        const char *name;
        int32_t style;
        int32_t width;
        U color;
    } cases[] = {
        {"PS_SOLID width 1 control", PS_SOLID, 1, 0x003d81b7u},
        {"PS_NULL width 1 control", PS_NULL, 1, 0},
        {"PS_SOLID width 3", PS_SOLID, 3, 0x00c5792bu},
        {"PS_SOLID width 7", PS_SOLID, 7, 0x002e9b65u}
    };
    for (U i = 0; i < COUNT(cases); ++i) {
        H pen = CreatePen(cases[i].style, cases[i].width, cases[i].color);
        expect(cases[i].name, "CreatePen valid", pen != 0, 1);
        if (!pen)
            continue;
        LogPen info = {0xffffffffu, {-1, -1}, 0xffffffffu};
        int32_t copied = GetObjectW(pen, sizeof(info), &info);
        expect(cases[i].name, "GetObjectW bytes", (U)copied, sizeof(info));
        expect(cases[i].name, "LOGPEN style", info.style, (U)cases[i].style);
        expect(cases[i].name, "LOGPEN width.x", (U)info.width.x, (U)cases[i].width);
        expect(cases[i].name, "LOGPEN width.y", (U)info.width.y, 0);
        expect(cases[i].name, "LOGPEN COLORREF", info.color, cases[i].color);
        expect(cases[i].name, "SelectObject previous", SelectObject(dc, pen), original_pen);
        expect(cases[i].name, "selected pen", GetCurrentObject(dc, OBJ_PEN), pen);
        expect(cases[i].name, "preserved brush", GetCurrentObject(dc, OBJ_BRUSH), original_brush);
        expect(cases[i].name, "restore previous", SelectObject(dc, original_pen), pen);
        expect(cases[i].name, "restored pen", GetCurrentObject(dc, OBJ_PEN), original_pen);
        expect(cases[i].name, "DeleteObject", DeleteObject(pen) != 0, 1);
    }
    expect("wide-pen", "DeleteDC", DeleteDC(dc) != 0, 1);
}
#elif defined(CONTRACT_LOGPEN_BUFFER)
static void run_contract(void) {
    const U color = 0x003d81b7u;
    const H sentinel = 0x6a59c37ed428b10full;
    H pen = CreatePen(PS_SOLID, 1, color);
    expect(CONTRACT_NAME, "CreatePen valid", pen != 0, 1);
    if (!pen)
        return;

    struct {
        LogPen info;
        H tail;
    } buffer = {{0xffffffffu, {-1, -1}, 0xffffffffu}, sentinel};
    int32_t copied = GetObjectW(pen, sizeof(buffer), &buffer);
    expect(CONTRACT_NAME, "GetObjectW bytes", (U)copied, 16);
    expect(CONTRACT_NAME, "LOGPEN style", buffer.info.style, PS_SOLID);
    expect(CONTRACT_NAME, "LOGPEN width.x", (U)buffer.info.width.x, 1);
    expect(CONTRACT_NAME, "LOGPEN width.y", (U)buffer.info.width.y, 0);
    expect(CONTRACT_NAME, "LOGPEN COLORREF", buffer.info.color, color);
    expect(CONTRACT_NAME, "tail bytes", buffer.tail, sentinel);
    expect(CONTRACT_NAME, "DeleteObject", DeleteObject(pen) != 0, 1);
}
#else
static void write_uint(U number) {
    char text[11];
    U index = sizeof(text) - 1;
    text[index] = 0;
    do {
        text[--index] = '0' + number % 10;
        number /= 10;
    } while (number);
    write_text(text + index);
}

static void check_pixels(const char *name, const volatile U *bits, const U *expected) {
    U mismatches = 0;
    for (U y = 0; y < HEIGHT; ++y) {
        for (U x = 0; x < WIDTH; ++x) {
            U observed = bits[y * WIDTH + x] & 0x00ffffffu;
            if (observed == expected[y * WIDTH + x])
                continue;
            write_text("FAIL ");
            write_text(name);
            write_text(" pixel x=");
            write_uint(x);
            write_text(" y=");
            write_uint(y);
            value("observed", observed);
            value("expected", expected[y * WIDTH + x]);
            write_text("\n");
            ++mismatches;
        }
    }
    expect(name, "pixel mismatches", mismatches, 0);
}

static void run_contract(void) {
    H dc = CreateCompatibleDC(0);
    expect("open-polyline", "CreateCompatibleDC valid", dc != 0, 1);
    if (!dc)
        return;

    U bmi[10] = {40, WIDTH, (U)-(int32_t)HEIGHT, 0x00200001u, 0, 0, 0, 0, 0, 0};
    volatile U *bits = 0;
    H bitmap = CreateDIBSection(dc, bmi, 0, &bits, 0, 0);
    H pen = CreatePen(PS_SOLID, 1, 0x00c5792bu);
    expect("open-polyline", "CreateDIBSection valid", bitmap != 0 && bits != 0, 1);
    expect("open-polyline", "CreatePen valid", pen != 0, 1);
    if (bitmap && bits && pen) {
        H original_bitmap = GetCurrentObject(dc, OBJ_BITMAP);
        H original_pen = GetCurrentObject(dc, OBJ_PEN);
        expect("open-polyline", "initial bitmap valid", original_bitmap != 0, 1);
        expect("open-polyline", "initial pen valid", original_pen != 0, 1);
        expect("open-polyline", "SelectObject bitmap previous", SelectObject(dc, bitmap), original_bitmap);
        expect("open-polyline", "selected bitmap", GetCurrentObject(dc, OBJ_BITMAP), bitmap);
        expect("open-polyline", "SelectObject pen previous", SelectObject(dc, pen), original_pen);
        expect("open-polyline", "selected pen", GetCurrentObject(dc, OBJ_PEN), pen);
        expect("open-polyline", "GdiFlush before CPU access", GdiFlush() != 0, 1);
        static const struct {
            const char *name;
            Point points[2];
        } cases[] = {
            {"horizontal forward", {{2, 2}, {9, 2}}},
            {"horizontal reverse", {{9, 4}, {2, 4}}},
            {"vertical down", {{4, 2}, {4, 7}}},
            {"vertical up", {{7, 7}, {7, 2}}}
        };
        for (U i = 0; i < COUNT(cases); ++i) {
            U expected[WIDTH * HEIGHT];
            for (U pixel = 0; pixel < WIDTH * HEIGHT; ++pixel) {
                bits[pixel] = 0x002d496bu;
                expected[pixel] = 0x002d496bu;
            }
            Point start = cases[i].points[0];
            Point end = cases[i].points[1];
            U start_index = (U)start.y * WIDTH + (U)start.x;
            U end_index = (U)end.y * WIDTH + (U)end.x;
            bits[start_index] = expected[start_index] = 0x0083b257u;
            bits[end_index] = expected[end_index] = 0x0054a6cdu;
            int32_t dx = (end.x > start.x) - (end.x < start.x);
            int32_t dy = (end.y > start.y) - (end.y < start.y);
            Point cursor = start;
            while (cursor.x != end.x || cursor.y != end.y) {
                // BI_RGB stores the red and blue bytes opposite to COLORREF.
                expected[(U)cursor.y * WIDTH + (U)cursor.x] = 0x002b79c5u;
                cursor.x += dx;
                cursor.y += dy;
            }
            U count = COUNT(cases[i].points);
            H drawn = NtGdiPolyPolyDraw(dc, cases[i].points, &count, 1, 2);
            expect(cases[i].name, "NtGdiPolyPolyDraw func 2", drawn != 0, 1);
            expect(cases[i].name, "GdiFlush after draw", GdiFlush() != 0, 1);
            check_pixels(cases[i].name, bits, expected);
            expect(cases[i].name, "preserved selected pen", GetCurrentObject(dc, OBJ_PEN), pen);
            expect(cases[i].name, "preserved selected bitmap", GetCurrentObject(dc, OBJ_BITMAP), bitmap);
        }
        expect("open-polyline", "restore pen previous", SelectObject(dc, original_pen), pen);
        expect("open-polyline", "restored pen", GetCurrentObject(dc, OBJ_PEN), original_pen);
        expect("open-polyline", "restore bitmap previous", SelectObject(dc, original_bitmap), bitmap);
        expect("open-polyline", "restored bitmap", GetCurrentObject(dc, OBJ_BITMAP), original_bitmap);
    }
    expect("open-polyline", "DeleteDC", DeleteDC(dc) != 0, 1);
    if (pen)
        expect("open-polyline", "DeleteObject pen", DeleteObject(pen) != 0, 1);
    if (bitmap)
        expect("open-polyline", "DeleteObject bitmap", DeleteObject(bitmap) != 0, 1);
}
#endif

void Entry(void) {
    static const uint16_t modules[][14] = {L"gdi32.dll", L"gdi32full.dll", L"win32u.dll"};
    static const char *module_names[] = {"gdi32.dll", "gdi32full.dll", "win32u.dll"};
    for (U i = 0; i < COUNT(modules); ++i)
        expect(module_names[i], "LoadLibraryW valid", LoadLibraryW(modules[i]) != 0, 1);
    run_contract();
    write_text("SUMMARY guest_gdi_pen ");
    write_text(CONTRACT_NAME);
    write_text(failures ? " FAIL" : " PASS");
    value("failures", failures);
    write_text("\n");
    NtTerminateProcess((H)-1, failures ? 1 : 0);
}
