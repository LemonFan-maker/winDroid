#include "../guest_service_syscalls/guest.h"

__declspec(dllimport) H LoadLibraryW(const uint16_t *name);
__declspec(dllimport) H CreateCompatibleDC(H dc);
__declspec(dllimport) H CreatePen(int32_t style, int32_t width, U color);
__declspec(dllimport) H CreateSolidBrush(U color);
__declspec(dllimport) H GetStockObject(int32_t index);
__declspec(dllimport) U GetObjectType(H object);
__declspec(dllimport) H GetCurrentObject(H dc, U type);
__declspec(dllimport) H SelectObject(H dc, H object);
__declspec(dllimport) U SetDCPenColor(H dc, U color);
__declspec(dllimport) U GetDCPenColor(H dc);
__declspec(dllimport) int32_t DeleteObject(H object);
__declspec(dllimport) int32_t DeleteDC(H dc);
__declspec(dllimport) H NtGdiSelectPen(H dc, H pen);

typedef struct {
    int32_t style;
    struct { int32_t x, y; } width;
    U color;
} LogPen;
_Static_assert(sizeof(LogPen) == 16, "LOGPEN size");

__declspec(dllimport) H CreateDIBSection(H dc, const U *bmi, U usage, volatile U **bits,
    H section, U offset);
__declspec(dllimport) int32_t GetObjectW(H object, int32_t size, void *buffer);
__declspec(dllimport) int32_t GdiFlush(void);
__declspec(dllimport) unsigned long long NtGdiPolyPolyDraw(H dc, const int32_t *points,
    const U *counts, U polygons, int32_t function);

#define OBJ_PEN 1u
#define OBJ_BRUSH 2u
#define OBJ_BITMAP 7u
#define PS_SOLID 0
#define PS_NULL 5
#define CLR_INVALID 0xffffffffu
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static U failures;
static U native_failures;
static U pen_null_returns;

static void write_text(const char *text) {
    H io[2] = {0, 0};
    U length = 0;
    while (text[length])
        ++length;
    NtWriteFile(8, 0, 0, 0, io, text, length, 0, 0);
}

static void write_hex(H value) {
    static const char digits[] = "0123456789abcdef";
    char text[19];
    text[0] = '0';
    text[1] = 'x';
    for (U i = 0; i < 16; ++i)
        text[i + 2] = digits[(value >> ((15 - i) * 4)) & 15];
    text[18] = 0;
    write_text(text);
}

static void value(const char *name, H number) {
    write_text(" ");
    write_text(name);
    write_text("=");
    write_hex(number);
}

static void report(U passed, const char *name, const char *contract) {
    write_text(passed ? "PASS " : "FAIL ");
    write_text(name);
    write_text(" / ");
    write_text(contract);
    write_text("\n");
    if (!passed)
        ++failures;
}

static void object_type(H object, U expected, const char *name) {
    U actual = GetObjectType(object);
    write_text("OBS ");
    write_text(name);
    value("handle", object);
    value("type", actual);
    value("expected-type", expected);
    write_text("\n");
    report(object != 0 && actual == expected, name, "valid handle and object type");
}

static H select_object(H dc, H target, U type, const char *name) {
    U other_type = type == OBJ_PEN ? OBJ_BRUSH : OBJ_PEN;
    H before = GetCurrentObject(dc, type);
    H other_before = GetCurrentObject(dc, other_type);
    H returned = SelectObject(dc, target);
    H after = GetCurrentObject(dc, type);
    H other_after = GetCurrentObject(dc, other_type);
    write_text("OBS ");
    write_text(name);
    value("dc", dc);
    value("before", before);
    value("target", target);
    value("return", returned);
    value("after", after);
    value("other-before", other_before);
    value("other-after", other_after);
    write_text("\n");
    report(before != 0 && returned == before, name, "returns previous object");
    report(target != 0 && after == target, name, "GetCurrentObject equals target");
    report(other_before != 0 && other_after == other_before, name,
        "preserves other object type");
    if (type == OBJ_PEN && returned == 0)
        ++pen_null_returns;
    return before;
}

static void round_trip(H dc, H object, U type, const char *name) {
    if (!object) {
        write_text("SKIP ");
        write_text(name);
        write_text(" / object creation failed\n");
        return;
    }
    H original = select_object(dc, object, type, name);
    if (original)
        select_object(dc, original, type, "SelectObject restore original");
}

static void dc_color(H dc, H dc_pen) {
    const U first = 0x00332211u;
    const U second = 0x00665544u;
    U initial = GetDCPenColor(dc);
    write_text("OBS GetDCPenColor initial");
    value("color", initial);
    write_text("\n");
    report(initial == 0, "GetDCPenColor initial", "DC_PEN defaults to black");

    H pen_before = GetCurrentObject(dc, OBJ_PEN);
    U returned = SetDCPenColor(dc, first);
    U actual = GetDCPenColor(dc);
    H pen_after = GetCurrentObject(dc, OBJ_PEN);
    write_text("OBS SetDCPenColor before selecting DC_PEN");
    value("previous", initial);
    value("return", returned);
    value("requested", first);
    value("actual", actual);
    value("pen-before", pen_before);
    value("pen-after", pen_after);
    write_text("\n");
    report(initial != CLR_INVALID && returned == initial,
        "SetDCPenColor before selecting DC_PEN", "returns previous color");
    report(actual == first, "GetDCPenColor", "reads assigned color");
    report(pen_before != 0 && pen_after == pen_before, "SetDCPenColor",
        "preserves selected pen");

    H original = 0;
    if (dc_pen)
        original = select_object(dc, dc_pen, OBJ_PEN, "SelectObject DC_PEN for color");
    returned = SetDCPenColor(dc, second);
    actual = GetDCPenColor(dc);
    pen_after = GetCurrentObject(dc, OBJ_PEN);
    write_text("OBS SetDCPenColor with DC_PEN requested");
    value("return", returned);
    value("expected-previous", first);
    value("requested", second);
    value("actual", actual);
    value("selected-pen", pen_after);
    value("expected-pen", dc_pen);
    write_text("\n");
    report(returned == first, "SetDCPenColor second assignment",
        "returns previous color");
    report(actual == second, "GetDCPenColor second assignment",
        "reads assigned color");
    report(dc_pen != 0 && pen_after == dc_pen, "SetDCPenColor with DC_PEN",
        "preserves selected DC_PEN");
    if (original)
        select_object(dc, original, OBJ_PEN, "SelectObject restore after color");
    actual = GetDCPenColor(dc);
    report(actual == second, "GetDCPenColor after restoring pen",
        "DC color survives pen selection");
    if (initial != CLR_INVALID) {
        returned = SetDCPenColor(dc, initial);
        actual = GetDCPenColor(dc);
        write_text("OBS SetDCPenColor restore");
        value("return", returned);
        value("expected-previous", second);
        value("actual", actual);
        value("expected-color", initial);
        write_text("\n");
        report(returned == second && actual == initial, "SetDCPenColor restore",
            "restores original color and returns replaced color");
    }
}

static void native_selection(H dc, H pen) {
    if (!dc || !pen) {
        write_text("PROBE FAIL NtGdiSelectPen / setup unavailable\n");
        ++native_failures;
        return;
    }
    H original = GetCurrentObject(dc, OBJ_PEN);
    H returned = NtGdiSelectPen(dc, pen);
    H selected = GetCurrentObject(dc, OBJ_PEN);
    write_text("OBS NtGdiSelectPen");
    value("dc", dc);
    value("before", original);
    value("target", pen);
    value("return", returned);
    value("after", selected);
    write_text("\n");
    U passed = original != 0 && returned == original && selected == pen;
    write_text(passed ? "PROBE PASS " : "PROBE FAIL ");
    write_text("NtGdiSelectPen / previous handle and selected state expectation\n");
    if (!passed)
        ++native_failures;
    if (original) {
        returned = NtGdiSelectPen(dc, original);
        H restored = GetCurrentObject(dc, OBJ_PEN);
        write_text("OBS NtGdiSelectPen restore");
        value("return", returned);
        value("expected-return", selected);
        value("after", restored);
        value("expected-after", original);
        write_text("\n");
        passed = selected != 0 && returned == selected && restored == original;
        write_text(passed ? "PROBE PASS " : "PROBE FAIL ");
        write_text("NtGdiSelectPen / restores original selection\n");
        if (!passed)
            ++native_failures;
    }
}

static void draw_pixels(H dc, H solid, H invisible, H dc_pen) {
    U bmi[10] = {40, 8, (U)-6, 0x200001, 0, 0, 0, 0, 0, 0};
    volatile U *bits = 0;
    H dib = CreateDIBSection(dc, bmi, 0, &bits, 0, 0);
    report(dib != 0 && bits != 0, "CreateDIBSection pen target", "creates 8x6 DIB");
    if (!dib || !bits)
        return;
    H old_bitmap = SelectObject(dc, dib);
    report(old_bitmap != 0 && GetCurrentObject(dc, OBJ_BITMAP) == dib,
        "SelectObject pen target", "selects DIB and reports selected state");
    if (!old_bitmap || GetCurrentObject(dc, OBJ_BITMAP) != dib) {
        if (old_bitmap)
            SelectObject(dc, old_bitmap);
        DeleteObject(dib);
        return;
    }
    H original_pen = GetCurrentObject(dc, OBJ_PEN);
    H expected_pen = original_pen;
    U original_color = SetDCPenColor(dc, 0x0000ff00u);
    report(original_color != CLR_INVALID, "SetDCPenColor pixels", "sets DC_PEN green");
    struct {
        H pen;
        U color;
        U background;
        U visible;
        const char *name;
    } cases[] = {
        {solid, 0x00112233u, 0x00ffffffu, 1, "PS_SOLID pixels"},
        {invisible, 0, 0x00ffffffu, 0, "PS_NULL pixels"},
        {dc_pen, 0x0000ff00u, 0x00ffffffu, 1, "DC_PEN pixels"},
        {GetStockObject(6), 0x00ffffffu, 0x00303030u, 1, "WHITE_PEN pixels"},
        {GetStockObject(7), 0, 0x00ffffffu, 1, "BLACK_PEN pixels"},
        {GetStockObject(8), 0, 0x00ffffffu, 0, "NULL_PEN pixels"}
    };
    int32_t points[] = {1, 1, 5, 1, 5, 4, 1, 4, 1, 1};
    U count = 5;
    for (U i = 0; i < COUNT(cases); ++i) {
        H previous = SelectObject(dc, cases[i].pen);
        U selected = previous == expected_pen && GetCurrentObject(dc, OBJ_PEN) == cases[i].pen;
        report(selected, cases[i].name, "SelectObject returns previous pen and selects target");
        for (U pixel = 0; pixel < 48; ++pixel)
            bits[pixel] = cases[i].background;
        U drawn = selected && NtGdiPolyPolyDraw(dc, points, &count, 1, 2) && GdiFlush();
        U exact = 1;
        for (U y = 0; y < 6; ++y) {
            for (U x = 0; x < 8; ++x) {
                U border = ((y == 1 || y == 4) && x >= 1 && x <= 5)
                    || ((x == 1 || x == 5) && y >= 1 && y <= 4);
                U expected = border && cases[i].visible ? cases[i].color : cases[i].background;
                if ((bits[y * 8 + x] & 0x00ffffffu) != expected)
                    exact = 0;
            }
        }
        report(drawn && exact, cases[i].name, "outline and background pixels match");
        expected_pen = cases[i].pen;
    }
    report(SelectObject(dc, original_pen) == expected_pen && GetCurrentObject(dc, OBJ_PEN) == original_pen,
        "Restore pixel pen", "restores previous pen selection");
    report(SetDCPenColor(dc, original_color) == 0x0000ff00u,
        "Restore DC pen color", "restores previous DC_PEN color");
    report(SelectObject(dc, old_bitmap) == dib && GetCurrentObject(dc, OBJ_BITMAP) == old_bitmap,
        "Restore pen target", "restores previous bitmap selection");
    report(DeleteObject(dib) != 0, "DeleteObject pen target", "releases DIB");
}

void Entry(void) {
    static const uint16_t modules[][14] = {
        L"gdi32.dll", L"gdi32full.dll", L"win32u.dll"
    };
    static const char *module_names[] = {
        "LoadLibraryW gdi32.dll", "LoadLibraryW gdi32full.dll",
        "LoadLibraryW win32u.dll"
    };
    write_text("guest_gdi_pen Win32 contract regression\n");
    for (U i = 0; i < COUNT(modules); ++i) {
        H module = LoadLibraryW(modules[i]);
        write_text("OBS ");
        write_text(module_names[i]);
        value("module", module);
        write_text("\n");
        report(module != 0, module_names[i], "loads real guest DLL");
    }

    H dc = CreateCompatibleDC(0);
    H native_dc = CreateCompatibleDC(0);
    write_text("OBS CreateCompatibleDC");
    value("public-dc", dc);
    value("native-dc", native_dc);
    write_text("\n");
    report(dc != 0, "CreateCompatibleDC public", "creates memory DC");
    report(native_dc != 0, "CreateCompatibleDC native probe", "creates memory DC");

    H solid = CreatePen(PS_SOLID, 1, 0x00332211u);
    H invisible = CreatePen(PS_NULL, 1, 0);
    H brush = CreateSolidBrush(0x00998877u);
    LogPen solid_info = {0};
    LogPen null_info = {0};
    report(solid && GetObjectW(solid, sizeof(solid_info), &solid_info) == sizeof(solid_info)
        && solid_info.style == PS_SOLID && solid_info.width.x == 1 && solid_info.width.y == 0
        && solid_info.color == 0x00332211u, "GetObjectW PS_SOLID LOGPEN",
        "returns LOGPEN style width and COLORREF fields");
    report(invisible && GetObjectW(invisible, sizeof(null_info), &null_info) == sizeof(null_info)
        && null_info.style == PS_NULL && null_info.width.x == 1 && null_info.width.y == 0
        && null_info.color == 0, "GetObjectW PS_NULL LOGPEN",
        "returns PS_NULL LOGPEN fields");
    object_type(solid, OBJ_PEN, "CreatePen PS_SOLID");
    object_type(invisible, OBJ_PEN, "CreatePen PS_NULL");
    object_type(brush, OBJ_BRUSH, "CreateSolidBrush");
    static const int32_t stock_indices[] = {6, 7, 8, 19};
    static const char *stock_names[] = {
        "GetStockObject(6) WHITE_PEN", "GetStockObject(7) BLACK_PEN",
        "GetStockObject(8) NULL_PEN", "GetStockObject(19) DC_PEN"
    };
    H dc_pen = 0;
    for (U i = 0; i < COUNT(stock_indices); ++i) {
        H stock = GetStockObject(stock_indices[i]);
        object_type(stock, OBJ_PEN, stock_names[i]);
        if (dc)
            round_trip(dc, stock, OBJ_PEN, stock_names[i]);
        if (stock_indices[i] == 19)
            dc_pen = stock;
    }

    if (dc) {
        H initial_pen = GetCurrentObject(dc, OBJ_PEN);
        object_type(initial_pen, OBJ_PEN, "GetCurrentObject OBJ_PEN");
        round_trip(dc, solid, OBJ_PEN, "SelectObject CreatePen PS_SOLID");
        round_trip(dc, invisible, OBJ_PEN, "SelectObject CreatePen PS_NULL");
        dc_color(dc, dc_pen);
        draw_pixels(dc, solid, invisible, dc_pen);
        round_trip(dc, brush, OBJ_BRUSH, "SelectObject CreateSolidBrush");
    } else {
        write_text("SKIP Win32 DC operations / CreateCompatibleDC failed\n");
    }
    native_selection(native_dc, solid);

    if (native_dc)
        report(DeleteDC(native_dc) != 0, "DeleteDC native", "releases memory DC");
    if (dc)
        report(DeleteDC(dc) != 0, "DeleteDC public", "releases memory DC");
    if (solid)
        report(DeleteObject(solid) != 0, "DeleteObject PS_SOLID", "releases pen");
    if (invisible)
        report(DeleteObject(invisible) != 0, "DeleteObject PS_NULL", "releases pen");
    if (brush)
        report(DeleteObject(brush) != 0, "DeleteObject brush", "releases brush");

    write_text("OBS SelectObject pen NULL returns");
    value("count", pen_null_returns);
    write_text(pen_null_returns ? " observed=yes\n" : " observed=no\n");
    write_text("SUMMARY Win32 contract ");
    write_text(failures ? "FAIL" : "PASS");
    value("failures", failures);
    write_text("\nSUMMARY native probe ");
    write_text(native_failures ? "FAIL" : "PASS");
    value("failures", native_failures);
    write_text("\n");
    U failed = failures != 0 || native_failures != 0;
    write_text(failed ? "SUMMARY guest_gdi_pen FAIL\n"
        : "SUMMARY guest_gdi_pen PASS\n");
    NtTerminateProcess((H)-1, failed ? 1 : 0);
}
