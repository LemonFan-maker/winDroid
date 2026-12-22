#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint64_t HANDLE;

typedef struct {
    int32_t left, top, right, bottom;
} RECT;

typedef struct {
    uint32_t length;
    uint32_t flags;
    uint32_t show_cmd;
    int32_t min_x, min_y, max_x, max_y;
    RECT normal;
} WINDOWPLACEMENT;
_Static_assert(sizeof(WINDOWPLACEMENT) == 44, "WINDOWPLACEMENT size");

typedef struct {
    union {
        NTSTATUS Status;
        uint64_t Pointer;
    };
    uint64_t Information;
} IO_STATUS_BLOCK;

#ifdef _WIN32
#define SYSCALL_SEC ".section .text.syscalls,\"xr\"\n"
#else
#define SYSCALL_SEC ".section .text.syscalls,\"ax\",@progbits\n"
#endif

#define DEFINE_NT_SYSCALL(name, ssn) \
    extern uint64_t name( \
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, \
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, \
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11); \
    __asm__( \
    SYSCALL_SEC \
    ".align 2\n" \
    ".global " #name "\n" \
#name ":\n" \
    "svc #" #ssn "\n" \
    "ret\n" \
    );

DEFINE_NT_SYSCALL(NtWriteFile_raw, 0x0008)
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtProtectVirtualMemory_raw, 0x0050)

DEFINE_NT_SYSCALL(NtUserProcessConnect_raw, 0x1100)
DEFINE_NT_SYSCALL(NtUserGetProcessWindowStation_raw, 0x101F)
DEFINE_NT_SYSCALL(NtUserGetThreadDesktop_raw, 0x107B)
DEFINE_NT_SYSCALL(NtUserGetObjectInformation_raw, 0x1065)
DEFINE_NT_SYSCALL(NtUserRegisterClassExWOW_raw, 0x10A2)
DEFINE_NT_SYSCALL(NtUserCreateWindowEx_raw, 0x110A)
DEFINE_NT_SYSCALL(NtUserGetClientRect_raw, 0x111E)
DEFINE_NT_SYSCALL(NtUserGetWindowRect_raw, 0x111F)
DEFINE_NT_SYSCALL(NtUserSetWindowPlacement_raw, 0x10CF)
DEFINE_NT_SYSCALL(NtUserInvalidateRect_raw, 0x1121)
DEFINE_NT_SYSCALL(NtUserRedrawWindow_raw, 0x1122)
DEFINE_NT_SYSCALL(NtUserEnableWindow_raw, 0x140A)
DEFINE_NT_SYSCALL(NtUserGetDC_raw, 0x1110)
DEFINE_NT_SYSCALL(NtUserGetWindowDC_raw, 0x105E)
DEFINE_NT_SYSCALL(NtUserReleaseDC_raw, 0x1111)

DEFINE_NT_SYSCALL(NtGdiInit_raw, 0x1200)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleDC_raw, 0x1203)
DEFINE_NT_SYSCALL(NtGdiDeleteObjectApp_raw, 0x1204)
DEFINE_NT_SYSCALL(NtGdiHfontCreate_raw, 0x1205)
DEFINE_NT_SYSCALL(NtGdiGetTextMetricsW_raw, 0x1207)
DEFINE_NT_SYSCALL(NtGdiGetStockObject_raw, 0x120A)
DEFINE_NT_SYSCALL(NtGdiCreateSolidBrush_raw, 0x120B)
DEFINE_NT_SYSCALL(NtGdiCreatePen_raw, 0x120C)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleBitmap_raw, 0x120D)
DEFINE_NT_SYSCALL(NtGdiCreateDIBSection_raw, 0x120F)
DEFINE_NT_SYSCALL(NtGdiSelectBitmap_raw, 0x1210)
DEFINE_NT_SYSCALL(NtGdiSelectBrush_raw, 0x1211)
DEFINE_NT_SYSCALL(NtGdiSelectPen_raw, 0x1212)
DEFINE_NT_SYSCALL(NtGdiSelectFont_raw, 0x1213)
DEFINE_NT_SYSCALL(NtGdiSetTextColor_raw, 0x1214)
DEFINE_NT_SYSCALL(NtGdiSetBkColor_raw, 0x1215)
DEFINE_NT_SYSCALL(NtGdiSetBkMode_raw, 0x1216)
DEFINE_NT_SYSCALL(NtGdiGetDCDword_raw, 0x103A)
DEFINE_NT_SYSCALL(NtGdiGetTextCharsetInfo_raw, 0x1048)
DEFINE_NT_SYSCALL(NtGdiExtGetObjectW_raw, 0x104D)
DEFINE_NT_SYSCALL(NtGdiGetTextFaceW_raw, 0x1078)
DEFINE_NT_SYSCALL(NtGdiGetDIBitsInternal_raw, 0x107D)
DEFINE_NT_SYSCALL(NtGdiGetCharWidthInfo_raw, 0x10BA)
DEFINE_NT_SYSCALL(NtGdiGetGlyphOutline_raw, 0x12C7)
DEFINE_NT_SYSCALL(NtGdiGetRealizationInfo_raw, 0x12D7)

static uint64_t g_out;

static void fill_mem(volatile void* dst, uint8_t value, uint32_t len) {
    volatile uint8_t* p = (volatile uint8_t*)dst;
    for (uint32_t i = 0; i < len; ++i) p[i] = value;
}

static int all_bytes(const volatile void* src, uint8_t value, uint32_t len) {
    const volatile uint8_t* p = (const volatile uint8_t*)src;
    for (uint32_t i = 0; i < len; ++i) {
        if (p[i] != value) return 0;
    }
    return 1;
}

static void put16(void* p, uint16_t value) {
    __builtin_memcpy(p, &value, sizeof(value));
}

static void put32(void* p, uint32_t value) {
    __builtin_memcpy(p, &value, sizeof(value));
}

static uint32_t get32(const void* p) {
    uint32_t value = 0;
    __builtin_memcpy(&value, p, sizeof(value));
    return value;
}

static uint16_t get16(const void* p) {
    uint16_t value = 0;
    __builtin_memcpy(&value, p, sizeof(value));
    return value;
}

static void write_msg(const char* s) {
    uint64_t len = 0;
    while (s[len]) ++len;
    IO_STATUS_BLOCK iosb;
    iosb.Status = 0;
    iosb.Information = 0;
    NtWriteFile_raw(g_out, 0, 0, 0, (uint64_t)&iosb, (uint64_t)s, len, 0, 0, 0, 0, 0);
}

static void fail_msg(const char* msg, uint32_t code) {
    write_msg("[FAIL] ");
    write_msg(msg);
    write_msg("\n");
    NtTerminateProcess_raw((uint64_t)-1LL, code, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

#define CHECK(cond, msg, code) do { if (!(cond)) fail_msg(msg, code); } while (0)

static volatile uint32_t* last_error_slot(void) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    return (volatile uint32_t*)(teb + 0x68);
}

static void clear_error(void) {
    *last_error_slot() = 0;
}

static uint32_t read_error(void) {
    return *last_error_slot();
}

static uint64_t g_guard_base;
static uint64_t g_guard;

static void test_object_information(HANDLE station, HANDLE desktop) {
    for (int i = 0; i < 2; ++i) {
        HANDLE obj = i ? desktop : station;
        uint8_t flags[12];
        fill_mem(flags, 0xa5, sizeof(flags));
        ULONG needed = 0xdeadbeefu;
        clear_error();
        uint64_t r = NtUserGetObjectInformation_raw(obj, 1, (uint64_t)flags,
            8, (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0);
        uint32_t err = read_error();
        CHECK(r == 0 && err == 122 && needed == 12 && all_bytes(flags, 0xa5, 12),
            "UOI_FLAGS short buffer status/needed/output mismatch", 10);

        fill_mem(flags, 0xa5, sizeof(flags));
        needed = 0;
        r = NtUserGetObjectInformation_raw(obj, 1, (uint64_t)flags,
            sizeof(flags), (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0);
        CHECK(r == 1 && needed == 12 && get32(flags) == 0 &&
            get32(flags + 4) == 0 && get32(flags + 8) == 1,
            "UOI_FLAGS valid WSF_VISIBLE mismatch", 11);

        static const uint16_t station_type[] = {
            'W','i','n','d','o','w','S','t','a','t','i','o','n',0
        };
        static const uint16_t desktop_type[] = {
            'D','e','s','k','t','o','p',0
        };
        const uint16_t* expected = i ? desktop_type : station_type;
        uint32_t expected_bytes = i ? 16u : 28u;
        uint16_t type_buf[16];
        fill_mem(type_buf, 0xa5, sizeof(type_buf));
        needed = 0;
        r = NtUserGetObjectInformation_raw(obj, 3, (uint64_t)type_buf,
            sizeof(type_buf), (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0);
        int match = 1;
        for (uint32_t k = 0; k < expected_bytes / 2; ++k) {
            if (type_buf[k] != expected[k]) match = 0;
        }
        CHECK(r == 1 && needed == expected_bytes && match,
            "UOI_TYPE object type string mismatch", 12);
    }

    uint8_t flags[12];
    fill_mem(flags, 0xa5, sizeof(flags));
    ULONG needed = 0x12345678u;
    clear_error();
    uint64_t r = NtUserGetObjectInformation_raw(station, 4, (uint64_t)flags,
        sizeof(flags), (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0);
    uint32_t err = read_error();
    CHECK(r == 0 && err == 87 && needed == 0x12345678u &&
        all_bytes(flags, 0xa5, sizeof(flags)),
        "UOI unsupported index status/output changed", 13);

    fill_mem(flags, 0xa5, sizeof(flags));
    needed = 0x12345678u;
    clear_error();
    r = NtUserGetObjectInformation_raw(0x123456789abcull, 1, (uint64_t)flags,
        sizeof(flags), (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 6 && needed == 0x12345678u &&
        all_bytes(flags, 0xa5, sizeof(flags)),
        "UOI invalid object handle status/output mismatch", 14);
}

static HANDLE create_test_window(void) {
    static const uint16_t class_name[] = {
        'A','b','i','A','u','d','i','t','C','l','a','s','s',0
    };
    uint64_t wc[10] = {0};
    wc[0] = 80;
    wc[8] = (uint64_t)class_name;
    uint64_t atom = NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(atom != 0 && atom <= 0xffffu, "test class registration failed", 20);
    uint64_t hwnd = NtUserCreateWindowEx_raw(0, atom, 0, 0,
        0x10CF0000u, 200, 120, 240, 160, 0, 0, 0);
    CHECK(hwnd != 0, "test window creation failed", 21);
    return hwnd;
}

static void test_window_contracts(HANDLE hwnd) {
    int32_t rc[4] = {0x11111111, 0x22222222, 0x33333333, 0x44444444};
    clear_error();
    uint64_t r = NtUserGetClientRect_raw(0xdeadbeefull, (uint64_t)rc,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint32_t err = read_error();
    CHECK(r == 0 && err == 1400 && rc[0] == 0x11111111 &&
        rc[1] == 0x22222222 && rc[2] == 0x33333333 && rc[3] == 0x44444444,
        "GetClientRect invalid hwnd status/output mismatch", 30);

    clear_error();
    r = NtUserGetClientRect_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "GetClientRect NULL buffer status mismatch", 31);

    clear_error();
    r = NtUserGetClientRect_raw(hwnd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "GetClientRect low buffer status mismatch", 32);

    volatile uint8_t* pre = (volatile uint8_t*)(g_guard - 16);
    fill_mem(pre, 0xa5, 16);
    clear_error();
    r = NtUserGetClientRect_raw(hwnd, g_guard - 8,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998 && all_bytes(pre, 0xa5, 16),
        "GetClientRect guard crossing status/output mismatch", 33);

    fill_mem(rc, 0xa5, sizeof(rc));
    r = NtUserGetClientRect_raw(hwnd, (uint64_t)rc,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1 && rc[0] == 0 && rc[1] == 0 && rc[2] == 240 && rc[3] == 160,
        "GetClientRect valid dimensions mismatch", 34);

    int32_t wr[4] = {0, 0, 0, 0};
    r = NtUserGetWindowRect_raw(hwnd, (uint64_t)wr,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1 && wr[2] > wr[0] && wr[3] > wr[1],
        "GetWindowRect valid rect mismatch", 35);
    int32_t wr_sentinel[4] = {0x11111111, 0x22222222, 0x33333333, 0x44444444};
    clear_error();
    r = NtUserGetWindowRect_raw(0xdeadbeefull, (uint64_t)wr_sentinel,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400 && wr_sentinel[0] == 0x11111111 &&
        wr_sentinel[1] == 0x22222222 && wr_sentinel[2] == 0x33333333 &&
        wr_sentinel[3] == 0x44444444,
        "GetWindowRect invalid hwnd status/output mismatch", 36);
    clear_error();
    r = NtUserGetWindowRect_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "GetWindowRect NULL buffer status mismatch", 37);
    clear_error();
    r = NtUserGetWindowRect_raw(hwnd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "GetWindowRect low buffer status mismatch", 38);
    fill_mem(pre, 0xa5, 16);
    clear_error();
    r = NtUserGetWindowRect_raw(hwnd, g_guard - 8,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998 && all_bytes(pre, 0xa5, 16),
        "GetWindowRect guard crossing status/output mismatch", 39);

    WINDOWPLACEMENT wp = {0};
    wp.length = 44;
    wp.show_cmd = 1;
    wp.normal.left = 200;
    wp.normal.top = 120;
    wp.normal.right = 440;
    wp.normal.bottom = 280;
    clear_error();
    r = NtUserSetWindowPlacement_raw(0xdeadbeefull, (uint64_t)&wp,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "SetWindowPlacement invalid hwnd status mismatch", 40);

    clear_error();
    r = NtUserSetWindowPlacement_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "SetWindowPlacement NULL buffer status mismatch", 41);

    clear_error();
    r = NtUserSetWindowPlacement_raw(hwnd, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998, "SetWindowPlacement low buffer status mismatch", 42);

    uint8_t bad_wp[44];
    fill_mem(bad_wp, 0xaa, sizeof(bad_wp));
    put32(bad_wp, 40);
    clear_error();
    r = NtUserSetWindowPlacement_raw(hwnd, (uint64_t)bad_wp,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 87, "SetWindowPlacement invalid length status mismatch", 43);
    fill_mem(rc, 0xa5, sizeof(rc));
    r = NtUserGetClientRect_raw(hwnd, (uint64_t)rc,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1 && rc[2] == 240 && rc[3] == 160,
        "SetWindowPlacement invalid length changed window", 44);

    fill_mem(pre, 0x5a, 16);
    clear_error();
    r = NtUserSetWindowPlacement_raw(hwnd, g_guard - 16,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 998 && all_bytes(pre, 0x5a, 16),
        "SetWindowPlacement guard crossing status/output mismatch", 45);

    wp = (WINDOWPLACEMENT){0};
    wp.length = 44;
    wp.show_cmd = 1;
    wp.normal.left = 10;
    wp.normal.top = 20;
    wp.normal.right = 260;
    wp.normal.bottom = 180;
    r = NtUserSetWindowPlacement_raw(hwnd, (uint64_t)&wp,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1, "SetWindowPlacement valid apply failed", 46);
    fill_mem(rc, 0xa5, sizeof(rc));
    r = NtUserGetClientRect_raw(hwnd, (uint64_t)rc,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1 && rc[2] == 250 && rc[3] == 160,
        "SetWindowPlacement valid resize mismatch", 47);

    wp.normal.left = 200;
    wp.normal.top = 120;
    wp.normal.right = 440;
    wp.normal.bottom = 280;
    r = NtUserSetWindowPlacement_raw(hwnd, (uint64_t)&wp,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 1, "SetWindowPlacement restore failed", 48);

    clear_error();
    r = NtUserInvalidateRect_raw(0xdeadbeefull, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "InvalidateRect invalid hwnd status mismatch", 49);
    r = NtUserInvalidateRect_raw(hwnd, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "InvalidateRect valid call failed", 50);

    clear_error();
    r = NtUserRedrawWindow_raw(0xdeadbeefull, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "RedrawWindow invalid hwnd status mismatch", 51);
    r = NtUserRedrawWindow_raw(hwnd, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "RedrawWindow valid call failed", 52);

    clear_error();
    r = NtUserEnableWindow_raw(0xdeadbeefull, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "EnableWindow invalid hwnd status mismatch", 53);
    r = NtUserEnableWindow_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0, "EnableWindow disable previous state mismatch", 54);
    r = NtUserEnableWindow_raw(hwnd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "EnableWindow enable previous state mismatch", 55);

    clear_error();
    r = NtUserGetDC_raw(0xdeadbeefull, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "GetDC invalid hwnd status mismatch", 56);
    HANDLE dc = NtUserGetDC_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(dc != 0, "GetDC desktop failed", 57);
    r = NtUserReleaseDC_raw((uint64_t)dc, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "ReleaseDC desktop failed", 58);
    r = NtUserReleaseDC_raw((uint64_t)dc, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0, "ReleaseDC desktop second release succeeded", 59);
    dc = NtUserGetDC_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(dc != 0, "GetDC window failed", 60);
    r = NtUserReleaseDC_raw((uint64_t)dc, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "ReleaseDC window failed", 61);

    clear_error();
    r = NtUserGetWindowDC_raw(0xdeadbeefull, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    err = read_error();
    CHECK(r == 0 && err == 1400, "GetWindowDC invalid hwnd status mismatch", 62);
    dc = NtUserGetWindowDC_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(dc != 0, "GetWindowDC desktop failed", 63);
    r = NtUserReleaseDC_raw((uint64_t)dc, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 1, "ReleaseDC GetWindowDC desktop failed", 64);
}

static void init_bmi(uint8_t* bmi, int32_t width, int32_t height, uint16_t bpp) {
    fill_mem(bmi, 0, 40);
    put32(bmi + 0, 40);
    put32(bmi + 4, (uint32_t)width);
    put32(bmi + 8, (uint32_t)height);
    put16(bmi + 12, 1);
    put16(bmi + 14, bpp);
}

static void test_gdi_contracts(void) {
    HANDLE hdc = NtGdiCreateCompatibleDC_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hdc != 0, "GDI base DC creation failed", 100);
    HANDLE hbr = NtGdiCreateSolidBrush_raw(0x00112233u, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE hpen = NtGdiCreatePen_raw(0, 2, 0x00445566u, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE hfont = NtGdiHfontCreate_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE hbmp = NtGdiCreateCompatibleBitmap_raw(hdc, 4, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hbr && hpen && hfont && hbmp, "GDI base object creation failed", 101);

    uint8_t objbuf[128];
    const uint64_t forged_handles[4] = {
        0x000A4141ull, 0x00104141ull, 0x00304141ull, 0x00054141ull
    };
    for (int i = 0; i < 4; ++i) {
        fill_mem(objbuf, 0xa5, sizeof(objbuf));
        uint64_t r = NtGdiExtGetObjectW_raw(forged_handles[i], sizeof(objbuf),
            (uint64_t)objbuf, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        CHECK((int32_t)r == 0 && all_bytes(objbuf, 0xa5, sizeof(objbuf)),
            "ExtGetObjectW forged handle wrote/returned data", 102);
        r = NtGdiExtGetObjectW_raw(forged_handles[i], 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0);
        CHECK((int32_t)r == 0, "ExtGetObjectW forged query returned size", 103);
    }
    uint64_t r = NtGdiExtGetObjectW_raw(hbr, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 16, "ExtGetObjectW brush query size mismatch", 104);
    fill_mem(objbuf, 0xa5, 16);
    r = NtGdiExtGetObjectW_raw(hbr, 16, (uint64_t)objbuf,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 16 && get32(objbuf + 4) == 0x00112233u,
        "ExtGetObjectW brush content mismatch", 105);
    r = NtGdiExtGetObjectW_raw(hpen, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 16, "ExtGetObjectW pen query size mismatch", 106);
    fill_mem(objbuf, 0xa5, 16);
    r = NtGdiExtGetObjectW_raw(hpen, 16, (uint64_t)objbuf,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 16 && get32(objbuf + 0) == 0 &&
        get32(objbuf + 4) == 2 && get32(objbuf + 12) == 0x00445566u,
        "ExtGetObjectW pen content mismatch", 107);
    r = NtGdiExtGetObjectW_raw(hfont, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 92, "ExtGetObjectW font query size mismatch", 108);
    fill_mem(objbuf, 0xa5, 92);
    r = NtGdiExtGetObjectW_raw(hfont, 92, (uint64_t)objbuf,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 92 && (int32_t)get32(objbuf + 0) == -14 &&
        get32(objbuf + 16) == 400 && objbuf[23] == 1 &&
        get16(objbuf + 28) == (uint16_t)'S',
        "ExtGetObjectW font content mismatch", 109);
    r = NtGdiExtGetObjectW_raw(hbmp, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 32, "ExtGetObjectW bitmap query size mismatch", 110);
    fill_mem(objbuf, 0xa5, 32);
    r = NtGdiExtGetObjectW_raw(hbmp, 32, (uint64_t)objbuf,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 32 && get32(objbuf + 4) == 4 &&
        get32(objbuf + 8) == 4 && get16(objbuf + 16) == 1 &&
        get16(objbuf + 18) == 32,
        "ExtGetObjectW bitmap content mismatch", 111);
    volatile uint8_t* pre = (volatile uint8_t*)(g_guard - 16);
    fill_mem(pre, 0xa5, 16);
    r = NtGdiExtGetObjectW_raw(hpen, 16, g_guard - 8,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "ExtGetObjectW guard crossing mismatch", 112);
    r = NtGdiExtGetObjectW_raw(hbr, 16, 0x10,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "ExtGetObjectW low pointer accepted", 113);

    r = NtGdiSelectBrush_raw(hdc, hbr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "SelectBrush valid failed", 114);
    r = NtGdiSelectPen_raw(hdc, hpen, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "SelectPen valid failed", 115);
    r = NtGdiSelectFont_raw(hdc, hfont, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "SelectFont valid failed", 116);
    for (int i = 0; i < 4; ++i) {
        CHECK(NtGdiSelectBrush_raw(hdc, forged_handles[i], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
            "SelectBrush invalid handle accepted", 117);
        CHECK(NtGdiSelectPen_raw(hdc, forged_handles[i], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
            "SelectPen invalid handle accepted", 118);
        CHECK(NtGdiSelectFont_raw(hdc, forged_handles[i], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
            "SelectFont invalid handle accepted", 119);
    }
    CHECK(NtGdiSelectBrush_raw(hdc, hpen, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectBrush wrong object type accepted", 120);
    CHECK(NtGdiSelectPen_raw(hdc, hbr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectPen wrong object type accepted", 121);
    CHECK(NtGdiSelectFont_raw(hdc, hbr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectFont wrong object type accepted", 122);
    CHECK(NtGdiSelectBrush_raw(0, hbr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectBrush invalid DC accepted", 123);
    CHECK(NtGdiSelectPen_raw(0, hpen, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectPen invalid DC accepted", 124);
    CHECK(NtGdiSelectFont_raw(0, hfont, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "SelectFont invalid DC accepted", 125);

    r = NtGdiSetTextColor_raw(hdc, 0x00123456u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r != 0xFFFFFFFFu, "SetTextColor valid failed", 126);
    r = NtGdiSetTextColor_raw(hdc, 0x00654321u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0x00123456u, "SetTextColor previous color mismatch", 127);
    r = NtGdiSetTextColor_raw(0x000A4141ull, 0x00123456u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0xFFFFFFFFu, "SetTextColor invalid DC status mismatch", 128);
    r = NtGdiSetBkColor_raw(hdc, 0x00A1B2C3u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r != 0xFFFFFFFFu, "SetBkColor valid failed", 129);
    r = NtGdiSetBkColor_raw(hdc, 0x00445566u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0x00A1B2C3u, "SetBkColor previous color mismatch", 130);
    r = NtGdiSetBkColor_raw(0x000A4141ull, 0x00123456u, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r == 0xFFFFFFFFu, "SetBkColor invalid DC status mismatch", 131);
    r = NtGdiSetBkMode_raw(hdc, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint32_t)r != 0 && (uint32_t)r != 0xFFFFFFFFu,
        "SetBkMode valid failed", 132);
    r = NtGdiSetBkMode_raw(hdc, 99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "SetBkMode invalid mode accepted", 133);
    r = NtGdiSetBkMode_raw(hdc, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1, "SetBkMode invalid mode changed state", 134);

    uint32_t dw = 0xdeadbeefu;
    r = NtGdiGetDCDword_raw(hdc, 1, (uint64_t)&dw, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && dw == 2, "GetDCDword valid mismatch", 135);
    dw = 0xdeadbeefu;
    r = NtGdiGetDCDword_raw(hdc, 4, (uint64_t)&dw, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && dw == 0,
        "GetDCDword unsupported attr zero-fill mismatch", 136);
    dw = 0xdeadbeefu;
    r = NtGdiGetDCDword_raw(0x000A4141ull, 1, (uint64_t)&dw, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && dw == 0xdeadbeefu,
        "GetDCDword invalid DC wrote/returned success", 137);
    r = NtGdiGetDCDword_raw(hdc, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetDCDword NULL output accepted", 138);
    r = NtGdiGetDCDword_raw(hdc, 1, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetDCDword low output accepted", 139);
    fill_mem(pre, 0xa5, 16);
    r = NtGdiGetDCDword_raw(hdc, 1, g_guard - 2, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "GetDCDword guard crossing mismatch", 140);

    uint8_t tm[60];
    fill_mem(tm, 0xa5, sizeof(tm));
    r = NtGdiGetTextMetricsW_raw(hdc, (uint64_t)tm, 60,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && get32(tm) > 0 && get32(tm + 4) > 0 &&
        get32(tm + 8) > 0 && get32(tm + 4) + get32(tm + 8) == get32(tm),
        "GetTextMetricsW valid mismatch", 141);
    fill_mem(tm, 0xa5, sizeof(tm));
    r = NtGdiGetTextMetricsW_raw(0x000A4141ull, (uint64_t)tm, 60,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(tm, 0xa5, sizeof(tm)),
        "GetTextMetricsW invalid DC wrote/returned success", 142);
    r = NtGdiGetTextMetricsW_raw(hdc, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetTextMetricsW NULL buffer accepted", 143);
    fill_mem(tm, 0xa5, sizeof(tm));
    r = NtGdiGetTextMetricsW_raw(hdc, (uint64_t)tm, 59,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(tm, 0xa5, sizeof(tm)),
        "GetTextMetricsW short buffer modified output", 144);
    fill_mem(pre, 0xa5, 16);
    r = NtGdiGetTextMetricsW_raw(hdc, g_guard - 8, 60,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "GetTextMetricsW guard crossing mismatch", 145);

    r = NtGdiGetTextFaceW_raw(0x000A4141ull, 16, (uint64_t)tm,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetTextFaceW invalid DC returned data", 146);
    r = NtGdiGetTextFaceW_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 9, "GetTextFaceW query size mismatch", 147);
    uint16_t face[16];
    fill_mem(face, 0xa5, sizeof(face));
    r = NtGdiGetTextFaceW_raw(hdc, 16, (uint64_t)face,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 9 && face[0] == 'S' && face[1] == 'e' &&
        face[2] == 'g' && face[3] == 'o' && face[4] == 'e' &&
        face[5] == ' ' && face[6] == 'U' && face[7] == 'I' && face[8] == 0,
        "GetTextFaceW valid content mismatch", 148);
    r = NtGdiGetTextFaceW_raw(hdc, 8, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetTextFaceW low pointer accepted", 149);
    fill_mem(pre, 0xa5, 16);
    r = NtGdiGetTextFaceW_raw(hdc, 8, g_guard - 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "GetTextFaceW guard crossing mismatch", 150);

    uint8_t sig[24];
    fill_mem(sig, 0xa5, sizeof(sig));
    r = NtGdiGetTextCharsetInfo_raw(hdc, (uint64_t)sig, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 134 && all_bytes(sig, 0, sizeof(sig)),
        "GetTextCharsetInfo valid mismatch", 151);
    fill_mem(sig, 0xa5, sizeof(sig));
    r = NtGdiGetTextCharsetInfo_raw(0x000A4141ull, (uint64_t)sig, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && all_bytes(sig, 0xa5, sizeof(sig)),
        "GetTextCharsetInfo invalid DC wrote output", 152);
    r = NtGdiGetTextCharsetInfo_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 134, "GetTextCharsetInfo NULL output failed", 153);
    r = NtGdiGetTextCharsetInfo_raw(hdc, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1, "GetTextCharsetInfo low output status mismatch", 154);

    int32_t cw[3] = {0x11223344, 0x55667788, 0x12345678};
    r = NtGdiGetCharWidthInfo_raw(hdc, (uint64_t)cw, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && cw[0] == 0 && cw[1] == 0 && cw[2] == 0,
        "GetCharWidthInfo valid mismatch", 155);
    int32_t cw_bad[3] = {0x11, 0x22, 0x33};
    r = NtGdiGetCharWidthInfo_raw(0x000A4141ull, (uint64_t)cw_bad, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && cw_bad[0] == 0x11 && cw_bad[1] == 0x22 &&
        cw_bad[2] == 0x33,
        "GetCharWidthInfo invalid DC wrote/returned success", 156);
    r = NtGdiGetCharWidthInfo_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetCharWidthInfo NULL output accepted", 157);
    r = NtGdiGetCharWidthInfo_raw(hdc, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetCharWidthInfo low output accepted", 158);
    fill_mem(pre, 0xa5, 16);
    r = NtGdiGetCharWidthInfo_raw(hdc, g_guard - 4, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "GetCharWidthInfo guard crossing mismatch", 159);

    uint32_t ri[6] = {24, 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00, 0x0badf00d};
    r = NtGdiGetRealizationInfo_raw(hdc, (uint64_t)ri, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1 && ri[0] == 24 && ri[1] == 3 && ri[2] == 1 &&
        ri[3] != 0 && ri[4] == 1 && ri[5] == 0,
        "GetRealizationInfo valid mismatch", 160);
    uint32_t ri_bad[6] = {24, 0x11, 0x22, 0x33, 0x44, 0x55};
    r = NtGdiGetRealizationInfo_raw(0x000A4141ull, (uint64_t)ri_bad, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && ri_bad[0] == 24 && ri_bad[1] == 0x11 &&
        ri_bad[2] == 0x22 && ri_bad[3] == 0x33 && ri_bad[4] == 0x44 &&
        ri_bad[5] == 0x55,
        "GetRealizationInfo invalid DC wrote/returned success", 161);
    r = NtGdiGetRealizationInfo_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetRealizationInfo NULL output accepted", 162);
    r = NtGdiGetRealizationInfo_raw(hdc, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetRealizationInfo low output accepted", 163);
    fill_mem(pre, 0xa5, 16);
    put32((void*)(g_guard - 8), 24);
    r = NtGdiGetRealizationInfo_raw(hdc, g_guard - 8, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && get32((const void*)(g_guard - 8)) == 24 &&
        all_bytes((const void*)(g_guard - 4), 0xa5, 4) &&
        all_bytes((const void*)(g_guard - 16), 0xa5, 8),
        "GetRealizationInfo guard crossing mismatch", 164);

    uint8_t gm[20];
    fill_mem(gm, 0, sizeof(gm));
    r = NtGdiGetGlyphOutline_raw(hdc, 'A', 0, (uint64_t)gm, 0, 0,
        0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0 && get32(gm) > 0 && get32(gm + 4) > 0,
        "GetGlyphOutline metrics mismatch", 165);
    fill_mem(gm, 0xa5, sizeof(gm));
    r = NtGdiGetGlyphOutline_raw(0x000A4141ull, 'A', 0, (uint64_t)gm, 0, 0,
        0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == -1 && all_bytes(gm, 0xa5, sizeof(gm)),
        "GetGlyphOutline invalid DC wrote/returned success", 166);
    const uint32_t bad_fmts[5] = {2, 3, 7, 0x80, 0x200};
    for (int i = 0; i < 5; ++i) {
        fill_mem(gm, 0xa5, sizeof(gm));
        r = NtGdiGetGlyphOutline_raw(hdc, 'A', bad_fmts[i], (uint64_t)gm,
            0, 0, 0, 0, 0, 0, 0, 0);
        CHECK((int32_t)r == -1 && all_bytes(gm, 0xa5, sizeof(gm)),
            "GetGlyphOutline unsupported format wrote/returned success", 167);
    }
    fill_mem(pre, 0xa5, 16);
    r = NtGdiGetGlyphOutline_raw(hdc, 'A', 0, g_guard - 16, 0, 0,
        0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == -1 && all_bytes(pre, 0xa5, 16),
        "GetGlyphOutline guard crossing mismatch", 168);

    uint8_t dib_bmi[40];
    init_bmi(dib_bmi, 8, -8, 32);
    uint64_t dib_bits = 0;
    HANDLE dib_bmp = NtGdiCreateDIBSection_raw(hdc, 0, 0, (uint64_t)dib_bmi,
        0, 40, 0, 0, (uint64_t)&dib_bits, 0, 0, 0);
    CHECK(dib_bmp != 0 && dib_bits != 0, "CreateDIBSection fixture failed", 169);
    HANDLE dib_dc = NtGdiCreateCompatibleDC_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(dib_dc != 0 && NtGdiSelectBitmap_raw(dib_dc, dib_bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0,
        "DIB fixture select failed", 170);
    volatile uint32_t* dbits32 = (volatile uint32_t*)dib_bits;
    dbits32[0] = 0xFF112233u;
    uint8_t q_bmi[40];
    init_bmi(q_bmi, 0, 0, 0);
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, 0, (uint64_t)q_bmi,
        0, 0, 40, 0, 0, 0);
    CHECK((int32_t)r == 1 && get32(q_bmi + 4) == 8 && get16(q_bmi + 14) == 32,
        "GetDIBits query mismatch", 171);
    uint32_t readback[64];
    fill_mem(readback, 0, sizeof(readback));
    uint8_t rb_bmi[40];
    init_bmi(rb_bmi, 8, -8, 32);
    put32(rb_bmi + 20, 0xa5a5a5a5u);
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, (uint64_t)readback,
        (uint64_t)rb_bmi, 0, sizeof(readback), 40, 0, 0, 0);
    CHECK((int32_t)r == 8 && readback[0] == 0xFF112233u &&
        get32(rb_bmi + 20) == 256,
        "GetDIBits readback mismatch", 172);

    uint8_t bad_bmi[40];
    init_bmi(bad_bmi, 8, -8, 8);
    put32(bad_bmi + 20, 0xa5a5a5a5u);
    fill_mem(readback, 0x5a, sizeof(readback));
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, (uint64_t)readback,
        (uint64_t)bad_bmi, 0, sizeof(readback), 40, 0, 0, 0);
    CHECK((int32_t)r == 0 && get32(bad_bmi + 20) == 0xa5a5a5a5u &&
        all_bytes(readback, 0x5a, sizeof(readback)),
        "GetDIBits unsupported bpp modified output", 173);

    init_bmi(rb_bmi, 8, -8, 32);
    put32(rb_bmi + 20, 0xa5a5a5a5u);
    fill_mem(readback, 0x5a, sizeof(readback));
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 8, 1, (uint64_t)readback,
        (uint64_t)rb_bmi, 0, sizeof(readback), 40, 0, 0, 0);
    CHECK((int32_t)r == 0 && get32(rb_bmi + 20) == 0xa5a5a5a5u &&
        all_bytes(readback, 0x5a, sizeof(readback)),
        "GetDIBits invalid scan modified output", 174);

    init_bmi(rb_bmi, 8, -8, 32);
    put32(rb_bmi + 20, 0xa5a5a5a5u);
    fill_mem(readback, 0x5a, sizeof(readback));
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, 0x10,
        (uint64_t)rb_bmi, 0, sizeof(readback), 40, 0, 0, 0);
    CHECK((int32_t)r == 0 && get32(rb_bmi + 20) == 0xa5a5a5a5u &&
        all_bytes(readback, 0x5a, sizeof(readback)),
        "GetDIBits low bits pointer accepted", 175);
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, 0, 0x10,
        0, 0, 40, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetDIBits low bmi pointer accepted", 176);
    r = NtGdiGetDIBitsInternal_raw(dib_dc, 0x00054141ull, 0, 8, 0,
        (uint64_t)rb_bmi, 0, 0, 40, 0, 0, 0);
    CHECK((int32_t)r == 0, "GetDIBits forged bitmap accepted", 177);
    fill_mem(pre, 0xa5, 16);
    init_bmi(rb_bmi, 8, -8, 32);
    put32(rb_bmi + 20, 0xa5a5a5a5u);
    r = NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 1, g_guard - 16,
        (uint64_t)rb_bmi, 0, sizeof(readback), 40, 0, 0, 0);
    CHECK((int32_t)r == 0 && all_bytes(pre, 0xa5, 16),
        "GetDIBits guard crossing bits modified output", 178);

    HANDLE hbr_del = NtGdiCreateSolidBrush_raw(0x00010203u, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hbr_del != 0, "Delete fixture brush failed", 179);
    r = NtGdiSelectBrush_raw(hdc, hbr_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture brush select failed", 180);
    r = NtGdiDeleteObjectApp_raw(hbr_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "DeleteObject selected brush accepted", 181);
    r = NtGdiSelectBrush_raw(hdc, hbr, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture brush restore failed", 182);
    r = NtGdiDeleteObjectApp_raw(hbr_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 1, "DeleteObject deselected brush failed", 183);
    r = NtGdiDeleteObjectApp_raw(hbr_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "DeleteObject brush second delete accepted", 184);
    r = NtGdiExtGetObjectW_raw(hbr_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((int32_t)r == 0, "ExtGetObjectW deleted brush returned size", 185);

    HANDLE hpen_del = NtGdiCreatePen_raw(0, 1, 0x00123456u, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hpen_del != 0, "Delete fixture pen failed", 186);
    r = NtGdiSelectPen_raw(hdc, hpen_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture pen select failed", 187);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hpen_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject selected pen accepted", 188);
    r = NtGdiSelectPen_raw(hdc, hpen, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture pen restore failed", 189);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hpen_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 1,
        "DeleteObject deselected pen failed", 190);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hpen_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject pen second delete accepted", 191);

    HANDLE hfont_del = NtGdiHfontCreate_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hfont_del != 0, "Delete fixture font failed", 192);
    r = NtGdiSelectFont_raw(hdc, hfont_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture font select failed", 193);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hfont_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject selected font accepted", 194);
    r = NtGdiSelectFont_raw(hdc, hfont, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r != 0, "Delete fixture font restore failed", 195);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hfont_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 1,
        "DeleteObject deselected font failed", 196);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hfont_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject font second delete accepted", 197);

    HANDLE hbmp_del = NtGdiCreateCompatibleBitmap_raw(hdc, 4, 4,
        0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hbmp_del != 0, "Delete fixture bitmap failed", 198);
    HANDLE hdc_bmp = NtGdiCreateCompatibleDC_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(hdc_bmp != 0, "Delete fixture bitmap DC failed", 199);
    HANDLE old_bmp = NtGdiSelectBitmap_raw(hdc_bmp, hbmp_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(old_bmp != 0, "Delete fixture bitmap select failed", 200);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hbmp_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject selected bitmap accepted", 201);
    r = NtGdiSelectBitmap_raw(hdc_bmp, old_bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK((uint64_t)r == hbmp_del, "Delete fixture bitmap restore mismatch", 202);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hbmp_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 1,
        "DeleteObject deselected bitmap failed", 203);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(hbmp_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject bitmap second delete accepted", 204);
    CHECK((int32_t)NtGdiExtGetObjectW_raw(hbmp_del, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "ExtGetObjectW deleted bitmap returned size", 205);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(0x000A4141ull, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject forged handle accepted", 206);
    CHECK((int32_t)NtGdiDeleteObjectApp_raw(0xdead, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0,
        "DeleteObject invalid handle accepted", 207);
}

__attribute__((section(".text.entry")))
void AbiGuestEntry(void* peb_arg) {
    (void)peb_arg;
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    uint8_t* peb = *(uint8_t**)(teb + 0x60);
    uint8_t* params = *(uint8_t**)(peb + 0x20);
    g_out = *(uint64_t*)(params + 0x28);

    uint8_t conn[0x60];
    fill_mem(conn, 0, sizeof(conn));
    uint64_t r = NtUserProcessConnect_raw((uint64_t)-1LL, (uint64_t)conn,
        sizeof(conn), 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 0, "NtUserProcessConnect failed", 1);
    NtGdiInit_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    g_guard_base = 0;
    uint64_t page_size = 0x2000;
    r = NtAllocateVirtualMemory_raw((uint64_t)-1LL,
        (uint64_t)&g_guard_base, 0, (uint64_t)&page_size,
        0x3000, 4, 0, 0, 0, 0, 0, 0);
    CHECK(r == 0 && g_guard_base != 0 && page_size >= 0x2000,
        "guard page allocation failed", 2);
    uint64_t guard_va = g_guard_base + 0x1000;
    uint64_t guard_size = 0x1000;
    uint32_t old_prot = 0;
    r = NtProtectVirtualMemory_raw((uint64_t)-1LL,
        (uint64_t)&guard_va, (uint64_t)&guard_size, 1,
        (uint64_t)&old_prot, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 0, "guard page protection failed", 3);
    g_guard = g_guard_base + 0x1000;

    HANDLE station = NtUserGetProcessWindowStation_raw(0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE desktop = NtUserGetThreadDesktop_raw(*(uint64_t*)(teb + 0x48),
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(station != 0 && desktop != 0 && station != desktop,
        "interactive station/desktop lookup failed", 4);

    test_object_information(station, desktop);
    write_msg("[PASS] UOI_FLAGS, UOI_TYPE, unsupported index and invalid object contracts\n");

    HANDLE hwnd = create_test_window();
    test_window_contracts(hwnd);
    write_msg("[PASS] ClientRect, placement, invalidation, enable and DC handle contracts\n");

    test_gdi_contracts();
    write_msg("[PASS] GDI handle, object, output and buffer validation contracts\n");

    uint64_t free_size = 0;
    r = NtFreeVirtualMemory_raw((uint64_t)-1LL,
        (uint64_t)&g_guard_base, (uint64_t)&free_size, 0x8000,
        0, 0, 0, 0, 0, 0, 0, 0);
    CHECK(r == 0, "guard page release failed", 5);

    write_msg("[PASS] guest_win32k_abi raw contracts verified\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
