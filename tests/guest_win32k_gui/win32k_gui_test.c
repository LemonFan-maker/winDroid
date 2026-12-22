#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint64_t HANDLE;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t Pad;
    uint64_t Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    uint32_t Pad0;
    HANDLE RootDirectory;
    uint64_t ObjectName;
    ULONG Attributes;
    uint32_t Pad1;
    uint64_t SecurityDescriptor;
    uint64_t SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    ULONG Length;
    ULONG MaximumLength;
    uint64_t Buffer;
} LARGE_STRING;

typedef struct {
    int32_t left, top, right, bottom;
} RECT;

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

#define DEFINE_NT_STUB(name, ssn) \
    __asm__( \
    SYSCALL_SEC \
    ".align 2\n" \
    ".global " #name "\n" \
#name ":\n" \
    "svc #" #ssn "\n" \
    "ret\n" \
    );

#define DEFINE_NT_SYSCALL(name, ssn) \
    extern uint64_t name( \
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, \
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, \
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11); \
    DEFINE_NT_STUB(name, ssn)

DEFINE_NT_SYSCALL(NtWaitForSingleObject_raw, 0x0004)
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtProtectVirtualMemory_raw, 0x0050)
DEFINE_NT_SYSCALL(NtWriteFile_raw, 0x0008)
DEFINE_NT_SYSCALL(NtRemoveIoCompletion_raw, 0x0009)
DEFINE_NT_SYSCALL(NtClose_raw, 0x000F)
DEFINE_NT_SYSCALL(NtQueryValueKey_raw, 0x0017)
DEFINE_NT_SYSCALL(NtCreateKey_raw, 0x001D)
DEFINE_NT_SYSCALL(NtMapViewOfSection_raw, 0x0028)
DEFINE_NT_SYSCALL(NtUnmapViewOfSection_raw, 0x002A)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtDuplicateObject_raw, 0x003C)
DEFINE_NT_SYSCALL(NtCreateSection_raw, 0x004A)
DEFINE_NT_SYSCALL(NtTerminateThread_raw, 0x0053)
DEFINE_NT_SYSCALL(NtSetValueKey_raw, 0x0060)
DEFINE_NT_SYSCALL(NtSetTimer_raw, 0x0062)
DEFINE_NT_SYSCALL(NtCreateIoCompletion_raw, 0x00B2)
DEFINE_NT_SYSCALL(NtCreateThreadEx_raw, 0x00C9)
DEFINE_NT_SYSCALL(NtCreateTimer_raw, 0x00CB)
DEFINE_NT_SYSCALL(NtCreateWorkerFactory_raw, 0x00D5)
DEFINE_NT_SYSCALL(NtDeleteValueKey_raw, 0x00DF)
DEFINE_NT_SYSCALL(NtQueryInformationWorkerFactory_raw, 0x015B)
DEFINE_NT_SYSCALL(NtSetIoCompletion_raw, 0x01B3)
DEFINE_NT_SYSCALL(NtShutdownWorkerFactory_raw, 0x01C7)

DEFINE_NT_SYSCALL(NtUserBuildHwndList_raw, 0x101A)
DEFINE_NT_SYSCALL(NtDelayExecution_raw, 0x0034)
DEFINE_NT_SYSCALL(NtUserSetTimer_raw, 0x1016)
DEFINE_NT_SYSCALL(NtUserKillTimer_raw, 0x1019)
DEFINE_NT_SYSCALL(NtUserDispatchMessage_raw, 0x1031)
DEFINE_NT_SYSCALL(NtUserRegisterClassExWOW_raw, 0x10A2)
DEFINE_NT_SYSCALL(NtUserGetClassInfoEx_raw, 0x10AB)
DEFINE_NT_SYSCALL(NtUserScheduleDispatchNotification_raw, 0x1523)
DEFINE_NT_SYSCALL(NtUserShowCaret_raw, 0x1022)
DEFINE_NT_SYSCALL(NtUserCreateCaret_raw, 0x102D)
DEFINE_NT_SYSCALL(NtUserFindExistingCursorIcon_raw, 0x1039)
DEFINE_NT_SYSCALL(NtUserGetAncestor_raw, 0x10A4)
DEFINE_NT_SYSCALL(NtUserCloseClipboard_raw, 0x10BC)
DEFINE_NT_SYSCALL(NtUserOpenClipboard_raw, 0x10BD)
DEFINE_NT_SYSCALL(NtUserSetClipboardData_raw, 0x10BE)
DEFINE_NT_SYSCALL(NtUserEmptyClipboard_raw, 0x10E5)
DEFINE_NT_SYSCALL(NtUserGetClipboardData_raw, 0x10E6)
DEFINE_NT_SYSCALL(NtUserConvertMemHandle_raw, 0x10EA)
DEFINE_NT_SYSCALL(NtUserProcessConnect_raw, 0x1100)
DEFINE_NT_SYSCALL(NtUserGetProcessWindowStation_raw, 0x101F)
DEFINE_NT_SYSCALL(NtUserGetThreadDesktop_raw, 0x107B)
DEFINE_NT_SYSCALL(NtUserGetObjectInformation_raw, 0x1065)
DEFINE_NT_SYSCALL(NtUserSetParent_raw, 0x1070)
DEFINE_NT_SYSCALL(NtUserCreateWindowEx_raw, 0x110A)
DEFINE_NT_SYSCALL(NtUserMessageCall_raw, 0x110D)
DEFINE_NT_SYSCALL(NtUserShowWindow_raw, 0x110E)
DEFINE_NT_SYSCALL(NtUserBeginPaint_raw, 0x1112)
DEFINE_NT_SYSCALL(NtUserEndPaint_raw, 0x1113)
DEFINE_NT_SYSCALL(NtUserPeekMessage_raw, 0x1114)
DEFINE_NT_SYSCALL(NtUserWaitMessage_raw, 0x1116)
DEFINE_NT_SYSCALL(NtUserSetWindowLongPtr_raw, 0x1117)
DEFINE_NT_SYSCALL(NtUserPostQuitMessage_raw, 0x111C)
DEFINE_NT_SYSCALL(NtUserPostMessage_raw, 0x100D)
DEFINE_NT_SYSCALL(NtUserDefSetText_raw, 0x1119)
DEFINE_NT_SYSCALL(NtUserGetClientRect_raw, 0x111E)
DEFINE_NT_SYSCALL(NtUserGetDC_raw, 0x1110)
DEFINE_NT_SYSCALL(NtUserFillRect_raw, 0x1120)
DEFINE_NT_SYSCALL(NtUserCreateMenu_raw, 0x13CD)
DEFINE_NT_SYSCALL(NtUserEnableWindow_raw, 0x140A)
DEFINE_NT_SYSCALL(NtUserGetQueueStatus_raw, 0x1465)
DEFINE_NT_SYSCALL(NtUserGetQueueStatusReadonly_raw, 0x1466)
DEFINE_NT_SYSCALL(NtUserInitThreadCoreMessagingIocp2_raw, 0x1496)
DEFINE_NT_SYSCALL(NtUserMsgWaitForMultipleObjectsEx_raw, 0x14CC)
DEFINE_NT_SYSCALL(NtUserSetProgmanWindow_raw, 0x1564)
DEFINE_NT_SYSCALL(NtUserSetShellWindowEx_raw, 0x1568)
DEFINE_NT_SYSCALL(NtUserSystemParametersInfo_raw, 0x1105)

typedef uint64_t DibCall(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
    uint64_t, uint64_t, uint64_t);
extern DibCall NtGdiSetDIBitsToDeviceInternal_raw;
extern DibCall NtGdiStretchDIBitsInternal_raw;
DEFINE_NT_STUB(NtGdiSetDIBitsToDeviceInternal_raw, 0x1025)
DEFINE_NT_STUB(NtGdiStretchDIBitsInternal_raw, 0x1079)
DEFINE_NT_SYSCALL(NtGdiCreateBitmap_raw, 0x120E)
DEFINE_NT_SYSCALL(NtGdiExtGetObjectW_raw, 0x104D)
DEFINE_NT_SYSCALL(NtGdiMaskBlt_raw, 0x1062)
DEFINE_NT_SYSCALL(NtGdiIntersectClipRect_raw, 0x101E)
DEFINE_NT_SYSCALL(NtGdiExcludeClipRect_raw, 0x1091)
DEFINE_NT_SYSCALL(NtGdiGetAppClipBox_raw, 0x103E)
DEFINE_NT_SYSCALL(NtGdiExtSelectClipRgn_raw, 0x1027)
DEFINE_NT_SYSCALL(NtGdiGetRandomRgn_raw, 0x1026)
DEFINE_NT_SYSCALL(NtGdiCreateRectRgn_raw, 0x107C)
DEFINE_NT_SYSCALL(NtGdiGetRgnBox_raw, 0x1060)
DEFINE_NT_SYSCALL(NtGdiSetRectRgn_raw, 0x1319)
DEFINE_NT_SYSCALL(NtUserCreateEmptyCursorObject_raw, 0x13CB)
DEFINE_NT_SYSCALL(NtUserSetCursorIconDataEx_raw, 0x1536)
DEFINE_NT_SYSCALL(NtUserDrawIconEx_raw, 0x105A)
DEFINE_NT_SYSCALL(NtGdiGetDIBitsInternal_raw, 0x107D)
DEFINE_NT_SYSCALL(NtGdiInit_raw, 0x1200)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleDC_raw, 0x1203)
DEFINE_NT_SYSCALL(NtGdiCreateSolidBrush_raw, 0x120B)
DEFINE_NT_SYSCALL(NtGdiGetStockObject_raw, 0x120A)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleBmp_raw, 0x120D)
DEFINE_NT_SYSCALL(NtGdiCreateDIBSection_raw, 0x120F)
DEFINE_NT_SYSCALL(NtGdiSelectBitmap_raw, 0x1210)
DEFINE_NT_SYSCALL(NtGdiSelectBrush_raw, 0x1211)
DEFINE_NT_SYSCALL(NtGdiSetBkColor_raw, 0x1215)
DEFINE_NT_SYSCALL(NtGdiSetTextColor_raw, 0x1214)
DEFINE_NT_SYSCALL(NtGdiStretchBlt_raw, 0x1219)
DEFINE_NT_SYSCALL(NtGdiSetBkMode_raw, 0x1216)
DEFINE_NT_SYSCALL(NtGdiPatBlt_raw, 0x1217)
DEFINE_NT_SYSCALL(NtGdiBitBlt_raw, 0x1218)
DEFINE_NT_SYSCALL(NtGdiAlphaBlend_raw, 0x121B)
DEFINE_NT_SYSCALL(NtGdiExtTextOutW_raw, 0x121C)
DEFINE_NT_SYSCALL(NtGdiPolyPatBlt_raw, 0x121D)
DEFINE_NT_SYSCALL(NtGdiGetGlyphOutline_raw, 0x12C7)

static void write_msg(HANDLE h_out, const char* s) {
    uint64_t len = 0;
    while (s[len]) ++len;
    IO_STATUS_BLOCK iosb = {0};
    NtWriteFile_raw(h_out, 0, 0, 0, (uint64_t)&iosb, (uint64_t)s, len, 0, 0, 0, 0, 0);
}

static void fail_test(HANDLE h_out, const char* msg, uint64_t code) {
    write_msg(h_out, "[FAIL] ");
    write_msg(h_out, msg);
    write_msg(h_out, "\n");
    NtTerminateProcess_raw((uint64_t)-1LL, code, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static void check_pointer_guards(HANDLE h_out, HANDLE hdc) {
    uint64_t pages = 0, bytes = 0x2000;
    if ((NTSTATUS)NtAllocateVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&pages, 0,
            (uint64_t)&bytes, 0x3000, 4, 0, 0, 0, 0, 0, 0) != 0 ||
        !pages || bytes < 0x2000) {
        fail_test(h_out, "Guard page allocation failed", 86);
    }
    uint64_t guard = pages + 0x1000;
    uint64_t guard_size = 0x1000;
    uint32_t old_prot = 0;
    if ((NTSTATUS)NtProtectVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&guard,
            (uint64_t)&guard_size, 1, (uint64_t)&old_prot, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "Guard page protection failed", 86);
    }
    uint8_t* conn_tail = (uint8_t*)(guard - 0x28);
    for (int i = 0; i < 0x28; ++i) conn_tail[i] = 0xa5;
    if ((NTSTATUS)NtUserProcessConnect_raw((uint64_t)-1LL, (uint64_t)conn_tail,
            0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtUserProcessConnect exact tail failed", 86);
    }
    uint8_t* conn_cross = (uint8_t*)(guard - 0x20);
    if ((uint32_t)(NTSTATUS)NtUserProcessConnect_raw((uint64_t)-1LL,
            (uint64_t)conn_cross, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc0000005u) {
        fail_test(h_out, "NtUserProcessConnect guard crossing accepted", 86);
    }
    uint8_t* gm_cross = (uint8_t*)(guard - 16);
    for (int i = 0; i < 16; ++i) gm_cross[i] = 0xa5;
    if ((NTSTATUS)NtGdiGetGlyphOutline_raw(hdc, 'A', 0, (uint64_t)gm_cross,
            0, 0, 0, 0, 0, 0, 0, 0) != (NTSTATUS)-1) {
        fail_test(h_out, "NtGdiGetGlyphOutline guard crossing accepted", 86);
    }
    for (int i = 0; i < 16; ++i) {
        if (gm_cross[i] != 0xa5) {
            fail_test(h_out, "NtGdiGetGlyphOutline modified before guard", 86);
        }
    }
    uint64_t free_size = 0;
    if ((NTSTATUS)NtFreeVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&pages,
            (uint64_t)&free_size, 0x8000, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "Guard page release failed", 86);
    }
}

static void paint_canvas(HANDLE h_out, const char* msg, uint64_t code,
    HANDLE hwnd, uint32_t color, int32_t w, int32_t h) {
    uint8_t ps[72];
    uint64_t dc = NtUserBeginPaint_raw(hwnd, (uint64_t)ps,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!dc) fail_test(h_out, msg, code);
    uint64_t br = NtGdiCreateSolidBrush_raw(color, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!br) fail_test(h_out, msg, code);
    struct {
        int32_t x;
        int32_t y;
        int32_t cx;
        int32_t cy;
        uint64_t hbr;
    } poly = {0, 0, w, h, br};
    NtGdiPolyPatBlt_raw(dc, 0x00F00021u, (uint64_t)&poly, 1,
        0, 0, 0, 0, 0, 0, 0, 0);
    NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static uint32_t peek(uint64_t* msg, uint64_t hwnd, uint32_t lo, uint32_t hi, uint32_t flags) {
    return (uint32_t)NtUserPeekMessage_raw((uint64_t)msg, hwnd, lo, hi, flags,
        0, 0, 0, 0, 0, 0, 0);
}

static uint32_t wait_input(uint32_t mask, uint32_t flags) {
    return (uint32_t)NtUserMsgWaitForMultipleObjectsEx_raw(0, 0, 0, mask, flags,
        0, 0, 0, 0, 0, 0, 0);
}

static uint32_t queue_status(uint32_t mask) {
    return (uint32_t)NtUserGetQueueStatusReadonly_raw(mask, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static uint32_t take_queue_status(uint32_t mask) {
    return (uint32_t)NtUserGetQueueStatus_raw(mask, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static HANDLE data_section(HANDLE out, uint64_t size, ULONG protect) {
    HANDLE section = 0;
    if (NtCreateSection_raw((uint64_t)&section, 7, 0, (uint64_t)&size,
        protect, 0x08000000, 0, 0, 0, 0, 0, 0) || !section) {
        fail_test(out, "Create DIB backing section", 94);
    }
    return section;
}

static HANDLE map_dib(HANDLE section, ULONG offset, uint32_t* bmi, ULONG cb, uint64_t* bits) {
    return NtGdiCreateDIBSection_raw(0, section, offset, (uint64_t)bmi, 0, cb,
        0, 0, (uint64_t)bits, 0, 0, 0);
}

static void check_mapped_dib(HANDLE out, HANDLE dc, HANDLE green) {
    HANDLE section = data_section(out, 0x1011c, 4);
    uint64_t base = 0, size = 0;
    if (NtMapViewOfSection_raw(section, (uint64_t)-1, (uint64_t)&base, 0, 0, 0,
        (uint64_t)&size, 1, 0, 4, 0, 0) || !base || size < 0x1011c) {
        fail_test(out, "Map DIB backing section", 95);
    }
    uint32_t bmi[] = {40, 2, (uint32_t)-2, 0x200001, 3, 0, 0, 0, 0, 0,
        0xff0000, 0xff00, 0xff};
    uint64_t bits = 0;
    for (ULONG offset = 0x108; offset <= 0x10108; offset += 0x10000) {
        volatile uint32_t* shared = (volatile uint32_t*)(base + offset);
        shared[-1] = shared[4] = 0x5a5a5a5a;
        shared[0] = 0xff811122;
        shared[1] = 0x80804020;
        shared[2] = 0xff123456;
        shared[3] = 0x00010203;
        HANDLE bmp = map_dib(section, offset, bmi, sizeof(bmi), &bits);
        volatile uint32_t* data = (volatile uint32_t*)bits;
        if (!bmp || !bits || data[0] != 0xff811122 || data[1] != 0x80804020
            || data[2] != 0xff123456 || data[3] != 0x00010203) {
            fail_test(out, "Existing DIB section pixels", 96);
        }
        data[1] = 0x77773311;
        if (shared[1] != 0x77773311) fail_test(out, "Shared DIB bits", 97);
        shared[2] = 0xff012345;
        uint32_t values[4] = {0};
        if (NtGdiGetDIBitsInternal_raw(dc, bmp, 0, 2, (uint64_t)values, (uint64_t)bmi,
            0, sizeof(values), sizeof(bmi), 0, 0, 0) != 2 || values[2] != 0xff012345) {
            fail_test(out, "Read shared DIB updates", 98);
        }
        HANDLE mem = NtGdiCreateCompatibleDC_raw(dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        NtGdiSelectBitmap_raw(mem, bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        NtGdiSelectBrush_raw(mem, green, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        if (!NtGdiPatBlt_raw(mem, 0, 0, 1, 1, 0xf00021, 0, 0, 0, 0, 0, 0)
            || shared[0] != 0xff10b050 || shared[1] != 0x77773311 || shared[2] != 0xff012345
            || shared[3] != 0x00010203 || shared[-1] != 0x5a5a5a5a || shared[4] != 0x5a5a5a5a) {
            fail_test(out, "DIB write and sentinels", 99);
        }
        for (int i = 0; i < 4; ++i) shared[i] = 0x00010203;
        if (!NtGdiPatBlt_raw(mem, 0, 0, 1, 1, 0xf00021, 0, 0, 0, 0, 0, 0)
            || shared[1] != 0x00010203 || shared[2] != 0x00010203 || shared[3] != 0x00010203) {
            fail_test(out, "DIB preserved high byte", 106);
        }
    }

    HANDLE small = data_section(out, 0x117, 4);
    HANDLE readonly = data_section(out, 4096, 2);
    HANDLE reduced = 0;
    if (NtDuplicateObject_raw((uint64_t)-1, section, (uint64_t)-1, (uint64_t)&reduced,
        4, 0, 0, 0, 0, 0, 0, 0) || !reduced
        || map_dib(reduced, 0x108, bmi, sizeof(bmi), &bits)
        || map_dib(readonly, 0x108, bmi, sizeof(bmi), &bits)
        || map_dib(small, 0x108, bmi, sizeof(bmi), &bits)
        || map_dib(section, 0x10a, bmi, sizeof(bmi), &bits)
        || map_dib(section, 0xfffffffc, bmi, sizeof(bmi), &bits)
        || map_dib(section, 0x108, bmi, 40, &bits)
        || map_dib(section, 0x108, bmi, sizeof(bmi), 0)
        || map_dib(out, 0x108, bmi, sizeof(bmi), &bits)) {
        fail_test(out, "DIB section bounds or access", 100);
    }
    HANDLE copy = data_section(out, 4096, 8);
    uint64_t private_bits = 0;
    if (!map_dib(copy, 0x108, bmi, sizeof(bmi), &private_bits) || !private_bits) {
        fail_test(out, "Private DIB section", 101);
    }
    *(volatile uint32_t*)private_bits = 0x10203040;
    uint64_t other_bits = 0;
    if (!map_dib(copy, 0x108, bmi, sizeof(bmi), &other_bits) || !other_bits
        || *(volatile uint32_t*)other_bits) {
        fail_test(out, "Copy-on-write DIB section", 102);
    }
    NtClose_raw(copy, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(small, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(readonly, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(reduced, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t active = 0;
    if (!map_dib(section, 0x108, bmi, sizeof(bmi), &active) || !active) {
        fail_test(out, "Remap DIB section", 103);
    }
    NtClose_raw(section, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    *(volatile uint32_t*)active = 0xabcd1234;
    if (*(volatile uint32_t*)(base + 0x108) != 0xabcd1234
        || map_dib(section, 0x108, bmi, sizeof(bmi), &bits)) {
        fail_test(out, "DIB survives section handle", 104);
    }
    NtUnmapViewOfSection_raw((uint64_t)-1, base, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (*(volatile uint32_t*)active != 0xabcd1234) fail_test(out, "DIB view lifetime", 105);
}

static int clip_box(HANDLE dc, int kind, int l, int t, int r, int b) {
    int32_t box[4];
    return NtGdiGetAppClipBox_raw(dc, (uint64_t)box, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) == (uint64_t)kind
        && box[0] == l && box[1] == t && box[2] == r && box[3] == b;
}

static void check_clip(HANDLE out, HANDLE dc, HANDLE brush, uint32_t* pixels) {
    struct {
        int32_t x;
        int32_t y;
        int32_t cx;
        int32_t cy;
        HANDLE brush;
    } fill = {0, 0, 8, 8, brush};
    HANDLE save = NtGdiCreateRectRgn_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!save || !clip_box(dc, 2, 0, 0, 8, 8)
        || NtGdiGetRandomRgn_raw(dc, save, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        || NtGdiIntersectClipRect_raw(dc, 0, 0, 8, 8, 0, 0, 0, 0, 0, 0, 0) != 2
        || NtGdiExcludeClipRect_raw(dc, 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0) != 2
        || !clip_box(dc, 2, 0, 7, 8, 8)) fail_test(out, "Bottom strip", 112);
    for (int i = 0; i < 64; ++i) pixels[i] = 0xff123456;
    NtGdiPolyPatBlt_raw(dc, 0xf00021, (uint64_t)&fill, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 64; ++i) {
        if (pixels[i] != (i < 56 ? 0xff123456 : 0x000078d4)) fail_test(out, "Strip PATCOPY", 113);
    }
    if (NtGdiExtSelectClipRgn_raw(dc, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 2
        || NtGdiExcludeClipRect_raw(dc, 2, 1, 6, 7, 0, 0, 0, 0, 0, 0, 0) != 3
        || !clip_box(dc, 3, 0, 0, 8, 8)
        || NtGdiGetRandomRgn_raw(dc, save, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1
        || NtGdiExcludeClipRect_raw(dc, 0, 0, 8, 8, 0, 0, 0, 0, 0, 0, 0) != 1
        || !clip_box(dc, 1, 0, 0, 0, 0)) fail_test(out, "Empty clip", 114);
    RECT rc;
    if (NtGdiGetRgnBox_raw(save, (uint64_t)&rc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 3
        || rc.left || rc.top || rc.right != 8 || rc.bottom != 8)
        fail_test(out, "Complex bounds", 130);
    NtGdiPatBlt_raw(dc, 0, 0, 8, 8, 0xff0062, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 64; ++i) {
        if (pixels[i] != (i < 56 ? 0xff123456 : 0x000078d4)) fail_test(out, "Empty PAT", 115);
    }
    if (NtGdiExtSelectClipRgn_raw(dc, save, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 3
        || !clip_box(dc, 3, 0, 0, 8, 8)) fail_test(out, "Clip restore", 116);
    NtGdiPolyPatBlt_raw(dc, 0xf00021, (uint64_t)&fill, 1, 0, 0, 0, 0, 0, 0, 0, 0);
    for (int y = 0; y < 8; ++y) {
        for (int x = 0; x < 8; ++x) {
            int hole = x >= 2 && x < 6 && y >= 1 && y < 7;
            if (pixels[y * 8 + x] != (hole ? 0xff123456 : 0x000078d4))
                fail_test(out, "Complex PATCOPY", 117);
        }
    }
    if (NtGdiExtSelectClipRgn_raw(dc, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        || !clip_box(dc, 3, 0, 0, 8, 8)
        || NtGdiGetAppClipBox_raw(dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        fail_test(out, "Invalid clip arguments", 119);
    if (NtGdiIntersectClipRect_raw(dc, 0, 0, 2, 8, 0, 0, 0, 0, 0, 0, 0) != 2
        || !clip_box(dc, 2, 0, 0, 2, 8)
        || NtGdiExtSelectClipRgn_raw(dc, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 2
        || !clip_box(dc, 2, 0, 0, 8, 8)) fail_test(out, "Clip reset", 118);
    if (!NtGdiSetRectRgn_raw(save, 7, 6, -2, 1, 0, 0, 0, 0, 0, 0, 0)
        || NtGdiSetRectRgn_raw(save, 0, 0, 1 << 26, 1, 0, 0, 0, 0, 0, 0, 0)
        || NtGdiSetRectRgn_raw(dc, 0, 0, 2, 3, 0, 0, 0, 0, 0, 0, 0)
        || NtGdiGetRgnBox_raw(save, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        || NtGdiGetRgnBox_raw(save, (uint64_t)&rc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 2
        || rc.left != -2 || rc.top != 1 || rc.right != 7 || rc.bottom != 6)
        fail_test(out, "SetRectRgn bounds", 131);
}

static void check_indexed_dib(HANDLE out, HANDLE dc, const uint32_t* pixels) {
    uint32_t bmi[26] = {40, 3, 2, 0x40001, 0, 0, 0, 0, 0, 0,
        0, 0x112233, 0x445566, 0x778899};
    uint8_t bits4[] = {0x32, 0x1f, 0xee, 0xee, 0x12, 0x3f, 0xdd, 0xdd};
    if (NtGdiStretchDIBitsInternal_raw(dc, 0, 0, 6, 4, 0, 0, 3, 2,
        (uint64_t)bits4, (uint64_t)bmi, 0, 0xcc0020, sizeof(bmi), sizeof(bits4)) != 2
        || pixels[0] != 0xff112233 || pixels[3] != 0xff445566
        || pixels[13] != 0xff778899 || pixels[16] != 0xff778899
        || pixels[29] != 0xff112233) {
        fail_test(out, "Indexed stretch pixels", 80);
    }

    uint8_t bits8[] = {2, 3, 1, 0xee, 1, 2, 3, 0xdd};
    bmi[2] = (uint32_t)-2;
    bmi[3] = 0x80001;
    bmi[8] = 4;
    if (NtGdiSetDIBitsToDeviceInternal_raw(dc, 0, 0, 3, 2, 0, 0, 0, 2,
        (uint64_t)bits8, (uint64_t)bmi, 0, 8, 56, 1) != 2
        || pixels[0] != 0xff445566 || pixels[1] != 0xff778899
        || pixels[2] != 0xff112233 || pixels[8] != 0xff112233
        || pixels[10] != 0xff778899) {
        fail_test(out, "Indexed upload pixels", 81);
    }

    bits8[0] = 1;
    for (int i = 0; i < 6; ++i) {
        bmi[4] = i == 0;
        bmi[8] = i == 1 ? 257 : 4;
        bits8[6] = i == 2 ? 4 : 3;
        if (NtGdiSetDIBitsToDeviceInternal_raw(dc, 0, 0, 3, 2, 0, 0, 0, 2,
            (uint64_t)bits8, (uint64_t)bmi, i == 3, i == 4 ? 7 : 8,
            i == 5 ? 55 : 56, 1) || pixels[0] != 0xff445566) {
            fail_test(out, "Invalid indexed upload", 82);
        }
    }
}

static void check_blend(HANDLE out, HANDLE dc, uint32_t* pixels) {
    uint32_t bmi[] = {40, 2, (uint32_t)-1, 0x200001, 0, 0, 0, 0, 0, 0};
    uint64_t bits = 0;
    HANDLE bmp = NtGdiCreateDIBSection_raw(dc, 0, 0, (uint64_t)bmi, 0, sizeof(bmi),
        0, 0, (uint64_t)&bits, 0, 0, 0);
    HANDLE src = NtGdiCreateCompatibleDC_raw(dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!bmp || !bits || !src) fail_test(out, "AlphaBlend setup", 109);
    NtGdiSelectBitmap_raw(src, bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint32_t* input = (uint32_t*)bits;
    input[0] = 0x7f5c6166;
    input[1] = 0;
    pixels[40] = 0x803a4033;
    pixels[41] = 0x803a4033;
    pixels[42] = 0xff3a4033;
    pixels[43] = 0;
    if (!NtGdiAlphaBlend_raw(dc, 0, 5, 2, 1, src, 0, 0, 2, 1, 0x1ff0000, 0)
        || !NtGdiAlphaBlend_raw(dc, 2, 5, 2, 1, src, 0, 0, 1, 1, 0x1ff0000, 0)
        || pixels[40] != 0xbf79817f || pixels[41] != 0x803a4033
        || pixels[42] != 0xff79817f || pixels[43] != input[0]) {
        fail_test(out, "AlphaBlend DIB destination alpha", 110);
    }
    input[0] = 0x80402010;
    pixels[40] = 0x803a4033;
    if (!NtGdiAlphaBlend_raw(dc, 0, 5, 1, 1, src, 0, 0, 1, 1, 0x1800000, 0)
        || pixels[40] != 0x9f4b3f2e) {
        fail_test(out, "AlphaBlend source opacity", 111);
    }
}

static void check_mask(HANDLE out, HANDLE window_dc, HANDLE dc, HANDLE bitmap, uint32_t* pixels) {
    uint8_t rows[] = {0x80, 0xee, 0x50, 0xdd};
    HANDLE mask = NtGdiCreateBitmap_raw(5, 2, 1, 1, (uint64_t)rows, 0, 0, 0, 0, 0, 0, 0);
    uint8_t desc[32];
    if (!mask || NtGdiExtGetObjectW_raw(mask, 32, (uint64_t)desc,
        0, 0, 0, 0, 0, 0, 0, 0, 0) != 32 || desc[12] != 2 || desc[18] != 1) {
        fail_test(out, "Monochrome bitmap stride", 83);
    }

    NtGdiPatBlt_raw(dc, 0, 0, 8, 8, 0x42, 0, 0, 0, 0, 0, 0);
    pixels[0] = 0x80804020;
    pixels[1] = 0xff654321;
    pixels[2] = 0xffabcdee;
    if (pixels[8] || NtGdiMaskBlt_raw(dc, 0, 1, 3, 1, dc, 0, 0, mask,
        1, 1, 0xccaa0000) != 1 || pixels[8] || pixels[9] != pixels[1] || pixels[10]) {
        fail_test(out, "MaskBlt background", 84);
    }
    if (NtGdiMaskBlt_raw(dc, 0, 2, 3, 1, dc, 0, 0, mask, 1, 1, 0xaacc0020) != 1
        || pixels[16] != pixels[0] || pixels[17] || pixels[18] != pixels[2]) {
        fail_test(out, "MaskBlt foreground", 85);
    }
    if (NtGdiMaskBlt_raw(dc, 0, 3, 3, 1, dc, 0, 0, mask, 3, 1, 0xaacc0020)
        || NtGdiMaskBlt_raw(dc, 0, 3, 3, 1, dc, 0, 0, bitmap, 0, 0, 0xaacc0020)
        || pixels[24]) {
        fail_test(out, "Invalid mask", 86);
    }
    if (NtGdiMaskBlt_raw(dc, 1, 0, 3, 1, dc, 0, 0, 0, 0, 0, 0xcc0020) != 1
        || pixels[1] != 0x80804020 || pixels[2] != 0xff654321 || pixels[3] != 0xffabcdee) {
        fail_test(out, "MaskBlt overlap", 87);
    }

    uint64_t data[12] = {0};
    data[4] = mask;
    data[5] = bitmap;
    data[10] = 5ull << 32;
    data[11] = 1;
    HANDLE icon = NtUserCreateEmptyCursorObject_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!icon || NtUserSetCursorIconDataEx_raw(icon, 0, 0, (uint64_t)data,
        0, 0, 0, 0, 0, 0, 0, 0) != 1
        || NtUserDrawIconEx_raw(dc, 0, 4, icon, 5, 2, 0, 0, 1, 0, 0, 0) != 1
        || pixels[32] != 0xffffffff || pixels[33] != 0xff000000
        || pixels[40] != 0xffffffff || pixels[41] != 0xff000000) {
        fail_test(out, "DrawIconEx mask", 88);
    }
    pixels[32] = pixels[33] = pixels[40] = pixels[41] = 0xff123456;
    if (NtGdiExcludeClipRect_raw(dc, 0, 4, 1, 6, 0, 0, 0, 0, 0, 0, 0) != 3
        || NtUserDrawIconEx_raw(dc, 0, 4, icon, 5, 2, 0, 0, 1, 0, 0, 0) != 1
        || pixels[32] != 0xff123456 || pixels[33] != 0xff000000
        || pixels[40] != 0xff123456 || pixels[41] != 0xff000000
        || NtGdiExtSelectClipRgn_raw(dc, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 2) {
        fail_test(out, "DrawIconEx clip", 120);
    }

    HANDLE src = NtGdiCreateCompatibleDC_raw(dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBitmap_raw(src, mask, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSetTextColor_raw(dc, 0x030201, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSetBkColor_raw(dc, 0x0c0b0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (NtGdiStretchBlt_raw(dc, 0, 6, 4, 1, src, 0, 0, 2, 1, 0xcc0020, 0) != 1
        || pixels[48] != 0x0a0b0c || pixels[49] != 0x0a0b0c
        || pixels[50] != 0x010203 || pixels[51] != 0x010203) {
        fail_test(out, "StretchBlt mono expansion", 89);
    }

    NtGdiSetTextColor_raw(dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSetBkColor_raw(dc, 0xffffff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    pixels[56] = 0x00123456;
    pixels[57] = 0;
    if (NtGdiStretchBlt_raw(dc, 0, 7, 2, 1, src, 0, 0, 2, 1, 0xbb0226, 0) != 1
        || pixels[56] != 0xff123456 || pixels[57] != 0xffffffff
        || NtGdiStretchBlt_raw(dc, 0, 7, 2, 1, dc, 0, 0, 2, 1, 0x8800c6, 0) != 1
        || pixels[56] != (0xff123456 & pixels[0]) || pixels[57] != pixels[1]) {
        fail_test(out, "StretchBlt MERGEPAINT and SRCAND", 90);
    }

    pixels[0] = 0x000a0b0c;
    if (NtGdiStretchBlt_raw(window_dc, 356, 32, 1, 1, dc, 0, 0, 1, 1, 0xcc0020, 0) != 1
        || NtGdiStretchBlt_raw(dc, 7, 7, 1, 1, window_dc, 356, 32, 1, 1, 0xcc0020, 0) != 1
        || pixels[63] != 0xff0a0b0c || pixels[0] != 0x000a0b0c) {
        fail_test(out, "Window SRCCOPY opacity", 91);
    }
    pixels[43] = 0x12345678;
    if (NtGdiStretchBlt_raw(dc, -1, 5, 3, 1, dc, 0, 0, 3, 1, 0xcc0020, 0) != 1
        || pixels[40] != pixels[1] || pixels[41] != pixels[2]
        || NtGdiStretchBlt_raw(dc, 3, 5, 3, 1, dc, -1, 0, 3, 1, 0xcc0020, 0) != 1
        || pixels[43] != 0x12345678 || pixels[44] != pixels[0] || pixels[45] != pixels[1]
        || NtGdiStretchBlt_raw(dc, 0, 0, -1, 1, dc, 0, 0, 1, 1, 0xcc0020, 0)
        || NtGdiStretchBlt_raw(dc, 0, 0, 1, 1, dc, 0, 0, 1, -1, 0xcc0020, 0)) {
        fail_test(out, "StretchBlt clipping and unsupported mirroring", 92);
    }

    uint32_t header[10] = {40, 2, (uint32_t)-1, 0x200001, 0, 0, 0, 0, 0, 0};
    uint32_t clear[2] = {0x00010203, 0x00112233};
    if (NtGdiSetDIBitsToDeviceInternal_raw(window_dc, 354, 32, 2, 1, 0, 0, 0, 1,
        (uint64_t)clear, (uint64_t)header, 0, sizeof(clear), sizeof(header), 1) != 1
        || NtGdiMaskBlt_raw(window_dc, 354, 32, 2, 1, dc, 0, 0, mask, 0, 0, 0xccaa0000) != 1
        || NtGdiStretchBlt_raw(dc, 6, 6, 2, 1, window_dc, 354, 32, 2, 1, 0xcc0020, 0) != 1
        || pixels[54] != clear[0] || pixels[55] != 0xff804020) {
        fail_test(out, "MaskBlt transparent destination", 93);
    }

    pixels[0] = 0x80402010;
    pixels[1] = 0xff402011;
    pixels[2] = 0x00402010;
    pixels[3] = 0xffffffff;
    NtGdiSetBkColor_raw(dc, 0x102040, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!NtGdiBitBlt_raw(src, 0, 0, 4, 1, dc, 0, 0, 0xcc0020, 0xffffffff, 0, 0)) {
        fail_test(out, "BitBlt to monochrome", 107);
    }
    NtGdiSetBkColor_raw(dc, 0xffffff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!NtGdiStretchBlt_raw(dc, 0, 6, 4, 1, src, 0, 0, 4, 1, 0xcc0020, 0)
        || pixels[48] != 0xffffff || pixels[49] || pixels[50] != 0xffffff || pixels[51]) {
        fail_test(out, "BitBlt source background match", 108);
    }
}

static void check_queue(HANDLE h_out, HANDLE parent, HANDLE child) {
    uint64_t msg[6] = {0};
    NtUserPostMessage_raw(child, 0x8004, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (queue_status(0x0108) != 0x01080108 || take_queue_status(0x0008) != 0x00080008 ||
        queue_status(0x0108) != 0x01080100 || take_queue_status(0x0108) != 0x01080100 ||
        queue_status(0x0108) != 0x01080000 || !peek(msg, child, 0x8004, 0x8004, 1)) {
        fail_test(h_out, "GetQueueStatus changed bits or removed a posted message", 75);
    }
    int64_t wait_for_timer = -300000;
    if (NtUserSetTimer_raw(child, 5, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 5 ||
        NtDelayExecution_raw(0, (uint64_t)&wait_for_timer, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        queue_status(0x0010) != 0x00100010 || take_queue_status(0x0010) != 0x00100010 ||
        queue_status(0x0010) != 0x00100000 || !peek(msg, child, 0x0113, 0x0113, 1) ||
        msg[1] != 0x0113 || msg[2] != 5 ||
        NtUserKillTimer_raw(child, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1) {
        fail_test(h_out, "GetQueueStatus changed delivery of a due timer", 76);
    }
    write_msg(h_out, "[PASS] GetQueueStatus clears requested new bits without removing messages\n");
    NtUserPostMessage_raw(child, 0x8001, 17, 23, 0, 0, 0, 0, 0, 0, 0, 0);
    if (queue_status(0x0108) != 0x01080108 || !peek(msg, 0, 0, 0, 0) ||
        msg[0] != child || msg[1] != 0x8001 || msg[2] != 17 || msg[3] != 23) {
        fail_test(h_out, "Posted message did not precede paint", 55);
    }
    if (queue_status(0x0108) != 0x01080000 || wait_input(0x0008, 0) != 0x102 ||
        wait_input(0x0008, 4) != 0 || !peek(msg, parent, 0, 0, 0) || msg[0] != child) {
        fail_test(h_out, "Seen input woke a new-input wait or disappeared", 56);
    }
    NtUserPostMessage_raw(0, 0x8002, 29, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (peek(msg, 0, 0, 0, 0x1C070000) || wait_input(0x0008, 0) != 0 ||
        peek(msg, 0, 0x8003, 0x8003, 1) ||
        queue_status(0x0108) != 0x01080100) {
        fail_test(h_out, "Filtered peek lost QS_ALLPOSTMESSAGE", 57);
    }
    if (!peek(msg, ~0ULL, 0, 0, 1) || msg[0] || msg[1] != 0x8002 ||
        !peek(msg, parent, 0, 0, 1) || msg[0] != child || msg[1] != 0x8001 ||
        queue_status(0x0108) || !peek(msg, 0, 0, 0, 0x00200001) || msg[1] != 0x000F) {
        fail_test(h_out, "Thread, child or paint removal failed", 58);
    }
    if (!NtUserPostMessage_raw(child, 0x8005, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        !peek(msg, child, 0x8005, 0x8005, 0)) {
        fail_test(h_out, "Could not peek at posted message", 109);
    }
    uint32_t message_time = (uint32_t)msg[4];
    if (NtDelayExecution_raw(0, (uint64_t)&wait_for_timer, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        !peek(msg, child, 0x8005, 0x8005, 1) || (uint32_t)msg[4] != message_time) {
        fail_test(h_out, "Peeking changed the queued message time", 110);
    }
    write_msg(h_out, "[PASS] Queued message time survives repeated retrieval\n");
    if (!NtUserPostMessage_raw(child, 0x0202, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        queue_status(0x010c) != 0x01080108 ||
        peek(msg, child, 0x0202, 0x0202, 0x1c070001) ||
        !peek(msg, child, 0x0202, 0x0202, 1)) {
        fail_test(h_out, "Posted mouse message counted as input", 112);
    }
    write_msg(h_out, "[PASS] Posted mouse messages keep posted queue semantics\n");
    NtUserPostQuitMessage_raw(31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!peek(msg, 0, 0x8001, 0x8001, 1) || msg[1] != 0x0012 || msg[2] != 31) {
        fail_test(h_out, "Message range hid WM_QUIT", 59);
    }
    unsigned quits = 0;
    for (int i = 0; i < 16; ++i) {
        if (!peek(msg, 0, 0, 0, 0)) continue;
        if (msg[1] != 0x0012 || ++quits > 1 || !peek(msg, 0, 0, 0, 0) ||
            msg[1] != 0x0012 || !peek(msg, 0, 0, 0, 1) || msg[1] != 0x0012) {
            fail_test(h_out, "Headless WM_QUIT retention or removal failed", 60);
        }
    }
}

static void raw_worker_entry(void* arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (teb && *(uint8_t**)(teb + 0x30) == teb) {
        *(volatile uint32_t*)arg = 0x6570u;
    }
    NtTerminateThread_raw((uint64_t)-2LL, 0x77u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static uint64_t schedule_notification(HANDLE hwnd) {
    return NtUserScheduleDispatchNotification_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

struct schedule_probe {
    HANDLE hwnd;
    volatile uint64_t result;
};

static void schedule_worker(void* arg) {
    struct schedule_probe* probe = arg;
    probe->result = schedule_notification(probe->hwnd);
    NtTerminateThread_raw((uint64_t)-2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static uint64_t current_teb(void) {
    uint64_t value;
    __asm__ volatile("mov %0, x18" : "=r"(value));
    return value;
}

static HANDLE callback_hwnd;
static volatile uint64_t callback_owner;
static volatile uint64_t callback_sender;
static volatile uint64_t callback_thread;
static volatile uint32_t callback_count;

static void callback_result(HANDLE hwnd, uint32_t msg, uint64_t data, uint64_t result) {
    if (hwnd != callback_hwnd || msg != 0x401 || data != 0x1122334455667788ULL ||
        result != 0x7a6b5c4d11223344ULL) return;
    callback_thread = current_teb();
    ++callback_count;
}

static uint64_t send_callback(void) {
    volatile uint64_t info[] = {(uint64_t)callback_result, 0x1122334455667788ULL};
    uint64_t ok = NtUserMessageCall_raw(callback_hwnd, 0x401, 0, 0,
        (uint64_t)info, 0x2b8, 0, 0, 0, 0, 0, 0);
    info[0] = 0;
    info[1] = 0;
    return ok;
}

static uint64_t wait_for_callback(void) {
    return NtUserMsgWaitForMultipleObjectsEx_raw(0, 0, 3000, 0x40, 4,
        0, 0, 0, 0, 0, 0, 0);
}

static void callback_worker(void* arg) {
    (void)arg;
    callback_sender = current_teb();
    if (send_callback() && !wait_for_callback())
        NtUserWaitMessage_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtTerminateThread_raw((uint64_t)-2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static void check_callbacks(HANDLE out, HANDLE hwnd) {
    callback_hwnd = hwnd;
    uint64_t owner = current_teb();
    if (send_callback() != 1 || callback_count != 1 || callback_owner != owner ||
        callback_thread != owner || queue_status(0x40)) {
        fail_test(out, "Same-thread callback was not immediate", 70);
    }
    callback_owner = 0;
    HANDLE worker = 0;
    uint64_t msg[6] = {0};
    if (NtCreateThreadEx_raw((uint64_t)&worker, 0x1fffff, 0, (uint64_t)-1,
        (uint64_t)callback_worker, 0, 0, 0, 0, 0, 0, 0) || wait_for_callback() ||
        take_queue_status(0x40) != 0x00400040 || queue_status(0x40) != 0x00400000 ||
        peek(msg, hwnd, 0x401, 0x401, 0x04070001) || callback_owner ||
        peek(msg, hwnd, 0x401, 0x401, 0x00400000) || callback_owner != owner ||
        queue_status(0x40) ||
        NtWaitForSingleObject_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        callback_count != 2 || callback_sender == owner || callback_thread != callback_sender) {
        fail_test(out, "Cross-thread callback or queue status failed", 71);
    }
    NtClose_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    write_msg(out, "[PASS] SendMessageCallback owner, reply, mask and 64-bit result\n");
}


static HANDLE retry_peer;
static volatile uint64_t retry_result;
static volatile uint64_t peer_result;

static uint64_t schedule_window_proc(HANDLE hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    if (msg == 0x0081) return 1;
    if (msg == 0x401 && hwnd == callback_hwnd) {
        callback_owner = current_teb();
        return 0x7a6b5c4d11223344ULL;
    }
    if (msg == 0x0113 && wp == 1 && lp == 0) return 0x3157;
    if (msg == 0x0060 && wp == 7 && lp == 0) {
        if (retry_peer) {
            peer_result = schedule_notification(retry_peer);
            retry_result = schedule_notification(hwnd);
        }
        return 0x3158;
    }
    return 0;
}

static volatile uint64_t probe_items;

static uint64_t probe_window_proc(HANDLE hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    (void)hwnd;
    if (msg == 0x0081) return 1;
    if (msg == 0x0202 || msg == 0x1003) return wp ^ lp;
    if (msg == 0x102f) {
        probe_items = wp;
        return 1;
    }
    if (msg == 0x1004) return probe_items;
    return 0;
}

static HANDLE create_probe_window(const char* class_a, const char* title, HANDLE parent) {
    uint16_t wide[48];
    unsigned len = 0;
    for (; class_a[len]; ++len) wide[len] = (uint8_t)class_a[len];
    wide[len] = 0;
    uint64_t wc[10] = {sizeof(wc), (uint64_t)probe_window_proc};
    wc[8] = (uint64_t)wide;
    if (!NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) return 0;
    unsigned title_len = 0;
    for (; title[title_len]; ++title_len) {}
    LARGE_STRING cls = {len, 0x80000000u | (len + 1), (uint64_t)class_a};
    LARGE_STRING name = {title_len, 0x80000000u | (title_len + 1), (uint64_t)title};
    return NtUserCreateWindowEx_raw(0, (uint64_t)&cls, 0, (uint64_t)&name,
        parent ? 0x40000000 : 0, 0, 0, 0, 0, parent, 0, 0);
}

typedef uint64_t (*ProbeWindowProc)(HANDLE hwnd, uint32_t msg, uint64_t wp, uint64_t lp);

static ProbeWindowProc get_guest_wndproc(const uint8_t* conn, HANDLE hwnd) {
    uint64_t table = 0;
    __builtin_memcpy(&table, conn + 0x10, sizeof(table));
    const uint64_t wnd = *(const uint64_t*)(table + ((hwnd & 0xffff) * 32));
    return (ProbeWindowProc)*(const uint64_t*)(wnd + 0x78);
}

static void check_wndproc_probe(HANDLE out, const uint8_t* conn) {
    HANDLE start = create_probe_window("Start", "", 0);
    HANDLE folder = create_probe_window("Probe!SysListView32", "FolderView", 0);
    if (!start || !folder) fail_test(out, "WndProc fixture creation failed", 68);
    ProbeWindowProc start_proc = get_guest_wndproc(conn, start);
    ProbeWindowProc folder_proc = get_guest_wndproc(conn, folder);
    if (!start_proc || !folder_proc ||
        start_proc(start, 0x0202, 0x1234, 0x5678) != 0x444c ||
        folder_proc(folder, 0x102f, 3, 0) != 1 ||
        folder_proc(folder, 0x000f, 0, 0) != 0 ||
        folder_proc(folder, 0x0202, 1, 2) != 3 ||
        folder_proc(folder, 0x1004, 0, 0) != 3) {
        fail_test(out, "Direct guest WndProc arguments or return changed", 69);
    }
    write_msg(out, "[PASS] Direct guest WndProc arguments and returns preserved\n");
}

static int utf16_matches(const uint16_t* value, const uint16_t* expected, unsigned len) {
    if (!value) return 0;
    for (unsigned i = 0; i < len; ++i) {
        if (value[i] != expected[i]) return 0;
    }
    return value[len] == 0;
}

static void check_get_class_info_ex(HANDLE out, uint8_t* teb) {
    static const uint16_t cls_name[] = {
        'G','I','P','r','o','b','e','C','l','a','s','s',0
    };
    static const uint16_t menu_name[] = {
        'G','I','P','r','o','b','e','M','e','n','u',0
    };
    static const uint16_t missing_name[] = {
        'G','I','M','i','s','s','i','n','g',0
    };
    uint64_t wc[10] = {0};
    wc[0] = (0x0003ull << 32) | 80ull;
    wc[1] = (uint64_t)probe_window_proc;
    wc[2] = (0x1111ull << 32) | 0x2222ull;
    wc[3] = 0x123456789abcull;
    wc[4] = 0x111;
    wc[5] = 0x222;
    wc[6] = 0x333;
    wc[7] = (uint64_t)menu_name;
    wc[8] = (uint64_t)cls_name;
    wc[9] = 0x444;
    uint64_t atom = NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    if (!atom) fail_test(out, "GetClassInfoEx setup RegisterClassExWOW failed", 180);
    UNICODE_STRING us = {
        (USHORT)((sizeof(cls_name) - 2)), (USHORT)sizeof(cls_name),
        0, (uint64_t)cls_name
    };
    uint64_t info[10];
    for (int i = 0; i < 10; ++i) info[i] = 0xA5A5A5A5A5A5A5A5ull;
    uint64_t menu_out = 0x5555555555555555ull;
    volatile uint32_t* last_error = (volatile uint32_t*)(teb + 0x68);
    *last_error = 0x1234u;
    uint64_t got = NtUserGetClassInfoEx_raw(0x123456789abcull, (uint64_t)&us,
        (uint64_t)info, (uint64_t)&menu_out, 0, 0, 0, 0, 0, 0, 0, 0);
    const uint8_t* raw = (const uint8_t*)info;
    if (got != atom ||
        *(const uint32_t*)(raw + 0) != 80u ||
        *(const uint32_t*)(raw + 4) != 0x0003u ||
        *(const uint64_t*)(raw + 8) != (uint64_t)probe_window_proc ||
        *(const int32_t*)(raw + 16) != 0x2222 ||
        *(const int32_t*)(raw + 20) != 0x1111 ||
        *(const uint64_t*)(raw + 24) != 0x123456789abcull ||
        *(const uint64_t*)(raw + 32) != 0x111ull ||
        *(const uint64_t*)(raw + 40) != 0x222ull ||
        *(const uint64_t*)(raw + 48) != 0x333ull ||
        *(const uint64_t*)(raw + 56) != menu_out ||
        *(const uint64_t*)(raw + 64) == 0 ||
        *(const uint64_t*)(raw + 72) != 0x444ull ||
        !utf16_matches((const uint16_t*)*(const uint64_t*)(raw + 64),
            cls_name, (unsigned)(sizeof(cls_name) / 2 - 1)) ||
        !utf16_matches((const uint16_t*)*(const uint64_t*)(raw + 56),
            menu_name, (unsigned)(sizeof(menu_name) / 2 - 1))) {
        fail_test(out, "GetClassInfoEx hit output fields mismatch", 181);
    }
    for (int i = 0; i < 10; ++i) info[i] = 0xA5A5A5A5A5A5A5A5ull;
    menu_out = 0x5555555555555555ull;
    *last_error = 0x1234u;
    got = NtUserGetClassInfoEx_raw(0, (uint64_t)&us, (uint64_t)info,
        (uint64_t)&menu_out, 0, 0, 0, 0, 0, 0, 0, 0);
    if (got != atom || *(const uint64_t*)(raw + 24) != 0 ||
        *(const uint64_t*)(raw + 56) != menu_out ||
        !utf16_matches((const uint16_t*)menu_out, menu_name,
            (unsigned)(sizeof(menu_name) / 2 - 1))) {
        fail_test(out, "GetClassInfoEx NULL instance echo mismatch", 182);
    }
    UNICODE_STRING us_missing = {
        (USHORT)(sizeof(missing_name) - 2), (USHORT)sizeof(missing_name),
        0, (uint64_t)missing_name
    };
    for (int i = 0; i < 10; ++i) info[i] = 0xA5A5A5A5A5A5A5A5ull;
    menu_out = 0x5555555555555555ull;
    *last_error = 0x1234u;
    got = NtUserGetClassInfoEx_raw(0x123456789abcull, (uint64_t)&us_missing,
        (uint64_t)info, (uint64_t)&menu_out, 0, 0, 0, 0, 0, 0, 0, 0);
    if (got != 0 || *last_error != 1410u || menu_out != 0x5555555555555555ull ||
        info[0] != 0xA5A5A5A5A5A5A5A5ull) {
        fail_test(out, "GetClassInfoEx miss LastError/output mismatch", 183);
    }
    *last_error = 0;
    got = NtUserGetClassInfoEx_raw(0x123456789abcull, (uint64_t)&us,
        (uint64_t)1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (got != 0 || *last_error != 998u) {
        fail_test(out, "GetClassInfoEx invalid WNDCLASSEX buffer check failed", 184);
    }
    *last_error = 0;
    got = NtUserGetClassInfoEx_raw(0x123456789abcull, 0, (uint64_t)info, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    if (got != 0 || *last_error != 87u) {
        fail_test(out, "GetClassInfoEx NULL class name error check failed", 185);
    }
    write_msg(out, "[PASS] GetClassInfoEx null LastError and class/menu outputs\n");
}

static void read_window_canvas(HANDLE out, HANDLE wnd_dc, uint32_t* px) {
    HANDLE mem_dc = NtGdiCreateCompatibleDC_raw(wnd_dc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint8_t bmi[40] = {0};
    *(uint32_t*)(bmi + 0) = 40;
    *(int32_t*)(bmi + 4) = 8;
    *(int32_t*)(bmi + 8) = -8;
    *(uint16_t*)(bmi + 12) = 1;
    *(uint16_t*)(bmi + 14) = 32;
    uint64_t bits = 0;
    HANDLE dib = NtGdiCreateDIBSection_raw(wnd_dc, 0, 0, (uint64_t)bmi, 0, 0, 0, 0,
        (uint64_t)&bits, 0, 0, 0);
    if (!mem_dc || !dib || !bits) fail_test(out, "Erase probe DIB setup failed", 189);
    NtGdiSelectBitmap_raw(mem_dc, dib, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!NtGdiBitBlt_raw(mem_dc, 0, 0, 8, 8, wnd_dc, 0, 0, 0x00CC0020u,
            0, 0, 0)) fail_test(out, "Erase probe BitBlt failed", 190);
    for (int i = 0; i < 64; ++i) px[i] = 0;
    if (NtGdiGetDIBitsInternal_raw(mem_dc, dib, 0, 8, (uint64_t)px, (uint64_t)bmi,
            0, 64 * sizeof(uint32_t), 40, 0, 0, 0) != 8)
        fail_test(out, "Erase probe GetDIBits failed", 191);
}

static void check_wm_erase_background(HANDLE out) {
    static const uint16_t null_name[] = {'N','u','l','l','B','r','u','s','h','P','r','o','b','e',0};
    static const uint16_t white_name[] = {'W','h','i','t','e','B','r','u','s','h','P','r','o','b','e',0};
    const uint16_t* names[2] = {null_name, white_name};
    uint64_t brushes[2] = {
        NtGdiGetStockObject_raw(5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        NtGdiGetStockObject_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    };
    uint32_t expect[2] = {0x00FF00FFu, 0x00FFFFFFu};
    if (!brushes[0] || !brushes[1])
        fail_test(out, "Erase probe stock brush lookup failed", 186);
    for (int i = 0; i < 2; ++i) {
        uint64_t wc[10] = {0};
        wc[0] = 80;
        wc[1] = (uint64_t)probe_window_proc;
        wc[6] = brushes[i];
        wc[8] = (uint64_t)names[i];
        uint64_t atom = NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0);
        if (!atom) fail_test(out, "Erase probe class registration failed", 187);
        HANDLE win = NtUserCreateWindowEx_raw(0, atom, 0, 0,
            0, 20, 20, 8, 8, 0, 0, 0);
        HANDLE dc = win ? NtUserGetDC_raw(win, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) : 0;
        if (!win || !dc) fail_test(out, "Erase probe window/DC creation failed", 188);
        uint64_t brush = NtGdiCreateSolidBrush_raw(0x00FF00FFu, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        struct {
            int32_t x;
            int32_t y;
            int32_t cx;
            int32_t cy;
            HANDLE hbr;
        } poly = {0, 0, 8, 8, brush};
        NtGdiPolyPatBlt_raw(dc, 0x00F00021u, (uint64_t)&poly, 1, 0, 0, 0, 0, 0, 0, 0, 0);
        uint32_t px[64] = {0};
        read_window_canvas(out, dc, px);
        if ((px[0] & 0x00FFFFFFu) != 0x00FF00FFu)
            fail_test(out, "Erase probe initial paint failed", 192);
        uint64_t erased = NtUserMessageCall_raw(win, 0x0014u, dc, 0, 0, 0x029eu,
            0, 0, 0, 0, 0, 0);
        if (erased != 1) fail_test(out, "Erase probe WM_ERASEBKGND failed", 193);
        read_window_canvas(out, dc, px);
        for (int j = 0; j < 64; ++j) {
            if ((px[j] & 0x00FFFFFFu) != expect[i])
                fail_test(out, "WM_ERASEBKGND brush behavior mismatch", 194);
        }
    }
    write_msg(out, "[PASS] WM_ERASEBKGND honors NULL_BRUSH and opaque class brushes\n");
}

static const uint64_t probe_list = 0xffff100000000002ULL;

typedef struct {
    ProbeWindowProc proc;
    HANDLE window;
    volatile uint64_t result;
} FolderProbe;

static void folder_probe_worker(void* arg) {
    FolderProbe* probe = arg;
    probe->result = probe->proc(probe->window, 0x1003, 0x700, probe_list);
}

static uint64_t replacement_folder_proc(HANDLE hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    return probe_window_proc(hwnd, msg, wp, lp) + 1;
}

static void check_folder_imagelist_probe(HANDLE out, const uint8_t* conn) {
    HANDLE defview = create_probe_window("SHELLDLL_DefView", "", 0);
    HANDLE other = create_probe_window("OtherView", "", 0);
    if (!defview || !other) fail_test(out, "Folder probe parents", 160);
    HANDLE folder = create_probe_window("Owner!SysListView32", "FolderView", defview);
    HANDLE wrong = create_probe_window("Owner!NotSysListView32", "FolderView", defview);
    HANDLE unrelated = create_probe_window("Other!SysListView32", "FolderView", other);
    if (!folder || !wrong || !unrelated) fail_test(out, "Folder probe windows", 161);

    ProbeWindowProc proc = get_guest_wndproc(conn, folder);
    ProbeWindowProc wrong_proc = get_guest_wndproc(conn, wrong);
    ProbeWindowProc unrelated_proc = get_guest_wndproc(conn, unrelated);
    if (!proc || !wrong_proc || !unrelated_proc ||
        wrong_proc(wrong, 0x1003, 0x701, probe_list) != (0x701 ^ probe_list) ||
        unrelated_proc(unrelated, 0x1003, 0x702, probe_list) != (0x702 ^ probe_list) ||
        proc(folder, 0x1002, 0x703, probe_list) != 0) {
        fail_test(out, "Folder probe control arguments", 162);
    }

    if (NtUserSetParent_raw(folder, other, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != defview ||
        proc(folder, 0x1003, 0x704, probe_list) != (0x704 ^ probe_list) ||
        NtUserSetParent_raw(folder, defview, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != other) {
        fail_test(out, "Folder probe parent change", 163);
    }

    if (NtUserSetWindowLongPtr_raw(folder, (uint64_t)-4, (uint64_t)replacement_folder_proc,
        0, 0, 0, 0, 0, 0, 0, 0, 0) != (uint64_t)probe_window_proc ||
        proc(folder, 0x1003, 0x705, probe_list) != (0x705 ^ probe_list) ||
        NtUserSetWindowLongPtr_raw(folder, (uint64_t)-4, (uint64_t)probe_window_proc,
        0, 0, 0, 0, 0, 0, 0, 0, 0) != (uint64_t)replacement_folder_proc) {
        fail_test(out, "Folder probe replaced procedure", 166);
    }

    FolderProbe probe = {proc, folder, 0};
    HANDLE worker = 0;
    if (NtCreateThreadEx_raw((uint64_t)&worker, 0x1fffff, 0, (uint64_t)-1,
        (uint64_t)folder_probe_worker, (uint64_t)&probe, 0, 0, 0, 0, 0, 0) ||
        !worker || NtWaitForSingleObject_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        probe.result != (0x700 ^ probe_list)) {
        fail_test(out, "Folder probe worker", 164);
    }
    NtClose_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    for (uint64_t i = 0; i < 20; ++i) {
        uint64_t slot = i % 4;
        uint64_t list = i == 1 ? 0 : probe_list + i;
        if (proc(folder, 0x1003, slot, list) != (slot ^ list)) {
            fail_test(out, "Folder probe arguments or return changed", 165);
        }
    }
    write_msg(out, "[PASS] FolderView passive image-list calls preserve arguments and returns\n");
}

static HANDLE check_schedule_branch(HANDLE h_out, HANDLE ordinary) {
    static const uint16_t class_w[] = {
        'S','y','s','t','e','m','U','s','e','r','A','d','a','p','t','e','r',
        'W','i','n','d','o','w','C','l','a','s','s',0
    };
    static const char class_a[] = "SystemUserAdapterWindowClass";
    uint64_t wc[10] = {sizeof(wc), (uint64_t)schedule_window_proc};
    wc[8] = (uint64_t)class_w;
    if (!NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Schedule test class registration failed", 63);
    }
    LARGE_STRING cls = {sizeof(class_a) - 1, 0x80000000u | sizeof(class_a), (uint64_t)class_a};
    HANDLE normal = NtUserCreateWindowEx_raw(0, (uint64_t)&cls, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE adapter = NtUserCreateWindowEx_raw(0, (uint64_t)&cls, 0, 0,
        0, 0, 0, 0, 0, (uint64_t)-3, 0, 0);
    if (!normal || !adapter || schedule_notification(normal) != 1 ||
        schedule_notification(ordinary) != 1 || schedule_notification(0) != 1) {
        fail_test(h_out, "Schedule selection affected another target", 64);
    }
    struct schedule_probe probe = {adapter, 0};
    HANDLE worker = 0;
    if (NtCreateThreadEx_raw((uint64_t)&worker, 0x1fffff, 0, (uint64_t)-1,
        (uint64_t)schedule_worker, (uint64_t)&probe, 0, 0, 0, 0, 0, 0) ||
        NtWaitForSingleObject_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        probe.result != 1) {
        fail_test(h_out, "Schedule selection affected a foreign owner", 65);
    }
    NtClose_raw(worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint64_t msg[6] = {0};
    uint64_t result = schedule_notification(adapter);
    if (result == 2) {
        int64_t delay = -300000;
        if (NtUserSetTimer_raw(adapter, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1 ||
            NtDelayExecution_raw(0, (uint64_t)&delay, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
            !peek(msg, adapter, 0x0113, 0x0113, 1) || msg[0] != adapter ||
            msg[1] != 0x0113 || msg[2] != 1 || msg[3] != 0 ||
            NtUserDispatchMessage_raw((uint64_t)msg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0x3157 ||
            NtUserKillTimer_raw(adapter, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1) {
            fail_test(h_out, "Schedule timer was not delivered", 66);
        }
        write_msg(h_out, "[PASS] CoreMessaging timer branch delivered WM_TIMER\n");
    } else {
        if (result != 1 ||
            NtUserMessageCall_raw(adapter, 0x0060, 7, 0, 0, 0x02b8, 0, 0, 0, 0, 0, 0) != 1 ||
            !peek(msg, adapter, 0x0060, 0x0060, 1) || msg[0] != adapter ||
            msg[1] != 0x0060 || msg[2] != 7 || msg[3] != 0 ||
            NtUserDispatchMessage_raw((uint64_t)msg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0x3158) {
            fail_test(h_out, "Schedule immediate path changed", 67);
        }
        retry_peer = NtUserCreateWindowEx_raw(0, (uint64_t)&cls, 0, 0,
            0, 0, 0, 0, 0, (uint64_t)-3, 0, 0);
        uint64_t info[] = {0, 1};
        if (!retry_peer || NtUserMessageCall_raw(adapter, 0x60, 7, 0,
            (uint64_t)info, 0x2b8, 0, 0, 0, 0, 0, 0) != 1 ||
            retry_result != 2 || peer_result != 1 || schedule_notification(adapter) != 1) {
            fail_test(h_out, "CoreMessaging retry scope", 141);
        }
        for (uint64_t wp = 5; wp <= 6; ++wp) {
            uint64_t lp = wp == 5 ? 4 : 0;
            if (NtUserMessageCall_raw(adapter, 0x60, wp, lp,
                (uint64_t)info, 0x2b8, 0, 0, 0, 0, 0, 0) != 1 ||
                !peek(msg, adapter, 0x60, 0x60, 1) || msg[2] != wp || msg[3] != lp) {
                fail_test(h_out, "CoreMessaging queued notification changed", 142);
            }
        }
        info[1] = 2;
        retry_result = peer_result = 0;
        if (NtUserMessageCall_raw(adapter, 0x60, 7, 0,
            (uint64_t)info, 0x2b8, 0, 0, 0, 0, 0, 0) != 1 ||
            retry_result || peer_result || !peek(msg, adapter, 0x60, 0x60, 1) ||
            msg[2] != 7 || msg[3] != 0) {
            fail_test(h_out, "Unrelated callback data triggered CoreMessaging retry", 143);
        }
        write_msg(h_out, "[PASS] Only a same-window CoreMessaging callback retry yielded\n");
    }
    return normal;
}

__attribute__((section(".text.entry")))
void GuiTestEntry(void* peb_arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    uint8_t* peb = *(uint8_t**)(teb + 0x60);
    uint8_t* params = *(uint8_t**)(peb + 0x20);
    HANDLE h_out = *(HANDLE*)(params + 0x28);

    if (peb != (uint8_t*)peb_arg) {
        fail_test(h_out, "TEB->PEB mismatch in GUI test", 1);
    }

    volatile uint32_t worker_cookie = 0;
    HANDLE h_worker = 0;
    if ((NTSTATUS)NtCreateThreadEx_raw((uint64_t)&h_worker, 0x1FFFFFu, 0, (uint64_t)-1LL,
        (uint64_t)raw_worker_entry, (uint64_t)&worker_cookie, 0, 0, 0, 0, 0, 0) != 0 || !h_worker) {
        fail_test(h_out, "NtCreateThreadEx failed", 18);
    }
    if ((NTSTATUS)NtWaitForSingleObject_raw(h_worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        worker_cookie != 0x6570u) {
        fail_test(h_out, "NtCreateThreadEx worker sync mismatch", 19);
    }
    NtClose_raw(h_worker, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint16_t key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','U','s','e','r','\\',
        'S','-','1','-','5','-','1','8','\\','S','o','f','t','w','a','r','e','\\',
        'w','i','n','D','r','o','i','d', 0
    };
    UNICODE_STRING us_key = { 41 * 2, 42 * 2, 0, (uint64_t)key_path };
    OBJECT_ATTRIBUTES oa_key = { sizeof(OBJECT_ATTRIBUTES), 0, 0, (uint64_t)&us_key, 0x40u, 0, 0, 0 };
    HANDLE h_reg = 0;
    ULONG disp = 0;
    if ((NTSTATUS)NtCreateKey_raw((uint64_t)&h_reg, 0xF003Fu, (uint64_t)&oa_key, 0, 0, 0,
        (uint64_t)&disp, 0, 0, 0, 0, 0) != 0 || !h_reg) {
        fail_test(h_out, "NtCreateKey HKCU overlay failed", 30);
    }
    uint16_t val_name[] = { 'B','u','i','l','d', 0 };
    UNICODE_STRING us_val = { 5 * 2, 6 * 2, 0, (uint64_t)val_name };
    uint32_t reg_dw = 0x20260700u;
    if ((NTSTATUS)NtSetValueKey_raw(h_reg, (uint64_t)&us_val, 0, 4u,
        (uint64_t)&reg_dw, sizeof(reg_dw), 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtSetValueKey failed", 31);
    }
    uint8_t kv_buf[32];
    for (int i = 0; i < 32; ++i) kv_buf[i] = 0;
    ULONG kv_ret = 0;
    if ((NTSTATUS)NtQueryValueKey_raw(h_reg, (uint64_t)&us_val, 2u,
        (uint64_t)kv_buf, sizeof(kv_buf), (uint64_t)&kv_ret, 0, 0, 0, 0, 0, 0) != 0 ||
        *(uint32_t*)(kv_buf + 12) != 0x20260700u) {
        fail_test(h_out, "NtQueryValueKey COW round-trip mismatch", 32);
    }
    if ((NTSTATUS)NtDeleteValueKey_raw(h_reg, (uint64_t)&us_val, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtDeleteValueKey failed", 33);
    }
    NtClose_raw(h_reg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    HANDLE hiocp = 0;
    if ((NTSTATUS)NtCreateIoCompletion_raw((uint64_t)&hiocp, 0x1F0003u, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !hiocp) {
        fail_test(h_out, "NtCreateIoCompletion failed", 20);
    }
    if ((NTSTATUS)NtSetIoCompletion_raw(hiocp, 0x4142ULL, 0x9988ULL, 0, 64, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtSetIoCompletion failed", 21);
    }
    uint64_t out_key = 0;
    uint64_t out_apc = 0;
    IO_STATUS_BLOCK out_iosb = {0};
    if ((NTSTATUS)NtRemoveIoCompletion_raw(hiocp, (uint64_t)&out_key, (uint64_t)&out_apc, (uint64_t)&out_iosb, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        out_key != 0x4142ULL || out_apc != 0x9988ULL || out_iosb.Information != 64) {
        fail_test(h_out, "NtRemoveIoCompletion FIFO mismatch", 22);
    }

    HANDLE hwf = 0;
    if ((NTSTATUS)NtCreateWorkerFactory_raw((uint64_t)&hwf, 0xF00FFu, 0, hiocp, (uint64_t)-1LL, 0x140001000ULL, 0x77ULL, 4, 0, 0, 0, 0) != 0 || !hwf) {
        fail_test(h_out, "NtCreateWorkerFactory failed", 23);
    }
    uint8_t wf_info[128];
    for (int i = 0; i < 128; ++i) wf_info[i] = 0;
    ULONG wf_ret = 0;
    if ((NTSTATUS)NtQueryInformationWorkerFactory_raw(hwf, 7, (uint64_t)wf_info, sizeof(wf_info), (uint64_t)&wf_ret, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtQueryInformationWorkerFactory failed", 24);
    }
    int32_t wf_pend = 0;
    NtShutdownWorkerFactory_raw(hwf, (uint64_t)&wf_pend, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(hwf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(hiocp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    HANDLE htimer = 0;
    int64_t due = -10000LL;
    if ((NTSTATUS)NtCreateTimer_raw((uint64_t)&htimer, 0x1F0003u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        (NTSTATUS)NtSetTimer_raw(htimer, (uint64_t)&due, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtCreateTimer/NtSetTimer failed", 25);
    }
    NtClose_raw(htimer, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint8_t user_conn[0x60];
    for (int i = 0; i < 0x60; ++i) user_conn[i] = 0;
    if (NtUserProcessConnect_raw((uint64_t)-1LL, (uint64_t)user_conn, sizeof(user_conn),
        0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtUserProcessConnect failed", 2);
    }
    NtGdiInit_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    UNICODE_STRING resource = {0, 0, 0, 32512};
    uint32_t lookup[6] = {0, 0, 1, 32, 32, 0};
    if (!NtUserFindExistingCursorIcon_raw(0, (uint64_t)&resource, (uint64_t)lookup,
        0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Stock cursor lookup failed", 61);
    }
    lookup[2] = 3;
    if (NtUserFindExistingCursorIcon_raw(0, (uint64_t)&resource, (uint64_t)lookup,
        0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Uncached icon resolved as stock cursor", 62);
    }

    HANDLE station = NtUserGetProcessWindowStation_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE desktop = NtUserGetThreadDesktop_raw(*(uint64_t*)(teb + 0x48),
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!station || !desktop || station == desktop ||
        NtUserGetThreadDesktop_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Invalid interactive desktop handles", 40);
    }
    uint16_t name[9] = {0xfeed};
    ULONG needed = 0;
    if (NtUserGetObjectInformation_raw(station, 2, (uint64_t)name, 14, (uint64_t)&needed,
            0, 0, 0, 0, 0, 0, 0) || needed != 16 || name[0] != 0xfeed) {
        fail_test(h_out, "UOI_NAME short buffer modified", 41);
    }
    const char* names[] = {"WinSta0", "Default"};
    for (int j = 0; j < 2; ++j) {
        name[8] = 0xfeed;
        if (NtUserGetObjectInformation_raw(j ? desktop : station, 2, (uint64_t)name,
                sizeof(name), (uint64_t)&needed, 0, 0, 0, 0, 0, 0, 0) != 1 ||
            needed != 16 || name[8] != 0xfeed)
            fail_test(h_out, "UOI_NAME result size mismatch", 42);
        for (int k = 0; k < 8; ++k)
            if (name[k] != names[j][k]) fail_test(h_out, "Wrong user object name", 43);
    }

    uint64_t hmenu = NtUserCreateMenu_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (hmenu == 0) {
        fail_test(h_out, "NtUserCreateMenu failed", 26);
    }

    const char title_str[] = "winDroid Win32k Test";
    LARGE_STRING ls_title = { 20, 0x80000000u | 21, (uint64_t)title_str };

    uint64_t hwnd = NtUserCreateWindowEx_raw(
        0, 0x8002, 0, (uint64_t)&ls_title,
        0x10CF0000u, 200, 120, 480, 280,
        0, hmenu, 0);
    if (hwnd == 0) {
        fail_test(h_out, "NtUserCreateWindowEx failed", 3);
    }

    NtUserCreateCaret_raw(hwnd, 0, 2, 16, 0, 0, 0, 0, 0, 0, 0, 0);
    NtUserShowCaret_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint16_t clip_txt[] = { 'O', 'K', 0 };
    uint32_t scd[2] = { 0, 1 };
    uint32_t gcd[4] = { 0, 0, 0, 0 };
    NtUserOpenClipboard_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtUserEmptyClipboard_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t hclip = NtUserConvertMemHandle_raw((uint64_t)clip_txt, sizeof(clip_txt), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtUserSetClipboardData_raw(13, hclip, (uint64_t)scd, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t got_clip = NtUserGetClipboardData_raw(13, (uint64_t)gcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtUserCloseClipboard_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (hclip == 0 || got_clip != hclip) {
        fail_test(h_out, "Win32 Clipboard round-trip failed", 27);
    }

    const char updated_str[] = "winDroid Win32k GUI Verified";
    LARGE_STRING ls_upd = { 28, 0x80000000u | 29, (uint64_t)updated_str };
    NtUserDefSetText_raw(hwnd, (uint64_t)&ls_upd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint16_t read_wbuf[64];
    for (int i = 0; i < 64; ++i) read_wbuf[i] = 0;
    uint64_t got_len = NtUserMessageCall_raw(hwnd, 0x000D, 64, (uint64_t)read_wbuf,
        0, 0, 0, 0, 0, 0, 0, 0);
    if (got_len != 28 || read_wbuf[0] != 'w' || read_wbuf[9] != 'W') {
        fail_test(h_out, "WM_GETTEXT round-trip mismatch", 4);
    }

    RECT rc_client = {0, 0, 0, 0};
    NtUserGetClientRect_raw(hwnd, (uint64_t)&rc_client, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (rc_client.right != 480 || rc_client.bottom != 280) {
        fail_test(h_out, "NtUserGetClientRect dimensions mismatch", 5);
    }

    const char btn_cls[] = "Button";
    const char btn_txt[] = "OK";
    LARGE_STRING ls_bcls = { 6, 0x80000000u | 7, (uint64_t)btn_cls };
    LARGE_STRING ls_btxt = { 2, 0x80000000u | 3, (uint64_t)btn_txt };
    uint64_t hwnd_btn = NtUserCreateWindowEx_raw(
        0, (uint64_t)&ls_bcls, 0, (uint64_t)&ls_btxt,
        0x50010001u, 350, 220, 96, 30,
        hwnd, 1, 0);
    if (hwnd_btn == 0) {
        fail_test(h_out, "NtUserCreateWindowEx child Button failed", 6);
    }

    if (NtUserGetAncestor_raw(hwnd_btn, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != hwnd ||
        NtUserGetAncestor_raw(hwnd_btn, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != hwnd) {
        fail_test(h_out, "NtUserGetAncestor mismatch", 42);
    }
    if (NtUserEnableWindow_raw(hwnd_btn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        NtUserEnableWindow_raw(hwnd_btn, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1) {
        fail_test(h_out, "NtUserEnableWindow toggle mismatch", 43);
    }
    uint64_t child_list[8] = {0};
    uint32_t child_needed = 0;
    if ((NTSTATUS)NtUserBuildHwndList_raw(0, hwnd, 1, 0, 0, 8, (uint64_t)child_list,
        (uint64_t)&child_needed, 0, 0, 0, 0) != 0 ||
        child_needed != 2 || child_list[0] != hwnd_btn || child_list[1] != 1) {
        fail_test(h_out, "NtUserBuildHwndList child enumeration mismatch", 44);
    }
    uint32_t cm_mode = 99;
    HANDLE cm_iocp = NtUserInitThreadCoreMessagingIocp2_raw(0, (uint64_t)&cm_mode,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!cm_iocp || cm_mode != 0) {
        fail_test(h_out, "NtUserInitThreadCoreMessagingIocp2 failed", 45);
    }
    NtClose_raw(cm_iocp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if ((uint32_t)NtUserMsgWaitForMultipleObjectsEx_raw(0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0) != 0x00000102u) {
        fail_test(h_out, "NtUserMsgWaitForMultipleObjectsEx zero-timeout mismatch", 46);
    }
    NtUserPostMessage_raw(hwnd, 0x000Fu, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if ((uint32_t)NtUserMsgWaitForMultipleObjectsEx_raw(0, 0, 0, 0x0008u, 0,
        0, 0, 0, 0, 0, 0, 0) != 0x00000102u ||
        (uint32_t)NtUserMsgWaitForMultipleObjectsEx_raw(0, 0, 0, 0x0020u, 0,
        0, 0, 0, 0, 0, 0, 0) != 0u) {
        fail_test(h_out, "NtUserMsgWaitForMultipleObjectsEx wake_mask mismatch", 47);
    }
    HANDLE normal = check_schedule_branch(h_out, hwnd);
    check_queue(h_out, hwnd, hwnd_btn);
    check_callbacks(h_out, normal);
    if (NtUserSetParent_raw(hwnd_btn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != hwnd ||
        NtUserSetParent_raw(hwnd_btn, hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0x10000ULL) {
        fail_test(h_out, "NtUserSetParent roundtrip mismatch", 48);
    }
    if (NtUserSetProgmanWindow_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1 ||
        NtUserSetShellWindowEx_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1) {
        fail_test(h_out, "NtUserSetProgmanWindow/SetShellWindowEx failed", 49);
    }
    {
        uint16_t missing_path[] = { 'C',':','\\','n','o','_','s','u','c','h','_','w','p','.','j','p','g', 0 };
        UNICODE_STRING bad_wp = { sizeof(missing_path) - 2, sizeof(missing_path), 0, (uint64_t)missing_path };
        UNICODE_STRING empty_wp = { 0, 0, 0, 0 };
        uint64_t wp_msg[6] = {0};
        if (NtUserSystemParametersInfo_raw(0x14, 0, (uint64_t)&bad_wp, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
            NtUserPeekMessage_raw((uint64_t)wp_msg, hwnd, 0x0034, 0x0034, 1, 0, 0, 0, 0, 0, 0, 0) != 0) {
            fail_test(h_out, "SPI_SETDESKWALLPAPER missing file should fail without notifying shell", 50);
        }
        if (NtUserSystemParametersInfo_raw(0x14, 0, (uint64_t)&empty_wp, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1 ||
            NtUserPeekMessage_raw((uint64_t)wp_msg, hwnd, 0x0034, 0x0034, 1, 0, 0, 0, 0, 0, 0, 0) != 1 ||
            wp_msg[0] != hwnd || (uint32_t)wp_msg[1] != 0x0034u || wp_msg[2] != 4 || wp_msg[3] != 0 ||
            NtUserPeekMessage_raw((uint64_t)wp_msg, hwnd, 0x0034, 0x0034, 1, 0, 0, 0, 0, 0, 0, 0) != 0) {
            fail_test(h_out, "SPI_SETDESKWALLPAPER did not notify registered shell window", 51);
        }
    }

    NtUserShowWindow_raw(hwnd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint8_t ps[72];
    uint64_t hdc = NtUserBeginPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (hdc == 0) {
        fail_test(h_out, "NtUserBeginPaint returned NULL HDC", 7);
    }

    uint64_t hbr_blue = NtGdiCreateSolidBrush_raw(0x00D47800u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    struct {
        int32_t x;
        int32_t y;
        int32_t cx;
        int32_t cy;
        uint64_t hbr;
    } poly = { 20, 20, 200, 60, hbr_blue };
    NtGdiPolyPatBlt_raw(hdc, 0x00F00021u, (uint64_t)&poly, 1, 0, 0, 0, 0, 0, 0, 0, 0);

    uint64_t mem_dc = NtGdiCreateCompatibleDC_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t mem_bmp = NtGdiCreateCompatibleBmp_raw(hdc, 60, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t hbr_grn = NtGdiCreateSolidBrush_raw(0x0050B010u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBitmap_raw(mem_dc, mem_bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBrush_raw(mem_dc, hbr_grn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiPatBlt_raw(mem_dc, 0, 0, 60, 60, 0x00F00021u, 0, 0, 0, 0, 0, 0);
    NtGdiBitBlt_raw(hdc, 240, 20, 60, 60, mem_dc, 0, 0, 0x00CC0020u, 0, 0, 0);

    uint16_t wmsg[] = { 'G','D','I',' ','B','l','i','t',' ','O','K', 0 };
    NtGdiSetBkMode_raw(hdc, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSetTextColor_raw(hdc, 0x00202020u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiExtTextOutW_raw(hdc, 24, 100, 0, 0, (uint64_t)wmsg, 11, 0, 0, 0, 0, 0);

    uint8_t dib_bmi[40] = {0};
    *(uint32_t*)(dib_bmi + 0) = 40;
    *(int32_t*)(dib_bmi + 4) = 8;
    *(int32_t*)(dib_bmi + 8) = -8;
    *(uint16_t*)(dib_bmi + 12) = 1;
    *(uint16_t*)(dib_bmi + 14) = 32;
    uint64_t dib_bits = 0;
    uint64_t dib_bmp = NtGdiCreateDIBSection_raw(hdc, 0, 0, (uint64_t)dib_bmi, 0, 0, 0, 0,
        (uint64_t)&dib_bits, 0, 0, 0);
    if (!dib_bmp || !dib_bits) {
        fail_test(h_out, "NtGdiCreateDIBSection failed", 50);
    }
    uint64_t dib_dc = NtGdiCreateCompatibleDC_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBitmap_raw(dib_dc, dib_bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBrush_raw(dib_dc, hbr_grn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiPatBlt_raw(dib_dc, 0, 0, 8, 8, 0x00F00021u, 0, 0, 0, 0, 0, 0);
    uint8_t q_bmi[40] = {0};
    *(uint32_t*)(q_bmi + 0) = 40;
    if (NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, 0, (uint64_t)q_bmi, 0, 0, 40, 0, 0, 0) != 1 ||
        *(int32_t*)(q_bmi + 4) != 8 || *(uint16_t*)(q_bmi + 14) != 32) {
        fail_test(h_out, "NtGdiGetDIBitsInternal header query mismatch", 51);
    }
    uint32_t readback[64] = {0};
    if (NtGdiGetDIBitsInternal_raw(dib_dc, dib_bmp, 0, 8, (uint64_t)readback, (uint64_t)dib_bmi,
        0, sizeof(readback), 40, 0, 0, 0) != 8 || readback[0] != 0xFF10B050u) {
        fail_test(h_out, "NtGdiGetDIBitsInternal pixel readback mismatch", 52);
    }
    if (NtGdiStretchDIBitsInternal_raw(hdc, 310, 20, 16, 16, 0, 0, 8, 8,
        (uint64_t)readback, (uint64_t)dib_bmi, 0, 0xcc0020, 40, sizeof(readback)) != 8) {
        fail_test(h_out, "NtGdiStretchDIBitsInternal mismatch", 53);
    }
    check_blend(h_out, dib_dc, (uint32_t*)dib_bits);
    check_mapped_dib(h_out, hdc, hbr_grn);
    check_indexed_dib(h_out, dib_dc, (const uint32_t*)dib_bits);
    check_mask(h_out, hdc, dib_dc, dib_bmp, (uint32_t*)dib_bits);
    check_clip(h_out, dib_dc, hbr_blue, (uint32_t*)dib_bits);
    uint8_t gm[20] = {0};
    if (NtGdiGetGlyphOutline_raw(hdc, 'A', 0, (uint64_t)gm, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        *(uint32_t*)(gm + 0) == 0 || *(uint32_t*)(gm + 4) == 0) {
        fail_test(h_out, "NtGdiGetGlyphOutline metrics mismatch", 54);
    }
    check_pointer_guards(h_out, hdc);

    NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    const char static_cls[] = "Static";
    LARGE_STRING ls_scls = { 6, 0x80000000u | 7, (uint64_t)static_cls };
    uint64_t over = NtUserCreateWindowEx_raw(
        0, (uint64_t)&ls_scls, 0, 0,
        0x10000000u, 800, 480, 200, 200,
        0, 0, 0);
    if (!over) fail_test(h_out, "Overhang top window creation failed", 80);
    uint64_t over_a = NtUserCreateWindowEx_raw(
        0, (uint64_t)&ls_scls, 0, 0,
        0x50000000u, 120, 40, 40, 40,
        over, 0x101, 0);
    if (!over_a) fail_test(h_out, "Overhang intermediate window creation failed", 81);
    uint64_t over_b = NtUserCreateWindowEx_raw(
        0, (uint64_t)&ls_scls, 0, 0,
        0x50000000u, 60, 60, 80, 140,
        over_a, 0x102, 0);
    if (!over_b) fail_test(h_out, "Overhang descendant window creation failed", 82);
    NtUserShowWindow_raw(over, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    paint_canvas(h_out, "Overhang top paint failed", 83, over, 0x00402010u, 200, 200);
    paint_canvas(h_out, "Overhang intermediate paint failed", 84, over_a, 0x000000E0u, 40, 40);
    paint_canvas(h_out, "Overhang descendant paint failed", 85, over_b, 0x0000E000u, 80, 140);

    check_wndproc_probe(h_out, user_conn);
    check_get_class_info_ex(h_out, (uint8_t*)teb);
    check_wm_erase_background(h_out);
    check_folder_imagelist_probe(h_out, user_conn);

    write_msg(h_out, "[PASS] Milestone-2, 3A, and 3B Win32k/GDI/Thread/Registry raw primitives verified\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
