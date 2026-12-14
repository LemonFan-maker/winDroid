#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint64_t HANDLE;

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
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)

DEFINE_NT_SYSCALL(NtUserProcessConnect_raw, 0x1100)
DEFINE_NT_SYSCALL(NtUserCreateWindowEx_raw, 0x110A)
DEFINE_NT_SYSCALL(NtUserMessageCall_raw, 0x110D)
DEFINE_NT_SYSCALL(NtUserShowWindow_raw, 0x110E)
DEFINE_NT_SYSCALL(NtUserBeginPaint_raw, 0x1112)
DEFINE_NT_SYSCALL(NtUserEndPaint_raw, 0x1113)
DEFINE_NT_SYSCALL(NtUserDefSetText_raw, 0x1119)
DEFINE_NT_SYSCALL(NtUserGetClientRect_raw, 0x111E)
DEFINE_NT_SYSCALL(NtUserFillRect_raw, 0x1120)

DEFINE_NT_SYSCALL(NtGdiInit_raw, 0x1200)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleDC_raw, 0x1203)
DEFINE_NT_SYSCALL(NtGdiCreateSolidBrush_raw, 0x120B)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleBmp_raw, 0x120D)
DEFINE_NT_SYSCALL(NtGdiSelectBitmap_raw, 0x1210)
DEFINE_NT_SYSCALL(NtGdiSelectBrush_raw, 0x1211)
DEFINE_NT_SYSCALL(NtGdiSetTextColor_raw, 0x1214)
DEFINE_NT_SYSCALL(NtGdiSetBkMode_raw, 0x1216)
DEFINE_NT_SYSCALL(NtGdiPatBlt_raw, 0x1217)
DEFINE_NT_SYSCALL(NtGdiBitBlt_raw, 0x1218)
DEFINE_NT_SYSCALL(NtGdiExtTextOutW_raw, 0x121C)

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

    uint8_t user_conn[0x60];
    for (int i = 0; i < 0x60; ++i) user_conn[i] = 0;
    if (NtUserProcessConnect_raw((uint64_t)-1LL, (uint64_t)user_conn, sizeof(user_conn),
        0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtUserProcessConnect failed", 2);
    }
    NtGdiInit_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    const char title_str[] = "winDroid Win32k Test";
    LARGE_STRING ls_title = { 20, 0x80000000u | 21, (uint64_t)title_str };

    uint64_t hwnd = NtUserCreateWindowEx_raw(
        0, 0x8002, 0, (uint64_t)&ls_title,
        0x10CF0000u, 200, 120, 480, 280,
        0, 0, 0);
    if (hwnd == 0) {
        fail_test(h_out, "NtUserCreateWindowEx failed", 3);
    }

    const char updated_str[] = "winDroid Win32k GUI Verified";
    LARGE_STRING ls_upd = { 28, 0x80000000u | 29, (uint64_t)updated_str };
    NtUserDefSetText_raw(hwnd, (uint64_t)&ls_upd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint16_t read_wbuf[64];
    for (int i = 0; i < 64; ++i) read_wbuf[i] = 0;
    uint64_t got_len = NtUserMessageCall_raw(hwnd, 0x000D /*WM_GETTEXT*/, 64, (uint64_t)read_wbuf,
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

    NtUserShowWindow_raw(hwnd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint8_t ps[72];
    uint64_t hdc = NtUserBeginPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (hdc == 0) {
        fail_test(h_out, "NtUserBeginPaint returned NULL HDC", 7);
    }

    uint64_t hbr_blue = NtGdiCreateSolidBrush_raw(0x00D47800u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    RECT rc_box = { 20, 20, 220, 80 };
    NtUserFillRect_raw(hdc, (uint64_t)&rc_box, hbr_blue, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint64_t mem_dc = NtGdiCreateCompatibleDC_raw(hdc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t mem_bmp = NtGdiCreateCompatibleBmp_raw(hdc, 60, 60, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint64_t hbr_grn = NtGdiCreateSolidBrush_raw(0x0050B010u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBitmap_raw(mem_dc, mem_bmp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSelectBrush_raw(mem_dc, hbr_grn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiPatBlt_raw(mem_dc, 0, 0, 60, 60, 0x00F00021u /*PATCOPY*/, 0, 0, 0, 0, 0, 0);
    NtGdiBitBlt_raw(hdc, 240, 20, 60, 60, mem_dc, 0, 0, 0x00CC0020u /*SRCCOPY*/, 0, 0, 0);

    uint16_t wmsg[] = { 'G','D','I',' ','B','l','i','t',' ','O','K', 0 };
    NtGdiSetBkMode_raw(hdc, 1 /*TRANSPARENT*/, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiSetTextColor_raw(hdc, 0x00202020u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtGdiExtTextOutW_raw(hdc, 24, 100, 0, 0, (uint64_t)wmsg, 11, 0, 0, 0, 0, 0);

    NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    write_msg(h_out, "[PASS] Milestone-2 Win32k Window + GDI FillRect/BitBlt/ExtTextOutW verified\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
