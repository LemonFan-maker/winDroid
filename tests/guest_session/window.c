// Based on tests/guest_win32k_gui/win32k_gui_test.c. Exercise the session compositor with a real ARM64 window.
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint64_t HANDLE;

typedef struct {
    ULONG Length;
    ULONG MaximumLength;
    uint64_t Buffer;
} LARGE_STRING;

typedef struct {
    union {
        NTSTATUS Status;
        uint64_t Pointer;
    };
    uint64_t Information;
} IO_STATUS_BLOCK;

#define SYSCALL_SEC ".section .text.syscalls,\"xr\"\n"
#define DEFINE_NT_SYSCALL(name, ssn) \
    extern uint64_t name( \
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, \
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, \
    uint64_t a8, uint64_t a9, uint64_t a10, uint64_t a11, ...); \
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
#ifdef SECOND_CHANCE
DEFINE_NT_SYSCALL(NtRaiseException_raw, 0x0174)
#endif

DEFINE_NT_SYSCALL(NtUserProcessConnect_raw, 0x1100)
DEFINE_NT_SYSCALL(NtUserRegisterClassExWOW_raw, 0x10A2)
DEFINE_NT_SYSCALL(NtUserGetClientRect_raw, 0x111E)
DEFINE_NT_SYSCALL(NtUserCreateWindowEx_raw, 0x110A)
DEFINE_NT_SYSCALL(NtUserShowWindow_raw, 0x110E)
DEFINE_NT_SYSCALL(NtUserGetForegroundWindow_raw, 0x1108)
DEFINE_NT_SYSCALL(NtUserSetWindowPos_raw, 0x110F)
DEFINE_NT_SYSCALL(NtUserMoveWindow_raw, 0x111D)
DEFINE_NT_SYSCALL(NtUserDeferWindowPosAndBand_raw, 0x13D7)
DEFINE_NT_SYSCALL(NtUserPeekMessage_raw, 0x1114)
DEFINE_NT_SYSCALL(NtUserWaitMessage_raw, 0x1116)
DEFINE_NT_SYSCALL(NtUserGetMessage_raw, 0x1115)
DEFINE_NT_SYSCALL(NtUserMessageCall_raw, 0x110D)
DEFINE_NT_SYSCALL(NtUserFindWindowEx_raw, 0x1067)
DEFINE_NT_SYSCALL(NtUserBeginPaint_raw, 0x1112)
DEFINE_NT_SYSCALL(NtUserEndPaint_raw, 0x1113)
DEFINE_NT_SYSCALL(NtUserCreateMenu_raw, 0x13CD)

DEFINE_NT_SYSCALL(NtGdiInit_raw, 0x1200)
DEFINE_NT_SYSCALL(NtGdiCreateSolidBrush_raw, 0x120B)
DEFINE_NT_SYSCALL(NtGdiPolyPatBlt_raw, 0x121D)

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

static HANDLE output;
static volatile uint32_t size_type, size_param, minmax_count;
static uint16_t caption[32];

static uint64_t send_sync(uint64_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    return NtUserMessageCall_raw(hwnd, msg, wp, lp, 0, 0x02b1, 0, 0, 0, 0, 0, 0);
}

static uint64_t window_proc(uint64_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    if (msg == 0x0081) return 1; // WM_NCCREATE
    if (msg == 0x8001) { // The sender is itself waiting inside SendMessage.
        return send_sync(wp, 0x8002, hwnd, lp) + 7;
    }
    if (msg == 0x8002) return lp ^ 0x123456789abcdef0ULL;
    if (msg == 0x8003) {
        // Exit while the other client is inside SendMessage.
        NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if (msg == 0x000c) { // WM_SETTEXT
        const uint16_t* text = (const uint16_t*)lp;
        unsigned i = 0;
        while (i < 31 && text[i]) { caption[i] = text[i]; ++i; }
        caption[i] = 0;
        return 1;
    }
    if (msg == 0x000d || msg == 0x000e) { // WM_GETTEXT / WM_GETTEXTLENGTH
        unsigned i = 0;
        while (caption[i] && (msg == 0x000e || i + 1 < wp)) {
            if (msg == 0x000d) ((uint16_t*)lp)[i] = caption[i];
            ++i;
        }
        if (msg == 0x000d && wp) ((uint16_t*)lp)[i] = 0;
        return i;
    }
    if (msg == 0x0024) { // WM_GETMINMAXINFO
        int32_t* info = (int32_t*)lp;
        info[6] = 320;
        info[7] = 200;
        ++minmax_count;
    }
    if (msg == 5) { // WM_SIZE
        int32_t rect[4];
        size_type = (uint32_t)wp;
        size_param = (uint32_t)lp;
        if (wp != 1 && (!NtUserGetClientRect_raw(hwnd, (uint64_t)rect, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            || rect[2] != (int32_t)(lp & 65535) || rect[3] != (int32_t)(lp >> 16))) {
            fail_test(output, "WM_SIZE does not match the client area", 10);
        }
    }
    if (msg == 0x0047) { // WM_WINDOWPOSCHANGED -> DefWindowProc
        return NtUserMessageCall_raw(hwnd, msg, wp, lp, 0, 0x02a0, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

__attribute__((section(".text.entry")))
void GuiTestEntry(void* peb_arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    uint8_t* peb = *(uint8_t**)(teb + 0x60);
    uint8_t* params = *(uint8_t**)(peb + 0x20);
    HANDLE h_out = *(HANDLE*)(params + 0x28);

#ifdef SECOND_CHANCE
    static uint32_t record[38] = {0xe06d7363u};
    static uint64_t context[0x390 / 8] __attribute__((aligned(16)));
    NtRaiseException_raw((uint64_t)record, (uint64_t)context, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    fail_test(h_out, "Unhandled exception returned to the guest", 33);
#endif
#ifdef READ_NOTEPAD
    LARGE_STRING name = {7, 0x80000008u, (uint64_t)"Notepad"};
    uint64_t target = NtUserFindWindowEx_raw(0, 0, (uint64_t)&name, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!target) fail_test(h_out, "No Notepad window in session", 30);
    uint16_t buffer[128] = {0};
    uint64_t length = send_sync(target, 0x000e, 0, 0);
    uint64_t count = send_sync(target, 0x000d, 128, (uint64_t)buffer);
    if (length < 7 || length >= 128 || count != length || buffer[count])
        fail_test(h_out, "Notepad WM_GETTEXT length", 31);
    for (int i = 0; i < 7; ++i) {
        if (buffer[i] != L"Session"[i]) fail_test(h_out, "Notepad title mismatch", 32);
    }
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
#endif

    output = h_out;
    uint8_t user_conn[0x60];
    for (int i = 0; i < 0x60; ++i) user_conn[i] = 0;
    if (NtUserProcessConnect_raw((uint64_t)-1LL, (uint64_t)user_conn, sizeof(user_conn),
        0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_test(h_out, "NtUserProcessConnect failed", 2);
    }
    NtGdiInit_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint64_t hmenu = NtUserCreateMenu_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (hmenu == 0) {
        fail_test(h_out, "NtUserCreateMenu failed", 26);
    }

    uint64_t wc[10] = {sizeof(wc), (uint64_t)window_proc};
    wc[8] = (uint64_t)L"SessionTest";
    if (!NtUserRegisterClassExWOW_raw((uint64_t)wc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Could not register window class", 9);
    }
    const char title[] = "winDroid \"Test\"\\A";
    LARGE_STRING ls_title = {sizeof(title) - 1, 0x80000000u | sizeof(title), (uint64_t)title};
    LARGE_STRING cls = {11, 0x80000000u | 12, (uint64_t)"SessionTest"};
    uint64_t hwnd = NtUserCreateWindowEx_raw(
        0, (uint64_t)&cls, 0, (uint64_t)&ls_title,
        0x10CF0000u, 200, 120, 480, 280,
        0, hmenu, 0, 0ULL);
    if (hwnd == 0) {
        fail_test(h_out, "NtUserCreateWindowEx failed", 3);
    }

    NtUserShowWindow_raw(hwnd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    NtUserShowWindow_raw(hwnd, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (!minmax_count || size_type != 2 || size_param != (1280 | (686 << 16)))
        fail_test(output, "Bad maximize callback", 11);
    NtUserShowWindow_raw(hwnd, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (size_type != 1 || size_param) fail_test(output, "Bad minimize callback", 12);
    NtUserShowWindow_raw(hwnd, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (size_type != 2) fail_test(output, "Lost maximized state", 13);
    NtUserShowWindow_raw(hwnd, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (size_type != 0 || size_param != (480 | (280 << 16)))
        fail_test(output, "Bad restore callback", 14);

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

    NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    // Resize an already painted window through each placement entry point.
    // A stale row stride or discarded canvas will fail the host pixel checks.
    NtUserSetWindowPos_raw(hwnd, 0, 200, 120, 500, 290, 0, 0, 0, 0, 0, 0);
    if (size_param != (500 | (290 << 16))) fail_test(output, "SetWindowPos", 15);
    NtUserMoveWindow_raw(hwnd, 200, 120, 510, 300, 1, 0, 0, 0, 0, 0, 0);
    if (size_param != (510 | (300 << 16))) fail_test(output, "MoveWindow", 16);
    NtUserDeferWindowPosAndBand_raw(1, hwnd, 0, 200, 120, 480, 280, 0, 0, 0, 0, 0);
    if (size_param != (480 | (280 << 16))) fail_test(output, "DeferWindowPos", 17);
    uint64_t msg[16] = {0};
    if (!NtUserPeekMessage_raw((uint64_t)msg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        fail_test(output, "Missing queued paint", 18);
    NtUserWaitMessage_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (NtUserGetForegroundWindow_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != hwnd)
        fail_test(output, "New surface did not take focus", 19);
#ifdef HIDE_WINDOW
    if (!NtUserShowWindow_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        fail_test(h_out, "Window was not visible before hiding", 8);
    }
    NtUserWaitMessage_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (NtUserGetForegroundWindow_raw(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        fail_test(output, "Hidden surface retained focus", 20);
#endif
    while (NtUserGetMessage_raw((uint64_t)msg, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
#ifdef NATIVE_INPUT
        static unsigned step = 0;
        static const unsigned expected[] = {0x201, 0x202, 0x203, 0x202};
        if (msg[1] >= 0x201 && msg[1] <= 0x203) {
            if (step >= 4 || msg[1] != expected[step++])
                fail_test(h_out, "Incorrect native double-click sequence", 34);
        }
        if (msg[1] == 0x102 && msg[2] == 'a' && step == 4) {
            write_msg(h_out, "[PASS] Native double-click and keyboard input\n");
            break;
        }
#endif
        if (msg[1] == 0x10) break; // WM_CLOSE
        if (msg[1] == 0x111 && msg[2] > 0xffff) {
            uint64_t peer = msg[2];
            volatile uint32_t* last_error = (volatile uint32_t*)(teb + 0x68);
            if (peer & 0x40000000u) {
                peer &= ~0x40000000u;
                *last_error = 0;
                if (send_sync(peer, 0x8003, 0, 0) || *last_error != 1400)
                    fail_test(output, "Receiver disconnect did not unblock the call", 25);
                break;
            }
            uint64_t token = 0x1122334455667788ULL;
            if (send_sync(peer, 0x8001, hwnd, token) != ((token ^ 0x123456789abcdef0ULL) + 7))
                fail_test(output, "Nested cross-process LRESULT", 21);
            const uint16_t* text = L"窗口 ABC";
            uint16_t buf[8] = {0};
            if (send_sync(peer, 0x000c, 0, (uint64_t)text) != 1 ||
                send_sync(peer, 0x000e, 0, 0) != 6 ||
                send_sync(peer, 0x000d, 8, (uint64_t)buf) != 6)
                fail_test(output, "Remote text result", 22);
            for (int i = 0; i <= 6; ++i)
                if (buf[i] != text[i]) fail_test(output, "Remote UTF-16 text", 23);
            if (send_sync(peer, 0x000d, 3, (uint64_t)buf) != 2 || buf[2] != 0 || buf[3] != 'A')
                fail_test(output, "Bounded WM_GETTEXT", 24);
            *last_error = 0;
            if (send_sync(peer, 0x000d, 4097, (uint64_t)buf) || *last_error != 87)
                fail_test(output, "Oversize WM_GETTEXT", 27);
            if (send_sync(peer, 0x004a, 0, (uint64_t)buf) || *last_error != 120)
                fail_test(output, "Unsupported WM_COPYDATA was not rejected", 28);
            break;
        }
        if (msg[1] == 0x111 && msg[2] == 900) {
            // Deliberately outside the old sampled pixel hash.
            hdc = NtUserBeginPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            poly.x = 51;
            poly.y = 36;
            poly.cx = poly.cy = 1;
            poly.hbr = NtGdiCreateSolidBrush_raw(0x0000ff00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            NtGdiPolyPatBlt_raw(hdc, 0x00F00021u, (uint64_t)&poly, 1, 0, 0, 0, 0, 0, 0, 0, 0);
            NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        }
    }
    NtTerminateProcess_raw((uint64_t)-1LL,0,0,0,0,0,0,0,0,0,0,0);
    for(;;) {}
}
