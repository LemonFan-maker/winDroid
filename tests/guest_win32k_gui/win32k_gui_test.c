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

DEFINE_NT_SYSCALL(NtWaitForSingleObject_raw, 0x0004)
DEFINE_NT_SYSCALL(NtWriteFile_raw, 0x0008)
DEFINE_NT_SYSCALL(NtRemoveIoCompletion_raw, 0x0009)
DEFINE_NT_SYSCALL(NtClose_raw, 0x000F)
DEFINE_NT_SYSCALL(NtQueryValueKey_raw, 0x0017)
DEFINE_NT_SYSCALL(NtCreateKey_raw, 0x001D)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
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
DEFINE_NT_SYSCALL(NtUserShowCaret_raw, 0x1022)
DEFINE_NT_SYSCALL(NtUserCreateCaret_raw, 0x102D)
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
DEFINE_NT_SYSCALL(NtUserPostMessage_raw, 0x100D)
DEFINE_NT_SYSCALL(NtUserDefSetText_raw, 0x1119)
DEFINE_NT_SYSCALL(NtUserGetClientRect_raw, 0x111E)
DEFINE_NT_SYSCALL(NtUserFillRect_raw, 0x1120)
DEFINE_NT_SYSCALL(NtUserCreateMenu_raw, 0x13CD)
DEFINE_NT_SYSCALL(NtUserEnableWindow_raw, 0x140A)
DEFINE_NT_SYSCALL(NtUserInitThreadCoreMessagingIocp2_raw, 0x1496)
DEFINE_NT_SYSCALL(NtUserMsgWaitForMultipleObjectsEx_raw, 0x14CC)
DEFINE_NT_SYSCALL(NtUserSetProgmanWindow_raw, 0x1564)
DEFINE_NT_SYSCALL(NtUserSetShellWindowEx_raw, 0x1568)

DEFINE_NT_SYSCALL(NtGdiStretchDIBitsInternal_raw, 0x1079)
DEFINE_NT_SYSCALL(NtGdiGetDIBitsInternal_raw, 0x107D)
DEFINE_NT_SYSCALL(NtGdiInit_raw, 0x1200)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleDC_raw, 0x1203)
DEFINE_NT_SYSCALL(NtGdiCreateSolidBrush_raw, 0x120B)
DEFINE_NT_SYSCALL(NtGdiCreateCompatibleBmp_raw, 0x120D)
DEFINE_NT_SYSCALL(NtGdiCreateDIBSection_raw, 0x120F)
DEFINE_NT_SYSCALL(NtGdiSelectBitmap_raw, 0x1210)
DEFINE_NT_SYSCALL(NtGdiSelectBrush_raw, 0x1211)
DEFINE_NT_SYSCALL(NtGdiSetTextColor_raw, 0x1214)
DEFINE_NT_SYSCALL(NtGdiSetBkMode_raw, 0x1216)
DEFINE_NT_SYSCALL(NtGdiPatBlt_raw, 0x1217)
DEFINE_NT_SYSCALL(NtGdiBitBlt_raw, 0x1218)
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

static void raw_worker_entry(void* arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (teb && *(uint8_t**)(teb + 0x30) == teb) {
        *(volatile uint32_t*)arg = 0x6570u;
    }
    NtTerminateThread_raw((uint64_t)-2LL, 0x77u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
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
    if (NtUserSetParent_raw(hwnd_btn, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != hwnd ||
        NtUserSetParent_raw(hwnd_btn, hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0x10000ULL) {
        fail_test(h_out, "NtUserSetParent roundtrip mismatch", 48);
    }
    if (NtUserSetProgmanWindow_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1 ||
        NtUserSetShellWindowEx_raw(hwnd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 1) {
        fail_test(h_out, "NtUserSetProgmanWindow/SetShellWindowEx failed", 49);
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
        (uint64_t)readback, (uint64_t)dib_bmi, 0) != 8) {
        fail_test(h_out, "NtGdiStretchDIBitsInternal mismatch", 53);
    }
    uint8_t gm[20] = {0};
    if (NtGdiGetGlyphOutline_raw(hdc, 'A', 0, (uint64_t)gm, 0, 0, 0, 0, 0, 0, 0, 0) != 0 ||
        *(uint32_t*)(gm + 0) == 0 || *(uint32_t*)(gm + 4) == 0) {
        fail_test(h_out, "NtGdiGetGlyphOutline metrics mismatch", 54);
    }

    NtUserEndPaint_raw(hwnd, (uint64_t)ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    write_msg(h_out, "[PASS] Milestone-2, 3A, and 3B Win32k/GDI/Thread/Registry raw primitives verified\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
