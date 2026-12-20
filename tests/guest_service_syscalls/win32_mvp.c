#include "guest.h"

__declspec(dllimport) U NtDCompositionCreateChannel(H *, H *, H *);
__declspec(dllimport) U NtDCompositionDestroyChannel(H);
__declspec(dllimport) U NtDCompositionCommitChannel(H, U *, U *, H, H);
__declspec(dllimport) U NtDCompositionProcessChannelBatchBuffer(H, U, U *, U *);
__declspec(dllimport) U NtDCompositionSetChannelConnectionId(H, H);
__declspec(dllimport) U NtDCompositionGetBatchId(H, U, H *);
__declspec(dllimport) U NtDCompositionReleaseAllResources(H, U *);
__declspec(dllimport) U NtDCompositionSetChannelCommitCompletionEvent(H, H);
__declspec(dllimport) U NtDCompositionWaitForChannel(H, U, U);
__declspec(dllimport) U NtUserGetDisplayConfigBufferSizes(U, U *, U *);
__declspec(dllimport) U NtUserQueryDisplayConfig(U, U *, void *, U *, void *, U *);
__declspec(dllimport) U NtUserDisplayConfigGetDeviceInfo(void *);
__declspec(dllimport) U NtUserEnumDisplaySettings(void *, U, void *, U);
__declspec(dllimport) U NtUserSetProcessDpiAwarenessContext(H);
__declspec(dllimport) H NtUserGetProcessDpiAwarenessContext(void);
__declspec(dllimport) U NtUserGetKeyboardState(uint8_t *);
__declspec(dllimport) U NtUserGetCursorInfo(void *);
__declspec(dllimport) H NtUserGetProcessWindowStation(void);
__declspec(dllimport) U NtUserBuildNameList(H, U, void *, U *);
__declspec(dllimport) H NtUserOpenDesktop(void *, U, U);
__declspec(dllimport) U NtUserCloseDesktop(H);
__declspec(dllimport) U NtUserRegisterUserApiHook(void *, void *, void *, void *);
__declspec(dllimport) U NtUserSystemParametersInfo(U, U, void *, U);
__declspec(dllimport) U NtCreateSection(H *, U, void *, uint64_t *, U, U, H);
__declspec(dllimport) U NtOpenSection(H *, U, void *);
__declspec(dllimport) U NtOpenThread(H *, U, void *, void *);
__declspec(dllimport) U NtOpenThreadToken(H, U, U, H *);
__declspec(dllimport) U NtGetContextThread(H, void *);
__declspec(dllimport) U NtUserInvalidateRgn(H, H, U);
__declspec(dllimport) U NtUserGetUpdateRect(H, int32_t *, U);
__declspec(dllimport) U GetWindowRect(H, int32_t *);
__declspec(dllimport) U NtUserValidateRect(H, const void *);
__declspec(dllimport) H NtUserCreateAcceleratorTable(const void *, U);
__declspec(dllimport) U NtUserDestroyAcceleratorTable(H);
__declspec(dllimport) H NtUserSetWindowsHookEx(H, void *, int32_t, U, void *, U);
__declspec(dllimport) U NtUserUnhookWindowsHookEx(H);
__declspec(dllimport) U NtUserAddClipboardFormatListener(H);
__declspec(dllimport) U NtUserRemoveClipboardFormatListener(H);
__declspec(dllimport) U NtUserGetClipboardSequenceNumber(void);
__declspec(dllimport) H NtUserGetClipboardOwner(void);
__declspec(dllimport) U NtUserOpenClipboard(H, void *);
__declspec(dllimport) U NtUserCloseClipboard(void);
__declspec(dllimport) U NtUserEmptyClipboard(void);
__declspec(dllimport) H NtGdiCreateRectRgn(int32_t, int32_t, int32_t, int32_t);
__declspec(dllimport) U NtGdiDeleteObjectApp(H);
__declspec(dllimport) H CreateWindowExW(U, const uint16_t *, const uint16_t *, U,
    int32_t, int32_t, int32_t, int32_t, H, H, H, void *);
__declspec(dllimport) U DestroyWindow(H);
__declspec(dllimport) U ShowWindow(H, int32_t);
__declspec(dllimport) U SetWindowPos(H, H, int32_t, int32_t, int32_t, int32_t, U);
__declspec(dllimport) U GetClientRect(H, int32_t *);
__declspec(dllimport) H GetParent(H);
__declspec(dllimport) H GetWindow(H, U);
__declspec(dllimport) U IsChild(H, H);
__declspec(dllimport) H SetParent(H, H);
__declspec(dllimport) U RegisterClassExW(const void *);
__declspec(dllimport) H DefWindowProcW(H, U, H, H);
__declspec(dllimport) U GetLastError(void);
__declspec(dllimport) H CreateMenu(void);

static struct {
    U parent_notify;
    H notify_child;
    U notify_wp;
    U saw_show;
    U saw_wp_changing;
    U saw_wp_changed;
    U wp_flags;
    H target_child;
} g_abi_ev;

static H test_wndproc(H hwnd, U msg, H wp, H lp) {
    if (msg == 0x0210u && (wp & 0xffffu) == 1u) {
        g_abi_ev.parent_notify = 1;
        g_abi_ev.notify_wp = (U)wp;
        g_abi_ev.notify_child = lp;
    } else if (hwnd == g_abi_ev.target_child) {
        if (msg == 0x0018u && wp == 1) g_abi_ev.saw_show = 1;
        if (msg == 0x0046u) g_abi_ev.saw_wp_changing = 1;
        if (msg == 0x0047u && lp) {
            uint32_t flags = 0;
            const uint8_t *p = (const uint8_t *)lp + 32;
            for (U i = 0; i < 4; ++i) flags |= (uint32_t)p[i] << (i * 8);
            g_abi_ev.saw_wp_changed = 1;
            g_abi_ev.wp_flags = flags;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
__declspec(dllimport) U InsertMenuItemW(H, U, U, const void *);
__declspec(dllimport) U GetMenuItemInfoW(H, U, U, void *);
__declspec(dllimport) U DestroyMenu(H);

struct MenuItemInfoW {
    U cbSize;
    U fMask;
    U fType;
    U fState;
    U wID;
    U pad0;
    H hSubMenu;
    H hbmpChecked;
    H hbmpUnchecked;
    H dwItemData;
    uint16_t *dwTypeData;
    U cch;
    U pad1;
    H hbmpItem;
};

static void check_dcomp(void) {
    H ch = 0, sz = 0, mapped = 0;
    CHECK(NtDCompositionCreateChannel(0, &sz, &mapped) == 0xc000000du);
    CHECK(!NtDCompositionCreateChannel(&ch, &sz, &mapped));
    CHECK(ch && sz >= 0x10000 && mapped);
    volatile U *buf = (volatile U *)mapped;
    buf[0] = 0x13572468u;
    CHECK(buf[0] == 0x13572468u);

    U sync = 9, needs = 9, o1 = 9, o2 = 9, rel = 9;
    H batch_id = 0;
    CHECK(!NtDCompositionSetChannelConnectionId(ch, 0));
    CHECK(!NtDCompositionGetBatchId(ch, 2, &batch_id) && batch_id == 1);
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, 0));
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtDCompositionWaitForChannel(ch, 1, 0));
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0, &o1, &o2));
    CHECK(!o1 && !o2);
    CHECK(!NtDCompositionReleaseAllResources(ch, &rel) && !rel);
    CHECK(!NtDCompositionDestroyChannel(ch));
    CHECK(NtDCompositionDestroyChannel(ch) == 0xc0000008u);
}

static void check_display_config(void) {
    U paths = 0, modes = 0;
    CHECK(NtUserGetDisplayConfigBufferSizes(0, &paths, &modes) == 87u);
    CHECK(!NtUserGetDisplayConfigBufferSizes(2, &paths, &modes));
    CHECK(paths == 1 && modes == 2);
    CHECK(!NtUserGetDisplayConfigBufferSizes(0x12, &paths, &modes));
    CHECK(paths == 1 && modes == 3);

    uint8_t path_buf[72] = {0};
    uint8_t mode_buf[3 * 64] = {0};
    U small_modes = 1;
    CHECK(NtUserQueryDisplayConfig(2, &paths, path_buf, &small_modes, mode_buf, 0) == 122u);
    modes = 3;
    CHECK(!NtUserQueryDisplayConfig(0x12, &paths, path_buf, &modes, mode_buf, 0));
    CHECK(paths == 1 && modes == 3);
    U pflags = 0, src_idx = 0, tgt_idx = 0;
    H path_luid = 0;
    for (U i = 0; i < 8; ++i) path_luid |= (H)path_buf[i] << (i * 8);
    for (U i = 0; i < 4; ++i) {
        src_idx |= (U)path_buf[12 + i] << (i * 8);
        tgt_idx |= (U)path_buf[32 + i] << (i * 8);
        pflags |= (U)path_buf[68 + i] << (i * 8);
    }
    CHECK(path_luid == 0x0000000157415250ULL);
    CHECK(src_idx == 0x0000ffffu && tgt_idx == ((1u << 16) | 2u));
    CHECK((pflags & 9u) == 9u);

    paths = 1;
    CHECK(!NtUserQueryDisplayConfig(2, &paths, path_buf, 0, 0, (U *)1));
    CHECK(paths == 1);

    struct {
        U type;
        U size;
        H luid;
        U id;
        uint16_t name[32];
    } src_pkt = {1, 84, 0x0000000157415250ULL, 0, {0}};
    CHECK(!NtUserDisplayConfigGetDeviceInfo(&src_pkt));
    CHECK(src_pkt.name[0] == L'\\' && src_pkt.name[4] == L'D');

    struct {
        U type;
        U size;
        H luid;
        U id;
        U val;
        U enc;
        U bpc;
    } color_pkt = {9, 32, 0x0000000157415250ULL, 1, 0, 0, 0};
    CHECK(!NtUserDisplayConfigGetDeviceInfo(&color_pkt));
    CHECK(color_pkt.bpc == 8);

    struct {
        U type;
        U size;
        H luid;
        U id;
    } bad_pkt = {0xffffu, 20, 0, 0};
    CHECK(NtUserDisplayConfigGetDeviceInfo(&bad_pkt) == 0xc000000du);

    uint8_t dm[220];
    for (U i = 0; i < sizeof(dm); ++i) dm[i] = 0;
    dm[68] = 187;
    CHECK(NtUserEnumDisplaySettings(0, 0xffffffffu, dm, 0) == 0xc000000du);
    dm[68] = 220;
    CHECK(!NtUserEnumDisplaySettings(0, 0xffffffffu, dm, 0));
    U dm_size = (U)dm[68] | ((U)dm[69] << 8);
    U bpp = 0, dw = 0, dh = 0, freq = 0;
    for (U i = 0; i < 4; ++i) {
        bpp |= (U)dm[168 + i] << (i * 8);
        dw |= (U)dm[172 + i] << (i * 8);
        dh |= (U)dm[176 + i] << (i * 8);
        freq |= (U)dm[184 + i] << (i * 8);
    }
    CHECK(dm_size == 220 && bpp == 32 && dw > 0 && dh > 0 && freq == 60);
    struct {
        uint16_t len, max;
        U pad;
        const uint16_t *buf;
    } d1 = {24, 26, 0, L"\\\\.\\DISPLAY1"}, d2 = {24, 26, 0, L"\\\\.\\DISPLAY2"};
    CHECK(!NtUserEnumDisplaySettings(&d1, 0, dm, 0));
    CHECK(NtUserEnumDisplaySettings(&d1, 1, dm, 0) == 0x8000001au);
    CHECK(NtUserEnumDisplaySettings(&d2, 0xffffffffu, dm, 0) == 0xc0000034u);
    for (U i = 0; i < sizeof(dm); ++i) dm[i] = 0;
    dm[68] = 188;
    CHECK(!NtUserEnumDisplaySettings(&d1, 0xfffffffeu, dm, 0));
    CHECK(((U)dm[68] | ((U)dm[69] << 8)) == 188);
}

static void check_menu_and_dpi(void) {
    CHECK(NtUserSetProcessDpiAwarenessContext((H)-4) == 1);
    CHECK(NtUserGetProcessDpiAwarenessContext() == 0x22u);

    uint8_t keys[256];
    for (U i = 0; i < 256; ++i) keys[i] = 0xff;
    CHECK(NtUserGetKeyboardState(keys) == 1 && keys[0] == 0 && keys[0x0d] == 0);
    struct {
        U cb;
        U flags;
        H hcur;
        int32_t x;
        int32_t y;
    } ci = {24, 0, 0, -1, -1};
    CHECK(NtUserGetCursorInfo(&ci) == 1 && ci.flags == 1 && ci.hcur != 0);

    H menu = CreateMenu();
    CHECK(menu != 0);
    uint16_t label[] = L"File";
    struct MenuItemInfoW ins = {0};
    ins.cbSize = sizeof(ins);
    ins.fMask = 0x42u; // MIIM_STRING | MIIM_ID
    ins.wID = 4001;
    ins.dwTypeData = label;
    CHECK(InsertMenuItemW(menu, 0, 1, &ins) != 0);

    uint16_t out_buf[32] = {0};
    struct MenuItemInfoW q = {0};
    q.cbSize = sizeof(q);
    q.fMask = 0x42u;
    q.dwTypeData = out_buf;
    q.cch = 32;
    CHECK(GetMenuItemInfoW(menu, 0, 1, &q) != 0);
    CHECK(q.wID == 4001 && q.cch == 4 && out_buf[0] == L'F' && out_buf[3] == L'e' && !out_buf[4]);
    CHECK(DestroyMenu(menu) != 0);
}

static void check_theme_and_session_syscalls(void) {
    struct {
        U cb;
        U flags;
        H scheme;
    } hc = {0, 0xdeadbeefu, 0x1234};
    CHECK(NtUserSystemParametersInfo(0x42, sizeof(hc), &hc, 0) == 1);
    CHECK(hc.cb == 16 && hc.flags == 0 && hc.scheme == 0);

    H winsta = NtUserGetProcessWindowStation();
    CHECK(winsta != 0);
    uint8_t nl[128] = {0};
    U needed = 0;
    CHECK(!NtUserBuildNameList(winsta, sizeof(nl), nl, &needed));
    U count = 0;
    for (U i = 0; i < 4; ++i) count |= (U)nl[4 + i] << (i * 8);
    CHECK(count == 1 && needed > 8);

    H desk = NtUserOpenDesktop(0, 0, 0x41);
    CHECK(desk != 0);
    CHECK(NtUserCloseDesktop(desk) == 1);
    CHECK(NtUserCloseDesktop(desk) == 0);

    uint16_t dll_buf[] = L"uxtheme.dll";
    uint16_t fn_buf[] = L"ThemeInitApiHook";
    struct {
        uint16_t len;
        uint16_t max;
        uint32_t pad;
        uint16_t *buf;
    } dll_us = {sizeof(dll_buf) - 2, sizeof(dll_buf), 0, dll_buf},
      fn_us = {sizeof(fn_buf) - 2, sizeof(fn_buf), 0, fn_buf};
    CHECK(NtUserRegisterUserApiHook(&dll_us, &fn_us, 0, 0) == 1);
    CHECK(NtUserRegisterUserApiHook(0, &fn_us, 0, 0) == 0);

    uint16_t s1[] = L"\\Sessions\\1\\Windows\\WdTestSec";
    uint16_t s2[] = L"\\Windows\\WdTestSec";
    struct {
        uint16_t len;
        uint16_t max;
        uint32_t pad;
        uint16_t *buf;
    } us1 = {sizeof(s1) - 2, sizeof(s1), 0, s1},
      us2 = {sizeof(s2) - 2, sizeof(s2), 0, s2};
    struct {
        U len;
        U pad0;
        H root;
        void *name;
        U attr;
        U pad1;
        void *sd;
        void *qos;
    } oa1 = {sizeof(oa1), 0, 0, &us1, 0x40, 0, 0, 0},
      oa2 = {sizeof(oa2), 0, 0, &us2, 0x40, 0, 0, 0};
    H hsec1 = 0, hsec2 = 0;
    uint64_t sec_sz = 4096;
    CHECK(!NtCreateSection(&hsec1, 0xf001f, &oa1, &sec_sz, 4, 0x8000000, 0) && hsec1);
    CHECK(!NtOpenSection(&hsec2, 4, &oa2) && hsec2);
    CHECK(!NtClose(hsec2) && !NtClose(hsec1));

    struct {
        H pid;
        H tid;
    } bad_cid = {0x7fff0001u, 0x7fff0002u};
    H hth = 0;
    CHECK(NtOpenThread(&hth, 0x40, 0, &bad_cid) == 0xc000000bu && !hth);
    H htok = 0;
    CHECK(NtOpenThreadToken((H)-2, 8, 0, &htok) == 0xc000007cu && !htok);
}

static void check_win32_handles_and_context(void) {
    H hwnd = CreateWindowExW(0, L"Static", L"wd", 0, 0, 0, 40, 20, 0, 0, 0, 0);
    CHECK(hwnd != 0);

    H empty_rgn = NtGdiCreateRectRgn(0, 0, 0, 0);
    H rgn = NtGdiCreateRectRgn(0, 0, 10, 10);
    CHECK(empty_rgn && rgn);
    CHECK(NtUserValidateRect(hwnd, 0) == 1);
    int32_t rc[4] = {9, 9, 9, 9};
    CHECK(NtUserGetUpdateRect(hwnd, rc, 0) == 0);
    CHECK(NtUserInvalidateRgn(0, 0, 1) == 0);
    CHECK(NtUserInvalidateRgn(hwnd, (H)0x1234, 1) == 0);
    CHECK(NtUserInvalidateRgn(hwnd, empty_rgn, 1) == 1);
    CHECK(NtUserGetUpdateRect(hwnd, rc, 0) == 0);
    CHECK(NtUserInvalidateRgn(hwnd, rgn, 1) == 1);
    CHECK(NtUserGetUpdateRect(hwnd, rc, 0) == 1 && rc[2] == 40 && rc[3] == 20);
    CHECK(NtGdiDeleteObjectApp(empty_rgn) && NtGdiDeleteObjectApp(rgn));

    struct {
        uint8_t virt;
        uint8_t pad;
        uint16_t key;
        uint16_t cmd;
    } accel = {1, 0, 0x41, 101};
    H hacc = NtUserCreateAcceleratorTable(&accel, 1);
    CHECK(hacc != 0);
    CHECK(NtUserDestroyAcceleratorTable(0) == 0);
    CHECK(NtUserDestroyAcceleratorTable(hacc) == 1);
    CHECK(NtUserDestroyAcceleratorTable(hacc) == 0);

    H hook = NtUserSetWindowsHookEx(0, 0, 2, 0, (void *)0x10000, 0);
    CHECK(hook != 0);
    CHECK(NtUserUnhookWindowsHookEx(0xdeadbeefu) == 0);
    CHECK(NtUserUnhookWindowsHookEx(hook) == 1);
    CHECK(NtUserUnhookWindowsHookEx(hook) == 0);

    CHECK(NtUserAddClipboardFormatListener(0xdeadbeefu) == 0);
    CHECK(NtUserAddClipboardFormatListener(hwnd) == 1);
    CHECK(NtUserAddClipboardFormatListener(hwnd) == 0);
    CHECK(NtUserRemoveClipboardFormatListener(hwnd) == 1);
    CHECK(NtUserRemoveClipboardFormatListener(hwnd) == 0);

    U seq0 = NtUserGetClipboardSequenceNumber();
    CHECK(NtUserOpenClipboard(hwnd, 0) == 1);
    CHECK(NtUserGetClipboardOwner() == hwnd);
    CHECK(NtUserEmptyClipboard() == 1);
    CHECK(NtUserGetClipboardSequenceNumber() > seq0);
    CHECK(NtUserCloseClipboard() == 1);
    CHECK(DestroyWindow(hwnd) == 1);
    CHECK(NtUserGetClipboardOwner() == 0);

    H top = CreateWindowExW(0, L"Static", L"top", 0x00c00000u, 100, 50, 200, 120, 0, 0, 0, 0);
    H child = CreateWindowExW(0, L"Static", L"ch", 0x40000000u, 10, 20, 40, 30, top, 0, 0, 0);
    CHECK(top && child);
    int32_t trc[4] = {0}, crc[4] = {0};
    CHECK(GetWindowRect(top, trc) == 1);
    CHECK(trc[0] == 100 && trc[1] == 50 && trc[2] == 300 && trc[3] == 204);
    CHECK(GetWindowRect(child, crc) == 1);
    CHECK(crc[0] == 110 && crc[1] == 104 && crc[2] == 150 && crc[3] == 134);
    CHECK(DestroyWindow(child) == 1 && DestroyWindow(top) == 1);

    // WS_CHILD without parent must fail with ERROR_TLW_WITH_WSCHILD (1406)
    CHECK(CreateWindowExW(0, L"Static", L"bad", 0x56000000u, 0, 0, 10, 10, 0, 0, 0, 0) == 0);
    CHECK(GetLastError() == 1406u);

    H ctop = CreateWindowExW(0, L"Static", L"ctop", 0x00c00000u, 10, 10, 200, 100, 0, 0, 0, 0);
    H ch1 = CreateWindowExW(0, L"Static", L"c1", 0x40000000u, 0, 0, 20, 20, ctop, 0, 0, 0);
    H ch2 = CreateWindowExW(0, L"Static", L"c2", 0x40000000u, 20, 0, 20, 20, ctop, 0, 0, 0);
    H ch3 = CreateWindowExW(0, L"Static", L"c3", 0x40000000u, 40, 0, 20, 20, ctop, 0, 0, 0);
    H cother = CreateWindowExW(0, L"Static", L"co", 0x00c00000u, 30, 30, 100, 80, 0, 0, 0, 0);
    CHECK(ctop && ch1 && ch2 && ch3 && cother);
    CHECK(GetParent(ch1) == ctop && IsChild(ctop, ch1) == 1);
    CHECK(GetWindow(ctop, 5) == ch1);
    CHECK(GetWindow(ch1, 2) == ch2 && GetWindow(ch2, 2) == ch3 && GetWindow(ch3, 2) == 0);
    CHECK(GetWindow(ch3, 3) == ch2 && GetWindow(ch2, 3) == ch1 && GetWindow(ch1, 3) == 0);
    CHECK(GetWindow(ch2, 0) == ch1 && GetWindow(ch2, 1) == ch3);
    CHECK(SetParent(ch2, cother) == ctop);
    CHECK(GetParent(ch2) == cother && IsChild(cother, ch2) == 1 && IsChild(ctop, ch2) == 0);
    CHECK(GetWindow(ch1, 2) == ch3 && GetWindow(ch3, 3) == ch1);
    CHECK(GetWindow(cother, 5) == ch2);
    CHECK(SetWindowPos(ch1, 0, 0, 0, 10, -16, 0x0016u) == 1);
    int32_t clrc[4] = {0};
    CHECK(GetClientRect(ch1, clrc) == 1 && clrc[2] == 10 && clrc[3] == 0);
    CHECK(DestroyWindow(ch1) && GetWindow(ctop, 5) == ch3 && GetWindow(ch3, 3) == 0);
    CHECK(DestroyWindow(ch2) && GetWindow(cother, 5) == 0);
    CHECK(DestroyWindow(cother) && DestroyWindow(ch3));
    H pop = CreateWindowExW(0, L"Static", L"pop", 0x90000000u, 0, 0, 20, 20, ctop, 0, 0, 0);
    CHECK(pop && GetParent(pop) == ctop && GetWindow(pop, 4) == ctop);
    CHECK(DestroyWindow(pop) && DestroyWindow(ctop));

    struct {
        U cbSize;
        U style;
        H (*lpfnWndProc)(H, U, H, H);
        int32_t cbClsExtra;
        int32_t cbWndExtra;
        H hInstance;
        H hIcon;
        H hCursor;
        H hbrBackground;
        const uint16_t *lpszMenuName;
        const uint16_t *lpszClassName;
        H hIconSm;
    } wc = {80, 0, test_wndproc, 0, 0, 0, 0, 0, 0, 0, L"WdAbiCheck", 0};
    CHECK(RegisterClassExW(&wc) != 0);
    H pwin = CreateWindowExW(0, L"WdAbiCheck", L"p", 0x00c00000u, 0, 0, 120, 80, 0, 0, 0, 0);
    H cwin = CreateWindowExW(0, L"WdAbiCheck", L"c", 0x40000000u, 0, 0, 40, 20, pwin, (H)0x3e9u, 0, 0);
    CHECK(pwin && cwin);
    CHECK(g_abi_ev.parent_notify == 1 && g_abi_ev.notify_child == cwin && g_abi_ev.notify_wp == 0x03e90001u);
    g_abi_ev.target_child = cwin;
    CHECK(ShowWindow(cwin, 5) == 0);
    CHECK(g_abi_ev.saw_show == 1 && g_abi_ev.saw_wp_changing == 1 && g_abi_ev.saw_wp_changed == 1);
    CHECK((g_abi_ev.wp_flags & 0x0040u) != 0);
    CHECK(DestroyWindow(cwin) && DestroyWindow(pwin));

    _Alignas(16) uint8_t ctx[0x390];
    for (U i = 0; i < sizeof(ctx); ++i) ctx[i] = 0;
    U flags = 0x00400003u; // CONTEXT_CONTROL_ARM64 | CONTEXT_INTEGER_ARM64
    for (U i = 0; i < 4; ++i) ctx[i] = (uint8_t)(flags >> (i * 8));
    CHECK(NtGetContextThread((H)-2, 0) == 0xc000000du);
    CHECK(NtGetContextThread(0xdeadbeefu, ctx) == 0xc0000008u);
    CHECK(!NtGetContextThread((H)-2, ctx));
    H x18 = 0, sp = 0, pc = 0;
    for (U i = 0; i < 8; ++i) {
        x18 |= (H)ctx[0x08 + 18 * 8 + i] << (i * 8);
        sp |= (H)ctx[0x100 + i] << (i * 8);
        pc |= (H)ctx[0x108 + i] << (i * 8);
    }
    CHECK(x18 != 0 && sp != 0 && pc != 0);
}

void Entry(void) {
    check_dcomp();
    check_display_config();
    check_menu_and_dpi();
    check_theme_and_session_syscalls();
    check_win32_handles_and_context();
    PASS("NtDComposition DisplayConfig Menu DPI ThemeDesktop Win32Ctx");
}
