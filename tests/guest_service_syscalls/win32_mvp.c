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
__declspec(dllimport) H CreateMenu(void);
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
    U pflags = 0;
    for (U i = 0; i < 4; ++i) pflags |= (U)path_buf[68 + i] << (i * 8);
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
    } src_pkt = {1, 84, 1, 0, {0}};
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
    } color_pkt = {9, 32, 1, 1, 0, 0, 0};
    CHECK(!NtUserDisplayConfigGetDeviceInfo(&color_pkt));
    CHECK(color_pkt.bpc == 8);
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

void Entry(void) {
    check_dcomp();
    check_display_config();
    check_menu_and_dpi();
    check_theme_and_session_syscalls();
    PASS("NtDComposition DisplayConfig Menu DPI ThemeDesktop");
}
