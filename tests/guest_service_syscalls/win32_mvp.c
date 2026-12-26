#include "guest.h"

#include <stddef.h>

__declspec(dllimport) U NtDCompositionCreateChannel(H *, H *, H *);
__declspec(dllimport) U NtDCompositionDestroyChannel(H);
__declspec(dllimport) U NtDCompositionCommitChannel(H, U *, U *, H, H);
__declspec(dllimport) U NtDCompositionProcessChannelBatchBuffer(H, U, U *, U *);
__declspec(dllimport) U NtDCompositionSetChannelConnectionId(H, H);
__declspec(dllimport) U NtDCompositionGetBatchId(H, U, U *);
__declspec(dllimport) U NtDCompositionReleaseAllResources(H, U *);
__declspec(dllimport) U NtDCompositionSetChannelCommitCompletionEvent(H, H);
__declspec(dllimport) U NtDCompositionWaitForChannel(H, U, U);
__declspec(dllimport) U NtDCompositionWaitForCompositorClock(U, const H *, U);
__declspec(dllimport) U NtDCompositionGetFrameStatistics(void *, void *);
__declspec(dllimport) U NtDCompositionCreateAndBindSharedSection(H, U, H, H *);
__declspec(dllimport) U NtDCompositionCreateSharedResourceHandle(U, H *);
__declspec(dllimport) U NtUserCreateDCompositionHwndTarget(H, U, H *);
__declspec(dllimport) U NtUserDestroyDCompositionHwndTarget(H, U);
__declspec(dllimport) U NtCreateCompositionInputSink(const void *, H *);
__declspec(dllimport) U NtQueryCompositionInputSinkLuid(H, uint64_t *);
__declspec(dllimport) U NtCloseCompositionInputSink(H);
__declspec(dllimport) U NtUserDelegateInput(U, H, H, H, U, U);
__declspec(dllimport) U NtUserUndelegateInput(H, U);
__declspec(dllimport) U SetPropW(H, const uint16_t *, H);
__declspec(dllimport) H GetPropW(H, const uint16_t *);
__declspec(dllimport) H RemovePropW(H, const uint16_t *);
__declspec(dllimport) U NtCreateEvent(H *, U, void *, U, U);
__declspec(dllimport) U NtCreateMutant(H *, U, void *, U);
__declspec(dllimport) U NtCreateSemaphore(H *, U, void *, U, U);
__declspec(dllimport) U NtCreateTimer(H *, U, void *, U);
__declspec(dllimport) U NtQueryVirtualMemory(H, const void *, U, void *, H, H *);
__declspec(dllimport) U NtAllocateVirtualMemory(H, void **, H, H *, U, U);
__declspec(dllimport) U NtProtectVirtualMemory(H, void **, H *, U, U *);
__declspec(dllimport) U NtFreeVirtualMemory(H, void **, H *, U);
__declspec(dllimport) U NtSetTimer(H, const int64_t *, void *, void *, void *, int32_t, uint8_t *);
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
__declspec(dllimport) U NtWaitForSingleObject(H, U, const int64_t *);
__declspec(dllimport) U NtWaitForMultipleObjects(U, const H *, U, U, const int64_t *);
__declspec(dllimport) U NtQueryDefaultLocale(U, U *);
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

typedef struct {
    uint64_t last_frame_time;
    U rate_num;
    U rate_den;
    uint64_t current_time;
    uint64_t time_frequency;
    uint64_t next_estimated_frame_time;
    uint8_t tail[8];
} DcompStatsProbe;
_Static_assert(sizeof(DcompStatsProbe) == 48, "stats probe size");

struct BatchIdProbe {
    U id;
    U guard;
};
_Static_assert(sizeof(struct BatchIdProbe) == 8, "batch id probe size");
_Static_assert(offsetof(struct BatchIdProbe, guard) == 4, "batch id width");

struct QueryMbi {
    void *base;
    void *alloc_base;
    U alloc_protect;
    uint16_t partition;
    uint16_t pad0;
    H region_size;
    U state;
    U protect;
    U type;
    U pad1;
};
_Static_assert(sizeof(struct QueryMbi) == 48, "MBI probe size");
_Static_assert(offsetof(struct QueryMbi, state) == 32, "MBI state offset");

static U query_state(const void *addr) {
    struct QueryMbi mbi;
    uint8_t *raw = (uint8_t *)&mbi;
    for (U i = 0; i < sizeof(mbi); ++i) raw[i] = 0xA5;
    H ret = 0;
    CHECK(!NtQueryVirtualMemory((H)-1, addr, 0, &mbi, sizeof(mbi), &ret));
    CHECK(ret == sizeof(mbi));
    return mbi.state;
}

static void check_dcomp(void) {
    H ch = 0, sz = 0, mapped = 0;
    H bad_ch = 0x1122334455667788ull;
    H bad_sz = 0x12345ull;
    H bad_mapped = 0xdeadbeefcafef00dull;
    CHECK(NtDCompositionCreateChannel(0, &sz, &mapped) == 0xc000000du);
    CHECK(NtDCompositionCreateChannel(&bad_ch, 0, &bad_mapped) == 0xc000000du);
    CHECK(NtDCompositionCreateChannel(&bad_ch, &bad_sz, 0) == 0xc000000du);
    CHECK(NtDCompositionCreateChannel((H *)1, &bad_sz, &bad_mapped) == 0xc0000005u);
    CHECK(NtDCompositionCreateChannel(&bad_ch, (H *)1, &bad_mapped) == 0xc0000005u);
    CHECK(NtDCompositionCreateChannel(&bad_ch, &bad_sz, (H *)1) == 0xc0000005u);
    CHECK(bad_ch == 0x1122334455667788ull && bad_sz == 0x12345ull &&
        bad_mapped == 0xdeadbeefcafef00dull);
    CHECK(!NtDCompositionCreateChannel(&ch, &sz, &mapped));
    CHECK(ch && sz >= 0x10000 && mapped);
    volatile U *buf = (volatile U *)mapped;
    buf[0] = 0x13572468u;
    CHECK(buf[0] == 0x13572468u);

    U sync = 9, needs = 9, input = 0x13572468u, output = 9, rel = 9;
    U batch_id = 0;
    CHECK(!NtDCompositionSetChannelConnectionId(ch, 0));
    CHECK(!NtDCompositionGetBatchId(ch, 2, 0));
    CHECK(!NtDCompositionGetBatchId(ch, 2, &batch_id) && batch_id == 1);
    CHECK(NtDCompositionGetBatchId(ch, 2, (U *)1) == 0xc0000005u);
    struct BatchIdProbe probe = {0x11111111u, 0x22222222u};
    CHECK(!NtDCompositionGetBatchId(ch, 2, &probe.id));
    CHECK(probe.id == 1u && probe.guard == 0x22222222u);
    void *batch_page = 0;
    H batch_page_size = 0x2000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &batch_page, 0, &batch_page_size,
        0x3000, 4));
    void *guard_page = (uint8_t *)batch_page + 0x1000;
    H guard_size = 0x1000;
    U old_batch_protect = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard_page, &guard_size, 2,
        &old_batch_protect));
    volatile U *batch_tail =
        (volatile U *)((uint8_t *)batch_page + 0x1000 - 4);
    *batch_tail = 0x11111111u;
    CHECK(!NtDCompositionGetBatchId(ch, 2, (U *)batch_tail));
    CHECK(*batch_tail == 1u);
    H batch_free_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &batch_page, &batch_free_size, 0x8000));
    CHECK(!NtDCompositionSetChannelCommitCompletionEvent(ch, 0));
    CHECK(!NtDCompositionCommitChannel(ch, &sync, &needs, 0, 0));
    CHECK(!sync && !needs);
    CHECK(!NtDCompositionWaitForChannel(ch, 1, 0));
    H not_channel = 0;
    CHECK(!NtCreateEvent(&not_channel, 0x1f0003, 0, 0, 0));
    CHECK(NtDCompositionProcessChannelBatchBuffer(not_channel, 0, &input, &output) == 0xc0000008u);
    CHECK(input == 0x13572468u && output == 9u);
    U bad_sync = 0x1234u, bad_needs = 0x5678u, bad_rel = 0x9abcu;
    U bad_batch = 0x13572468u;
    CHECK(NtDCompositionSetChannelConnectionId(not_channel, 0) == 0xc0000008u);
    CHECK(NtDCompositionGetBatchId(not_channel, 2, &bad_batch) == 0xc0000008u);
    CHECK(bad_batch == 0x13572468u);
    CHECK(NtDCompositionGetBatchId(not_channel, 2, (U *)1) == 0xc0000008u);
    H no_sec = 0x5555555555555555ull;
    CHECK(NtDCompositionCreateAndBindSharedSection(not_channel, 1, 0x1000,
        &no_sec) == 0xc0000008u);
    CHECK(no_sec == 0x5555555555555555ull);
    CHECK(NtDCompositionSetChannelCommitCompletionEvent(not_channel, 0) == 0xc0000008u);
    CHECK(NtDCompositionCommitChannel(not_channel, &bad_sync, &bad_needs, 0, 0) == 0xc0000008u);
    CHECK(bad_sync == 0x1234u && bad_needs == 0x5678u);
    CHECK(NtDCompositionReleaseAllResources(not_channel, &bad_rel) == 0xc0000008u);
    CHECK(bad_rel == 0x9abcu);
    CHECK(NtDCompositionWaitForChannel(not_channel, 1, 0) == 0xc0000008u);
    CHECK(NtDCompositionDestroyChannel(not_channel) == 0xc0000008u);
    CHECK(!NtClose(not_channel));
    U guard_sync = 0x11112222u, guard_needs = 0x33334444u;
    CHECK(NtDCompositionCommitChannel(ch, (U *)1, &guard_needs, 0, 0) ==
        0xc0000005u);
    CHECK(guard_needs == 0x33334444u);
    CHECK(NtDCompositionCommitChannel(ch, &guard_sync, (U *)1, 0, 0) ==
        0xc0000005u);
    CHECK(guard_sync == 0x11112222u);
    CHECK(NtDCompositionCommitChannel(ch, &guard_sync, &guard_needs, 0,
        0x1234) == 0xc0000002u);
    CHECK(guard_sync == 0x11112222u && guard_needs == 0x33334444u);
    CHECK(!NtDCompositionCommitChannel(ch, 0, 0, 0, 0));
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &input, &output) == 0xc0000002u);
    CHECK(input == 0x13572468u && output == 9u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, (U *)1, &output) == 0xc0000005u);
    CHECK(input == 0x13572468u && output == 9u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, &input, (U *)1) == 0xc0000005u);
    CHECK(input == 0x13572468u && output == 9u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, &input, &output) == 0xc0000002u);
    CHECK(input == 0x13572468u && output == 9u);
    U batch[2] = {0x13572468u, 0x9abcdef0u};
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, batch, &output) == 0xc0000002u);
    CHECK(batch[0] == 0x13572468u && batch[1] == 0x9abcdef0u && output == 9u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, 0, &output) == 0xc0000002u);
    CHECK(output == 9u);
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0, &input, 0) == 0xc0000002u);
    CHECK(input == 0x13572468u);

    buf[0] = 2;
    buf[1] = 7;
    buf[2] = 0x9c;
    buf[3] = 1;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &input, &output));
    CHECK(input == 1u && output == 0u);
    H sec = 0;
    CHECK(!NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec));
    CHECK(sec != 0 && sec != 0x5555555555555555ull);
    CHECK(!NtClose(sec));
    buf[0] = 4;
    buf[1] = 7;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 8, &input, &output));
    CHECK(input == 1u && output == 0u);
    buf[0] = 2;
    buf[1] = 7;
    buf[2] = 0x9c;
    buf[3] = 2;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &input, &output) ==
        0xc0000002u);
    CHECK(input == 1u && output == 0u);
    sec = 0x5555555555555555ull;
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec) ==
        0xc0000008u);
    CHECK(sec == 0x5555555555555555ull);

    buf[0] = 4;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 4, &input, &output) ==
        0xc000000du);
    CHECK(buf[0] == 4u && output == 0u);
    buf[0] = 2;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 8, &input, &output) ==
        0xc000000du);
    CHECK(buf[0] == 2u && output == 0u);

    buf[0] = 2;
    buf[1] = 7;
    buf[2] = 0x9c;
    buf[3] = 0;
    buf[4] = 4;
    buf[5] = 0x63;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 24, &input, &output) ==
        0xc0000008u);
    CHECK(buf[1] == 7u && output == 0u);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec) ==
        0xc0000008u);
    CHECK(sec == 0x5555555555555555ull);

    buf[0] = 2;
    buf[1] = 7;
    buf[2] = 0x9b;
    buf[3] = 0;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, &input, &output));
    CHECK(input == 1u && output == 0u);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, 0) ==
        0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, (H *)1) ==
        0xc0000005u);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0, &sec) ==
        0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x4000001ull, &sec) ==
        0xc000000du);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 99, 0x1000, &sec) ==
        0xc0000008u);
    CHECK(sec == 0x5555555555555555ull);
    CHECK(!NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec));
    CHECK(sec != 0 && sec != 0x5555555555555555ull);
    H sec_dup = 0;
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec_dup) ==
        0xc000000du);
    CHECK(sec_dup == 0);
    CHECK(NtDCompositionReleaseAllResources(ch, (U *)1) == 0xc0000005u);
    CHECK(NtDCompositionCreateAndBindSharedSection(ch, 7, 0x1000, &sec_dup) ==
        0xc000000du);
    CHECK(sec_dup == 0);

    buf[0] = 2;
    buf[1] = 8;
    buf[2] = 0x9c;
    buf[3] = 0;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 0x10, 0, 0));
    CHECK(!NtDCompositionReleaseAllResources(ch, &rel) && !rel);
    CHECK(!NtClose(sec));
    CHECK(!NtDCompositionReleaseAllResources(ch, 0));

    DcompStatsProbe stats;
    uint8_t *raw = (uint8_t *)&stats;
    for (U i = 0; i < sizeof(stats); ++i) raw[i] = 0xA5;
    CHECK(!NtDCompositionGetFrameStatistics(&stats, 0));
    CHECK(stats.rate_num == 125u && stats.rate_den == 2u);
    CHECK(stats.time_frequency == 1000000000ull);
    CHECK(stats.current_time != 0);
    CHECK(stats.last_frame_time <= stats.current_time);
    CHECK(stats.current_time - stats.last_frame_time < 16000000ull);
    CHECK(stats.next_estimated_frame_time == stats.last_frame_time + 16000000ull);
    CHECK(stats.next_estimated_frame_time > stats.current_time);
    for (U i = 40; i < sizeof(stats); ++i) CHECK(raw[i] == 0xA5u);
    uint8_t extra[28];
    for (U i = 0; i < sizeof(extra); ++i) extra[i] = 0xA5;
    for (U i = 0; i < sizeof(stats); ++i) raw[i] = 0xA5;
    CHECK(!NtDCompositionGetFrameStatistics(&stats, extra));
    CHECK(stats.rate_num == 125u && stats.rate_den == 2u);
    CHECK(stats.time_frequency == 1000000000ull);
    for (U i = 0; i < 20; ++i) CHECK(extra[i] == 0);
    for (U i = 20; i < sizeof(extra); ++i) CHECK(extra[i] == 0xA5u);
    for (U i = 0; i < sizeof(stats); ++i) raw[i] = 0xA5;
    for (U i = 0; i < 20; ++i) extra[i] = 0xA5;
    CHECK(NtDCompositionGetFrameStatistics(&stats, (void *)1) == 0xc0000005u);
    for (U i = 0; i < sizeof(stats); ++i) CHECK(raw[i] == 0xA5u);
    CHECK(NtDCompositionGetFrameStatistics(&stats, extra) == 0);
    for (U i = 0; i < 20; ++i) extra[i] = 0xA5;
    CHECK(NtDCompositionGetFrameStatistics((void *)1, extra) == 0xc0000005u);
    for (U i = 0; i < 20; ++i) CHECK(extra[i] == 0xA5u);
    CHECK(NtDCompositionGetFrameStatistics(0, 0) == 0xc0000005u);
    CHECK(NtDCompositionGetFrameStatistics((void *)1, 0) == 0xc0000005u);
    CHECK(NtDCompositionGetFrameStatistics(0, extra) == 0xc0000005u);
    for (U i = 0; i < 20; ++i) CHECK(extra[i] == 0xA5u);

    CHECK(query_state((const void *)(uintptr_t)mapped) == 0x3000u);
    CHECK(!NtDCompositionDestroyChannel(ch));
    CHECK(query_state((const void *)(uintptr_t)mapped) == 0x10000u);
    CHECK(NtDCompositionDestroyChannel(ch) == 0xc0000008u);
}

static void check_compositor_clock(void) {
    H empty = 0;
    H many[33];
    for (U i = 0; i < 33; ++i) many[i] = 0;
    CHECK(NtDCompositionWaitForCompositorClock(33, many, 0) == 0xc000000du);
    CHECK(NtDCompositionWaitForCompositorClock(33, 0, 0) == 0xc000000du);

    CHECK(!NtDCompositionWaitForCompositorClock(0, 0, 0));
    CHECK(!NtDCompositionWaitForCompositorClock(0, 0, 0x50));
    CHECK(!NtDCompositionWaitForCompositorClock(0, 0, 0xffffffffu));
    CHECK(!NtDCompositionWaitForCompositorClock(0, &empty, 0));
    CHECK(!NtDCompositionWaitForCompositorClock(0, (const H *)1, 0));

    H bad = 0xdeadbeefu;
    CHECK(NtDCompositionWaitForCompositorClock(1, &bad, 0) == 0xc0000008u);
    CHECK(NtDCompositionWaitForCompositorClock(1, 0, 0) == 0xc0000005u);
    CHECK(NtDCompositionWaitForCompositorClock(1, (const H *)1, 0) == 0xc0000005u);

    H mutant = 0, semaphore = 0, section = 0;
    CHECK(!NtCreateMutant(&mutant, 0x1f0003, 0, 0));
    CHECK(!NtCreateSemaphore(&semaphore, 0x1f0003, 0, 1, 1));
    uint64_t section_size = 4096;
    CHECK(!NtCreateSection(&section, 0xf001f, 0, &section_size, 4,
        0x8000000, 0));
    CHECK(NtDCompositionWaitForCompositorClock(1, &section, 0) ==
        0xc0000008u);
    CHECK(NtDCompositionWaitForCompositorClock(1, &section, 0x50) ==
        0xc0000008u);
    CHECK(!NtDCompositionWaitForCompositorClock(1, &mutant, 0));
    CHECK(!NtDCompositionWaitForCompositorClock(1, &semaphore, 0x50));
    CHECK(!NtDCompositionWaitForCompositorClock(1, &mutant, 0));
    CHECK(NtDCompositionWaitForCompositorClock(1, &semaphore, 0xffffffffu) ==
        1u);

    H idle = 0, ready = 0, ready0 = 0;
    CHECK(!NtCreateEvent(&idle, 0x1f0003, 0, 0, 0));
    CHECK(!NtCreateEvent(&ready, 0x1f0003, 0, 0, 1));
    CHECK(!NtCreateEvent(&ready0, 0x1f0003, 0, 0, 1));
    H mixed[2] = {idle, semaphore};
    CHECK(NtDCompositionWaitForCompositorClock(2, mixed, 0x50) == 2u);
    H pair[2] = {idle, ready};
    CHECK(NtDCompositionWaitForCompositorClock(2, pair, 0x50) == 1u);
    CHECK(!NtDCompositionWaitForCompositorClock(1, &ready0, 0));
    CHECK(NtDCompositionWaitForCompositorClock(1, &idle, 0xffffffffu) == 1u);
    H stale = 0;
    CHECK(!NtCreateEvent(&stale, 0x1f0003, 0, 0, 1));
    CHECK(!NtClose(stale));
    CHECK(NtDCompositionWaitForCompositorClock(1, &stale, 0) == 0xc0000008u);
    CHECK(NtDCompositionWaitForCompositorClock(1, &stale, 0x50) ==
        0xc0000008u);
    H remote = 0;
    struct {
        H pid;
        H tid;
    } remote_cid = {1, 1};
    CHECK(!NtOpenThread(&remote, 0x40, 0, &remote_cid) && remote);
    const int64_t zero_timeout = 0;
    CHECK(NtWaitForSingleObject(remote, 0, &zero_timeout) == 0x102u);
    CHECK(NtDCompositionWaitForCompositorClock(1, &remote, 0) == 1u);
    CHECK(NtDCompositionWaitForCompositorClock(1, &remote, 0x50) == 1u);
    H held = 0, signaled_sync = 0, timer = 0;
    CHECK(!NtCreateEvent(&held, 0x1f0003, 0, 1, 0));
    CHECK(!NtCreateEvent(&signaled_sync, 0x1f0003, 0, 1, 1));
    CHECK(!NtCreateTimer(&timer, 0x1f0003, 0, 0));
    const int64_t timer_due = 0;
    uint8_t timer_prev = 0xaa;
    CHECK(!NtSetTimer(timer, &timer_due, 0, 0, 0, 0, &timer_prev));
    CHECK(!timer_prev);
    CHECK(NtWaitForSingleObject(held, 0, &zero_timeout) == 0x102u);
    CHECK(!NtWaitForSingleObject(signaled_sync, 0, &zero_timeout));
    CHECK(NtWaitForSingleObject(signaled_sync, 0, &zero_timeout) == 0x102u);
    H ready_sync = 0;
    CHECK(!NtCreateEvent(&ready_sync, 0x1f0003, 0, 1, 1));
    H pair_sync[2] = {held, ready_sync};
    CHECK(NtWaitForMultipleObjects(2, pair_sync, 0, 0,
        &zero_timeout) == 0x102u);
    CHECK(NtWaitForMultipleObjects(2, pair_sync, 1, 0,
        &zero_timeout) == 1u);
    CHECK(NtWaitForMultipleObjects(2, pair_sync, 1, 0,
        &zero_timeout) == 0x102u);
    CHECK(!NtClose(ready_sync));
    H held_remote[2] = {held, remote};
    CHECK(NtWaitForMultipleObjects(2, held_remote, 1, 0,
        &zero_timeout) == 0x102u);
    H held_ready_timer[3] = {ready, held, timer};
    CHECK(NtWaitForMultipleObjects(3, held_ready_timer, 0, 0,
        &zero_timeout) == 0x102u);
    CHECK(!NtDCompositionWaitForCompositorClock(1, &timer, 0x50));
    H wait_ready = 0;
    CHECK(!NtCreateEvent(&wait_ready, 0x1f0003, 0, 0, 1));
    H remote_and_ready[2] = {remote, wait_ready};
    CHECK(NtWaitForMultipleObjects(2, remote_and_ready, 1, 0,
        &zero_timeout) == 1u);
    CHECK(NtWaitForMultipleObjects(2, remote_and_ready, 0, 0,
        &zero_timeout) == 0x102u);
    CHECK(!NtWaitForSingleObject(wait_ready, 0, &zero_timeout));
    CHECK(!NtClose(wait_ready) && !NtClose(remote));
    CHECK(!NtClose(held) && !NtClose(signaled_sync) && !NtClose(timer));
    CHECK(!NtClose(idle) && !NtClose(ready) && !NtClose(ready0) &&
        !NtClose(mutant) && !NtClose(semaphore) && !NtClose(section));

    DcompStatsProbe before, after;
    CHECK(!NtDCompositionGetFrameStatistics(&before, 0));
    CHECK(!NtDCompositionWaitForCompositorClock(0, 0, 0));
    CHECK(!NtDCompositionGetFrameStatistics(&after, 0));
    CHECK(after.last_frame_time >= before.next_estimated_frame_time);
    CHECK(after.last_frame_time > before.last_frame_time);
    CHECK(after.current_time >= before.next_estimated_frame_time);
}

static U rd32(const uint8_t *p) {
    U v = 0;
    for (U i = 0; i < 4; ++i) v |= (U)p[i] << (i * 8);
    return v;
}

static H rd64(const uint8_t *p) {
    H v = 0;
    for (U i = 0; i < 8; ++i) v |= (H)p[i] << (i * 8);
    return v;
}

static void wr32(uint8_t *p, U v) {
    for (U i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (i * 8));
}

static void wr64(uint8_t *p, H v) {
    for (U i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (i * 8));
}

static void fill_bytes(uint8_t *p, U n, uint8_t v) {
    for (U i = 0; i < n; ++i) p[i] = v;
}

static int ascii16_eq(const uint8_t *p, const char *s) {
    for (; *s; ++s, p += 2) {
        if (p[0] != (uint8_t)*s || p[1]) return 0;
    }
    return p[0] == 0 && p[1] == 0;
}

static int all_zero(const uint8_t *p, U n) {
    for (U i = 0; i < n; ++i) {
        if (p[i]) return 0;
    }
    return 1;
}

static int all_bytes(const uint8_t *p, U n, uint8_t v) {
    for (U i = 0; i < n; ++i) {
        if (p[i] != v) return 0;
    }
    return 1;
}

static void check_display_config(void) {
    U paths = 0, modes = 0;
    CHECK(NtUserGetDisplayConfigBufferSizes(0, &paths, &modes) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, 0, &modes) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, (U *)1, &modes) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, &paths, 0) == 87u);
    CHECK(!NtUserGetDisplayConfigBufferSizes(2, &paths, &modes));
    CHECK(paths == 1 && modes == 2);
    CHECK(!NtUserGetDisplayConfigBufferSizes(0x12, &paths, &modes));
    CHECK(paths == 1 && modes == 3);
    U bad_paths_out = 0x11223344u, bad_modes_out = 0x55667788u;
    CHECK(NtUserGetDisplayConfigBufferSizes(2, &bad_paths_out, (U *)1) == 87u);
    CHECK(bad_paths_out == 0x11223344u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, (U *)1, &bad_modes_out) == 87u);
    CHECK(bad_modes_out == 0x55667788u);
    CHECK(NtUserGetDisplayConfigBufferSizes(3, &bad_paths_out, &bad_modes_out) ==
        87u);
    CHECK(bad_paths_out == 0x11223344u && bad_modes_out == 0x55667788u);
    CHECK(!NtUserGetDisplayConfigBufferSizes(1, &paths, &modes));
    CHECK(paths == 1 && modes == 2);
    CHECK(!NtUserGetDisplayConfigBufferSizes(0x11, &paths, &modes));
    CHECK(paths == 1 && modes == 3);
    CHECK(NtUserGetDisplayConfigBufferSizes(5, &bad_paths_out, &bad_modes_out) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(6, &bad_paths_out, &bad_modes_out) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(7, &bad_paths_out, &bad_modes_out) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(0x10, &bad_paths_out, &bad_modes_out) == 87u);
    CHECK(NtUserGetDisplayConfigBufferSizes(0x13, &bad_paths_out, &bad_modes_out) == 87u);
    CHECK(bad_paths_out == 0x11223344u && bad_modes_out == 0x55667788u);
    CHECK(!NtUserGetDisplayConfigBufferSizes(4, &paths, &modes));
    CHECK(paths == 1 && modes == 2);
    CHECK(!NtUserGetDisplayConfigBufferSizes(0x14, &paths, &modes));
    CHECK(paths == 1 && modes == 3);

    uint8_t path_buf[72] = {0};
    uint8_t mode_buf[3 * 64] = {0};
    U zero_paths = 0, zero_modes = 0;
    CHECK(NtUserQueryDisplayConfig(0, &paths, path_buf, &modes, mode_buf, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, 0, path_buf, &modes, mode_buf, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, (U *)1, path_buf, &modes, mode_buf, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, &paths, 0, &modes, mode_buf, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, &paths, path_buf, &modes, 0, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, &zero_paths, path_buf, &modes, mode_buf, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(2, &paths, path_buf, &zero_modes, mode_buf, 0) == 87u);
    CHECK(zero_paths == 0 && zero_modes == 0);
    U q_paths = 0x11223344u, q_modes = 0x55667788u;
    CHECK(NtUserQueryDisplayConfig(2, &q_paths, (void *)1, &q_modes,
        mode_buf, 0) == 87u);
    CHECK(q_paths == 0x11223344u && q_modes == 0x55667788u);
    CHECK(NtUserQueryDisplayConfig(2, &q_paths, path_buf, &q_modes,
        (void *)1, 0) == 87u);
    CHECK(q_paths == 0x11223344u && q_modes == 0x55667788u);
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
    U topo = 0;
    paths = 1;
    modes = 2;
    CHECK(!NtUserQueryDisplayConfig(4, &paths, path_buf, &modes, mode_buf, &topo));
    CHECK(paths == 1 && modes == 2 && topo == 1);
    U bad_paths = 7, bad_modes = 9;
    CHECK(NtUserQueryDisplayConfig(4, &bad_paths, path_buf, &bad_modes, mode_buf, 0) == 87u);
    CHECK(bad_paths == 7 && bad_modes == 9);
    CHECK(NtUserQueryDisplayConfig(4, &bad_paths, path_buf, &bad_modes, mode_buf, (U *)1) == 87u);
    CHECK(bad_paths == 7 && bad_modes == 9);
    CHECK(NtUserQueryDisplayConfig(0x14, &bad_paths, path_buf, &bad_modes, mode_buf, 0) == 87u);
    CHECK(bad_paths == 7 && bad_modes == 9);
    topo = 0;
    bad_paths = 1;
    bad_modes = 3;
    CHECK(!NtUserQueryDisplayConfig(0x14, &bad_paths, path_buf, &bad_modes, mode_buf, &topo));
    CHECK(bad_paths == 1 && bad_modes == 3 && topo == 1);

    uint8_t q_path[80], q_mode[200];
    fill_bytes(q_path, sizeof(q_path), 0xa5);
    fill_bytes(q_mode, sizeof(q_mode), 0xa5);
    q_paths = 0x11223344u;
    q_modes = 0x55667788u;
    CHECK(NtUserQueryDisplayConfig(3, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(5, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(6, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(7, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(0x10, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(NtUserQueryDisplayConfig(0x13, &q_paths, q_path, &q_modes, q_mode, 0) == 87u);
    CHECK(q_paths == 0x11223344u && q_modes == 0x55667788u);
    CHECK(all_bytes(q_path, sizeof(q_path), 0xa5) && all_bytes(q_mode, sizeof(q_mode), 0xa5));

    fill_bytes(q_path, sizeof(q_path), 0xa5);
    fill_bytes(q_mode, sizeof(q_mode), 0xa5);
    U q_topo = 0xa5a5a5a5u;
    q_paths = 1;
    q_modes = 2;
    CHECK(!NtUserQueryDisplayConfig(1, &q_paths, q_path, &q_modes, q_mode, &q_topo));
    CHECK(q_paths == 1 && q_modes == 2 && q_topo == 0xa5a5a5a5u);
    CHECK(rd64(q_path) == 0x0000000157415250ULL && rd32(q_path + 8) == 0);
    CHECK(rd32(q_path + 12) == 0 && rd32(q_path + 16) == 1);
    CHECK(rd64(q_path + 20) == 0x0000000157415250ULL && rd32(q_path + 28) == 1);
    CHECK(rd32(q_path + 32) == 1 && rd32(q_path + 36) == 0x80000000u);
    CHECK(rd32(q_path + 40) == 1 && rd32(q_path + 44) == 1);
    CHECK(rd32(q_path + 48) == 60u && rd32(q_path + 52) == 1);
    CHECK(rd32(q_path + 56) == 1 && rd32(q_path + 60) == 1);
    CHECK(rd32(q_path + 64) == 1 && rd32(q_path + 68) == 1);
    CHECK(all_bytes(q_path + 72, 8, 0xa5));
    U qw = rd32(q_mode + 16), qh = rd32(q_mode + 20);
    CHECK(qw > 0 && qh > 0);
    CHECK(rd32(q_mode) == 1 && rd32(q_mode + 4) == 0);
    CHECK(rd64(q_mode + 8) == 0x0000000157415250ULL && rd32(q_mode + 24) == 4);
    CHECK(all_zero(q_mode + 28, 36));
    CHECK(rd32(q_mode + 64) == 2 && rd32(q_mode + 68) == 1);
    CHECK(rd64(q_mode + 72) == 0x0000000157415250ULL);
    CHECK(rd64(q_mode + 80) == (uint64_t)qw * qh * 60u);
    CHECK(rd32(q_mode + 88) == qh * 60u && rd32(q_mode + 92) == 1);
    CHECK(rd32(q_mode + 96) == 60u && rd32(q_mode + 100) == 1);
    CHECK(rd32(q_mode + 104) == qw && rd32(q_mode + 108) == qh);
    CHECK(rd32(q_mode + 112) == qw && rd32(q_mode + 116) == qh);
    CHECK(rd32(q_mode + 120) == 255u && rd32(q_mode + 124) == 1);
    CHECK(all_bytes(q_mode + 128, sizeof(q_mode) - 128, 0xa5));

    fill_bytes(q_path, sizeof(q_path), 0xa5);
    fill_bytes(q_mode, sizeof(q_mode), 0xa5);
    q_topo = 0xa5a5a5a5u;
    q_paths = 1;
    q_modes = 3;
    CHECK(!NtUserQueryDisplayConfig(0x11, &q_paths, q_path, &q_modes, q_mode, &q_topo));
    CHECK(q_paths == 1 && q_modes == 3 && q_topo == 0xa5a5a5a5u);
    CHECK(rd64(q_path) == 0x0000000157415250ULL && rd32(q_path + 8) == 0);
    CHECK(rd32(q_path + 12) == 0xffffu && rd32(q_path + 16) == 1);
    CHECK(rd64(q_path + 20) == 0x0000000157415250ULL && rd32(q_path + 28) == 1);
    CHECK(rd32(q_path + 32) == ((1u << 16) | 2u) && rd32(q_path + 36) == 0x80000000u);
    CHECK(rd32(q_path + 40) == 1 && rd32(q_path + 44) == 1);
    CHECK(rd32(q_path + 48) == 60u && rd32(q_path + 52) == 1);
    CHECK(rd32(q_path + 56) == 1 && rd32(q_path + 60) == 1);
    CHECK(rd32(q_path + 64) == 1 && rd32(q_path + 68) == 9u);
    CHECK(all_bytes(q_path + 72, 8, 0xa5));
    CHECK(rd32(q_mode) == 1 && rd32(q_mode + 16) == qw &&
        rd32(q_mode + 20) == qh && all_zero(q_mode + 28, 36));
    CHECK(rd32(q_mode + 64) == 2 && rd32(q_mode + 68) == 1);
    CHECK(rd64(q_mode + 72) == 0x0000000157415250ULL);
    CHECK(rd32(q_mode + 128) == 3 && rd32(q_mode + 132) == 1);
    CHECK(rd64(q_mode + 136) == 0x0000000157415250ULL);
    CHECK(rd32(q_mode + 144) == qw && rd32(q_mode + 148) == qh);
    CHECK(rd32(q_mode + 152) == 0 && rd32(q_mode + 156) == 0);
    CHECK(rd32(q_mode + 160) == qw && rd32(q_mode + 164) == qh);
    CHECK(rd32(q_mode + 168) == 0 && rd32(q_mode + 172) == 0);
    CHECK(rd32(q_mode + 176) == qw && rd32(q_mode + 180) == qh);
    CHECK(all_zero(q_mode + 184, 8));
    CHECK(all_bytes(q_mode + 192, sizeof(q_mode) - 192, 0xa5));

    CHECK(NtUserDisplayConfigGetDeviceInfo(0) == 0xc000000du);
    CHECK(NtUserDisplayConfigGetDeviceInfo((void *)1) == 0xc000000du);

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

    uint8_t pkt2[420];
    fill_bytes(pkt2, sizeof(pkt2), 0xa5);
    wr32(pkt2, 2);
    wr32(pkt2 + 4, (U)sizeof(pkt2));
    wr64(pkt2 + 8, 0x0000000157415250ULL);
    wr32(pkt2 + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt2));
    CHECK(rd32(pkt2) == 2 && rd32(pkt2 + 4) == (U)sizeof(pkt2));
    CHECK(rd64(pkt2 + 8) == 0x0000000157415250ULL && rd32(pkt2 + 16) == 1);
    CHECK(rd32(pkt2 + 20) == 0 && rd32(pkt2 + 24) == 0x80000000u);
    CHECK(rd32(pkt2 + 28) == 0 && rd32(pkt2 + 32) == 0);
    CHECK(ascii16_eq(pkt2 + 36, "winDroid Display"));
    CHECK(ascii16_eq(pkt2 + 164, "\\\\?\\DISPLAY#WINDROID#1"));
    CHECK(all_zero(pkt2 + 70, 94));
    CHECK(all_zero(pkt2 + 210, 210));

    uint8_t pkt3[76];
    fill_bytes(pkt3, sizeof(pkt3), 0xa5);
    wr32(pkt3, 3);
    wr32(pkt3 + 4, (U)sizeof(pkt3));
    wr64(pkt3 + 8, 0x0000000157415250ULL);
    wr32(pkt3 + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt3));
    CHECK(rd32(pkt3) == 3 && rd32(pkt3 + 4) == (U)sizeof(pkt3));
    CHECK(rd64(pkt3 + 8) == 0x0000000157415250ULL && rd32(pkt3 + 16) == 1);
    U pw = rd32(pkt3 + 20), ph = rd32(pkt3 + 24);
    CHECK(pw > 0 && ph > 0);
    CHECK(rd64(pkt3 + 28) == (uint64_t)pw * ph * 60u);
    CHECK(rd32(pkt3 + 36) == ph * 60u && rd32(pkt3 + 40) == 1);
    CHECK(rd32(pkt3 + 44) == 60u && rd32(pkt3 + 48) == 1);
    CHECK(rd32(pkt3 + 52) == pw && rd32(pkt3 + 56) == ph);
    CHECK(rd32(pkt3 + 60) == pw && rd32(pkt3 + 64) == ph);
    CHECK(rd32(pkt3 + 68) == 255u && rd32(pkt3 + 72) == 1);
    CHECK(pw == qw && ph == qh);

    uint8_t pkt4[276];
    fill_bytes(pkt4, sizeof(pkt4), 0xa5);
    wr32(pkt4, 4);
    wr32(pkt4 + 4, (U)sizeof(pkt4));
    wr64(pkt4 + 8, 0x0000000157415250ULL);
    wr32(pkt4 + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt4));
    CHECK(rd32(pkt4) == 4 && rd32(pkt4 + 4) == (U)sizeof(pkt4));
    CHECK(rd64(pkt4 + 8) == 0x0000000157415250ULL && rd32(pkt4 + 16) == 1);
    CHECK(ascii16_eq(pkt4 + 20, "\\\\?\\PCI#WINDROID_GPU#0"));
    CHECK(all_zero(pkt4 + 66, 210));

    uint8_t pktm3[32];
    fill_bytes(pktm3, sizeof(pktm3), 0xa5);
    wr32(pktm3, (U)-3);
    wr32(pktm3 + 4, (U)sizeof(pktm3));
    wr64(pktm3 + 8, 0x0000000157415250ULL);
    wr32(pktm3 + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pktm3));
    CHECK(rd32(pktm3) == (U)-3 && rd32(pktm3 + 4) == (U)sizeof(pktm3));
    CHECK(rd64(pktm3 + 8) == 0x0000000157415250ULL && rd32(pktm3 + 16) == 1);
    CHECK(all_zero(pktm3 + 20, 12));

    uint8_t short_pkt[420];
    fill_bytes(short_pkt, sizeof(short_pkt), 0xa5);
    wr64(short_pkt + 8, 0x0000000157415250ULL);
    wr32(short_pkt + 16, 1);
    wr32(short_pkt, 2);
    wr32(short_pkt + 4, 419);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 2 && rd32(short_pkt + 4) == 419);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, 3);
    wr32(short_pkt + 4, 75);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 3 && rd32(short_pkt + 4) == 75);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, 4);
    wr32(short_pkt + 4, 275);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 4 && rd32(short_pkt + 4) == 275);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, (U)-3);
    wr32(short_pkt + 4, 31);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc00000bbu);
    CHECK(rd32(short_pkt) == (U)-3 && rd32(short_pkt + 4) == 31);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, 2);
    wr32(short_pkt + 4, 19);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 2 && rd32(short_pkt + 4) == 19);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, 1);
    wr32(short_pkt + 4, 83);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 1 && rd32(short_pkt + 4) == 83);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, 9);
    wr32(short_pkt + 4, 31);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc000000du);
    CHECK(rd32(short_pkt) == 9 && rd32(short_pkt + 4) == 31);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));
    wr32(short_pkt, (U)-1);
    wr32(short_pkt + 4, 20);
    CHECK(NtUserDisplayConfigGetDeviceInfo(short_pkt) == 0xc00000bbu);
    CHECK(rd32(short_pkt) == (U)-1 && rd32(short_pkt + 4) == 20);
    CHECK(rd64(short_pkt + 8) == 0x0000000157415250ULL &&
        rd32(short_pkt + 16) == 1 &&
        all_bytes(short_pkt + 20, sizeof(short_pkt) - 20, 0xa5));

    uint8_t pkt14[40];
    fill_bytes(pkt14, sizeof(pkt14), 0xa5);
    wr32(pkt14, (U)-14);
    wr32(pkt14 + 4, (U)sizeof(pkt14) - 1);
    wr64(pkt14 + 8, 0x0000000157415250ULL);
    wr32(pkt14 + 16, 1);
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt14) == 0xc00000bbu);
    CHECK(rd32(pkt14) == (U)-14 && rd32(pkt14 + 4) == (U)sizeof(pkt14) - 1);
    CHECK(rd64(pkt14 + 8) == 0x0000000157415250ULL &&
        rd32(pkt14 + 16) == 1 &&
        all_bytes(pkt14 + 20, sizeof(pkt14) - 20, 0xa5));
    wr32(pkt14 + 4, (U)sizeof(pkt14));
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt14) == 0xc000000du);
    CHECK(rd32(pkt14) == (U)-14 && rd32(pkt14 + 4) == (U)sizeof(pkt14));
    CHECK(rd64(pkt14 + 8) == 0x0000000157415250ULL &&
        rd32(pkt14 + 16) == 1 &&
        all_bytes(pkt14 + 20, sizeof(pkt14) - 20, 0xa5));
    uint8_t pkt14big[44];
    fill_bytes(pkt14big, sizeof(pkt14big), 0xa5);
    wr32(pkt14big, (U)-14);
    wr32(pkt14big + 4, (U)sizeof(pkt14big));
    wr64(pkt14big + 8, 0x0000000157415250ULL);
    wr32(pkt14big + 16, 1);
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt14big) == 0xc000000du);
    CHECK(rd32(pkt14big) == (U)-14 && rd32(pkt14big + 4) == (U)sizeof(pkt14big));
    CHECK(rd64(pkt14big + 8) == 0x0000000157415250ULL &&
        rd32(pkt14big + 16) == 1 &&
        all_bytes(pkt14big + 20, sizeof(pkt14big) - 20, 0xa5));

    uint8_t pkt21[2056];
    fill_bytes(pkt21, sizeof(pkt21), 0xa5);
    wr32(pkt21, (U)-21);
    wr32(pkt21 + 4, (U)sizeof(pkt21) - 1);
    wr64(pkt21 + 8, 0x0000000157415250ULL);
    wr32(pkt21 + 16, 1);
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt21) == 0xc00000bbu);
    CHECK(rd32(pkt21) == (U)-21 && rd32(pkt21 + 4) == (U)sizeof(pkt21) - 1);
    CHECK(rd64(pkt21 + 8) == 0x0000000157415250ULL && rd32(pkt21 + 16) == 1);
    CHECK(all_bytes(pkt21 + 20, sizeof(pkt21) - 20, 0xa5));
    wr32(pkt21 + 4, (U)sizeof(pkt21));
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt21));
    CHECK(rd32(pkt21) == (U)-21 && rd32(pkt21 + 4) == (U)sizeof(pkt21));
    CHECK(rd64(pkt21 + 8) == 0x0000000157415250ULL && rd32(pkt21 + 16) == 1);
    const U blocks[2] = {0x14, 0x340};
    for (U i = 0; i < 2; ++i) {
        const uint8_t *b = pkt21 + blocks[i];
        CHECK(rd32(b + 0x00) == 3 && rd32(b + 0x04) == 0x1414);
        CHECK(rd32(b + 0x08) == 0x008c && rd32(b + 0x0c) == 0);
        CHECK(rd32(b + 0x10) == 0 && rd32(b + 0x14) == 0);
        CHECK(rd32(b + 0x18) == 0x0c80);
        CHECK(ascii16_eq(b + 0x1c, "Microsoft Basic Render Driver"));
        CHECK(ascii16_eq(b + 0x11c,
            "\\\\?\\ROOT#BasicRender#0000#{1024e4c9-47c9-48d3-b4a8-f9df78523b53}"));
        CHECK(all_zero(b + 0x1c + 60, 0x11c - 0x1c - 60));
        CHECK(all_zero(b + 0x11c + 130, 0x32c - 0x11c - 130));
    }
    CHECK(all_zero(pkt21 + 0x340 + 0x32c, (U)sizeof(pkt21) - 0x340 - 0x32c));
    uint8_t pkt21big[2056 + 8];
    fill_bytes(pkt21big, sizeof(pkt21big), 0xa5);
    wr32(pkt21big, (U)-21);
    wr32(pkt21big + 4, (U)sizeof(pkt21big));
    wr64(pkt21big + 8, 0x0000000157415250ULL);
    wr32(pkt21big + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt21big));
    CHECK(rd32(pkt21big) == (U)-21 && rd32(pkt21big + 4) == (U)sizeof(pkt21big));
    CHECK(rd64(pkt21big + 8) == 0x0000000157415250ULL && rd32(pkt21big + 16) == 1);
    CHECK(all_bytes(pkt21big + 2056, 8, 0xa5));

    uint8_t pkt34[776];
    fill_bytes(pkt34, sizeof(pkt34), 0xa5);
    wr32(pkt34, (U)-34);
    wr32(pkt34 + 4, (U)sizeof(pkt34) - 1);
    wr64(pkt34 + 8, 0x0000000157415250ULL);
    wr32(pkt34 + 16, 1);
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt34) == 0xc00000bbu);
    CHECK(rd32(pkt34) == (U)-34 && rd32(pkt34 + 4) == (U)sizeof(pkt34) - 1);
    CHECK(rd64(pkt34 + 8) == 0x0000000157415250ULL && rd32(pkt34 + 16) == 1);
    CHECK(all_bytes(pkt34 + 20, sizeof(pkt34) - 20, 0xa5));
    wr32(pkt34 + 4, (U)sizeof(pkt34));
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt34));
    CHECK(rd32(pkt34) == (U)-34 && rd32(pkt34 + 4) == (U)sizeof(pkt34));
    CHECK(rd64(pkt34 + 8) == 0x0000000157415250ULL && rd32(pkt34 + 16) == 1);
    for (U off = 20; off < (U)sizeof(pkt34); off += 4) {
        U want = 0;
        if (off == 0x18 || off == 0x20) want = 4;
        else if (off == 0x1c || off == 0x24 || off == 0x30 ||
            off == 0x194 || off == 0x2f8) want = 1;
        else if (off == 0x34 || off == 0x198) want = 2;
        CHECK(rd32(pkt34 + off) == want);
    }
    uint8_t pkt34big[776 + 8];
    fill_bytes(pkt34big, sizeof(pkt34big), 0xa5);
    wr32(pkt34big, (U)-34);
    wr32(pkt34big + 4, (U)sizeof(pkt34big));
    wr64(pkt34big + 8, 0x0000000157415250ULL);
    wr32(pkt34big + 16, 1);
    CHECK(!NtUserDisplayConfigGetDeviceInfo(pkt34big));
    CHECK(rd32(pkt34big) == (U)-34 && rd32(pkt34big + 4) == (U)sizeof(pkt34big));
    CHECK(rd64(pkt34big + 8) == 0x0000000157415250ULL && rd32(pkt34big + 16) == 1);
    CHECK(all_bytes(pkt34big + 776, 8, 0xa5));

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

    void *ro_page = 0;
    H ro_size = 0x1000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &ro_page, 0, &ro_size, 0x3000, 2));
    CHECK(ro_page != 0 && ro_size >= 0x1000);
    U ro_paths_out = 0x11223344u, ro_modes_out = 0x55667788u;
    CHECK(NtUserGetDisplayConfigBufferSizes(2, (U *)ro_page, &ro_modes_out) == 87u);
    CHECK(ro_modes_out == 0x55667788u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, &ro_paths_out, (U *)ro_page) == 87u);
    CHECK(ro_paths_out == 0x11223344u);
    CHECK(NtUserGetDisplayConfigBufferSizes(2, (U *)ro_page, (U *)ro_page) == 87u);
    CHECK(all_zero((const uint8_t *)ro_page, 4));

    fill_bytes(path_buf, sizeof(path_buf), 0xa5);
    fill_bytes(mode_buf, sizeof(mode_buf), 0xa5);
    U ro_paths = 1, ro_modes = 2;
    CHECK(NtUserQueryDisplayConfig(2, &ro_paths, (void *)ro_page,
        &ro_modes, mode_buf, 0) == 87u);
    CHECK(ro_paths == 1 && ro_modes == 2);
    CHECK(all_bytes(path_buf, sizeof(path_buf), 0xa5));
    CHECK(all_bytes(mode_buf, sizeof(mode_buf), 0xa5));
    CHECK(NtUserQueryDisplayConfig(2, &ro_paths, path_buf,
        &ro_modes, (void *)ro_page, 0) == 87u);
    CHECK(ro_paths == 1 && ro_modes == 2);
    CHECK(all_bytes(path_buf, sizeof(path_buf), 0xa5));
    CHECK(all_bytes(mode_buf, sizeof(mode_buf), 0xa5));

    void *counts_page = 0;
    H counts_size = 0x1000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &counts_page, 0, &counts_size, 0x3000, 4));
    volatile U *counts = (volatile U *)counts_page;
    counts[0] = 1;
    counts[1] = 2;
    H protect_size = 0x1000;
    U old_protect = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &counts_page, &protect_size, 2, &old_protect));
    fill_bytes(path_buf, sizeof(path_buf), 0xa5);
    fill_bytes(mode_buf, sizeof(mode_buf), 0xa5);
    CHECK(NtUserQueryDisplayConfig(2, (U *)counts_page, path_buf,
        (U *)counts_page + 1, mode_buf, 0) == 87u);
    CHECK(counts[0] == 1 && counts[1] == 2);
    CHECK(all_bytes(path_buf, sizeof(path_buf), 0xa5));
    CHECK(all_bytes(mode_buf, sizeof(mode_buf), 0xa5));
    H free_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &counts_page, &free_size, 0x8000));

    void *pkt_page = 0;
    H pkt_size = 0x1000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &pkt_page, 0, &pkt_size, 0x3000, 4));
    uint8_t *ro_pkt = (uint8_t *)pkt_page;
    wr32(ro_pkt, 2);
    wr32(ro_pkt + 4, 420);
    wr64(ro_pkt + 8, 0x0000000157415250ULL);
    wr32(ro_pkt + 16, 1);
    fill_bytes(ro_pkt + 20, 400, 0xa5);
    protect_size = 0x1000;
    old_protect = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &pkt_page, &protect_size, 2, &old_protect));
    CHECK(NtUserDisplayConfigGetDeviceInfo(pkt_page) == 0xc000000du);
    CHECK(rd32(ro_pkt) == 2 && rd32(ro_pkt + 4) == 420);
    CHECK(rd64(ro_pkt + 8) == 0x0000000157415250ULL && rd32(ro_pkt + 16) == 1);
    CHECK(all_bytes(ro_pkt + 20, 400, 0xa5));
    free_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &pkt_page, &free_size, 0x8000));

    ro_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &ro_page, &ro_size, 0x8000));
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

    // SetPropW -> NtUserSetProp2 must register global atom so RemovePropW succeeds.
    const uint16_t *prop_name = L"WinDroid.ModernProp.Test";
    CHECK(SetPropW(cwin, prop_name, (H)0x123456789abcdef0ull) != 0);
    CHECK(GetPropW(cwin, prop_name) == (H)0x123456789abcdef0ull);
    CHECK(RemovePropW(cwin, prop_name) == (H)0x123456789abcdef0ull);
    CHECK(GetPropW(cwin, prop_name) == 0);
    CHECK(RemovePropW(cwin, prop_name) == 0);

    // DComp HwndTarget + SetResourceReferenceProperty (cmd 0x10) + InputSink + DelegateInput.
    H target = 0;
    CHECK(!NtUserCreateDCompositionHwndTarget(0xdeadbeefu, 0, &target) && GetLastError() == 1400u);
    CHECK(!NtUserCreateDCompositionHwndTarget(cwin, 0, 0) && GetLastError() == 87u);
    CHECK(NtUserCreateDCompositionHwndTarget(cwin, 0, &target) == 1u && target != 0);
    H vis = 0;
    CHECK(!NtDCompositionCreateSharedResourceHandle(0xb5, &vis) && vis != 0);
    H ch = 0, sz = 0x10000, va = 0;
    CHECK(!NtDCompositionCreateChannel(&ch, &sz, &va) && ch && va);
    U *b = (U *)va;
    U count_out = 0;
    U state_out = 0;
    b[0] = 3;
    b[1] = 1;
    b[2] = (U)target;
    b[3] = (U)(target >> 32);
    b[4] = 0xb5;
    b[5] = 1;
    b[6] = 3;
    b[7] = 2;
    b[8] = (U)vis;
    b[9] = (U)(vis >> 32);
    b[10] = 0xb5;
    b[11] = 1;
    b[12] = 0x10;
    b[13] = 1;
    b[14] = 0;
    b[15] = 2;
    CHECK(!NtDCompositionProcessChannelBatchBuffer(ch, 64, &count_out, &state_out));
    CHECK(count_out == 3u && state_out == 0u);
    b[0] = 0x10;
    b[1] = 1;
    b[2] = 0;
    b[3] = 99;
    CHECK(NtDCompositionProcessChannelBatchBuffer(ch, 16, &count_out, &state_out) == 0xc000000du);
    CHECK(!NtDCompositionDestroyChannel(ch));
    CHECK(!NtClose(vis));
    CHECK(!NtClose(target));
    CHECK(!NtUserDestroyDCompositionHwndTarget(0xdeadbeefu, 0) && GetLastError() == 1400u);
    CHECK(NtUserDestroyDCompositionHwndTarget(cwin, 0) == 1u);

    U sink_params[8] = {232, 0, 2, 0, 0, 0, 0, 0};
    H sink = 0;
    uint64_t luid = 0;
    CHECK(NtCreateCompositionInputSink(0, &sink) == 0xc000000du);
    CHECK(!NtCreateCompositionInputSink(sink_params, &sink) && sink != 0);
    CHECK(!NtQueryCompositionInputSinkLuid(sink, &luid) && luid != 0);
    CHECK(!NtCloseCompositionInputSink(sink));
    CHECK(NtCloseCompositionInputSink(sink) == 0xc0000008u);
    CHECK(!NtUserDelegateInput(1, 0, 0, 0xdeadbeefu, 0, 0) && GetLastError() == 1400u);
    CHECK(NtUserDelegateInput(1, 0, 0, cwin, 0x1000, 0) == 1u);
    CHECK(!NtUserUndelegateInput(0xdeadbeefu, 1) && GetLastError() == 1400u);
    CHECK(NtUserUndelegateInput(cwin, 1) == 1u);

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

static void check_default_locale(void) {
    U lcid = 0;
    CHECK(!NtQueryDefaultLocale(0, &lcid) && lcid == 0x0804u);
    lcid = 0;
    CHECK(!NtQueryDefaultLocale(1, &lcid) && lcid == 0x0804u);
    CHECK(NtQueryDefaultLocale(0, 0) == 0xc0000005u);
    CHECK(NtQueryDefaultLocale(1, (U *)1) == 0xc0000005u);
}

void Entry(void) {
    check_default_locale();
    check_dcomp();
    check_compositor_clock();
    check_display_config();
    check_menu_and_dpi();
    check_theme_and_session_syscalls();
    check_win32_handles_and_context();
    PASS("NtQueryDefaultLocale NtDComposition DisplayConfig Menu DPI ThemeDesktop Win32Ctx");
}
