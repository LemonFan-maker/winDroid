#include "../guest_service_syscalls/guest.h"

#include <stddef.h>

struct WndClassEx {
    U cb_size;
    U style;
    H wnd_proc;
    int32_t cls_extra;
    int32_t wnd_extra;
    H instance;
    H icon;
    H cursor;
    H brush;
    H menu_name;
    H class_name;
    H icon_sm;
};
_Static_assert(sizeof(struct WndClassEx) == 80, "WNDCLASSEXW size");

NT(NtAllocateVirtualMemory, 0x18, H, void **, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x50, H, void **, H *, U, U *)
NT(NtFreeVirtualMemory, 0x1e, H, void **, H *, U)

NT(NtUserProcessConnect, 0xffff, H, void *, U)
NT(NtUserRegisterClassExWOW, 0xffff, struct WndClassEx *, U, U, U, U, U)
NT(NtUserCreateWindowEx, 0xffff, U, U, U, U, U, int32_t, int32_t, int32_t, int32_t, H, H, H, H)
NT(NtUserGetWindowPlacement, 0xffff, H, void *)
NT(NtGdiInit, 0xffff)
NT(NtGdiCreateCompatibleDC, 0xffff, H)
NT(NtGdiGetTransform, 0xffff, H, U, void *)

struct Rect {
    int32_t left, top, right, bottom;
};

struct WindowPlacement {
    U length;
    U flags;
    U show_cmd;
    int32_t min_x, min_y, max_x, max_y;
    struct Rect normal;
};
_Static_assert(sizeof(struct WindowPlacement) == 44, "WINDOWPLACEMENT size");

#define REQUIRE(cond, msg, code) do { \
    if (!(cond)) { \
        SAY("FAIL " msg); \
        NtTerminateProcess((H)-1, code); \
    } \
} while (0)

static U last_error(void) {
    uint8_t *teb;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    return *(volatile U *)(teb + 0x68);
}

static void clear_error(void) {
    uint8_t *teb;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    *(volatile U *)(teb + 0x68) = 0;
}

static int all_bytes(const void *p, uint8_t value, U len) {
    const uint8_t *b = (const uint8_t *)p;
    for (U i = 0; i < len; ++i) {
        if (b[i] != value) return 0;
    }
    return 1;
}

static int same_bytes(const void *a, const void *b, U len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (U i = 0; i < len; ++i) {
        if (pa[i] != pb[i]) return 0;
    }
    return 1;
}

static const uint16_t g_class_name[] = {
    'A','b','i','D','y','n','C','l','a','s','s',0
};

void Entry(void) {
    uint8_t conn[0x60];
    for (U i = 0; i < sizeof(conn); ++i) conn[i] = 0;
    REQUIRE(NtUserProcessConnect((H)-1, conn, sizeof(conn)) == 0,
        "NtUserProcessConnect failed", 1);
    NtGdiInit();

    void *base = 0;
    H alloc_size = 0x2000;
    REQUIRE(NtAllocateVirtualMemory((H)-1, &base, 0, &alloc_size,
        0x3000, 4) == 0 && base && alloc_size >= 0x2000,
        "guard allocation failed", 2);
    void *guard = (uint8_t *)base + 0x1000;
    H guard_size = 0x1000;
    U old_prot = 0;
    REQUIRE(NtProtectVirtualMemory((H)-1, &guard, &guard_size, 1,
        &old_prot) == 0, "guard protection failed", 3);

    struct WndClassEx wc;
    for (U i = 0; i < sizeof(wc); ++i) ((uint8_t *)&wc)[i] = 0;
    wc.cb_size = sizeof(wc);
    wc.class_name = (H)g_class_name;
    U atom = NtUserRegisterClassExWOW(&wc, 0, 0, 0, 0, 0);
    REQUIRE(atom != 0 && atom <= 0xffffu, "class registration failed", 4);
    H hwnd = NtUserCreateWindowEx(0, atom, 0, 0, 0x10CF0000u,
        200, 120, 240, 160, 0, 0, 0, 0);
    REQUIRE(hwnd != 0, "window creation failed", 5);

    struct WindowPlacement wp;
    for (U i = 0; i < sizeof(wp); ++i) ((uint8_t *)&wp)[i] = 0xa5;
    clear_error();
    U r = NtUserGetWindowPlacement(0xdeadbeefULL, &wp);
    U err = last_error();
    REQUIRE(r == 0 && err == 1400 && all_bytes(&wp, 0xa5, sizeof(wp)),
        "GetWindowPlacement invalid hwnd status/output mismatch", 6);

    wp.length = 44;
    r = NtUserGetWindowPlacement(hwnd, &wp);
    REQUIRE(r == 1 && wp.length == 44 && wp.flags == 0 && wp.show_cmd == 1 &&
        wp.min_x == -1 && wp.min_y == -1 && wp.max_x == -1 && wp.max_y == -1 &&
        wp.normal.left == 200 && wp.normal.top == 120 &&
        wp.normal.right == 440 && wp.normal.bottom == 280,
        "GetWindowPlacement valid output mismatch", 7);

    for (U i = 0; i < sizeof(wp); ++i) ((uint8_t *)&wp)[i] = 0xa5;
    wp.length = 40;
    uint8_t snapshot[sizeof(wp)];
    for (U i = 0; i < sizeof(wp); ++i) snapshot[i] = ((uint8_t *)&wp)[i];
    clear_error();
    r = NtUserGetWindowPlacement(hwnd, &wp);
    err = last_error();
    REQUIRE(r == 0 && err == 87 &&
        same_bytes(&wp, snapshot, sizeof(wp)),
        "GetWindowPlacement invalid length status/output mismatch", 8);

    clear_error();
    r = NtUserGetWindowPlacement(hwnd, 0);
    err = last_error();
    REQUIRE(r == 0 && err == 998, "GetWindowPlacement NULL status mismatch", 9);

    clear_error();
    r = NtUserGetWindowPlacement(hwnd, (void *)0x10);
    err = last_error();
    REQUIRE(r == 0 && err == 998, "GetWindowPlacement low pointer status mismatch", 10);

    volatile uint8_t *pre = (volatile uint8_t *)((uint8_t *)guard - 16);
    for (U i = 0; i < 16; ++i) pre[i] = 0xa5;
    clear_error();
    r = NtUserGetWindowPlacement(hwnd, (uint8_t *)guard - 16);
    err = last_error();
    REQUIRE(r == 0 && err == 998 && all_bytes((const void *)pre, 0xa5, 16),
        "GetWindowPlacement guard crossing status/output mismatch", 11);

    H hdc = NtGdiCreateCompatibleDC(0);
    REQUIRE(hdc != 0, "NtGdiCreateCompatibleDC failed", 12);
    U xform[6];
    for (U i = 0; i < 6; ++i) xform[i] = 0xdeadbeefu;
    r = NtGdiGetTransform(hdc, 0, xform);
    REQUIRE(r == 1 && xform[0] == 0x3f800000u && xform[1] == 0 &&
        xform[2] == 0 && xform[3] == 0x3f800000u && xform[4] == 0 &&
        xform[5] == 0, "NtGdiGetTransform valid output mismatch", 13);

    U bad_xform[6];
    for (U i = 0; i < 6; ++i) bad_xform[i] = 0xa5a5a5a5u;
    r = NtGdiGetTransform(0xdeadULL, 0, bad_xform);
    REQUIRE(r == 0 && all_bytes(bad_xform, 0xa5, sizeof(bad_xform)),
        "NtGdiGetTransform invalid DC wrote/returned success", 14);
    r = NtGdiGetTransform(hdc, 0, 0);
    REQUIRE(r == 0, "NtGdiGetTransform NULL output accepted", 15);
    r = NtGdiGetTransform(hdc, 0, (void *)0x10);
    REQUIRE(r == 0, "NtGdiGetTransform low pointer accepted", 16);
    for (U i = 0; i < 16; ++i) pre[i] = 0x5a;
    r = NtGdiGetTransform(hdc, 0, (uint8_t *)guard - 8);
    REQUIRE(r == 0 && all_bytes((const void *)pre, 0x5a, 16),
        "NtGdiGetTransform guard crossing mismatch", 17);

    void *free_base = base;
    H free_size = 0;
    REQUIRE(NtFreeVirtualMemory((H)-1, &free_base, &free_size, 0x8000) == 0,
        "guard release failed", 18);

    SAY("PASS dynamic 0xffff Win32k registration contracts verified");
    NtTerminateProcess((H)-1, 0);
    for (;;) {}
}
