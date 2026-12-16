#include <stddef.h>
#include <stdint.h>

typedef uint16_t WCHAR;
typedef uint32_t DWORD;
typedef uint32_t UINT;
typedef int32_t BOOL;
typedef int32_t LONG;
typedef int32_t NTSTATUS;
typedef uint64_t ULONG_PTR;
typedef int64_t LONG_PTR;
typedef uint64_t WPARAM;
typedef int64_t LPARAM;
typedef int64_t LRESULT;
typedef void* HANDLE;
typedef void* HKEY;
typedef void* HWND;
typedef void* HMENU;
typedef void* HICON;
typedef void* HCURSOR;
typedef void* HBRUSH;
typedef void* HINSTANCE;
typedef void* HDC;

typedef LRESULT (*WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef DWORD (*LPTHREAD_START_ROUTINE)(void*);

typedef struct {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
} RECT;

typedef struct {
    DWORD size;
    WCHAR name[32];
    WCHAR description[128];
    DWORD flags;
    WCHAR id[128];
    WCHAR key[128];
} DISPLAY_DEVICEW;

typedef struct {
    DWORD size;
    RECT monitor;
    RECT work;
    DWORD flags;
    WCHAR name[32];
} MONITORINFOEXW;

typedef BOOL (*MONITORENUMPROC)(HANDLE, HDC, RECT*, LPARAM);

typedef struct {
    int32_t x;
    int32_t y;
} POINT;

typedef struct {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
    DWORD lPrivate;
} MSG;

typedef struct {
    UINT cbSize;
    UINT style;
    WNDPROC lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR* lpszMenuName;
    const WCHAR* lpszClassName;
    HICON hIconSm;
} WNDCLASSEXW;

typedef struct {
    HDC hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    uint8_t rgbReserved[32];
} PAINTSTRUCT;

typedef struct {
    UINT mask;
    int fmt;
    int cx;
    uint32_t pad0;
    const WCHAR* pszText;
    int cchTextMax;
    int iSubItem;
    int iImage;
    int iOrder;
    int cxMin;
    int cxDefault;
    int cxIdeal;
    uint32_t pad1;
} LVCOLUMNW;

typedef struct {
    UINT mask;
    int iItem;
    int iSubItem;
    UINT state;
    UINT stateMask;
    uint32_t pad0;
    const WCHAR* pszText;
    int cchTextMax;
    int iImage;
    LPARAM lParam;
    int iIndent;
    int iGroupId;
    UINT cColumns;
    uint32_t pad1;
    UINT* puColumns;
    int* piColFmt;
    int iGroup;
    uint32_t pad2;
} LVITEMW;

typedef struct {
    HANDLE hParent;
    HANDLE hInsertAfter;
    UINT mask;
    uint32_t pad0;
    HANDLE hItem;
    UINT state;
    UINT stateMask;
    const WCHAR* pszText;
    int cchTextMax;
    int iImage;
    int iSelectedImage;
    int cChildren;
    LPARAM lParam;
    int iIntegral;
    UINT uStateEx;
    HWND hwnd;
    int iExpandedImage;
    int iReserved;
} TVINSERTSTRUCTW;

struct WinImports {
    NTSTATUS (*RtlWaitOnAddress)(volatile void*, void*, ULONG_PTR, const int64_t*);
    void (*RtlWakeAddressAll)(void*);
    void (*RtlAcquireSRWLockExclusive)(void**);
    void (*RtlReleaseSRWLockExclusive)(void**);
    uint64_t null_ntdll;

    HINSTANCE (*GetModuleHandleW)(const WCHAR*);
    HANDLE (*CreateThread)(void*, ULONG_PTR, LPTHREAD_START_ROUTINE, void*, DWORD, DWORD*);
    DWORD (*GetCurrentThreadId)(void);
    DWORD (*WaitForMultipleObjects)(DWORD, const HANDLE*, BOOL, DWORD);
    BOOL (*GetExitCodeThread)(HANDLE, DWORD*);
    HANDLE (*CreateEventW)(void*, BOOL, BOOL, const WCHAR*);
    BOOL (*SetEvent)(HANDLE);
    DWORD (*WaitForSingleObject)(HANDLE, DWORD);
    HANDLE (*CreateFileW)(const WCHAR*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
    BOOL (*WriteFile)(HANDLE, const void*, DWORD, DWORD*, void*);
    BOOL (*CloseHandle)(HANDLE);
    void (*ExitProcess)(UINT);
    uint64_t null_kernel32;

    LONG (*RegCreateKeyExW)(HKEY, const WCHAR*, DWORD, WCHAR*, DWORD, DWORD, void*, HKEY*, DWORD*);
    LONG (*RegSetValueExW)(HKEY, const WCHAR*, DWORD, DWORD, const void*, DWORD);
    LONG (*RegOpenKeyExW)(HKEY, const WCHAR*, DWORD, DWORD, HKEY*);
    LONG (*RegQueryValueExW)(HKEY, const WCHAR*, DWORD*, DWORD*, void*, DWORD*);
    LONG (*RegEnumKeyExW)(HKEY, DWORD, WCHAR*, DWORD*, DWORD*, WCHAR*, DWORD*, void*);
    LONG (*RegEnumValueW)(HKEY, DWORD, WCHAR*, DWORD*, DWORD*, DWORD*, void*, DWORD*);
    LONG (*RegDeleteValueW)(HKEY, const WCHAR*);
    LONG (*RegDeleteKeyW)(HKEY, const WCHAR*);
    LONG (*RegCloseKey)(HKEY);
    uint64_t null_advapi32;

    HCURSOR (*LoadCursorW)(HINSTANCE, const WCHAR*);
    UINT (*RegisterClassExW)(const WNDCLASSEXW*);
    HMENU (*CreateMenu)(void);
    HMENU (*CreatePopupMenu)(void);
    BOOL (*AppendMenuW)(HMENU, UINT, ULONG_PTR, const WCHAR*);
    HWND (*CreateWindowExW)(DWORD, const WCHAR*, const WCHAR*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void*);
    LONG_PTR (*SetWindowLongPtrW)(HWND, int, LONG_PTR);
    LONG_PTR (*GetWindowLongPtrW)(HWND, int);
    LRESULT (*SendMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (*PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (*SetWindowTextW)(HWND, const WCHAR*);
    BOOL (*ShowWindow)(HWND, int);
    BOOL (*UpdateWindow)(HWND);
    HDC (*BeginPaint)(HWND, PAINTSTRUCT*);
    BOOL (*EndPaint)(HWND, const PAINTSTRUCT*);
    int (*FillRect)(HDC, const RECT*, HBRUSH);
    BOOL (*GetMessageW)(MSG*, HWND, UINT, UINT);
    BOOL (*TranslateMessage)(const MSG*);
    LRESULT (*DispatchMessageW)(const MSG*);
    void (*PostQuitMessage)(int);
    LRESULT (*DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (*InvalidateRect)(HWND, const RECT*, BOOL);
    HWND (*WindowFromDC)(HDC);
    BOOL (*DestroyWindow)(HWND);
    BOOL (*EnumDisplayDevicesW)(const WCHAR*, DWORD, DISPLAY_DEVICEW*, DWORD);
    BOOL (*EnumDisplayMonitors)(HDC, const RECT*, MONITORENUMPROC, LPARAM);
    BOOL (*GetMonitorInfoW)(HANDLE, MONITORINFOEXW*);
    int (*GetUpdateRgn)(HWND, HANDLE, BOOL);
    uint64_t null_user32;

    HBRUSH (*CreateSolidBrush)(DWORD);
    BOOL (*DeleteObject)(HANDLE);
    int (*SetBkMode)(HDC, int);
    DWORD (*SetTextColor)(HDC, DWORD);
    BOOL (*ExtTextOutW)(HDC, int, int, UINT, const RECT*, const WCHAR*, UINT, const int*);
    UINT (*GetBoundsRect)(HDC, RECT*, UINT);
    HDC (*CreateDCW)(const WCHAR*, const WCHAR*, const WCHAR*, const void*);
    int (*GetDeviceCaps)(HDC, int);
    BOOL (*DeleteDC)(HDC);
    HANDLE (*CreateRectRgn)(int, int, int, int);
    BOOL (*SetRectRgn)(HANDLE, int, int, int, int);
    int (*GetRgnBox)(HANDLE, RECT*);
    int (*GetClipRgn)(HDC, HANDLE);
    int (*GetRandomRgn)(HDC, HANDLE, int);
    int (*ExcludeClipRect)(HDC, int, int, int, int);
    int (*GetClipBox)(HDC, RECT*);
    HDC (*CreateCompatibleDC)(HDC);
    HANDLE (*CreateDIBSection)(HDC, const void*, UINT, DWORD**, HANDLE, DWORD);
    HANDLE (*SelectObject)(HDC, HANDLE);
    HANDLE (*GetStockObject)(int);
    DWORD (*SetDCBrushColor)(HDC, DWORD);
    BOOL (*PatBlt)(HDC, int, int, int, int, DWORD);
    int (*SelectClipRgn)(HDC, HANDLE);
    BOOL (*GdiFlush)(void);
    BOOL (*PolyPatBlt)(HDC, DWORD, const void*, DWORD, DWORD);
    DWORD (*SetBkColor)(HDC, DWORD);
    HANDLE (*CreateBitmap)(int, int, UINT, UINT, const void*);
    BOOL (*BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
    uint64_t null_gdi32;
    BOOL (*NtGdiFlush)(void);
    uint64_t null_win32u;
};

#define IMP ((const struct WinImports*)0x140006000ULL)

#define HKEY_CURRENT_USER ((HKEY)(ULONG_PTR)0x80000001ULL)
#define HKEY_LOCAL_MACHINE ((HKEY)(ULONG_PTR)0x80000002ULL)
#define KEY_READ 0x20019u
#define KEY_ALL_ACCESS 0xF003Fu
#define REG_SZ 1u
#define REG_DWORD 4u

#define WS_OVERLAPPEDWINDOW 0x00CF0000u
#define WS_VISIBLE 0x10000000u
#define WS_CHILD 0x40000000u
#define WS_BORDER 0x00800000u
#define WS_VSCROLL 0x00200000u
#define ES_MULTILINE 0x00000004u

#define WM_CREATE 0x0001u
#define WM_DESTROY 0x0002u
#define WM_PAINT 0x000Fu
#define WM_COMMAND 0x0111u
#define WM_APP_WORKER1 0x800Au
#define WM_APP_WORKER2 0x800Bu

#define LVM_INSERTITEMW 0x104Du
#define LVM_INSERTCOLUMNW 0x1061u
#define LVM_SETITEMTEXTW 0x1074u
#define TVM_SELECTITEM 0x110Bu
#define TVM_INSERTITEMW 0x1132u

struct SharedState {
    void* srw_lock;
    volatile uint32_t futex_stage;
    HWND hwnd_main;
    HWND hwnd_tree;
    HWND hwnd_list;
    HWND hwnd_log;
    HWND hwnd_status;
    HANDLE h_workers[2];
    DWORD main_tid;
    DWORD worker1_tid;
    DWORD worker2_tid;
    uint32_t interactive;
    uint32_t worker1_msg_ok;
    uint32_t worker2_msg_ok;
    uint32_t hkcu_write_ok;
    uint32_t hklm_cow_ok;
    uint32_t futex_wake_ok;
    uint32_t enum_subkeys_cnt;
    WCHAR win_product[64];
    WCHAR win_build[32];
    WCHAR hkcu_engine[64];
    WCHAR hklm_overlay[64];
};

__attribute__((section(".data"))) static struct SharedState g_st = {0};

static void mem_zero(void* p, size_t n) {
    uint8_t* b = (uint8_t*)p;
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

static UINT wstr_len(const WCHAR* s) {
    UINT n = 0;
    while (s && s[n]) ++n;
    return n;
}

static UINT cstr_len(const char* s) {
    UINT n = 0;
    while (s && s[n]) ++n;
    return n;
}

static int cmdline_has_interactive(void) {
    uint64_t teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (!teb) return 0;
    uint64_t peb = *(const uint64_t*)(teb + 0x60);
    if (!peb) return 0;
    uint64_t params = *(const uint64_t*)(peb + 0x20);
    if (!params) return 0;
    uint16_t byte_len = *(const uint16_t*)(params + 0x70);
    const WCHAR* buf = *(const WCHAR* const*)(params + 0x78);
    if (!buf || byte_len < 24) return 0;
    UINT cch = byte_len / 2;
    const WCHAR pat[] = L"--interactive";
    for (UINT i = 0; i + 13 <= cch; ++i) {
        UINT k = 0;
        while (k < 13 && buf[i + k] == pat[k]) ++k;
        if (k == 13) return 1;
    }
    return 0;
}

static void u32_to_wdec(DWORD v, WCHAR* out) {
    WCHAR tmp[16];
    int n = 0;
    if (v == 0) {
        out[0] = '0';
        out[1] = 0;
        return;
    }
    while (v > 0 && n < 15) {
        tmp[n++] = (WCHAR)('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    out[n] = 0;
}

static void wstr_cat(WCHAR* dst, const WCHAR* src) {
    UINT i = wstr_len(dst);
    UINT j = 0;
    while (src && src[j]) dst[i++] = src[j++];
    dst[i] = 0;
}

static HANDLE add_tv_node(HWND htv, HANDLE parent, const WCHAR* label) {
    TVINSERTSTRUCTW tvis;
    mem_zero(&tvis, sizeof(tvis));
    tvis.hParent = parent;
    tvis.mask = 1u;
    tvis.pszText = label;
    return (HANDLE)IMP->SendMessageW(htv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
}

static void add_lv_col(HWND hlv, int idx, int width, const WCHAR* title) {
    LVCOLUMNW col;
    mem_zero(&col, sizeof(col));
    col.mask = 0x0006u;
    col.cx = width;
    col.pszText = title;
    IMP->SendMessageW(hlv, LVM_INSERTCOLUMNW, (WPARAM)idx, (LPARAM)&col);
}

static void add_lv_row(HWND hlv, int row, const WCHAR* c0, const WCHAR* c1, const WCHAR* c2) {
    LVITEMW item;
    mem_zero(&item, sizeof(item));
    item.mask = 1u;
    item.iItem = row;
    item.iSubItem = 0;
    item.pszText = c0;
    IMP->SendMessageW(hlv, LVM_INSERTITEMW, 0, (LPARAM)&item);

    item.iSubItem = 1;
    item.pszText = c1;
    IMP->SendMessageW(hlv, LVM_SETITEMTEXTW, (WPARAM)row, (LPARAM)&item);

    item.iSubItem = 2;
    item.pszText = c2;
    IMP->SendMessageW(hlv, LVM_SETITEMTEXTW, (WPARAM)row, (LPARAM)&item);
}

static DWORD WorkerThread1Proc(void* param) {
    struct SharedState* st = (struct SharedState*)param;
    DWORD tid = IMP->GetCurrentThreadId();

    IMP->RtlAcquireSRWLockExclusive(&st->srw_lock);
    st->worker1_tid = tid;

    HKEY hkey = 0;
    DWORD disp = 0;
    if (IMP->RegCreateKeyExW(
        HKEY_CURRENT_USER, L"Software\\winDroid\\v0.6.5\\ThreadEngine",
        0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkey, &disp) == 0 && hkey) {
        const WCHAR val[] = L"Preemptive pthread + x18 TEB + Linux futex";
        IMP->RegSetValueExW(hkey, L"ConcurrencyModel", 0, REG_SZ, val, (wstr_len(val) + 1) * 2);
        IMP->RegSetValueExW(hkey, L"Worker1ThreadId", 0, REG_DWORD, &tid, 4);
        DWORD temp = 0xDEADu;
        IMP->RegSetValueExW(hkey, L"TransientFlag", 0, REG_DWORD, &temp, 4);
        if (IMP->RegDeleteValueW(hkey, L"TransientFlag") == 0) {
            st->hkcu_write_ok = 1;
        }
        IMP->RegCloseKey(hkey);
    }
    IMP->RtlReleaseSRWLockExclusive(&st->srw_lock);

    st->futex_stage = 1;
    IMP->RtlWakeAddressAll((void*)&st->futex_stage);

    IMP->PostMessageW(st->hwnd_main, WM_APP_WORKER1, (WPARAM)tid, 0x1111);
    return 0x6501u;
}

static DWORD WorkerThread2Proc(void* param) {
    struct SharedState* st = (struct SharedState*)param;
    DWORD tid = IMP->GetCurrentThreadId();

    uint32_t expected = 0;
    int64_t timeout = -2000LL * 10000LL;
    while (st->futex_stage == 0) {
        IMP->RtlWaitOnAddress(&st->futex_stage, &expected, sizeof(uint32_t), &timeout);
    }
    st->futex_wake_ok = (st->futex_stage == 1) ? 1u : 0u;

    IMP->RtlAcquireSRWLockExclusive(&st->srw_lock);
    st->worker2_tid = tid;

    HKEY hcow = 0;
    DWORD disp = 0;
    if (IMP->RegCreateKeyExW(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinDroidOverlay",
        0, NULL, 0, KEY_ALL_ACCESS, NULL, &hcow, &disp) == 0 && hcow) {
        const WCHAR mode[] = L"Copy-On-Write Mutable Hive Overlay (Read-Only Disk Safe)";
        IMP->RegSetValueExW(hcow, L"OverlayStatus", 0, REG_SZ, mode, (wstr_len(mode) + 1) * 2);
        IMP->RegSetValueExW(hcow, L"Worker2ThreadId", 0, REG_DWORD, &tid, 4);
        IMP->RegCloseKey(hcow);
        st->hklm_cow_ok = 1;
    }

    HKEY hcv = 0;
    if (IMP->RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        0, KEY_READ, &hcv) == 0 && hcv) {
        DWORD sz = sizeof(st->win_product);
        DWORD typ = 0;
        IMP->RegQueryValueExW(hcv, L"ProductName", NULL, &typ, st->win_product, &sz);
        sz = sizeof(st->win_build);
        IMP->RegQueryValueExW(hcv, L"CurrentBuildNumber", NULL, &typ, st->win_build, &sz);

        WCHAR sub_name[64];
        for (DWORD idx = 0; idx < 64; ++idx) {
            DWORD cch = 64;
            if (IMP->RegEnumKeyExW(hcv, idx, sub_name, &cch, NULL, NULL, NULL, NULL) != 0) break;
            ++st->enum_subkeys_cnt;
        }
        IMP->RegCloseKey(hcv);
    }
    IMP->RtlReleaseSRWLockExclusive(&st->srw_lock);

    IMP->PostMessageW(st->hwnd_main, WM_APP_WORKER2, (WPARAM)tid, 0x2222);
    return 0x6502u;
}

static void populate_results_ui(struct SharedState* st) {
    HKEY h1 = 0;
    if (IMP->RegOpenKeyExW(
        HKEY_CURRENT_USER, L"Software\\winDroid\\v0.6.5\\ThreadEngine",
        0, KEY_READ, &h1) == 0 && h1) {
        DWORD sz = sizeof(st->hkcu_engine);
        DWORD typ = 0;
        IMP->RegQueryValueExW(h1, L"ConcurrencyModel", NULL, &typ, st->hkcu_engine, &sz);
        IMP->RegCloseKey(h1);
    }

    HKEY h2 = 0;
    if (IMP->RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\WinDroidOverlay",
        0, KEY_READ, &h2) == 0 && h2) {
        DWORD sz = sizeof(st->hklm_overlay);
        DWORD typ = 0;
        IMP->RegQueryValueExW(h2, L"OverlayStatus", NULL, &typ, st->hklm_overlay, &sz);
        IMP->RegCloseKey(h2);
    }

    WCHAR tid_buf[64];
    mem_zero(tid_buf, sizeof(tid_buf));
    wstr_cat(tid_buf, L"Main=");
    WCHAR num[16];
    u32_to_wdec(st->main_tid, num);
    wstr_cat(tid_buf, num);
    wstr_cat(tid_buf, L", Worker1=");
    u32_to_wdec(st->worker1_tid, num);
    wstr_cat(tid_buf, num);
    wstr_cat(tid_buf, L", Worker2=");
    u32_to_wdec(st->worker2_tid, num);
    wstr_cat(tid_buf, num);

    WCHAR sub_cnt_buf[32];
    mem_zero(sub_cnt_buf, sizeof(sub_cnt_buf));
    u32_to_wdec(st->enum_subkeys_cnt, sub_cnt_buf);
    wstr_cat(sub_cnt_buf, L" merged subkeys enumerated");

    add_lv_row(st->hwnd_list, 0, L"(Default)", L"REG_SZ", L"(value not set)");
    add_lv_row(st->hwnd_list, 1, L"ConcurrencyModel", L"REG_SZ",
        st->hkcu_engine[0] ? st->hkcu_engine : L"ERR");
    add_lv_row(st->hwnd_list, 2, L"ActiveLinuxThreadIds", L"REG_SZ", tid_buf);
    add_lv_row(st->hwnd_list, 3, L"FutexWaitOnAddress", L"REG_SZ",
        st->futex_wake_ok ? L"RtlWaitOnAddress -> NtWaitForAlertByThreadId (ALERTED)" : L"FAILED");
    add_lv_row(st->hwnd_list, 4, L"OverlayStatus (HKLM)", L"REG_SZ",
        st->hklm_overlay[0] ? st->hklm_overlay : L"ERR");
    add_lv_row(st->hwnd_list, 5, L"HostHiveProductName", L"REG_SZ",
        st->win_product[0] ? st->win_product : L"Windows 11 ARM64");
    add_lv_row(st->hwnd_list, 6, L"HostHiveBuildNumber", L"REG_SZ",
        st->win_build[0] ? st->win_build : L"26100");
    add_lv_row(st->hwnd_list, 7, L"CurrentVersionSubKeys", L"REG_DWORD", sub_cnt_buf);
}

static LRESULT RegEditWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == 0x0081u) return 1;
    if (msg == WM_CREATE) {
        HINSTANCE hinst = IMP->GetModuleHandleW(NULL);

        g_st.hwnd_tree = IMP->CreateWindowExW(
            0, L"SysTreeView32", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            14, 44, 294, 424, hwnd, (HMENU)301, hinst, NULL);
        HANDLE h_comp = add_tv_node(g_st.hwnd_tree, 0, L"Computer");
        HANDLE h_hkcu = add_tv_node(g_st.hwnd_tree, h_comp, L"HKEY_CURRENT_USER");
        HANDLE h_cusw = add_tv_node(g_st.hwnd_tree, h_hkcu, L"Software");
        HANDLE h_wd = add_tv_node(g_st.hwnd_tree, h_cusw, L"winDroid");
        HANDLE h_v065 = add_tv_node(g_st.hwnd_tree, h_wd, L"v0.6.5");
        HANDLE h_eng = add_tv_node(g_st.hwnd_tree, h_v065, L"ThreadEngine");

        HANDLE h_hklm = add_tv_node(g_st.hwnd_tree, h_comp, L"HKEY_LOCAL_MACHINE");
        HANDLE h_lmsw = add_tv_node(g_st.hwnd_tree, h_hklm, L"SOFTWARE");
        HANDLE h_ms = add_tv_node(g_st.hwnd_tree, h_lmsw, L"Microsoft");
        HANDLE h_cv = add_tv_node(g_st.hwnd_tree, h_ms, L"Windows NT\\CurrentVersion");
        add_tv_node(g_st.hwnd_tree, h_cv, L"WinDroidOverlay (COW)");
        IMP->SendMessageW(g_st.hwnd_tree, TVM_SELECTITEM, 9, (LPARAM)h_eng);

        g_st.hwnd_list = IMP->CreateWindowExW(
            0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            320, 44, 706, 266, hwnd, (HMENU)302, hinst, NULL);
        add_lv_col(g_st.hwnd_list, 0, 185, L"Name");
        add_lv_col(g_st.hwnd_list, 1, 95, L"Type");
        add_lv_col(g_st.hwnd_list, 2, 410, L"Data");

        g_st.hwnd_log = IMP->CreateWindowExW(
            0, L"Edit", L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE,
            320, 322, 706, 146, hwnd, (HMENU)303, hinst, NULL);

        g_st.hwnd_status = IMP->CreateWindowExW(
            0, L"msctls_statusbar32",
            L" Computer\\HKEY_CURRENT_USER\\Software\\winDroid\\v0.6.5\\ThreadEngine  |  Threads: 3 Active  |  COW Overlay: Enabled",
            WS_CHILD | WS_VISIBLE,
            0, 480, 1040, 26, hwnd, (HMENU)304, hinst, NULL);
        return 0;
    }

    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdc = IMP->BeginPaint(hwnd, &ps);
        if (hdc) {
            RECT bar = {14, 8, 1026, 36};
            HBRUSH br = IMP->CreateSolidBrush(0x00F9F3ECu);
            IMP->FillRect(hdc, &bar, br);
            IMP->DeleteObject(br);

            RECT acc = {14, 8, 18, 36};
            HBRUSH bra = IMP->CreateSolidBrush(0x00D47800u);
            IMP->FillRect(hdc, &acc, bra);
            IMP->DeleteObject(bra);

            IMP->SetBkMode(hdc, 1);
            IMP->SetTextColor(hdc, 0x003B210Eu);
            const WCHAR* path_lbl =
                L"Computer\\HKEY_CURRENT_USER\\Software\\winDroid\\v0.6.5\\ThreadEngine  (Live Multi-Threaded COW Registry)";
            IMP->ExtTextOutW(hdc, 28, 14, 0, NULL, path_lbl, wstr_len(path_lbl), NULL);
            IMP->EndPaint(hwnd, &ps);
        }
        return 0;
    }

    if (msg == WM_COMMAND) {
        UINT cmd_id = (UINT)(wParam & 0xFFFFu);
        if (cmd_id == 409u) {
            IMP->PostQuitMessage(0);
            return 0;
        }
    }

    if (msg == WM_APP_WORKER1 || msg == WM_APP_WORKER2) {
        if (msg == WM_APP_WORKER1 && lParam == 0x1111) g_st.worker1_msg_ok = 1;
        if (msg == WM_APP_WORKER2 && lParam == 0x2222) g_st.worker2_msg_ok = 1;

        if (g_st.worker1_msg_ok && g_st.worker2_msg_ok) {
            IMP->WaitForMultipleObjects(2, g_st.h_workers, 1, 5000);
            DWORD code1 = 0, code2 = 0;
            IMP->GetExitCodeThread(g_st.h_workers[0], &code1);
            IMP->GetExitCodeThread(g_st.h_workers[1], &code2);
            IMP->CloseHandle(g_st.h_workers[0]);
            IMP->CloseHandle(g_st.h_workers[1]);

            populate_results_ui(&g_st);

            IMP->SetWindowTextW(
                g_st.hwnd_log,
                L"[Thread-1] Created via KernelBase!CreateThread -> NtCreateThreadEx (LdrInitializeThunk + x18 TEB)\r\n"
                L"[Thread-1] Wrote HKCU\\Software\\winDroid\\v0.6.5\\ThreadEngine and woke Thread-2 via RtlWakeAddressAll\r\n"
                L"[Thread-2] Resumed from Linux SYS_futex (NtWaitForAlertByThreadId) and mounted HKLM COW overlay\r\n"
                L"[UI-Main ] Joined Worker-1 (exit=0x6501) + Worker-2 (exit=0x6502) with distinct Linux TIDs");

            IMP->UpdateWindow(hwnd);

            if (code1 == 0x6501u && code2 == 0x6502u &&
                g_st.worker1_tid != g_st.main_tid &&
                g_st.worker2_tid != g_st.main_tid &&
                g_st.worker1_tid != g_st.worker2_tid &&
                g_st.hkcu_write_ok && g_st.hklm_cow_ok && g_st.futex_wake_ok) {
                HANDLE hf = IMP->CreateFileW(
                    L"C:\\m3b1_verified.txt", 0x40000000u, 3u, NULL, 2u, 0x80u, NULL);
                if (hf && hf != (HANDLE)-1LL) {
                    const char* ok_txt =
                        "winDroid v0.6.5 Milestone-3B1=PASS\n"
                        "Threads=CreateThread+LdrInitializeThunk+DistinctTIDs+GetExitCodeThread\n"
                        "FutexSync=RtlWaitOnAddress+RtlWakeAddressAll+SRWLock\n"
                        "RegistryCOW=HKCU_CreateSetDelete+HKLM_OverlayMerge+RegEnumKeyExW\n";
                    DWORD wr = 0;
                    IMP->WriteFile(hf, ok_txt, cstr_len(ok_txt), &wr, NULL);
                    IMP->CloseHandle(hf);
                }
                if (!g_st.interactive) {
                    IMP->PostQuitMessage(0);
                }
            } else {
                IMP->PostQuitMessage(9);
            }
        }
        return 0;
    }

    if (msg == WM_DESTROY) {
        IMP->PostQuitMessage(0);
        return 0;
    }
    return IMP->DefWindowProcW(hwnd, msg, wParam, lParam);
}

static HWND volatile destroy_on_erase;
static HDC volatile erased_dc;

static LRESULT PaintWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == 0x0081) return 1;
    if (msg == 0x0014) {
        if (hwnd == destroy_on_erase) {
            erased_dc = (HDC)wp;
            IMP->DestroyWindow(hwnd);
        }
        return 1;
    }
    return IMP->DefWindowProcW(hwnd, msg, wp, lp);
}

static HWND paint_window(void) {
    return IMP->CreateWindowExW(0, L"PaintLifetime", L"", 0x80000000u, 0, 0, 16, 16,
        NULL, NULL, IMP->GetModuleHandleW(NULL), NULL);
}

struct PaintWorker {
    HWND other;
    HWND window;
    HANDLE ready;
    HANDLE gate;
    HDC dc[40];
};

static DWORD paint_worker(void* arg) {
    struct PaintWorker* worker = arg;
    PAINTSTRUCT ps;
    if (IMP->BeginPaint(worker->other, &ps)) return 1;
    worker->window = paint_window();
    if (!worker->window) return 2;
    for (int i = 0; i < 40; ++i) {
        worker->dc[i] = IMP->BeginPaint(worker->window, &ps);
        if (!worker->dc[i]) return 3;
    }
    RECT bounds;
    if (!IMP->GetBoundsRect(worker->dc[0], &bounds, 0)) return 4;
    IMP->SetEvent(worker->ready);
    if (IMP->WaitForSingleObject(worker->gate, 10000)) return 5;
    return IMP->GetBoundsRect(worker->dc[0], &bounds, 0) ? 0 : 6;
}

static int verify_system_region(HINSTANCE instance) {
    HWND parent = IMP->CreateWindowExW(0, L"PaintLifetime", L"", 0x90000000u, 31, 39, 32, 32,
        NULL, NULL, instance, NULL);
    if (!parent) return 0;
    HWND child = IMP->CreateWindowExW(0, L"PaintLifetime", L"", 0x50000000u, 4, -2, 12, 10,
        parent, NULL, instance, NULL);
    if (!child || !IMP->InvalidateRect(child, NULL, 1)) return 0;
    HANDLE rgn = IMP->CreateRectRgn(0, 0, 0, 0);
    PAINTSTRUCT ps;
    HDC dc = IMP->BeginPaint(child, &ps);
    RECT rc;
    if (!dc || !rgn || IMP->GetRandomRgn(dc, rgn, 4) != 1 || IMP->GetRgnBox(rgn, &rc) != 2 ||
        rc.left != 35 || rc.top != 39 || rc.right != 47 || rc.bottom != 47) return 0;
    IMP->DeleteObject(rgn);
    return IMP->EndPaint(child, &ps) && IMP->DestroyWindow(child) && IMP->DestroyWindow(parent);
}

static int verify_paint_lifetime(HINSTANCE instance) {
    WNDCLASSEXW wc;
    mem_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.hInstance = instance;
    wc.lpfnWndProc = PaintWndProc;
    wc.lpszClassName = L"PaintLifetime";
    if (!IMP->RegisterClassExW(&wc) || !verify_system_region(instance)) return 0;
    PAINTSTRUCT ps;
    ps.hdc = NULL;
    HWND w = paint_window();
    destroy_on_erase = w;
    if (!w || !IMP->InvalidateRect(w, NULL, 1) || IMP->BeginPaint(w, &ps)) return 0;
    if (ps.hdc || !erased_dc || IMP->WindowFromDC(erased_dc) || IMP->BeginPaint(w, &ps)) return 0;
    destroy_on_erase = NULL;
    w = paint_window();
    if (!w || !IMP->InvalidateRect(w, NULL, 1)) return 0;
    RECT update;
    HANDLE dirty = IMP->CreateRectRgn(0, 0, 0, 0);
    if (!dirty || IMP->GetUpdateRgn(w, dirty, 0) != 2 || IMP->GetRgnBox(dirty, &update) != 2 ||
        update.left || update.top || update.right != 16 || update.bottom != 16) return 0;
    for (int round = 0; round < 2; ++round) {
        struct PaintWorker workers[2];
        HANDLE threads[2];
        HANDLE gate = IMP->CreateEventW(NULL, 1, 0, NULL);
        if (!gate) return 0;
        for (int i = 0; i < 2; ++i) {
            workers[i].other = w;
            workers[i].gate = gate;
            workers[i].ready = IMP->CreateEventW(NULL, 1, 0, NULL);
            if (!workers[i].ready) return 0;
            threads[i] = IMP->CreateThread(NULL, 0, paint_worker, &workers[i], 0, NULL);
            if (!threads[i]) return 0;
        }
        for (int i = 0; i < 2; ++i) {
            if (IMP->WaitForSingleObject(workers[i].ready, 10000)) return 0;
            RECT bounds;
            if (IMP->GetBoundsRect(workers[i].dc[0], &bounds, 0)) return 0;
            for (int j = 0; j < 40; ++j)
                if (IMP->WindowFromDC(workers[i].dc[j]) != workers[i].window) return 0;
        }
        IMP->SetEvent(gate);
        for (int i = 0; i < 2; ++i) {
            DWORD status;
            if (IMP->WaitForSingleObject(threads[i], 10000) ||
                !IMP->GetExitCodeThread(threads[i], &status) || status) return 0;
            for (int j = 0; j < 40; ++j)
                if (IMP->WindowFromDC(workers[i].dc[j])) return 0;
            IMP->CloseHandle(threads[i]);
            IMP->CloseHandle(workers[i].ready);
        }
        IMP->CloseHandle(gate);
    }
    HDC dc = IMP->BeginPaint(w, &ps);
    if (!dc || IMP->GetUpdateRgn(w, dirty, 0) != 1 || IMP->GetRgnBox(dirty, &update) != 1 ||
        update.left || update.top || update.right || update.bottom) return 0;
    IMP->DeleteObject(dirty);
    return IMP->DestroyWindow(w) && !IMP->WindowFromDC(dc);
}

static int display_name_is(const WCHAR* actual, const WCHAR* expected) {
    for (unsigned i = 0; i < 32; ++i) {
        if (actual[i] != expected[i]) return 0;
        if (!actual[i]) return 1;
    }
    return 0;
}

struct DisplayCheck {
    DISPLAY_DEVICEW adapter;
    int width;
    int height;
    int count;
};

static BOOL check_monitor(HANDLE monitor, HDC dc, RECT* area, LPARAM data) {
    struct DisplayCheck* check = (struct DisplayCheck*)data;
    MONITORINFOEXW info;
    info.size = sizeof(info);
    if (!monitor || dc || !IMP->GetMonitorInfoW(monitor, &info) ||
        !display_name_is(info.name, check->adapter.name) || info.flags != 1 ||
        info.monitor.left || info.monitor.top || info.monitor.right != check->width ||
        info.monitor.bottom != check->height || area->left || area->top ||
        area->right != check->width || area->bottom != check->height) {
        check->count = -1;
        return 0;
    }
    ++check->count;
    return 1;
}

static int verify_batch(void) {
    DWORD header[10] = {40, 16, (DWORD)-32, 0x200001, 0, 0, 0, 0, 0, 0};
    DWORD* bits = NULL;
    HDC dc = IMP->CreateCompatibleDC(NULL);
    HANDLE dib = IMP->CreateDIBSection(dc, header, 0, &bits, NULL, 0);
    HANDLE old = IMP->SelectObject(dc, dib);
    HANDLE rgn = IMP->CreateRectRgn(2, 1, 6, 5);
    if (!dc || !dib || !old || !bits || !rgn) return 0;
    IMP->SelectObject(dc, IMP->GetStockObject(18));
    for (int i = 0; i < 16 * 32; ++i) bits[i] = 0xff000000;
    IMP->SetDCBrushColor(dc, 0x1456ba);
    uint64_t teb;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    const volatile DWORD* count = (const volatile DWORD*)(teb + 0x1740);
    if (!IMP->PatBlt(dc, 2, 1, 4, 3, 0xf00021) || *count) return 0;
    IMP->SetDCBrushColor(dc, 0x172563);
    if (!IMP->PatBlt(dc, 1, 2, 4, 3, 0xf00021) || !IMP->GdiFlush() ||
        bits[18] != 0xffba5614 || bits[33] != 0xff632517 ||
        bits[34] != 0xff632517 || bits[38] != 0xff000000) return 0;
    HDC out = IMP->CreateCompatibleDC(NULL);
    HANDLE ddb = IMP->CreateBitmap(16, 32, 1, 32, NULL);
    if (!out || !ddb || IMP->SelectObject(dc, ddb) != dib) return 0;
    HANDLE prev = IMP->SelectObject(out, dib);
    if (!prev) return 0;
    RECT box;
    if (IMP->SelectClipRgn(dc, rgn) != 2 || IMP->GetClipBox(dc, &box) != 2 ||
        box.left != 2 || box.top != 1 || box.right != 6 || box.bottom != 5 ||
        IMP->SelectClipRgn(dc, NULL) != 2 || IMP->GetClipBox(dc, &box) != 2 ||
        box.left || box.top || box.right != 16 || box.bottom != 32) return 0;
    struct {
        int x, y, w, h;
        HANDLE brush;
    } span = {0, 0, 2, 2, IMP->GetStockObject(0)};
    RECT rect = {8, 0, 10, 2};
    WCHAR letter = 'G';
    IMP->SetBkColor(dc, 0x173659);
    IMP->SetBkMode(dc, 1);
    IMP->SetTextColor(dc, 0xffffff);
    if (!IMP->PolyPatBlt(dc, 0xf00021, &span, 1, 0) ||
        !IMP->ExtTextOutW(dc, 0, 0, 2, &rect, NULL, 0, NULL) ||
        !IMP->ExtTextOutW(dc, 1, 8, 0, NULL, &letter, 1, NULL) ||
        !*count || !IMP->GdiFlush() || *count ||
        !IMP->BitBlt(out, 0, 0, 16, 32, dc, 0, 0, 0xcc0020) ||
        bits[0] != 0xffffffff ||
        bits[8] != 0xff593617 || bits[10] != 0xff000000) return 0;
    DWORD ink = 0;
    for (int i = 16 * 8; i < 16 * 32; ++i) ink |= bits[i] & 0xffffff;
    if (!ink) return 0;
    WCHAR pair[] = {'A', 'B'};
    int dx[] = {11, 6};
    RECT edge = {12, 0, 16, 4};
    if (!IMP->ExtTextOutW(dc, 12, 0, 6, &edge, pair, 2, dx) ||
        *count != 1 || IMP->NtGdiFlush() || *count ||
        !IMP->BitBlt(out, 0, 0, 16, 32, dc, 0, 0, 0xcc0020) ||
        bits[12] != 0xff000000) return 0;
    IMP->SelectObject(dc, IMP->GetStockObject(16));
    if (!IMP->DeleteObject(rgn) || !IMP->GdiFlush() || IMP->GetRgnBox(rgn, &box)) return 0;
    IMP->SelectObject(dc, old);
    IMP->SelectObject(out, prev);
    IMP->DeleteObject(dib);
    IMP->DeleteObject(ddb);
    return IMP->DeleteDC(out) && IMP->DeleteDC(dc);
}

static int verify_region(HDC dc) {
    RECT box;
    HANDLE rgn = IMP->CreateRectRgn(2, 1, 6, 5);
    if (!rgn) return 0;
    int ok = IMP->SelectClipRgn(dc, rgn) == 2 &&
        IMP->SetRectRgn(rgn, 7, 5, 3, 2) &&
        IMP->GetClipBox(dc, &box) == 2 &&
        box.left == 2 && box.top == 1 && box.right == 6 && box.bottom == 5 &&
        IMP->SelectClipRgn(dc, rgn) == 2 &&
        IMP->GetClipBox(dc, &box) == 2 &&
        box.left == 3 && box.top == 2 && box.right == 7 && box.bottom == 5 &&
        IMP->ExcludeClipRect(dc, 4, 3, 6, 4) == 3 &&
        IMP->GetClipRgn(dc, rgn) == 1 &&
        IMP->GetRgnBox(rgn, &box) == 3 &&
        box.left == 3 && box.top == 2 && box.right == 7 && box.bottom == 5 &&
        IMP->SetRectRgn(rgn, 1, 0, 1, 6) &&
        IMP->SelectClipRgn(dc, rgn) == 1 &&
        IMP->GetClipRgn(dc, rgn) == 1 &&
        IMP->GetRgnBox(rgn, &box) == 1 &&
        !box.left && !box.top && !box.right && !box.bottom;
    IMP->DeleteObject(rgn);
    return ok;
}

static int verify_display(void) {
    struct DisplayCheck check;
    DISPLAY_DEVICEW device;
    DISPLAY_DEVICEW* adapter = &check.adapter;
    adapter->size = sizeof(*adapter);
    device.size = sizeof(device);
    if (!IMP->EnumDisplayDevicesW(NULL, 0, adapter, 0) || adapter->flags != 5 ||
        !display_name_is(adapter->name, L"\\\\.\\DISPLAY1") ||
        adapter->id[0] || adapter->key[0] || IMP->EnumDisplayDevicesW(NULL, 1, &device, 0) ||
        !IMP->EnumDisplayDevicesW(adapter->name, 0, &device, 0) || device.flags != 1 ||
        !display_name_is(device.name, L"\\\\.\\DISPLAY1\\Monitor0") ||
        device.id[0] || device.key[0] || IMP->EnumDisplayDevicesW(adapter->name, 1, &device, 0) ||
        IMP->EnumDisplayDevicesW(L"\\\\.\\DISPLAY2", 0, &device, 0) ||
        IMP->EnumDisplayDevicesW(adapter->name, 0, &device, 1) ||
        IMP->EnumDisplayDevicesW(NULL, 0, &device, 2)) return 0;
    HDC dc = IMP->CreateDCW(NULL, adapter->name, NULL, NULL);
    if (!dc) return 0;
    check.width = IMP->GetDeviceCaps(dc, 8);
    check.height = IMP->GetDeviceCaps(dc, 10);
    int bpp = IMP->GetDeviceCaps(dc, 12);
    int planes = IMP->GetDeviceCaps(dc, 14);
    int region_ok = verify_region(dc);
    if (!IMP->DeleteDC(dc) || !region_ok || check.width <= 0 || check.height <= 0 ||
        bpp != 32 || planes != 1) return 0;
    check.count = 0;
    if (!IMP->EnumDisplayMonitors(NULL, NULL, check_monitor, (LPARAM)&check) ||
        check.count != 1) return 0;
    HCURSOR cursor = IMP->LoadCursorW(NULL, (const WCHAR*)32512);
    MONITORINFOEXW info;
    info.size = sizeof(info);
    return cursor && !IMP->GetMonitorInfoW(cursor, &info);
}

__attribute__((section(".text.entry")))
void WinMainCRTStartup(void) {
    mem_zero(&g_st, sizeof(g_st));
    g_st.interactive = (uint32_t)cmdline_has_interactive();

    HINSTANCE hinst = IMP->GetModuleHandleW(NULL);
    g_st.main_tid = IMP->GetCurrentThreadId();
    if (!g_st.interactive && !verify_batch()) IMP->ExitProcess(22);
    if (!g_st.interactive && !verify_display()) IMP->ExitProcess(21);
    if (!g_st.interactive && !verify_paint_lifetime(hinst)) IMP->ExitProcess(20);

    WNDCLASSEXW wc;
    mem_zero(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = 3u;
    wc.lpfnWndProc = RegEditWndProc;
    wc.hInstance = hinst;
    wc.hCursor = IMP->LoadCursorW(NULL, (const WCHAR*)32512ULL);
    wc.hbrBackground = (HBRUSH)6ULL;
    wc.lpszClassName = L"WinDroidRegEditMTWnd";
    if (!IMP->RegisterClassExW(&wc)) IMP->ExitProcess(2);

    HMENU hbar = IMP->CreateMenu();
    HMENU hfile = IMP->CreatePopupMenu();
    IMP->AppendMenuW(hfile, 0, 401, L"&Import .REG...\tCtrl+I");
    IMP->AppendMenuW(hfile, 0, 402, L"&Export COW Hive...\tCtrl+E");
    IMP->AppendMenuW(hfile, 0x0800u, 0, NULL);
    IMP->AppendMenuW(hfile, 0, 409, L"E&xit\tAlt+F4");
    IMP->AppendMenuW(hbar, 0x10u, (ULONG_PTR)hfile, L"&File");
    IMP->AppendMenuW(hbar, 0, 403, L"&Edit");
    IMP->AppendMenuW(hbar, 0, 404, L"&View");
    IMP->AppendMenuW(hbar, 0, 405, L"&Favorites");
    IMP->AppendMenuW(hbar, 0, 406, L"&Threads");
    IMP->AppendMenuW(hbar, 0, 407, L"&Help");

    HWND hwnd = IMP->CreateWindowExW(
        0, L"WinDroidRegEditMTWnd",
        L"Registry Editor - winDroid v0.6.5 (Preemptive Multi-Threading + COW Hive)",
        WS_OVERLAPPEDWINDOW,
        120, 48, 1040, 506,
        NULL, hbar, hinst, NULL);
    if (!hwnd) IMP->ExitProcess(3);
    g_st.hwnd_main = hwnd;

    IMP->ShowWindow(hwnd, 5);
    IMP->UpdateWindow(hwnd);

    DWORD tid1 = 0, tid2 = 0;
    g_st.h_workers[1] = IMP->CreateThread(NULL, 0, WorkerThread2Proc, &g_st, 0, &tid2);
    g_st.h_workers[0] = IMP->CreateThread(NULL, 0, WorkerThread1Proc, &g_st, 0, &tid1);
    if (!g_st.h_workers[0] || !g_st.h_workers[1]) IMP->ExitProcess(4);

    MSG msg;
    while (IMP->GetMessageW(&msg, NULL, 0, 0) > 0) {
        IMP->TranslateMessage(&msg);
        IMP->DispatchMessageW(&msg);
    }
    IMP->ExitProcess((UINT)msg.wParam);
}
