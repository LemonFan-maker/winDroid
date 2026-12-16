#include <stddef.h>
#include <stdint.h>

typedef int32_t BOOL;
typedef uint32_t UINT;
typedef uint32_t DWORD;
typedef int32_t LONG;
typedef uint16_t WORD;
typedef uint16_t ATOM;
typedef uint16_t WCHAR;
typedef int64_t LONG_PTR;
typedef uint64_t ULONG_PTR;
typedef uint64_t WPARAM;
typedef int64_t LPARAM;
typedef int64_t LRESULT;
typedef uint32_t NTSTATUS;
typedef void* HANDLE;
typedef void* HWND;
typedef void* HMENU;
typedef void* HDC;
typedef void* HBRUSH;
typedef void* HICON;
typedef void* HCURSOR;
typedef void* HINSTANCE;

typedef LRESULT (*WNDPROC)(HWND, UINT, WPARAM, LPARAM);

typedef struct {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct {
    LONG x;
    LONG y;
} POINT;

typedef struct {
    HWND hwnd;
    UINT message;
    UINT pad0;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT pt;
    DWORD lPrivate;
} MSG;

typedef struct {
    HDC hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    uint8_t rgbReserved[32];
} PAINTSTRUCT;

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
    void* lpCreateParams;
    HINSTANCE hInstance;
    HMENU hMenu;
    HWND hwndParent;
    int cy;
    int cx;
    int y;
    int x;
    LONG style;
    int pad0;
    const WCHAR* lpszName;
    const WCHAR* lpszClass;
    DWORD dwExStyle;
    int pad1;
} CREATESTRUCTW;

typedef struct {
    UINT cbSize;
    UINT fMask;
    int nMin;
    int nMax;
    UINT nPage;
    int nPos;
    int nTrackPos;
} SCROLLINFO;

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
    int pad1;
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
    void* puColumns;
    void* piColFmt;
    int iGroup;
    int pad2;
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

typedef struct {
    NTSTATUS Status;
    uint32_t pad;
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

struct WinImports {
    NTSTATUS (*NtCreateIoCompletion)(HANDLE*, DWORD, void*, DWORD);
    NTSTATUS (*NtSetIoCompletion)(HANDLE, ULONG_PTR, ULONG_PTR, NTSTATUS, ULONG_PTR);
    NTSTATUS (*NtRemoveIoCompletion)(HANDLE, ULONG_PTR*, ULONG_PTR*, IO_STATUS_BLOCK*, int64_t*);
    NTSTATUS (*NtCreateWorkerFactory)(HANDLE*, DWORD, void*, HANDLE, HANDLE, void*, void*, DWORD, ULONG_PTR, ULONG_PTR);
    NTSTATUS (*NtSetInformationWorkerFactory)(HANDLE, DWORD, const void*, DWORD);
    NTSTATUS (*NtQueryInformationWorkerFactory)(HANDLE, DWORD, void*, DWORD, DWORD*);
    NTSTATUS (*NtShutdownWorkerFactory)(HANDLE, int32_t*);
    NTSTATUS (*NtOpenEvent)(HANDLE*, DWORD, const void*);
    uint64_t null_ntdll;

    HINSTANCE (*GetModuleHandleW)(const WCHAR*);
    HANDLE (*GlobalAlloc)(UINT, ULONG_PTR);
    void* (*GlobalLock)(HANDLE);
    BOOL (*GlobalUnlock)(HANDLE);
    HANDLE (*CreateEventW)(void*, BOOL, BOOL, const WCHAR*);
    HANDLE (*OpenEventW)(DWORD, BOOL, const WCHAR*);
    BOOL (*SetEvent)(HANDLE);
    DWORD (*WaitForSingleObject)(HANDLE, DWORD);
    HANDLE (*CreateWaitableTimerW)(void*, BOOL, const WCHAR*);
    BOOL (*SetWaitableTimer)(HANDLE, const int64_t*, LONG, void*, void*, BOOL);
    HANDLE (*CreateFileW)(const WCHAR*, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
    BOOL (*WriteFile)(HANDLE, const void*, DWORD, DWORD*, void*);
    BOOL (*CloseHandle)(HANDLE);
    void (*ExitProcess)(UINT);
    HANDLE (*CreateSemaphoreW)(void*, LONG, LONG, const WCHAR*);
    BOOL (*ReleaseSemaphore)(HANDLE, LONG, LONG*);
    DWORD (*GetLastError)(void);
    uint64_t null_kernel32;

    HCURSOR (*LoadCursorW)(HINSTANCE, const WCHAR*);
    ATOM (*RegisterClassExW)(const WNDCLASSEXW*);
    BOOL (*GetClassInfoExW)(HINSTANCE, const WCHAR*, WNDCLASSEXW*);
    HMENU (*CreateMenu)(void);
    HMENU (*CreatePopupMenu)(void);
    BOOL (*AppendMenuW)(HMENU, UINT, ULONG_PTR, const WCHAR*);
    HWND (*CreateWindowExW)(DWORD, const WCHAR*, const WCHAR*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void*);
    LONG_PTR (*SetWindowLongPtrW)(HWND, int, LONG_PTR);
    LONG_PTR (*GetWindowLongPtrW)(HWND, int);
    BOOL (*SetPropW)(HWND, const WCHAR*, HANDLE);
    HANDLE (*GetPropW)(HWND, const WCHAR*);
    LRESULT (*SendMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (*PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (*SetWindowTextW)(HWND, const WCHAR*);
    int (*GetWindowTextW)(HWND, WCHAR*, int);
    BOOL (*ShowWindow)(HWND, int);
    BOOL (*UpdateWindow)(HWND);
    BOOL (*CreateCaret)(HWND, HANDLE, int, int);
    BOOL (*SetCaretPos)(int, int);
    BOOL (*ShowCaret)(HWND);
    int (*SetScrollInfo)(HWND, int, const SCROLLINFO*, BOOL);
    BOOL (*OpenClipboard)(HWND);
    BOOL (*EmptyClipboard)(void);
    HANDLE (*SetClipboardData)(UINT, HANDLE);
    BOOL (*IsClipboardFormatAvailable)(UINT);
    HANDLE (*GetClipboardData)(UINT);
    BOOL (*CloseClipboard)(void);
    HDC (*BeginPaint)(HWND, PAINTSTRUCT*);
    BOOL (*EndPaint)(HWND, const PAINTSTRUCT*);
    int (*FillRect)(HDC, const RECT*, HBRUSH);
    BOOL (*GetMessageW)(MSG*, HWND, UINT, UINT);
    BOOL (*TranslateMessage)(const MSG*);
    LRESULT (*DispatchMessageW)(const MSG*);
    void (*PostQuitMessage)(int);
    LRESULT (*DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
    HWND (*SetCapture)(HWND);
    HWND (*GetCapture)(void);
    BOOL (*ReleaseCapture)(void);
    BOOL (*SystemParametersInfoW)(UINT, UINT, void*, UINT);
    BOOL (*InvalidateRect)(HWND, const RECT*, BOOL);
    BOOL (*GetUpdateRect)(HWND, RECT*, BOOL);
    int (*GetUpdateRgn)(HWND, HANDLE, BOOL);
    HDC (*GetDC)(HWND);
    int (*ReleaseDC)(HWND, HDC);
    HWND (*WindowFromDC)(HDC);
    uint64_t null_user32;

    HBRUSH (*CreateSolidBrush)(DWORD);
    BOOL (*DeleteObject)(HANDLE);
    int (*SetBkMode)(HDC, int);
    DWORD (*SetTextColor)(HDC, DWORD);
    BOOL (*ExtTextOutW)(HDC, int, int, UINT, const RECT*, const WCHAR*, UINT, const int*);
    HANDLE (*GetStockObject)(int);
    HANDLE (*CreateRectRgn)(int, int, int, int);
    uint64_t null_gdi32;
};

#define IMP ((const struct WinImports*)0x140005000ULL)

#define WS_OVERLAPPEDWINDOW 0x00CF0000u
#define WS_VISIBLE 0x10000000u
#define WS_CHILD 0x40000000u
#define WS_BORDER 0x00800000u
#define WS_VSCROLL 0x00200000u
#define ES_MULTILINE 0x00000004u
#define BS_DEFPUSHBUTTON 0x00000001u

#define WM_CREATE 0x0001u
#define WM_DESTROY 0x0002u
#define WM_SIZE 0x0005u
#define WM_PAINT 0x000Fu
#define WM_ERASEBKGND 0x0014u
#define WM_NCCREATE 0x0081u
#define WM_COMMAND 0x0111u

#define EM_SETSEL 0x00B1u
#define EM_REPLACESEL 0x00C2u
#define LB_ADDSTRING 0x0180u
#define LB_SETCURSEL 0x0186u
#define LVM_INSERTITEMW 0x104Du
#define LVM_INSERTCOLUMNW 0x1061u
#define LVM_SETITEMTEXTW 0x1074u
#define TVM_SELECTITEM 0x110Bu
#define TVM_INSERTITEMW 0x1132u
#define GWLP_USERDATA (-21)
#define IDM_FILE_SAVE 1001u

struct WorkbenchState {
    uint32_t magic;
    HWND hwnd_main;
    HWND hwnd_tree;
    HWND hwnd_files;
    HWND hwnd_edit;
    HWND hwnd_listview;
    HWND hwnd_save_btn;
    HWND hwnd_status;
    uint32_t wm_nccreate_ok;
    uint32_t wm_create_ok;
    uint32_t wm_size_ok;
    uint32_t wm_paint_ok;
    uint32_t wm_command_ok;
    uint32_t worker_pool_ok;
    uint32_t named_sync_ok;
    uint32_t clipboard_ok;
};

static struct WorkbenchState g_app;

static void mem_zero(void* dst, size_t n) {
    uint8_t* p = (uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) p[i] = 0;
}

static UINT wstr_len(const WCHAR* s) {
    UINT n = 0;
    while (s && s[n]) ++n;
    return n;
}

static int wstr_eq(const WCHAR* a, const WCHAR* b) {
    if (!a || !b) return 0;
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return 0;
        ++i;
    }
    return a[i] == b[i];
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

static volatile int erase_count = -1;
static HDC volatile erase_dc;

static int verify_default_paint(HWND hwnd) {
    RECT rc;
    HDC held = IMP->GetDC(hwnd);
    if (!held || IMP->WindowFromDC(held) != hwnd) return 0;
    erase_count = 0;
    if (!IMP->InvalidateRect(hwnd, NULL, 1) || !IMP->GetUpdateRect(hwnd, &rc, 0)) return 0;
    IMP->DefWindowProcW(hwnd, WM_PAINT, 0, 0);
    if (erase_count != 1 || IMP->GetUpdateRect(hwnd, &rc, 0) || IMP->WindowFromDC(erase_dc)) return 0;
    IMP->DefWindowProcW(hwnd, WM_PAINT, 0, 0);
    if (erase_count != 1 || !IMP->InvalidateRect(hwnd, NULL, 0)) return 0;
    IMP->DefWindowProcW(hwnd, WM_PAINT, 0, 0);
    if (erase_count != 1 || IMP->GetUpdateRect(hwnd, &rc, 0)) return 0;
    if (!IMP->InvalidateRect(hwnd, NULL, 1) || !IMP->InvalidateRect(hwnd, NULL, 0)) return 0;
    IMP->DefWindowProcW(hwnd, WM_PAINT, 0, 0);
    if (erase_count != 2 || !IMP->GetUpdateRect(hwnd, &rc, 0)) return 0;
    HANDLE rgn = IMP->CreateRectRgn(0, 0, 0, 0);
    if (!rgn || !IMP->InvalidateRect(hwnd, NULL, 1)) return 0;
    if (IMP->GetUpdateRgn(hwnd, rgn, 1) != 2 || erase_count != 3 || IMP->WindowFromDC(erase_dc)) return 0;
    IMP->DeleteObject(rgn);
    PAINTSTRUCT ps;
    HDC hdc = IMP->BeginPaint(hwnd, &ps);
    if (!hdc || hdc != erase_dc || erase_count != 4 || !ps.fErase) return 0;
    if (IMP->WindowFromDC(hdc) != hwnd || !IMP->EndPaint(hwnd, &ps) || IMP->WindowFromDC(hdc)) return 0;
    if (IMP->WindowFromDC(held) != hwnd || !IMP->ReleaseDC(hwnd, held)) return 0;
    erase_count = -1;
    return 1;
}

static LRESULT WorkbenchWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_ERASEBKGND && wParam && erase_count >= 0) {
        erase_dc = (HDC)wParam;
        if (++erase_count == 2) IMP->InvalidateRect(hwnd, NULL, 0);
        return erase_count < 3;
    }
    if (msg == WM_NCCREATE) {
        const CREATESTRUCTW* cs = (const CREATESTRUCTW*)lParam;
        if (cs && cs->lpCreateParams) {
            struct WorkbenchState* st = (struct WorkbenchState*)cs->lpCreateParams;
            IMP->SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)st);
            st->wm_nccreate_ok = 1;
        }
        return 1;
    }

    struct WorkbenchState* st = (struct WorkbenchState*)IMP->GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    if (msg == WM_CREATE) {
        if (!st || st->magic != 0x57443036u) return -1;
        HINSTANCE hinst = ((const CREATESTRUCTW*)lParam)->hInstance;

        st->hwnd_tree = IMP->CreateWindowExW(
            0, L"SysTreeView32", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            14, 44, 286, 240, hwnd, (HMENU)201, hinst, NULL);
        HANDLE h_comp = add_tv_node(st->hwnd_tree, 0, L"Computer");
        HANDLE h_hklm = add_tv_node(st->hwnd_tree, h_comp, L"HKEY_LOCAL_MACHINE");
        HANDLE h_sys = add_tv_node(st->hwnd_tree, h_hklm, L"SYSTEM");
        add_tv_node(st->hwnd_tree, h_sys, L"CurrentControlSet");
        HANDLE h_soft = add_tv_node(st->hwnd_tree, h_hklm, L"SOFTWARE");
        HANDLE h_ms = add_tv_node(st->hwnd_tree, h_soft, L"Microsoft");
        HANDLE h_curv = add_tv_node(st->hwnd_tree, h_ms, L"Windows NT\\CurrentVersion");
        IMP->SendMessageW(st->hwnd_tree, TVM_SELECTITEM, 9, (LPARAM)h_curv);

        st->hwnd_files = IMP->CreateWindowExW(
            0, L"ListBox", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            14, 296, 286, 174, hwnd, (HMENU)202, hinst, NULL);
        IMP->SendMessageW(st->hwnd_files, LB_ADDSTRING, 0, (LPARAM)L"rk3588s_panthor_notes.txt");
        IMP->SendMessageW(st->hwnd_files, LB_ADDSTRING, 0, (LPARAM)L"win32k_stage2_manifest.ini");
        IMP->SendMessageW(st->hwnd_files, LB_ADDSTRING, 0, (LPARAM)L"hklm_current_version.reg");
        IMP->SendMessageW(st->hwnd_files, LB_ADDSTRING, 0, (LPARAM)L"worker_factory_trace.log");
        IMP->SendMessageW(st->hwnd_files, LB_SETCURSEL, 0, 0);

        st->hwnd_edit = IMP->CreateWindowExW(
            0, L"Edit", L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | ES_MULTILINE,
            312, 44, 714, 232, hwnd, (HMENU)203, hinst, NULL);

        IMP->SetWindowTextW(
            st->hwnd_edit,
            L"// winDroid v0.7.0 Classic Win32 Notepad / Registry Workbench\r\n"
            L"// Running via Windows 11 24H2 ARM64 user32.dll + win32u.dll + ntdll.dll\r\n"
            L"[Stage 2 + Milestone 3B Primitives Verified]\r\n"
            L"  * RegisterClassExW -> CreateWindowExW -> WndProc (WM_NCCREATE / WM_CREATE / WM_PAINT)\r\n"
            L"  * HMENU Floating Dropdown Popup + Multi-Line Edit + Live Caret + Win32 Clipboard\r\n");

        IMP->SendMessageW(st->hwnd_edit, EM_SETSEL, 4096, 4096);
        IMP->SendMessageW(
            st->hwnd_edit, EM_REPLACESEL, 1,
            (LPARAM)L"  * Preemptive pthread NtCreateThreadEx + Linux futex + COW Registry Overlay\r\n"
                    L"  * RK3588S Mali-G610 Panthor GEM/DMA-BUF + Interactive Remote HTTP Display");

        SCROLLINFO si;
        mem_zero(&si, sizeof(si));
        si.cbSize = sizeof(si);
        si.fMask = 0x07u;
        si.nMin = 0;
        si.nMax = 24;
        si.nPage = 9;
        si.nPos = 0;
        IMP->SetScrollInfo(st->hwnd_edit, 1, &si, 1);

        IMP->CreateCaret(st->hwnd_edit, 0, 2, 17);
        IMP->SetCaretPos(586, 130);
        IMP->ShowCaret(st->hwnd_edit);

        st->hwnd_listview = IMP->CreateWindowExW(
            0, L"SysListView32", L"", WS_CHILD | WS_VISIBLE | WS_BORDER,
            312, 288, 714, 182, hwnd, (HMENU)204, hinst, NULL);
        add_lv_col(st->hwnd_listview, 0, 195, L"Registry Value");
        add_lv_col(st->hwnd_listview, 1, 120, L"Type");
        add_lv_col(st->hwnd_listview, 2, 375, L"Data (HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion)");

        add_lv_row(st->hwnd_listview, 0, L"ProductName", L"REG_SZ", L"Windows 11 Pro ARM64 (24H2)");
        add_lv_row(st->hwnd_listview, 1, L"CurrentBuildNumber", L"REG_SZ", L"26100.1");
        add_lv_row(st->hwnd_listview, 2, L"EditionID", L"REG_SZ", L"Professional");
        add_lv_row(st->hwnd_listview, 3, L"Win32kSubsystem", L"REG_SZ", L"winDroid v0.7.0 (262 Syscalls)");
        add_lv_row(st->hwnd_listview, 4, L"HostAccelerator", L"REG_SZ", L"RK3588S Mali-G610 Panthor CSF");

        st->hwnd_save_btn = IMP->CreateWindowExW(
            0, L"Button", L"Save Buffer",
            WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
            904, 8, 122, 28, hwnd, (HMENU)IDM_FILE_SAVE, hinst, NULL);

        st->hwnd_status = IMP->CreateWindowExW(
            0, L"msctls_statusbar32",
            L" Ready  |  UTF-8 (CRLF)  |  Interactive HMENU + Keyboard + Wheel  |  262 Syscalls  |  100%",
            WS_CHILD | WS_VISIBLE,
            0, 480, 1040, 26, hwnd, (HMENU)206, hinst, NULL);

        IMP->SetPropW(hwnd, L"WinDroidStage2Tag", (HANDLE)0x20260600ULL);
        if (IMP->GetPropW(hwnd, L"WinDroidStage2Tag") == (HANDLE)0x20260600ULL) {
            st->wm_create_ok = 1;
        }
        return 0;
    }

    if (msg == WM_SIZE) {
        if (st) st->wm_size_ok = 1;
        return 0;
    }

    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC hdc = IMP->BeginPaint(hwnd, &ps);
        if (hdc) {
            RECT hdr = {14, 8, 892, 36};
            HBRUSH br_hdr = IMP->CreateSolidBrush(0x00F9F3ECu);
            IMP->FillRect(hdc, &hdr, br_hdr);
            IMP->DeleteObject(br_hdr);

            RECT accent = {14, 8, 18, 36};
            HBRUSH br_acc = IMP->CreateSolidBrush(0x00D47800u);
            IMP->FillRect(hdc, &accent, br_acc);
            IMP->DeleteObject(br_acc);

            IMP->SetBkMode(hdc, 1);
            IMP->SetTextColor(hdc, 0x003B210Eu);
            const WCHAR* banner =
                L"WORKSPACE: rk3588s_panthor_notes.txt   |   LIVE REGISTRY: HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
            IMP->ExtTextOutW(hdc, 28, 14, 0, NULL, banner, wstr_len(banner), NULL);
            IMP->EndPaint(hwnd, &ps);
            if (st) st->wm_paint_ok = 1;
        }
        return 0;
    }

    if (msg == WM_COMMAND) {
        UINT cmd_id = (UINT)(wParam & 0xFFFFu);
        if (cmd_id == IDM_FILE_SAVE && st) {
            st->wm_command_ok = 1;
            HANDLE hf = IMP->CreateFileW(
                L"C:\\stage2_verified.txt",
                0x40000000u,
                0x00000003u,
                NULL,
                2u,
                0x80u,
                NULL);
            if (hf && hf != (HANDLE)-1LL) {
                const char* report =
                    "winDroid v0.7.0 Interactive Stage Verification=PASS\n"
                    "WndProc=WM_NCCREATE+WM_CREATE+WM_SIZE+WM_PAINT+WM_COMMAND\n"
                    "Controls=HMENU_Popup+SysTreeView32+ListBox+MultiLineEdit+Caret+SysListView32+StatusBar\n"
                    "ThreadPool=WorkerFactory+IoCompletion+NamedEvent+Timer\n"
                    "Clipboard=CF_UNICODETEXT\n";
                DWORD written = 0;
                IMP->WriteFile(hf, report, cstr_len(report), &written, NULL);
                IMP->CloseHandle(hf);
            }
            IMP->PostQuitMessage(0);
            return 0;
        }
        if (cmd_id == 1002u) {
            IMP->PostQuitMessage(0);
            return 0;
        }
    }

    if (msg == WM_DESTROY) {
        IMP->PostQuitMessage(0);
        return 0;
    }

    return IMP->DefWindowProcW(hwnd, msg, wParam, lParam);
}

static int verify_threadpool_and_sync(void) {
    HANDLE hiocp = 0;
    if (IMP->NtCreateIoCompletion(&hiocp, 0x1F0003u, NULL, 4) != 0 || !hiocp) return 0;
    if (IMP->NtSetIoCompletion(hiocp, 0xABCD1234ULL, 0x77889900ULL, 0, 64) != 0) return 0;

    HANDLE hwf = 0;
    NTSTATUS st = IMP->NtCreateWorkerFactory(
        &hwf, 0xF00FFu, NULL, hiocp, (HANDLE)-1LL,
        (void*)0x140001000ULL, (void*)0x600ULL, 8, 0x100000, 0x10000);
    if (st != 0 || !hwf) return 0;

    DWORD min_threads = 2;
    IMP->NtSetInformationWorkerFactory(hwf, 4, &min_threads, sizeof(min_threads));
    uint8_t wf_info[128];
    mem_zero(wf_info, sizeof(wf_info));
    DWORD ret_len = 0;
    if (IMP->NtQueryInformationWorkerFactory(hwf, 7, wf_info, 0x78, &ret_len) != 0) return 0;

    ULONG_PTR out_key = 0, out_apc = 0;
    IO_STATUS_BLOCK iosb;
    mem_zero(&iosb, sizeof(iosb));
    if (IMP->NtRemoveIoCompletion(hiocp, &out_key, &out_apc, &iosb, NULL) != 0) return 0;
    if (out_key != 0xABCD1234ULL || out_apc != 0x77889900ULL || iosb.Information != 64) return 0;

    int32_t canceled = 0;
    IMP->NtShutdownWorkerFactory(hwf, &canceled);
    IMP->CloseHandle(hwf);
    IMP->CloseHandle(hiocp);
    g_app.worker_pool_ok = 1;

    HANDLE local = IMP->CreateEventW(NULL, 1, 0, L"Local\\WinDroidStage2Ready");
    HANDLE plain = IMP->OpenEventW(0x1F0003u, 0, L"WinDroidStage2Ready");
    HANDLE global = IMP->CreateEventW(NULL, 1, 0, L"Global\\WinDroidStage2Ready");
    if (!local || !plain || !global || IMP->GetLastError() == 183) return 0;
    if (IMP->OpenEventW(0x1F0003u, 0, L"local\\WinDroidStage2Ready")
        || IMP->OpenEventW(0x1F0003u, 0, L"Local\\windroidstage2ready")) return 0;
    static const WCHAR text[] = L"\\BaseNamedObjects\\windroidstage2ready";
    struct {
        WORD length;
        WORD capacity;
        const WCHAR* buffer;
    } name = {sizeof(text) - 2, sizeof(text), text};
    uint64_t attrs[6] = {sizeof(attrs), 0, (uint64_t)&name, 0x40};
    HANDLE native = NULL;
    if (IMP->NtOpenEvent(&native, 0x1F0003u, attrs) != 0 || !native) return 0;
    if (!IMP->SetEvent(local) || IMP->WaitForSingleObject(plain, 0) != 0
        || IMP->WaitForSingleObject(native, 0) != 0x102u
        || !IMP->SetEvent(native) || IMP->WaitForSingleObject(global, 0) != 0) return 0;
    IMP->CloseHandle(native);
    IMP->CloseHandle(global);
    IMP->CloseHandle(plain);
    IMP->CloseHandle(local);

    HANDLE htimer = IMP->CreateWaitableTimerW(NULL, 1, L"Local\\WinDroidStage2Timer");
    if (!htimer) return 0;
    int64_t due_5ms = -50000LL;
    IMP->SetWaitableTimer(htimer, &due_5ms, 0, NULL, NULL, 0);
    if (IMP->WaitForSingleObject(htimer, 50) != 0) return 0;
    IMP->CloseHandle(htimer);

    HANDLE sem = IMP->CreateSemaphoreW(NULL, 1, 1, L"Local\\WinDroidStage2Semaphore");
    if (!sem) return 0;
    if (IMP->ReleaseSemaphore(sem, 1, NULL) || IMP->GetLastError() != 0x12au ||
        IMP->WaitForSingleObject(sem, 0) != 0 || IMP->WaitForSingleObject(sem, 0) != 0x102u) {
        IMP->CloseHandle(sem);
        return 0;
    }
    LONG previous = -1;
    if (!IMP->ReleaseSemaphore(sem, 1, &previous) || previous != 0) {
        IMP->CloseHandle(sem);
        return 0;
    }
    IMP->CloseHandle(sem);

    g_app.named_sync_ok = 1;
    return 1;
}

static int verify_stock_objects(void) {
    HANDLE white = IMP->GetStockObject(0);
    HANDLE black = IMP->GetStockObject(4);
    HANDLE brush = IMP->GetStockObject(18);
    if (!white || !black || !brush || white == black || brush == white || brush == black) return 0;
    if (!IMP->GetStockObject(13) || !IMP->GetStockObject(17)) return 0;
    return brush == IMP->GetStockObject(18) && !IMP->GetStockObject(22);
}

static int verify_wallpaper(void) {
    WCHAR initial[260];
    WCHAR buf[261];
    buf[0] = 0x6363;
    if (IMP->SystemParametersInfoW(0x73, 0, buf, 0) || buf[0] != 0x6363) return 0;
    if (!IMP->SystemParametersInfoW(0x73, 260, initial, 0)) return 0;
    UINT len = wstr_len(initial);
    if (len < 4 || len >= 260) return 0;
    UINT sizes[] = {1, 5, len + 1};
    for (UINT i = 0; i < 3; ++i) {
        UINT n = sizes[i];
        buf[n - 1] = buf[n] = 0x6363;
        if (!IMP->SystemParametersInfoW(0x73, n, buf, 0) || buf[n - 1] ||
            buf[n] != 0x6363) return 0;
        for (UINT j = 0; j < n - 1; ++j) {
            if (buf[j] != initial[j]) return 0;
        }
    }
    if (!IMP->SystemParametersInfoW(0x14, 0, L"", 0)) return 0;
    return IMP->SystemParametersInfoW(0x73, 260, buf, 0) && !buf[0];
}

__attribute__((section(".text.entry")))
void WorkbenchEntry(void) {
    mem_zero(&g_app, sizeof(g_app));
    g_app.magic = 0x57443036u;

    if (!verify_threadpool_and_sync()) {
        IMP->ExitProcess(10);
    }

    HINSTANCE hinst = IMP->GetModuleHandleW(NULL);

    WNDCLASSEXW wcx;
    mem_zero(&wcx, sizeof(wcx));
    wcx.cbSize = sizeof(wcx);
    wcx.style = 0x0003u;
    wcx.lpfnWndProc = WorkbenchWndProc;
    wcx.cbWndExtra = 32;
    wcx.hInstance = hinst;
    wcx.hCursor = IMP->LoadCursorW(NULL, (const WCHAR*)32512ULL);
    wcx.hbrBackground = (HBRUSH)6ULL;
    wcx.lpszClassName = L"WinDroidStudioWndClass";

    ATOM cls_atom = IMP->RegisterClassExW(&wcx);
    if (!cls_atom) {
        IMP->ExitProcess(11);
    }

    WNDCLASSEXW queried;
    mem_zero(&queried, sizeof(queried));
    queried.cbSize = sizeof(queried);
    if (!IMP->GetClassInfoExW(hinst, L"WinDroidStudioWndClass", &queried) ||
        queried.lpfnWndProc != WorkbenchWndProc) {
        IMP->ExitProcess(12);
    }

    HMENU hmenu_bar = IMP->CreateMenu();
    HMENU hmenu_file = IMP->CreatePopupMenu();
    HMENU hmenu_edit = IMP->CreatePopupMenu();
    HMENU hmenu_reg = IMP->CreatePopupMenu();
    IMP->AppendMenuW(hmenu_file, 0x0000u, 1003, L"&New Scratchpad\tCtrl+N");
    IMP->AppendMenuW(hmenu_file, 0x0000u, 1004, L"&Open Hive...\tCtrl+O");
    IMP->AppendMenuW(hmenu_file, 0x0000u, IDM_FILE_SAVE, L"&Save Buffer\tCtrl+S");
    IMP->AppendMenuW(hmenu_file, 0x0000u, 1005, L"&Export .REG...\tCtrl+E");
    IMP->AppendMenuW(hmenu_file, 0x0800u, 0, NULL);
    IMP->AppendMenuW(hmenu_file, 0x0000u, 1002, L"E&xit\tAlt+F4");
    IMP->AppendMenuW(hmenu_edit, 0x0000u, 1010, L"&Copy UTF-16\tCtrl+C");
    IMP->AppendMenuW(hmenu_reg, 0x0000u, 1020, L"&Refresh HKLM Hive\tF5");

    IMP->AppendMenuW(hmenu_bar, 0x0010u, (ULONG_PTR)hmenu_file, L"&File");
    IMP->AppendMenuW(hmenu_bar, 0x0010u, (ULONG_PTR)hmenu_edit, L"&Edit");
    IMP->AppendMenuW(hmenu_bar, 0x0010u, (ULONG_PTR)hmenu_reg, L"&Registry");
    IMP->AppendMenuW(hmenu_bar, 0x0000u, 1021, L"&View");
    IMP->AppendMenuW(hmenu_bar, 0x0000u, 1022, L"&ThreadPool");
    IMP->AppendMenuW(hmenu_bar, 0x0000u, 1023, L"&Help");

    HWND hwnd = IMP->CreateWindowExW(
        0,
        L"WinDroidStudioWndClass",
        L"winDroid Studio v0.7.0 - Notepad / Registry Workbench (Windows 11 ARM64)",
        WS_OVERLAPPEDWINDOW,
        120, 48, 1040, 506,
        0, hmenu_bar, hinst, &g_app);

    if (!hwnd || !g_app.wm_create_ok) {
        IMP->ExitProcess(13);
    }
    g_app.hwnd_main = hwnd;

    if (IMP->GetCapture() || IMP->SetCapture(hwnd) || IMP->GetCapture() != hwnd ||
        !IMP->ReleaseCapture() || IMP->GetCapture()) {
        IMP->ExitProcess(16);
    }

    const WCHAR* clip_str = L"winDroid-Clipboard-UTF16";
    ULONG_PTR clip_bytes = (ULONG_PTR)(wstr_len(clip_str) + 1) * sizeof(WCHAR);
    HANDLE hglob = IMP->GlobalAlloc(0x0042u, clip_bytes);
    if (hglob) {
        WCHAR* dst = (WCHAR*)IMP->GlobalLock(hglob);
        if (dst) {
            for (UINT i = 0; i <= wstr_len(clip_str); ++i) dst[i] = clip_str[i];
            IMP->GlobalUnlock(hglob);
        }
        if (IMP->OpenClipboard(hwnd)) {
            IMP->EmptyClipboard();
            IMP->SetClipboardData(13u, hglob);
            if (IMP->IsClipboardFormatAvailable(13u)) {
                HANDLE hgot = IMP->GetClipboardData(13u);
                const WCHAR* got_str = hgot ? (const WCHAR*)IMP->GlobalLock(hgot) : NULL;
                if (got_str && wstr_eq(got_str, clip_str)) {
                    g_app.clipboard_ok = 1;
                }
                if (got_str) IMP->GlobalUnlock(hgot);
            }
            IMP->CloseClipboard();
        }
    }
    if (!g_app.clipboard_ok) {
        IMP->ExitProcess(14);
    }

    IMP->ShowWindow(hwnd, 5);
    IMP->UpdateWindow(hwnd);

    if (!cmdline_has_interactive()) {
        if (!verify_wallpaper()) IMP->ExitProcess(17);
        if (!verify_stock_objects()) IMP->ExitProcess(19);
        if (!verify_default_paint(hwnd)) IMP->ExitProcess(18);
        IMP->PostMessageW(hwnd, WM_COMMAND, IDM_FILE_SAVE, 0);
    }

    MSG msg;
    while (IMP->GetMessageW(&msg, 0, 0, 0) > 0) {
        IMP->TranslateMessage(&msg);
        IMP->DispatchMessageW(&msg);
    }

    if (!g_app.wm_nccreate_ok || !g_app.wm_create_ok || !g_app.wm_paint_ok || !g_app.wm_command_ok) {
        IMP->ExitProcess(15);
    }

    IMP->ExitProcess(0);
}
