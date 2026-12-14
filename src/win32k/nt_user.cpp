#include "ntkernel/object.hpp"
#include "ntkernel/remote_display.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/mman.h>
#include <unordered_map>
#include <vector>

namespace ntkernel {
namespace {
bool is_mapped_user_va(uint64_t addr) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFF0000ULL) return false;
    unsigned char vec = 0;
    return ::mincore(reinterpret_cast<void*>(addr & ~0xFFFULL), 4096, &vec) == 0;
}

uint64_t read_dialog_proc(const Win32Window* win) {
    if (!win || !win->wnd_struct) return 0;
    uint64_t dlg_ptr = 0;
    std::memcpy(&dlg_ptr, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x168, 8);
    if (!is_mapped_user_va(dlg_ptr)) return 0;
    uint64_t dlg_proc = 0;
    std::memcpy(&dlg_proc, reinterpret_cast<const uint8_t*>(dlg_ptr), 8);
    return (dlg_proc > 0x10000ULL) ? dlg_proc : 0;
}

uint64_t ensure_gui_thread(TrapFrame& tf) {
    Win32kState::instance().ensure_initialized();
    uint64_t disp = Win32kState::instance().disp_info_addr();
    uint64_t pti = disp + 0x1000;
    uint64_t pdi = disp + 0x1800;
    uint64_t zero = 0;
    auto* teb = reinterpret_cast<uint8_t*>(tf.x[18]);
    if (teb) {
        std::memcpy(teb + 0x78, &pti, 8);
        std::memcpy(teb + 0x820, &pdi, 8);
        std::memcpy(teb + 0x828, &zero, 8);
    }
    return pti;
}

std::string read_utf16_raw_va(uint64_t va, size_t max_chars = 1024) {
    if (!is_mapped_user_va(va)) return {};
    const auto* w = reinterpret_cast<const uint16_t*>(va);
    size_t len = 0;
    while (len < max_chars && w[len] != 0) ++len;
    UNICODE_STRING us{static_cast<USHORT>(len * 2), static_cast<USHORT>(len * 2), 0, va};
    return NtVfs::utf16_to_utf8(us);
}

size_t utf8_to_utf16_buf(const std::string& utf8, uint16_t* dst, size_t max_chars) {
    if (!dst || max_chars == 0) return 0;
    size_t out = 0;
    size_t i = 0;
    while (i < utf8.size() && out + 1 < max_chars) {
        uint8_t c = static_cast<uint8_t>(utf8[i]);
        uint32_t cp = 0;
        if (c < 0x80) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < utf8.size()) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < utf8.size()) {
            cp = ((c & 0x0Fu) << 12) |
                ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < utf8.size()) {
            cp = ((c & 0x07u) << 18) |
                ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 12) |
                ((static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(utf8[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = '?';
            i += 1;
        }
        if (cp <= 0xFFFF) {
            dst[out++] = static_cast<uint16_t>(cp);
        } else if (out + 2 < max_chars) {
            cp -= 0x10000;
            dst[out++] = static_cast<uint16_t>(0xD800 + (cp >> 10));
            dst[out++] = static_cast<uint16_t>(0xDC00 + (cp & 0x3FF));
        }
    }
    dst[out] = 0;
    return out;
}

std::string resolve_atom_to_name(uint32_t atom) {
    if (const auto* cls = Win32kState::instance().find_window_class_by_atom(static_cast<uint16_t>(atom))) {
        return cls->class_name;
    }
    switch (atom) {
        case 0x8000: return "#32768";
        case 0x8001: return "#32769";
        case 0x8002: return "#32770";
        case 0x8003: return "#32771";
        case 0x8004: return "#32772";
        case 0xC080: return "Button";
        case 0xC081: return "Edit";
        case 0xC082: return "Static";
        case 0xC083: return "ListBox";
        case 0xC084: return "ScrollBar";
        case 0xC085: return "ComboBox";
        default: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "#%u", static_cast<unsigned int>(atom));
            return buf;
        }
    }
}

std::string read_large_string_or_atom(uint64_t val) {
    if (val == 0) return {};
    if (val <= 0xFFFFULL) return resolve_atom_to_name(static_cast<uint32_t>(val));
    if (!is_mapped_user_va(val)) return {};
    struct LARGE_STRING {
        ULONG Length;
        ULONG MaximumLength;
        PVOID Buffer;
    };
    const auto* ls = reinterpret_cast<const LARGE_STRING*>(val);
    if (ls->Length == 0 && ls->Buffer > 0 && ls->Buffer <= 0xFFFFULL) {
        return resolve_atom_to_name(static_cast<uint32_t>(ls->Buffer));
    }
    if (ls->Length == 0 || !is_mapped_user_va(ls->Buffer)) return {};
    bool is_ansi = (ls->MaximumLength & 0x80000000u) != 0;
    if (is_ansi) {
        std::string s(reinterpret_cast<const char*>(ls->Buffer),
            std::min<size_t>(ls->Length, 4096));
        auto nul = s.find('\0');
        if (nul != std::string::npos) s.resize(nul);
        return s;
    }
    UNICODE_STRING us{};
    us.Length = static_cast<USHORT>(std::min<ULONG>(ls->Length, 8192));
    us.MaximumLength = us.Length;
    us.Buffer = ls->Buffer;
    std::string s = NtVfs::utf16_to_utf8(us);
    auto nul = s.find('\0');
    if (nul != std::string::npos) s.resize(nul);
    return s;
}

std::string read_unicode_string_or_atom(uint64_t us_va) {
    if (us_va == 0) return {};
    if (us_va <= 0xFFFFULL) return resolve_atom_to_name(static_cast<uint32_t>(us_va));
    if (!is_mapped_user_va(us_va)) return {};
    const auto* us = reinterpret_cast<const UNICODE_STRING*>(us_va);
    if (us->Length == 0 && us->Buffer > 0 && us->Buffer <= 0xFFFFULL) {
        return resolve_atom_to_name(static_cast<uint32_t>(us->Buffer));
    }
    if (us->Length == 0 || !is_mapped_user_va(us->Buffer)) return {};
    std::string s = NtVfs::utf16_to_utf8(*us);
    auto nul = s.find('\0');
    if (nul != std::string::npos) s.resize(nul);
    return s;
}

std::string read_settext_lparam(uint64_t lparam) {
    if (!is_mapped_user_va(lparam)) return {};
    struct LARGE_STRING {
        ULONG Length;
        ULONG MaximumLength;
        PVOID Buffer;
    };
    const auto* ls = reinterpret_cast<const LARGE_STRING*>(lparam);
    bool is_ansi = (ls->MaximumLength & 0x80000000u) != 0;
    uint32_t max_l = ls->MaximumLength & 0x7FFFFFFFu;

    if (ls->Length <= 0x8000u && max_l <= 0x10000u && max_l >= ls->Length &&
        (is_ansi || (ls->Length & 1u) == 0) &&
        (ls->Length == 0 || is_mapped_user_va(ls->Buffer))) {
        return read_large_string_or_atom(lparam);
    }
    return read_utf16_raw_va(lparam, 4096);
}

std::string prop_key_from_arg(uint64_t key_arg) {
    if (key_arg == 0) return {};
    if (key_arg <= 0xFFFFULL) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "#%u", static_cast<unsigned int>(key_arg));
        return buf;
    }
    std::string s = read_unicode_string_or_atom(key_arg);
    if (!s.empty()) return s;
    return read_utf16_raw_va(key_arg, 256);
}

uint64_t invoke_guest_wndproc(TrapFrame& tf, uint64_t proc_va,
    uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam) {
    if (proc_va <= 0x10000ULL) return 0;
    volatile uint64_t stack_anchor = 0;
    uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x2000ULL) & ~0xFULL;
    return windroid_call_guest4(proc_va, cb_sp, tf.x[18], hwnd, msg, wparam, lparam);
}

NTSTATUS sys_NtUserProcessConnect(TrapFrame& tf) {
    auto* buf = reinterpret_cast<void*>(arg_at(tf, 1));
    ULONG len = static_cast<ULONG>(arg_at(tf, 2));
    Win32kState::instance().fill_user_connect_info(buf, len);
    ensure_gui_thread(tf);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserInitializeClientPfnArrays(TrapFrame& tf) {
    ensure_gui_thread(tf);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetThreadState(TrapFrame& tf) {
    ULONG routine = static_cast<ULONG>(arg_at(tf, 0));
    uint64_t pti = ensure_gui_thread(tf);
    if (routine == 0x0E) {
        tf.x[0] = pti;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (routine == 0x04) {
        tf.x[0] = Win32kState::instance().default_cursor_handle();
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    return 0;
}

NTSTATUS sys_NtUserRegisterWindowMessage(TrapFrame& tf) {
    static std::unordered_map<std::string, uint32_t> msg_atoms;
    static uint32_t next_atom = 0xC100;

    auto* us = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 0));
    if (!us) return 0;
    std::string name = NtVfs::utf16_to_utf8(*us);
    auto it = msg_atoms.find(name);
    if (it != msg_atoms.end()) return static_cast<NTSTATUS>(it->second);
    uint32_t atom = next_atom++;
    msg_atoms[name] = atom;
    return static_cast<NTSTATUS>(atom);
}

NTSTATUS sys_NtUserSystemParametersInfo(TrapFrame& tf) {
    ULONG action = static_cast<ULONG>(arg_at(tf, 0));
    ULONG param = static_cast<ULONG>(arg_at(tf, 1));
    auto* pv = reinterpret_cast<uint8_t*>(arg_at(tf, 2));

    if (action == 0x29 && pv && param >= 0x1F4) {
        std::memset(pv, 0, param);
        std::memcpy(pv, &param, 4);
        int32_t border = 1, scroll = 17, caption = 24, menu = 20;
        std::memcpy(pv + 4, &border, 4);
        std::memcpy(pv + 8, &scroll, 4);
        std::memcpy(pv + 12, &scroll, 4);
        std::memcpy(pv + 16, &caption, 4);
        std::memcpy(pv + 20, &caption, 4);
        std::memcpy(pv + 196, &menu, 4);
        std::memcpy(pv + 200, &menu, 4);
        return 1;
    }
    if (action == 0x30 && pv) {
        int32_t rc[4] = {0, 0,
            static_cast<int32_t>(Win32kState::instance().width()),
            static_cast<int32_t>(Win32kState::instance().height() - 44)};
        std::memcpy(pv, rc, sizeof(rc));
        return 1;
    }
    if (pv && param > 0 && param <= 64) std::memset(pv, 0, param);
    return 1;
}

NTSTATUS sys_NtUserSetProcessDpiAwarenessContext(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserGetDpiForCurrentProcess(TrapFrame& /*tf*/) { return 96; }
NTSTATUS sys_NtUserTraceLoggingSendMixedModeTelemetry(TrapFrame& /*tf*/) { return STATUS_SUCCESS; }

NTSTATUS sys_NtUserGetForegroundWindow(TrapFrame& tf) {
    const auto& order = Win32kState::instance().window_order();
    tf.x[0] = order.empty() ? 0 : order.back();
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetAtomName(TrapFrame& tf) {
    uint32_t atom = static_cast<uint32_t>(arg_at(tf, 0) & 0xFFFFu);
    auto* us = reinterpret_cast<UNICODE_STRING*>(arg_at(tf, 1));
    if (!us || !us->Buffer || us->MaximumLength < 4) return 0;

    std::string name = resolve_atom_to_name(atom);
    size_t max_chars = us->MaximumLength / 2;
    size_t n = utf8_to_utf16_buf(name, reinterpret_cast<uint16_t*>(us->Buffer), max_chars);
    us->Length = static_cast<USHORT>(n * 2);
    return static_cast<NTSTATUS>(n);
}

struct GuestWNDCLASSEXW {
    uint32_t cbSize;
    uint32_t style;
    uint64_t lpfnWndProc;
    int32_t cbClsExtra;
    int32_t cbWndExtra;
    uint64_t hInstance;
    uint64_t hIcon;
    uint64_t hCursor;
    uint64_t hbrBackground;
    uint64_t lpszMenuName;
    uint64_t lpszClassName;
    uint64_t hIconSm;
};

NTSTATUS sys_NtUserRegisterClassExWOW(TrapFrame& tf) {
    ensure_gui_thread(tf);
    uint64_t wcx_va = arg_at(tf, 0);
    uint64_t cname_va = arg_at(tf, 1);
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 5));
    if (!is_mapped_user_va(wcx_va)) return 0;

    const auto* wcx = reinterpret_cast<const GuestWNDCLASSEXW*>(wcx_va);
    Win32WindowClass cls{};
    cls.style = wcx->style;
    cls.wnd_proc = wcx->lpfnWndProc;
    cls.cb_cls_extra = wcx->cbClsExtra;
    cls.cb_wnd_extra = wcx->cbWndExtra;
    cls.hinstance = wcx->hInstance;
    cls.hicon = wcx->hIcon;
    cls.hcursor = wcx->hCursor;
    cls.hbr_background = wcx->hbrBackground;
    cls.hicon_sm = wcx->hIconSm;
    cls.is_ansi = (flags & 0x02u) != 0;

    cls.class_name = read_unicode_string_or_atom(cname_va);
    if (cls.class_name.empty()) {
        if (wcx->lpszClassName <= 0xFFFFULL && wcx->lpszClassName > 0) {
            cls.class_name = resolve_atom_to_name(static_cast<uint32_t>(wcx->lpszClassName));
        } else {
            cls.class_name = read_utf16_raw_va(wcx->lpszClassName, 256);
        }
    }
    if (wcx->lpszMenuName > 0xFFFFULL) {
        cls.menu_name = read_utf16_raw_va(wcx->lpszMenuName, 256);
    }

    uint16_t atom = Win32kState::instance().register_window_class(cls);
    std::fprintf(stderr,
        "[ntkernel][WIN32K] RegisterClassExWOW class='%s' atom=0x%04x wndproc=0x%llx style=0x%x\n",
        cls.class_name.c_str(), atom,
        static_cast<unsigned long long>(cls.wnd_proc), cls.style);
    tf.x[0] = atom;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserUnregisterClass(TrapFrame& tf) {
    std::string cname = read_unicode_string_or_atom(arg_at(tf, 0));
    if (cname.empty()) return 0;
    return Win32kState::instance().unregister_window_class(cname) ? 1 : 0;
}

NTSTATUS sys_NtUserGetClassInfoEx(TrapFrame& tf) {
    std::string cname = read_unicode_string_or_atom(arg_at(tf, 1));
    uint64_t wcx_va = arg_at(tf, 2);
    const auto* cls = Win32kState::instance().find_window_class(cname);
    if (!cls) return 0;

    if (is_mapped_user_va(wcx_va)) {
        auto* wcx = reinterpret_cast<GuestWNDCLASSEXW*>(wcx_va);
        wcx->cbSize = sizeof(GuestWNDCLASSEXW);
        wcx->style = cls->style;
        wcx->lpfnWndProc = cls->wnd_proc;
        wcx->cbClsExtra = cls->cb_cls_extra;
        wcx->cbWndExtra = cls->cb_wnd_extra;
        wcx->hInstance = cls->hinstance;
        wcx->hIcon = cls->hicon;
        wcx->hCursor = cls->hcursor;
        wcx->hbrBackground = cls->hbr_background;
        wcx->hIconSm = cls->hicon_sm;
    }
    tf.x[0] = cls->atom;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetClassName(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* us = reinterpret_cast<UNICODE_STRING*>(arg_at(tf, 2));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win || !us || !is_mapped_user_va(us->Buffer) || us->MaximumLength < 4) return 0;
    size_t n = utf8_to_utf16_buf(win->class_name,
        reinterpret_cast<uint16_t*>(us->Buffer),
        us->MaximumLength / 2);
    us->Length = static_cast<USHORT>(n * 2);
    return static_cast<NTSTATUS>(n);
}

struct GuestCREATESTRUCTW {
    uint64_t lpCreateParams;
    uint64_t hInstance;
    uint64_t hMenu;
    uint64_t hwndParent;
    int32_t cy;
    int32_t cx;
    int32_t y;
    int32_t x;
    int32_t style;
    uint32_t pad0;
    uint64_t lpszName;
    uint64_t lpszClass;
    uint32_t dwExStyle;
    uint32_t pad1;
};

NTSTATUS sys_NtUserCreateWindowEx(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);

    Win32Window spec{};
    spec.ex_style = static_cast<uint32_t>(arg_at(tf, 0));
    spec.class_name = read_large_string_or_atom(arg_at(tf, 1));
    if (spec.class_name.empty()) spec.class_name = read_large_string_or_atom(arg_at(tf, 2));
    spec.title = read_large_string_or_atom(arg_at(tf, 3));
    spec.style = static_cast<uint32_t>(arg_at(tf, 4));
    spec.x = static_cast<int32_t>(arg_at(tf, 5));
    spec.y = static_cast<int32_t>(arg_at(tf, 6));
    spec.w = static_cast<int32_t>(arg_at(tf, 7));
    spec.h = static_cast<int32_t>(arg_at(tf, 8));
    spec.parent = arg_at(tf, 9);
    spec.menu_or_id = arg_at(tf, 10);
    spec.hinstance = arg_at(tf, 11);
    uint64_t lp_param = arg_at(tf, 12);

    if (spec.x == static_cast<int32_t>(0x80000000u)) spec.x = 120;
    if (spec.y == static_cast<int32_t>(0x80000000u)) spec.y = 64;
    if (spec.w == static_cast<int32_t>(0x80000000u) || spec.w <= 0) spec.w = 640;
    if (spec.h == static_cast<int32_t>(0x80000000u) || spec.h <= 0) spec.h = 440;
    if ((spec.style & 0x10000000u) != 0) spec.visible = true;

    uint64_t hwnd = Win32kState::instance().create_window(spec, pti);
    auto* created = Win32kState::instance().get_window(hwnd);
    if (created && created->wnd_struct) {
        uint32_t cb_extra = 64;
        std::memcpy(reinterpret_cast<uint8_t*>(created->wnd_struct) + 0xC8, &cb_extra, 4);
    }

    std::fprintf(stderr,
        "[ntkernel][WIN32K] CreateWindowEx hwnd=0x%llx class='%s' title='%s' rect=(%d,%d %dx%d) style=0x%x parent=0x%llx\n",
        static_cast<unsigned long long>(hwnd),
        created ? created->class_name.c_str() : spec.class_name.c_str(),
        created ? created->title.c_str() : spec.title.c_str(),
        spec.x, spec.y, spec.w, spec.h,
        spec.style,
        static_cast<unsigned long long>(spec.parent));

    if (created && created->wnd_proc > 0x10000ULL &&
        Win32kState::instance().callback_scratch_addr() != 0) {
        static int s_create_depth = 0;
        if (s_create_depth < 32) {
            int slot_idx = s_create_depth++;
            struct DepthGuard {
                int& d;
                ~DepthGuard() { --d; }
            } guard{s_create_depth};

            uint64_t wnd_proc = created->wnd_proc;
            uint64_t slot_va = Win32kState::instance().callback_scratch_addr() +
                static_cast<uint64_t>(slot_idx % 64) * 1024ULL;
            std::memset(reinterpret_cast<void*>(slot_va), 0, 1024);

            uint64_t name_va = slot_va + 0x080ULL;
            uint64_t cls_va = slot_va + 0x280ULL;
            utf8_to_utf16_buf(created->title, reinterpret_cast<uint16_t*>(name_va), 240);
            utf8_to_utf16_buf(created->class_name, reinterpret_cast<uint16_t*>(cls_va), 120);

            auto* cs = reinterpret_cast<GuestCREATESTRUCTW*>(slot_va);
            cs->lpCreateParams = lp_param;
            cs->hInstance = spec.hinstance;
            cs->hMenu = spec.menu_or_id;
            cs->hwndParent = spec.parent;
            cs->cy = spec.h;
            cs->cx = spec.w;
            cs->y = spec.y;
            cs->x = spec.x;
            cs->style = static_cast<int32_t>(spec.style);
            cs->lpszName = name_va;
            cs->lpszClass = cls_va;
            cs->dwExStyle = spec.ex_style;

            uint64_t nc_ok = invoke_guest_wndproc(tf, wnd_proc, hwnd, 0x0081u, 0, slot_va);
            if ((nc_ok & 0xFFFFFFFFULL) == 0) {
                Win32kState::instance().destroy_window(hwnd);
                tf.x[0] = 0;
                tf.preserve_x0 = true;
                return STATUS_SUCCESS;
            }

            if (auto* w_after_nc = Win32kState::instance().get_window(hwnd)) {
                wnd_proc = w_after_nc->wnd_proc;
            }
            uint64_t cr_res = invoke_guest_wndproc(tf, wnd_proc, hwnd, 0x0001u, 0, slot_va);
            if (static_cast<int64_t>(cr_res) == -1 || static_cast<int32_t>(cr_res) == -1) {
                Win32kState::instance().destroy_window(hwnd);
                tf.x[0] = 0;
                tf.preserve_x0 = true;
                return STATUS_SUCCESS;
            }

            if (auto* w_now = Win32kState::instance().get_window(hwnd)) {
                uint64_t size_lp = ((static_cast<uint64_t>(w_now->h) & 0xFFFFULL) << 16) |
                    (static_cast<uint64_t>(w_now->w) & 0xFFFFULL);
                invoke_guest_wndproc(tf, w_now->wnd_proc, hwnd, 0x0005u, 0, size_lp);
            }
            if (auto* w_vis = Win32kState::instance().get_window(hwnd)) {
                if (w_vis->visible && !w_vis->initial_paint_queued) {
                    w_vis->initial_paint_queued = true;
                    Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
                }
            }
        }
    }

    RemoteDisplayServer::instance().bump_revision();
    tf.x[0] = hwnd;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetDialogSystemMenu(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserSetDialogPointer(TrapFrame& tf) {
    if (auto* win = Win32kState::instance().get_window(arg_at(tf, 0))) {
        if (win->wnd_struct) {
            uint64_t ptr = arg_at(tf, 1);
            std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x168, &ptr, 8);
        }
    }
    return 1;
}

NTSTATUS sys_NtUserDestroyWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        uint64_t wp = win->wnd_proc;
        if (wp > 0x10000ULL) {
            invoke_guest_wndproc(tf, wp, hwnd, 0x0002u, 0, 0);
            invoke_guest_wndproc(tf, wp, hwnd, 0x0082u, 0, 0);
        }
    }
    Win32kState::instance().destroy_window(hwnd);
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserShowWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t cmd = static_cast<int32_t>(arg_at(tf, 1));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return 0;
    bool prev = win->visible;
    win->visible = (cmd != 0);
    if (win->visible && win->wnd_proc > 0x10000ULL && !win->initial_paint_queued) {
        win->initial_paint_queued = true;
        Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
    }
    RemoteDisplayServer::instance().bump_revision();
    std::fprintf(stderr, "[ntkernel][WIN32K] ShowWindow hwnd=0x%llx cmd=%d title='%s'\n",
        static_cast<unsigned long long>(hwnd), cmd, win->title.c_str());
    return prev ? 1 : 0;
}

NTSTATUS sys_NtUserSetWindowPos(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t x = static_cast<int32_t>(arg_at(tf, 2));
    int32_t y = static_cast<int32_t>(arg_at(tf, 3));
    int32_t cx = static_cast<int32_t>(arg_at(tf, 4));
    int32_t cy = static_cast<int32_t>(arg_at(tf, 5));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 6));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (win) {
        bool size_changed = false;
        if (!(flags & 0x0002u)) { win->x = x; win->y = y; }
        if (!(flags & 0x0001u)) {
            size_changed = (win->w != cx || win->h != cy);
            win->w = cx;
            win->h = cy;
        }
        if (flags & 0x0040u) win->visible = true;
        if (flags & 0x0080u) win->visible = false;
        if (win->wnd_struct) {
            int32_t rc[4] = {win->x, win->y, win->x + win->w, win->y + win->h};
            auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
            std::memcpy(ws + 0x58, rc, 16);
            std::memcpy(ws + 0x68, rc, 16);
        }
        if (size_changed && win->wnd_proc > 0x10000ULL) {
            uint64_t wp = win->wnd_proc;
            uint64_t size_lp = ((static_cast<uint64_t>(win->h) & 0xFFFFULL) << 16) |
                (static_cast<uint64_t>(win->w) & 0xFFFFULL);
            invoke_guest_wndproc(tf, wp, hwnd, 0x0005u, 0, size_lp);
        }
        RemoteDisplayServer::instance().bump_revision();
    }
    return 1;
}

NTSTATUS sys_NtUserMoveWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t x = static_cast<int32_t>(arg_at(tf, 1));
    int32_t y = static_cast<int32_t>(arg_at(tf, 2));
    int32_t w = static_cast<int32_t>(arg_at(tf, 3));
    int32_t h = static_cast<int32_t>(arg_at(tf, 4));
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        bool size_changed = (win->w != w || win->h != h);
        win->x = x; win->y = y; win->w = w; win->h = h;
        if (win->wnd_struct) {
            int32_t rc[4] = {win->x, win->y, win->x + win->w, win->y + win->h};
            auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
            std::memcpy(ws + 0x58, rc, 16);
            std::memcpy(ws + 0x68, rc, 16);
        }
        if (size_changed && win->wnd_proc > 0x10000ULL) {
            uint64_t wp = win->wnd_proc;
            uint64_t size_lp = ((static_cast<uint64_t>(h) & 0xFFFFULL) << 16) |
                (static_cast<uint64_t>(w) & 0xFFFFULL);
            invoke_guest_wndproc(tf, wp, hwnd, 0x0005u, 0, size_lp);
        }
        RemoteDisplayServer::instance().bump_revision();
    }
    return 1;
}

NTSTATUS sys_NtUserGetClientRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!rc) return 0;
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        rc[0] = 0; rc[1] = 0; rc[2] = win->w; rc[3] = win->h;
        return 1;
    }
    rc[0] = 0; rc[1] = 0; rc[2] = 640; rc[3] = 480;
    return 1;
}

NTSTATUS sys_NtUserGetWindowRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!rc) return 0;
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        rc[0] = win->x; rc[1] = win->y; rc[2] = win->x + win->w; rc[3] = win->y + win->h;
        return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserFillRect(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    const auto* rc = reinterpret_cast<const int32_t*>(arg_at(tf, 1));
    uint64_t hbr = arg_at(tf, 2);
    if (!dc || !rc) return 0;

    uint32_t col = 0xFFF0F0F0u;
    if (hbr > 0 && hbr <= 32) {
        col = (hbr == 6) ? 0xFFFFFFFFu : 0xFFF3F3F3u;
    } else if (auto* br = Win32kState::instance().get_gdi_object(hbr)) {
        col = br->color;
    }
    if ((col >> 24) == 0) return 1;

    uint32_t* dst = nullptr;
    int dw = 0, dh = 0;
    if (dc->sel_bmp) {
        if (auto* bmp = Win32kState::instance().get_gdi_object(dc->sel_bmp)) {
            if (bmp->width > 0 && bmp->height > 0) {
                if (bmp->pixels.size() != static_cast<size_t>(bmp->width) * bmp->height) {
                    bmp->pixels.assign(static_cast<size_t>(bmp->width) * bmp->height, 0xFF000000u);
                }
                dst = bmp->pixels.data();
                dw = bmp->width;
                dh = bmp->height;
            }
        }
    } else if (dc->hwnd) {
        if (auto* win = Win32kState::instance().get_window(dc->hwnd)) {
            win->ensure_canvas();
            dst = win->client_canvas.data();
            dw = win->w;
            dh = win->h;
        }
    }
    if (dst) {
        int x0 = std::max(0, rc[0]);
        int y0 = std::max(0, rc[1]);
        int x1 = std::min(dw, rc[2]);
        int y1 = std::min(dh, rc[3]);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = dst + static_cast<size_t>(y) * dw;
            for (int x = x0; x < x1; ++x) row[x] = col;
        }
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserInvalidateRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        if (win->visible && win->wnd_proc > 0x10000ULL) {
            Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
        }
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserRedrawWindow(TrapFrame& /*tf*/) {
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserGetDC(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    GdiObject dc{};
    dc.type = 1;
    dc.hwnd = hwnd;
    dc.width = static_cast<int32_t>(Win32kState::instance().width());
    dc.height = static_cast<int32_t>(Win32kState::instance().height());
    dc.sel_brush = Win32kState::instance().get_stock_object(0);
    dc.sel_pen = Win32kState::instance().get_stock_object(7);
    dc.sel_font = Win32kState::instance().get_stock_object(17);
    tf.x[0] = Win32kState::instance().create_gdi_object(dc);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserReleaseDC(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserEndPaint(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserBeginPaint(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* ps = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    GdiObject dc{};
    dc.type = 1;
    dc.hwnd = hwnd;
    dc.sel_brush = Win32kState::instance().get_stock_object(0);
    dc.sel_pen = Win32kState::instance().get_stock_object(7);
    dc.sel_font = Win32kState::instance().get_stock_object(17);
    uint64_t hdc = Win32kState::instance().create_gdi_object(dc);
    if (ps) {
        std::memset(ps, 0, 72);
        std::memcpy(ps + 0, &hdc, 8);
        uint32_t f_erase = 1;
        std::memcpy(ps + 8, &f_erase, 4);
        if (auto* win = Win32kState::instance().get_window(hwnd)) {
            int32_t rc[4] = {0, 0, win->w, win->h};
            std::memcpy(ps + 12, rc, 16);
        }
    }
    tf.x[0] = hdc;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

void write_guest_msg(uint8_t* msg_buf, const Win32Msg& m) {
    if (!msg_buf) return;
    std::memset(msg_buf, 0, 48);
    std::memcpy(msg_buf + 0x00, &m.hwnd, 8);
    std::memcpy(msg_buf + 0x08, &m.message, 4);
    std::memcpy(msg_buf + 0x10, &m.wparam, 8);
    std::memcpy(msg_buf + 0x18, &m.lparam, 8);
}

NTSTATUS sys_NtUserPostMessage(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wparam = arg_at(tf, 2);
    uint64_t lparam = arg_at(tf, 3);
    Win32kState::instance().post_message(hwnd, msg, wparam, lparam);
    return 1;
}

NTSTATUS sys_NtUserPostQuitMessage(TrapFrame& tf) {
    Win32kState::instance().post_quit(arg_at(tf, 0));
    return 1;
}

NTSTATUS sys_NtUserTranslateMessage(TrapFrame& tf) {
    uint64_t msg_va = arg_at(tf, 0);
    if (!is_mapped_user_va(msg_va)) return 0;
    const auto* buf = reinterpret_cast<const uint8_t*>(msg_va);
    uint64_t hwnd = 0;
    uint32_t msg = 0;
    uint64_t wparam = 0;
    uint64_t lparam = 0;
    std::memcpy(&hwnd, buf + 0x00, 8);
    std::memcpy(&msg, buf + 0x08, 4);
    std::memcpy(&wparam, buf + 0x10, 8);
    std::memcpy(&lparam, buf + 0x18, 8);

    if (msg == 0x0100u) {
        if ((wparam >= 0x20 && wparam <= 0x7E) || wparam == 0x0D || wparam == 0x08 || wparam == 0x09) {
            Win32kState::instance().post_message(hwnd, 0x0102u, wparam, lparam);
            return 1;
        }
    }
    return 0;
}

NTSTATUS sys_NtUserDispatchMessage(TrapFrame& tf) {
    uint64_t msg_va = arg_at(tf, 0);
    if (!is_mapped_user_va(msg_va)) return 0;
    const auto* buf = reinterpret_cast<const uint8_t*>(msg_va);
    uint64_t hwnd = 0;
    uint32_t msg = 0;
    uint64_t wparam = 0;
    uint64_t lparam = 0;
    std::memcpy(&hwnd, buf + 0x00, 8);
    std::memcpy(&msg, buf + 0x08, 4);
    std::memcpy(&wparam, buf + 0x10, 8);
    std::memcpy(&lparam, buf + 0x18, 8);

    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        if (win->wnd_proc > 0x10000ULL) {
            uint64_t res = invoke_guest_wndproc(tf, win->wnd_proc, hwnd, msg, wparam, lparam);
            tf.x[0] = res;
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
    }
    return 0;
}

NTSTATUS sys_NtUserPeekMessage(TrapFrame& tf) {
    auto* msg_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 4));
    bool remove = (flags & 0x0001u) != 0;

    Win32Msg qmsg{};
    if (Win32kState::instance().pop_message(qmsg, remove)) {
        write_guest_msg(msg_buf, qmsg);
        return 1;
    }

    auto& remote = RemoteDisplayServer::instance();
    if (remote.is_active()) {
        remote.pump_once(0);
        if (Win32kState::instance().pop_message(qmsg, remove)) {
            write_guest_msg(msg_buf, qmsg);
            return 1;
        }
        if (remote.consume_quit_request()) {
            Win32kState::instance().present_frame();
            write_guest_msg(msg_buf, Win32Msg{0, 0x0012u, 0, 0});
            return 1;
        }
        return 0;
    }

    static int peek_count = 0;
    ++peek_count;
    int max_frames = Win32kState::instance().headless_frames();
    if (max_frames > 0 && peek_count >= max_frames) {
        Win32kState::instance().present_frame();
        write_guest_msg(msg_buf, Win32Msg{0, 0x0012u, Win32kState::instance().quit_code(), 0});
        return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserGetMessage(TrapFrame& tf) {
    auto* msg_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 0));

    Win32Msg qmsg{};
    if (Win32kState::instance().pop_message(qmsg, true)) {
        write_guest_msg(msg_buf, qmsg);
        if (qmsg.message == 0x0012u) {
            Win32kState::instance().present_frame();
            return 0;
        }
        return 1;
    }

    auto& remote = RemoteDisplayServer::instance();
    if (remote.is_active()) {
        while (!remote.consume_quit_request()) {
            Win32kState::instance().present_frame();
            remote.pump_once(30);
            if (Win32kState::instance().pop_message(qmsg, true)) {
                write_guest_msg(msg_buf, qmsg);
                if (qmsg.message == 0x0012u) {
                    Win32kState::instance().present_frame();
                    return 0;
                }
                return 1;
            }
        }
    }

    Win32kState::instance().present_frame();
    write_guest_msg(msg_buf, Win32Msg{0, 0x0012u, Win32kState::instance().quit_code(), 0});
    return 0;
}

NTSTATUS sys_NtUserWaitMessage(TrapFrame& /*tf*/) {
    Win32kState::instance().present_frame();
    if (RemoteDisplayServer::instance().is_active() &&
        !Win32kState::instance().has_queued_messages()) {
        RemoteDisplayServer::instance().pump_once(30);
    }
    return 1;
}

NTSTATUS sys_NtUserMessageCall(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wparam = arg_at(tf, 2);
    uint64_t lparam = arg_at(tf, 3);
    uint32_t fnid = static_cast<uint32_t>(arg_at(tf, 5) & 0xFFFFu);

    auto* win = Win32kState::instance().get_window(hwnd);

    if (win && win->wnd_proc > 0x10000ULL && (fnid == 0x02B1u || fnid == 0x02B2u)) {
        uint64_t wp = win->wnd_proc;
        if (msg == 0x000Cu && lparam > 0x10000ULL) {
            win->title = Win32kState::instance().expand_branding_tokens(read_settext_lparam(lparam));
            RemoteDisplayServer::instance().bump_revision();
        }
        uint64_t res = invoke_guest_wndproc(tf, wp, hwnd, msg, wparam, lparam);
        tf.x[0] = res;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }

    if (msg == 0x000Cu && lparam > 0x10000ULL) {
        if (win) {
            std::string raw = read_settext_lparam(lparam);
            win->title = Win32kState::instance().expand_branding_tokens(raw);
            RemoteDisplayServer::instance().bump_revision();
            std::fprintf(stderr, "[ntkernel][WIN32K] WM_SETTEXT hwnd=0x%llx (id=%llu class='%s') -> '%s'\n",
                static_cast<unsigned long long>(hwnd),
                static_cast<unsigned long long>(win->menu_or_id),
                win->class_name.c_str(),
                win->title.c_str());
        }
        return 1;
    }

    if (msg == 0x0030u && win) {
        win->font_handle = wparam;
        return 0;
    }
    if (msg == 0x0031u && win) {
        tf.x[0] = win->font_handle;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }

    if (msg == 0x000Du && win && lparam > 0x10000ULL) {
        size_t max_chars = static_cast<size_t>(wparam);
        if (max_chars == 0 || max_chars > 65536) max_chars = 4096;
        auto* dst = reinterpret_cast<uint16_t*>(lparam);
        size_t written = utf8_to_utf16_buf(win->title, dst, max_chars);
        return static_cast<NTSTATUS>(written);
    }

    if (msg == 0x000Eu && win) {
        std::vector<uint16_t> tmp(win->title.size() + 4);
        size_t n = utf8_to_utf16_buf(win->title, tmp.data(), tmp.size());
        return static_cast<NTSTATUS>(n);
    }

    if (win) {
        if (msg == 0x00B0u) {
            if (is_mapped_user_va(wparam)) *reinterpret_cast<uint32_t*>(wparam) = static_cast<uint32_t>(win->sel_start);
            if (is_mapped_user_va(lparam)) *reinterpret_cast<uint32_t*>(lparam) = static_cast<uint32_t>(win->sel_end);
            return static_cast<NTSTATUS>(((win->sel_end & 0xFFFF) << 16) | (win->sel_start & 0xFFFF));
        }
        if (msg == 0x00B1u) {
            win->sel_start = static_cast<int32_t>(wparam);
            win->sel_end = static_cast<int32_t>(lparam);
            return 1;
        }
        if (msg == 0x00B8u) return win->modified ? 1 : 0;
        if (msg == 0x00B9u) { win->modified = (wparam != 0); return 0; }
        if (msg == 0x00BAu) {
            int lines = 1;
            for (char c : win->title) if (c == '\n') ++lines;
            return lines;
        }
        if (msg == 0x00C2u && lparam > 0x10000ULL) {
            std::string ins = read_settext_lparam(lparam);
            if (win->sel_start < 0 || static_cast<size_t>(win->sel_start) >= win->title.size()) {
                win->title += ins;
            } else {
                size_t s = static_cast<size_t>(std::max(0, win->sel_start));
                size_t e = (win->sel_end < 0) ? win->title.size()
                    : std::min(win->title.size(), static_cast<size_t>(std::max(win->sel_start, win->sel_end)));
                win->title.replace(s, e - s, ins);
                win->sel_start = static_cast<int32_t>(s + ins.size());
                win->sel_end = win->sel_start;
            }
            win->modified = true;
            RemoteDisplayServer::instance().bump_revision();
            return 1;
        }
        if (msg == 0x00CFu) { win->read_only = (wparam != 0); return 1; }

        if ((msg == 0x0180u || msg == 0x0143u) && lparam > 0x10000ULL) {
            win->items.push_back(read_settext_lparam(lparam));
            win->item_data.push_back(0);
            RemoteDisplayServer::instance().bump_revision();
            return static_cast<NTSTATUS>(win->items.size() - 1);
        }
        if (msg == 0x0181u && lparam > 0x10000ULL) {
            size_t idx = (static_cast<int32_t>(wparam) < 0 || wparam > win->items.size())
                ? win->items.size() : static_cast<size_t>(wparam);
            win->items.insert(win->items.begin() + static_cast<ptrdiff_t>(idx), read_settext_lparam(lparam));
            win->item_data.insert(win->item_data.begin() + static_cast<ptrdiff_t>(idx), 0);
            RemoteDisplayServer::instance().bump_revision();
            return static_cast<NTSTATUS>(idx);
        }
        if (msg == 0x0184u || msg == 0x014Bu) {
            win->items.clear();
            win->item_data.clear();
            win->selected_index = -1;
            RemoteDisplayServer::instance().bump_revision();
            return 0;
        }
        if (msg == 0x0186u || msg == 0x014Eu) {
            win->selected_index = static_cast<int32_t>(wparam);
            RemoteDisplayServer::instance().bump_revision();
            return win->selected_index;
        }
        if (msg == 0x0188u || msg == 0x0147u) return win->selected_index;
        if (msg == 0x018Bu || msg == 0x0146u) return static_cast<NTSTATUS>(win->items.size());
        if (msg == 0x0189u && lparam > 0x10000ULL) {
            size_t idx = static_cast<size_t>(wparam);
            if (idx >= win->items.size()) return -1;
            return static_cast<NTSTATUS>(
                utf8_to_utf16_buf(win->items[idx], reinterpret_cast<uint16_t*>(lparam), 1024));
        }
        if (msg == 0x019Au && wparam < win->item_data.size()) {
            win->item_data[wparam] = lparam;
            return 0;
        }
        if (msg == 0x0199u && wparam < win->item_data.size()) {
            tf.x[0] = win->item_data[wparam];
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }

        if ((msg == 0x1061u || msg == 0x101Bu) && is_mapped_user_va(lparam)) {
            const auto* col = reinterpret_cast<const uint8_t*>(lparam);
            int32_t cx = 140;
            uint64_t psz = 0;
            std::memcpy(&cx, col + 0x08, 4);
            std::memcpy(&psz, col + 0x10, 8);
            Win32ListViewColumn c{};
            c.width = (cx > 24) ? cx : 140;
            c.text = (msg == 0x1061u) ? read_utf16_raw_va(psz, 256)
                : (is_mapped_user_va(psz) ? std::string(reinterpret_cast<const char*>(psz)) : std::string());
            size_t idx = std::min<size_t>(wparam, win->lv_columns.size());
            win->lv_columns.insert(win->lv_columns.begin() + static_cast<ptrdiff_t>(idx), std::move(c));
            RemoteDisplayServer::instance().bump_revision();
            return static_cast<NTSTATUS>(idx);
        }
        if ((msg == 0x104Du || msg == 0x104Cu || msg == 0x1074u) && is_mapped_user_va(lparam)) {
            const auto* lvi = reinterpret_cast<const uint8_t*>(lparam);
            int32_t item_idx = 0, sub_idx = 0;
            uint64_t psz = 0;
            std::memcpy(&item_idx, lvi + 0x04, 4);
            std::memcpy(&sub_idx, lvi + 0x08, 4);
            std::memcpy(&psz, lvi + 0x18, 8);
            if (msg == 0x1074u) item_idx = static_cast<int32_t>(wparam);
            if (item_idx < 0) item_idx = 0;
            if (sub_idx < 0) sub_idx = 0;

            size_t r = static_cast<size_t>(item_idx);
            size_t c = static_cast<size_t>(sub_idx);
            if (msg == 0x104Du && r <= win->lv_rows.size()) {
                win->lv_rows.insert(win->lv_rows.begin() + static_cast<ptrdiff_t>(r), std::vector<std::string>{});
            } else if (r >= win->lv_rows.size()) {
                win->lv_rows.resize(r + 1);
            }
            if (c >= win->lv_rows[r].size()) {
                win->lv_rows[r].resize(c + 1);
            }
            if (psz > 0x10000ULL) win->lv_rows[r][c] = read_utf16_raw_va(psz, 512);
            RemoteDisplayServer::instance().bump_revision();
            return item_idx;
        }
        if (msg == 0x1004u) return static_cast<NTSTATUS>(win->lv_rows.size());
        if (msg == 0x1009u) { win->lv_rows.clear(); return 1; }

        if (msg == 0x1132u && is_mapped_user_va(lparam)) {
            const auto* tvis = reinterpret_cast<const uint8_t*>(lparam);
            uint64_t h_parent = 0, psz = 0;
            std::memcpy(&h_parent, tvis + 0x00, 8);
            std::memcpy(&psz, tvis + 0x28, 8);
            std::string label = read_utf16_raw_va(psz, 256);
            int indent_spaces = 0;
            if (h_parent >= 0x2000ULL && h_parent < 0x3000ULL) {
                size_t pidx = static_cast<size_t>(h_parent - 0x2000ULL);
                if (pidx < win->items.size()) {
                    size_t psp = 0;
                    while (psp < win->items[pidx].size() && win->items[pidx][psp] == ' ') ++psp;
                    indent_spaces = static_cast<int>(psp) + 2;
                }
            }
            win->items.push_back(std::string(static_cast<size_t>(indent_spaces), ' ') + label);
            if (win->selected_index < 0) win->selected_index = 0;
            RemoteDisplayServer::instance().bump_revision();
            tf.x[0] = 0x2000ULL + (win->items.size() - 1);
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        if (msg == 0x110Bu && lparam >= 0x2000ULL) {
            win->selected_index = static_cast<int32_t>(lparam - 0x2000ULL);
            RemoteDisplayServer::instance().bump_revision();
            return 1;
        }
    }

    if (msg == 0x0110u && win) {
        uint64_t dlg_proc = read_dialog_proc(win);
        if (dlg_proc > 0x10000ULL) {
            std::fprintf(stderr,
                "[ntkernel][WIN32K] Dispatching WM_INITDIALOG -> DlgProc @ 0x%llx (hwnd=0x%llx lParam=0x%llx)\n",
                static_cast<unsigned long long>(dlg_proc),
                static_cast<unsigned long long>(hwnd),
                static_cast<unsigned long long>(lparam));
            uint64_t res = invoke_guest_wndproc(tf, dlg_proc, hwnd, msg, wparam, lparam);
            tf.x[0] = res;
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
    }

    return 0;
}

NTSTATUS sys_NtUserSetWindowLongPtr(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t index = static_cast<int32_t>(arg_at(tf, 1));
    uint64_t new_val = arg_at(tf, 2);
    uint32_t is_ansi = static_cast<uint32_t>(arg_at(tf, 3));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win || !win->wnd_struct) return 0;

    uint64_t old_val = 0;
    auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
    if (index >= 0 && index <= 56) {
        std::memcpy(&old_val, ws + 0x160 + index, 8);
        std::memcpy(ws + 0x160 + index, &new_val, 8);
    } else if (index == -4) {
        old_val = win->wnd_proc;
        win->wnd_proc = new_val;
        win->is_ansi = (is_ansi != 0);
        std::memcpy(ws + 0x78, &new_val, 8);
        ws[0x12] = (new_val != 0) ? (win->is_ansi ? 0x08u : 0x00u) : 0x04u;
    } else if (index == -6) {
        old_val = win->hinstance;
        win->hinstance = new_val;
        std::memcpy(ws + 0x20, &new_val, 8);
    } else if (index == -12) {
        old_val = win->menu_or_id;
        win->menu_or_id = new_val;
        std::memcpy(ws + 0x140, &win->menu_or_id, 8);
    } else if (index == -16) {
        old_val = win->style;
        win->style = static_cast<uint32_t>(new_val);
        std::memcpy(ws + 0x1C, &win->style, 4);
    } else if (index == -20) {
        old_val = win->ex_style;
        win->ex_style = static_cast<uint32_t>(new_val);
        std::memcpy(ws + 0x18, &win->ex_style, 4);
    } else if (index == -21) { // GWLP_USERDATA lives at PWND + 0xD8 on Win11 24H2 ARM64
        old_val = win->user_data;
        win->user_data = new_val;
        std::memcpy(ws + 0xD8, &new_val, 8);
    }
    tf.x[0] = old_val;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetWindowLong(TrapFrame& tf) {
    return sys_NtUserSetWindowLongPtr(tf);
}

NTSTATUS sys_NtUserSetProp(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    std::string key = prop_key_from_arg(arg_at(tf, 1));
    if (!win || key.empty()) return 0;
    win->props[key] = arg_at(tf, 2);
    return 1;
}

NTSTATUS sys_NtUserSetProp2(TrapFrame& tf) {
    return sys_NtUserSetProp(tf);
}

NTSTATUS sys_NtUserGetProp(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    std::string key = prop_key_from_arg(arg_at(tf, 1));
    uint64_t val = 0;
    if (win && !key.empty()) {
        auto it = win->props.find(key);
        if (it != win->props.end()) val = it->second;
    }
    tf.x[0] = val;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetProp2(TrapFrame& tf) {
    return sys_NtUserGetProp(tf);
}

NTSTATUS sys_NtUserRemoveProp(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    std::string key = prop_key_from_arg(arg_at(tf, 1));
    uint64_t val = 0;
    if (win && !key.empty()) {
        auto it = win->props.find(key);
        if (it != win->props.end()) {
            val = it->second;
            win->props.erase(it);
        }
    }
    tf.x[0] = val;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDefSetText(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t text = arg_at(tf, 1);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (win && text > 0x10000ULL) {
        std::string raw = read_settext_lparam(text);
        win->title = Win32kState::instance().expand_branding_tokens(raw);
        RemoteDisplayServer::instance().bump_revision();
        std::fprintf(stderr, "[ntkernel][WIN32K] DefSetText hwnd=0x%llx (id=%llu class='%s') -> '%s'\n",
            static_cast<unsigned long long>(hwnd),
            static_cast<unsigned long long>(win->menu_or_id),
            win->class_name.c_str(),
            win->title.c_str());
    }
    return 1;
}

NTSTATUS sys_NtUserSetFocus(TrapFrame& tf) {
    tf.x[0] = arg_at(tf, 0);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserUpdateWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return 0;

    if (win->wnd_proc > 0x10000ULL) {
        uint64_t wp = win->wnd_proc;
        invoke_guest_wndproc(tf, wp, hwnd, 0x000Fu, 0, 0);
        return 1;
    }
    if (uint64_t dlg_proc = read_dialog_proc(win)) {
        std::fprintf(stderr,
            "[ntkernel][WIN32K] UpdateWindow -> Dispatching WM_PAINT to DlgProc @ 0x%llx (hwnd=0x%llx)\n",
            static_cast<unsigned long long>(dlg_proc),
            static_cast<unsigned long long>(hwnd));
        invoke_guest_wndproc(tf, dlg_proc, hwnd, 0x000Fu, 0, 0);
    }
    return 1;
}

NTSTATUS sys_NtUserCreateMenu(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);
    tf.x[0] = Win32kState::instance().create_menu(false, pti);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserCreatePopupMenu(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);
    tf.x[0] = Win32kState::instance().create_menu(true, pti);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDestroyMenu(TrapFrame& tf) {
    return Win32kState::instance().destroy_menu(arg_at(tf, 0)) ? 1 : 0;
}

NTSTATUS sys_NtUserSetMenu(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t hmenu = arg_at(tf, 1);
    if (auto* win = Win32kState::instance().get_window(hwnd)) {
        win->hmenu = hmenu;
        RemoteDisplayServer::instance().bump_revision();
        return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserGetSystemMenu(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);
    static uint64_t s_sys_menu = 0;
    if (s_sys_menu == 0) s_sys_menu = Win32kState::instance().create_menu(true, pti);
    tf.x[0] = s_sys_menu;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserThunkedMenuItemInfo(TrapFrame& tf) {
    uint64_t hmenu = arg_at(tf, 0);
    uint32_t pos = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t by_pos_flag = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t is_insert = static_cast<uint32_t>(arg_at(tf, 3));
    uint64_t lpmii_va = arg_at(tf, 4);
    uint64_t pstr_va = arg_at(tf, 5);

    auto* menu = Win32kState::instance().get_menu(hmenu);
    if (!menu || !is_mapped_user_va(lpmii_va)) return 0;

    const auto* mii = reinterpret_cast<const uint8_t*>(lpmii_va);
    uint32_t f_mask = 0, f_type = 0, f_state = 0, w_id = 0;
    uint64_t h_sub = 0, item_data = 0, type_data = 0;
    std::memcpy(&f_mask, mii + 0x04, 4);
    std::memcpy(&f_type, mii + 0x08, 4);
    std::memcpy(&f_state, mii + 0x0C, 4);
    std::memcpy(&w_id, mii + 0x10, 4);
    std::memcpy(&h_sub, mii + 0x18, 8);
    std::memcpy(&item_data, mii + 0x30, 8);
    std::memcpy(&type_data, mii + 0x38, 8);

    std::string label = read_unicode_string_or_atom(pstr_va);
    if (label.empty() && ((f_mask & 0x0050u) != 0) && type_data > 0x10000ULL) {
        label = read_utf16_raw_va(type_data, 256);
    }

    bool by_pos = (by_pos_flag != 0);
    if (is_insert != 0) {
        Win32MenuItem item{};
        if (f_mask & 0x0110u) item.f_type = f_type;
        if (f_mask & 0x0001u) item.f_state = f_state;
        if (f_mask & 0x0002u) item.w_id = w_id;
        if (f_mask & 0x0004u) item.h_sub_menu = h_sub;
        if (f_mask & 0x0020u) item.item_data = item_data;
        item.text = label;

        size_t idx = menu->items.size();
        if (by_pos && pos < menu->items.size()) {
            idx = pos;
        } else if (!by_pos) {
            for (size_t i = 0; i < menu->items.size(); ++i) {
                if (menu->items[i].w_id == pos) { idx = i; break; }
            }
        }
        menu->items.insert(menu->items.begin() + static_cast<ptrdiff_t>(idx), std::move(item));
    } else {
        for (size_t i = 0; i < menu->items.size(); ++i) {
            bool match = by_pos ? (i == pos) : (menu->items[i].w_id == pos);
            if (!match) continue;
            if (f_mask & 0x0110u) menu->items[i].f_type = f_type;
            if (f_mask & 0x0001u) menu->items[i].f_state = f_state;
            if (f_mask & 0x0002u) menu->items[i].w_id = w_id;
            if (f_mask & 0x0004u) menu->items[i].h_sub_menu = h_sub;
            if (f_mask & 0x0020u) menu->items[i].item_data = item_data;
            if ((f_mask & 0x0050u) && !label.empty()) menu->items[i].text = label;
            break;
        }
    }

    if (menu->menu_struct) {
        uint32_t c_items = static_cast<uint32_t>(menu->items.size());
        std::memcpy(reinterpret_cast<uint8_t*>(menu->menu_struct) + 0x2C, &c_items, 4);
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserThunkedMenuInfo(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDrawMenuBar(TrapFrame& /*tf*/) { RemoteDisplayServer::instance().bump_revision(); return 1; }
NTSTATUS sys_NtUserPaintMenuBar(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserCalcMenuBar(TrapFrame& /*tf*/) { return 28; }

NTSTATUS sys_NtUserCheckMenuItem(TrapFrame& tf) {
    auto* menu = Win32kState::instance().get_menu(arg_at(tf, 0));
    uint32_t id = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t check = static_cast<uint32_t>(arg_at(tf, 2));
    if (!menu) return -1;
    bool by_pos = (check & 0x0400u) != 0;
    for (size_t i = 0; i < menu->items.size(); ++i) {
        if (by_pos ? (i == id) : (menu->items[i].w_id == id)) {
            uint32_t prev = menu->items[i].f_state & 0x08u;
            if (check & 0x08u) menu->items[i].f_state |= 0x08u;
            else menu->items[i].f_state &= ~0x08u;
            return static_cast<NTSTATUS>(prev);
        }
    }
    return 0;
}

NTSTATUS sys_NtUserEnableMenuItem(TrapFrame& tf) {
    auto* menu = Win32kState::instance().get_menu(arg_at(tf, 0));
    uint32_t id = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t en = static_cast<uint32_t>(arg_at(tf, 2));
    if (!menu) return -1;
    bool by_pos = (en & 0x0400u) != 0;
    for (size_t i = 0; i < menu->items.size(); ++i) {
        if (by_pos ? (i == id) : (menu->items[i].w_id == id)) {
            uint32_t prev = menu->items[i].f_state & 0x03u;
            menu->items[i].f_state = (menu->items[i].f_state & ~0x03u) | (en & 0x03u);
            RemoteDisplayServer::instance().bump_revision();
            return static_cast<NTSTATUS>(prev);
        }
    }
    return 0;
}

NTSTATUS sys_NtUserRemoveMenu(TrapFrame& tf) {
    auto* menu = Win32kState::instance().get_menu(arg_at(tf, 0));
    uint32_t pos = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    if (!menu) return 0;
    bool by_pos = (flags & 0x0400u) != 0;
    for (size_t i = 0; i < menu->items.size(); ++i) {
        if (by_pos ? (i == pos) : (menu->items[i].w_id == pos)) {
            menu->items.erase(menu->items.begin() + static_cast<ptrdiff_t>(i));
            RemoteDisplayServer::instance().bump_revision();
            return 1;
        }
    }
    return 0;
}

NTSTATUS sys_NtUserDeleteMenu(TrapFrame& tf) {
    return sys_NtUserRemoveMenu(tf);
}

NTSTATUS sys_NtUserCreateCaret(TrapFrame& tf) {
    auto& c = Win32kState::instance().caret();
    c.hwnd = arg_at(tf, 0);
    c.hbitmap = arg_at(tf, 1);
    c.width = std::max<int32_t>(2, static_cast<int32_t>(arg_at(tf, 2)));
    c.height = std::max<int32_t>(14, static_cast<int32_t>(arg_at(tf, 3)));
    c.created = true;
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserSetCaretPos(TrapFrame& tf) {
    auto& c = Win32kState::instance().caret();
    c.x = static_cast<int32_t>(arg_at(tf, 0));
    c.y = static_cast<int32_t>(arg_at(tf, 1));
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserGetCaretPos(TrapFrame& tf) {
    auto* pt = reinterpret_cast<int32_t*>(arg_at(tf, 0));
    if (!is_mapped_user_va(reinterpret_cast<uint64_t>(pt))) return 0;
    const auto& c = Win32kState::instance().caret();
    pt[0] = c.x;
    pt[1] = c.y;
    return 1;
}

NTSTATUS sys_NtUserShowCaret(TrapFrame& tf) {
    auto& c = Win32kState::instance().caret();
    uint64_t hwnd = arg_at(tf, 0);
    if (hwnd != 0 && c.hwnd == 0) c.hwnd = hwnd;
    c.visible = true;
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserHideCaret(TrapFrame& /*tf*/) {
    Win32kState::instance().caret().visible = false;
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserDestroyCaret(TrapFrame& /*tf*/) {
    auto& c = Win32kState::instance().caret();
    c.visible = false;
    c.created = false;
    c.hwnd = 0;
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserOpenClipboard(TrapFrame& tf) {
    return Win32kState::instance().open_clipboard(arg_at(tf, 0)) ? 1 : 0;
}

NTSTATUS sys_NtUserCloseClipboard(TrapFrame& /*tf*/) {
    return Win32kState::instance().close_clipboard() ? 1 : 0;
}

NTSTATUS sys_NtUserEmptyClipboard(TrapFrame& /*tf*/) {
    return Win32kState::instance().empty_clipboard() ? 1 : 0;
}

NTSTATUS sys_NtUserConvertMemHandle(TrapFrame& tf) {
    uint64_t data_va = arg_at(tf, 0);
    uint32_t cb_data = static_cast<uint32_t>(arg_at(tf, 1));
    if (!is_mapped_user_va(data_va) || cb_data == 0) return 0;
    tf.x[0] = Win32kState::instance().convert_clipboard_mem(
        reinterpret_cast<const uint8_t*>(data_va), cb_data);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserCreateLocalMemHandle(TrapFrame& tf) {
    uint64_t hmem = arg_at(tf, 0);
    uint64_t dst_va = arg_at(tf, 1);
    uint32_t cb_dst = static_cast<uint32_t>(arg_at(tf, 2));
    uint64_t out_cb_va = arg_at(tf, 3);
    const auto* blob = Win32kState::instance().find_clipboard_mem(hmem);
    if (!blob) return STATUS_INVALID_HANDLE;
    if (is_mapped_user_va(out_cb_va)) {
        uint32_t total = static_cast<uint32_t>(blob->size());
        std::memcpy(reinterpret_cast<void*>(out_cb_va), &total, 4);
    }
    if (!is_mapped_user_va(dst_va) || cb_dst < blob->size()) {
        if (is_mapped_user_va(dst_va) && cb_dst > 0) {
            std::memcpy(reinterpret_cast<void*>(dst_va), blob->data(), cb_dst);
        }
        return STATUS_BUFFER_TOO_SMALL;
    }
    std::memcpy(reinterpret_cast<void*>(dst_va), blob->data(), blob->size());
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetClipboardData(TrapFrame& tf) {
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 0));
    uint64_t data = arg_at(tf, 1);
    tf.x[0] = Win32kState::instance().set_clipboard_data(fmt, data);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetClipboardData(TrapFrame& tf) {
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 0));
    uint64_t out_param = arg_at(tf, 1);
    uint64_t data = Win32kState::instance().get_clipboard_data(fmt);
    if (is_mapped_user_va(out_param)) {
        auto* gcd = reinterpret_cast<uint32_t*>(out_param);
        std::memset(gcd, 0, 16);
        if (data != 0) {
            gcd[0] = fmt;
            gcd[1] = (Win32kState::instance().find_clipboard_mem(data) != nullptr) ? 1u : 0u;
        }
    }
    tf.x[0] = data;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserIsClipboardFormatAvailable(TrapFrame& tf) {
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 0));
    return Win32kState::instance().is_clipboard_format_available(fmt) ? 1 : 0;
}

NTSTATUS sys_NtUserSetScrollInfo(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    int32_t bar = static_cast<int32_t>(arg_at(tf, 1));
    uint64_t lpsi = arg_at(tf, 2);
    if (!win || !is_mapped_user_va(lpsi)) return 0;

    const auto* si = reinterpret_cast<const int32_t*>(lpsi);
    uint32_t mask = static_cast<uint32_t>(si[1]);
    Win32ScrollInfo& dst = (bar == 0) ? win->hscroll : win->vscroll;
    if (mask & 0x01u) { dst.min_pos = si[2]; dst.max_pos = si[3]; }
    if (mask & 0x02u) { dst.page = static_cast<uint32_t>(si[4]); }
    if (mask & 0x04u) { dst.pos = std::clamp(si[5], dst.min_pos, std::max(dst.min_pos, dst.max_pos)); }
    dst.visible = true;
    RemoteDisplayServer::instance().bump_revision();
    return dst.pos;
}

NTSTATUS sys_NtUserShowScrollBar(TrapFrame& tf) {
    if (auto* win = Win32kState::instance().get_window(arg_at(tf, 0))) {
        int32_t bar = static_cast<int32_t>(arg_at(tf, 1));
        bool show = (arg_at(tf, 2) != 0);
        if (bar == 0 || bar == 3) win->hscroll.visible = show;
        if (bar == 1 || bar == 3) win->vscroll.visible = show;
        RemoteDisplayServer::instance().bump_revision();
    }
    return 1;
}

NTSTATUS sys_NtUserEnableScrollBar(TrapFrame& tf) {
    if (auto* win = Win32kState::instance().get_window(arg_at(tf, 0))) {
        uint32_t arrows = static_cast<uint32_t>(arg_at(tf, 2));
        win->vscroll.enabled = (arrows == 0);
    }
    return 1;
}

NTSTATUS sys_NtUserGetScrollBarInfo(TrapFrame& tf) {
    uint64_t psbi = arg_at(tf, 2);
    if (is_mapped_user_va(psbi)) {
        auto* buf = reinterpret_cast<uint8_t*>(psbi);
        uint32_t cb = 60;
        std::memset(buf, 0, cb);
        std::memcpy(buf, &cb, 4);
    }
    return 1;
}

NTSTATUS sys_NtUserScrollWindowEx(TrapFrame& /*tf*/) {
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserFindExistingCursorIcon(TrapFrame& tf) {
    ensure_gui_thread(tf);
    tf.x[0] = Win32kState::instance().default_cursor_handle();
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetCursor(TrapFrame& tf) {
    ensure_gui_thread(tf);
    tf.x[0] = Win32kState::instance().set_cursor(arg_at(tf, 0));
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetCursorPos(TrapFrame& tf) {
    auto* pt = reinterpret_cast<int32_t*>(arg_at(tf, 0));
    if (!is_mapped_user_va(reinterpret_cast<uint64_t>(pt))) return 0;
    pt[0] = static_cast<int32_t>(Win32kState::instance().width() / 2);
    pt[1] = static_cast<int32_t>(Win32kState::instance().height() / 2);
    return 1;
}

NTSTATUS sys_NtUserGetIconInfo(TrapFrame& tf) {
    uint64_t pii = arg_at(tf, 1);
    if (is_mapped_user_va(pii)) std::memset(reinterpret_cast<void*>(pii), 0, 32);
    return 1;
}

NTSTATUS sys_NtUserDrawIconEx(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDestroyCursor(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserLoadCursorsAndIcons(TrapFrame& /*tf*/) { return 1; }

REGISTER_NT_SYSCALL(NtUserTranslateMessage, 0x100B, sys_NtUserTranslateMessage);
REGISTER_NT_SYSCALL(NtUserGetProp, 0x100C, sys_NtUserGetProp);
REGISTER_NT_SYSCALL(NtUserPostMessage, 0x100D, sys_NtUserPostMessage);
REGISTER_NT_SYSCALL(NtUserSetCursor, 0x1018, sys_NtUserSetCursor);
REGISTER_NT_SYSCALL(NtUserHideCaret, 0x101D, sys_NtUserHideCaret);
REGISTER_NT_SYSCALL(NtUserShowCaret, 0x1022, sys_NtUserShowCaret);
REGISTER_NT_SYSCALL(NtUserIsClipboardFormatAvailable, 0x102A, sys_NtUserIsClipboardFormatAvailable);
REGISTER_NT_SYSCALL(NtUserSetScrollInfo, 0x102B, sys_NtUserSetScrollInfo);
REGISTER_NT_SYSCALL(NtUserCreateCaret, 0x102D, sys_NtUserCreateCaret);
REGISTER_NT_SYSCALL(NtUserDispatchMessage, 0x1031, sys_NtUserDispatchMessage);
REGISTER_NT_SYSCALL(NtUserShowScrollBar, 0x1038, sys_NtUserShowScrollBar);
REGISTER_NT_SYSCALL(NtUserFindExistingCursorIcon, 0x1039, sys_NtUserFindExistingCursorIcon);
REGISTER_NT_SYSCALL(NtUserRemoveProp, 0x1041, sys_NtUserRemoveProp);
REGISTER_NT_SYSCALL(NtUserSetProp, 0x1047, sys_NtUserSetProp);
REGISTER_NT_SYSCALL(NtUserGetIconInfo, 0x104A, sys_NtUserGetIconInfo);
REGISTER_NT_SYSCALL(NtUserDrawIconEx, 0x105A, sys_NtUserDrawIconEx);
REGISTER_NT_SYSCALL(NtUserGetSystemMenu, 0x105B, sys_NtUserGetSystemMenu);
REGISTER_NT_SYSCALL(NtUserGetClassName, 0x1074, sys_NtUserGetClassName);
REGISTER_NT_SYSCALL(NtUserGetScrollBarInfo, 0x108B, sys_NtUserGetScrollBarInfo);
REGISTER_NT_SYSCALL(NtUserCalcMenuBar, 0x108F, sys_NtUserCalcMenuBar);
REGISTER_NT_SYSCALL(NtUserThunkedMenuItemInfo, 0x1090, sys_NtUserThunkedMenuItemInfo);
REGISTER_NT_SYSCALL(NtUserDestroyCursor, 0x1094, sys_NtUserDestroyCursor);
REGISTER_NT_SYSCALL(NtUserRegisterClassExWOW, 0x10A2, sys_NtUserRegisterClassExWOW);
REGISTER_NT_SYSCALL(NtUserEnableScrollBar, 0x10A9, sys_NtUserEnableScrollBar);
REGISTER_NT_SYSCALL(NtUserGetClassInfoEx, 0x10AB, sys_NtUserGetClassInfoEx);
REGISTER_NT_SYSCALL(NtUserUnregisterClass, 0x10AD, sys_NtUserUnregisterClass);
REGISTER_NT_SYSCALL(NtUserDeleteMenu, 0x10AE, sys_NtUserDeleteMenu);
REGISTER_NT_SYSCALL(NtUserScrollWindowEx, 0x10B0, sys_NtUserScrollWindowEx);
REGISTER_NT_SYSCALL(NtUserCloseClipboard, 0x10BC, sys_NtUserCloseClipboard);
REGISTER_NT_SYSCALL(NtUserOpenClipboard, 0x10BD, sys_NtUserOpenClipboard);
REGISTER_NT_SYSCALL(NtUserSetClipboardData, 0x10BE, sys_NtUserSetClipboardData);
REGISTER_NT_SYSCALL(NtUserEnableMenuItem, 0x10BF, sys_NtUserEnableMenuItem);
REGISTER_NT_SYSCALL(NtUserDestroyMenu, 0x10CA, sys_NtUserDestroyMenu);
REGISTER_NT_SYSCALL(NtUserCreateLocalMemHandle, 0x10D8, sys_NtUserCreateLocalMemHandle);
REGISTER_NT_SYSCALL(NtUserPaintMenuBar, 0x10DB, sys_NtUserPaintMenuBar);
REGISTER_NT_SYSCALL(NtUserEmptyClipboard, 0x10E5, sys_NtUserEmptyClipboard);
REGISTER_NT_SYSCALL(NtUserGetClipboardData, 0x10E6, sys_NtUserGetClipboardData);
REGISTER_NT_SYSCALL(NtUserRemoveMenu, 0x10E7, sys_NtUserRemoveMenu);
REGISTER_NT_SYSCALL(NtUserConvertMemHandle, 0x10EA, sys_NtUserConvertMemHandle);
REGISTER_NT_SYSCALL(NtUserCheckMenuItem, 0x10F0, sys_NtUserCheckMenuItem);
REGISTER_NT_SYSCALL(NtUserThunkedMenuInfo, 0x10F5, sys_NtUserThunkedMenuInfo);

REGISTER_NT_SYSCALL(NtUserProcessConnect, 0x1100, sys_NtUserProcessConnect);
REGISTER_NT_SYSCALL(NtUserInitializeClientPfnArrays, 0x1101, sys_NtUserInitializeClientPfnArrays);
REGISTER_NT_SYSCALL(NtUserGetThreadState, 0x1102, sys_NtUserGetThreadState);
REGISTER_NT_SYSCALL(NtUserSetProcessDpiAwarenessContext, 0x1103, sys_NtUserSetProcessDpiAwarenessContext);
REGISTER_NT_SYSCALL(NtUserRegisterWindowMessage, 0x1104, sys_NtUserRegisterWindowMessage);
REGISTER_NT_SYSCALL(NtUserSystemParametersInfo, 0x1105, sys_NtUserSystemParametersInfo);
REGISTER_NT_SYSCALL(NtUserGetDpiForCurrentProcess, 0x1106, sys_NtUserGetDpiForCurrentProcess);
REGISTER_NT_SYSCALL(NtUserTraceLoggingSendMixedModeTelemetry, 0x1107, sys_NtUserTraceLoggingSendMixedModeTelemetry);
REGISTER_NT_SYSCALL(NtUserGetForegroundWindow, 0x1108, sys_NtUserGetForegroundWindow);
REGISTER_NT_SYSCALL(NtUserGetAtomName, 0x1109, sys_NtUserGetAtomName);
REGISTER_NT_SYSCALL(NtUserCreateWindowEx, 0x110A, sys_NtUserCreateWindowEx);
REGISTER_NT_SYSCALL(NtUserSetDialogSystemMenu, 0x110B, sys_NtUserSetDialogSystemMenu);
REGISTER_NT_SYSCALL(NtUserDestroyWindow, 0x110C, sys_NtUserDestroyWindow);
REGISTER_NT_SYSCALL(NtUserMessageCall, 0x110D, sys_NtUserMessageCall);
REGISTER_NT_SYSCALL(NtUserShowWindow, 0x110E, sys_NtUserShowWindow);
REGISTER_NT_SYSCALL(NtUserSetWindowPos, 0x110F, sys_NtUserSetWindowPos);
REGISTER_NT_SYSCALL(NtUserGetDC, 0x1110, sys_NtUserGetDC);
REGISTER_NT_SYSCALL(NtUserReleaseDC, 0x1111, sys_NtUserReleaseDC);
REGISTER_NT_SYSCALL(NtUserBeginPaint, 0x1112, sys_NtUserBeginPaint);
REGISTER_NT_SYSCALL(NtUserEndPaint, 0x1113, sys_NtUserEndPaint);
REGISTER_NT_SYSCALL(NtUserPeekMessage, 0x1114, sys_NtUserPeekMessage);
REGISTER_NT_SYSCALL(NtUserGetMessage, 0x1115, sys_NtUserGetMessage);
REGISTER_NT_SYSCALL(NtUserWaitMessage, 0x1116, sys_NtUserWaitMessage);
REGISTER_NT_SYSCALL(NtUserSetWindowLongPtr, 0x1117, sys_NtUserSetWindowLongPtr);
REGISTER_NT_SYSCALL(NtUserSetWindowLong, 0x1118, sys_NtUserSetWindowLong);
REGISTER_NT_SYSCALL(NtUserDefSetText, 0x1119, sys_NtUserDefSetText);
REGISTER_NT_SYSCALL(NtUserSetFocus, 0x111A, sys_NtUserSetFocus);
REGISTER_NT_SYSCALL(NtUserUpdateWindow, 0x111B, sys_NtUserUpdateWindow);
REGISTER_NT_SYSCALL(NtUserPostQuitMessage, 0x111C, sys_NtUserPostQuitMessage);
REGISTER_NT_SYSCALL(NtUserMoveWindow, 0x111D, sys_NtUserMoveWindow);
REGISTER_NT_SYSCALL(NtUserGetClientRect, 0x111E, sys_NtUserGetClientRect);
REGISTER_NT_SYSCALL(NtUserGetWindowRect, 0x111F, sys_NtUserGetWindowRect);
REGISTER_NT_SYSCALL(NtUserFillRect, 0x1120, sys_NtUserFillRect);
REGISTER_NT_SYSCALL(NtUserInvalidateRect, 0x1121, sys_NtUserInvalidateRect);
REGISTER_NT_SYSCALL(NtUserRedrawWindow, 0x1122, sys_NtUserRedrawWindow);

REGISTER_NT_SYSCALL(NtUserCreateMenu, 0x13CD, sys_NtUserCreateMenu);
REGISTER_NT_SYSCALL(NtUserCreatePopupMenu, 0x13CF, sys_NtUserCreatePopupMenu);
REGISTER_NT_SYSCALL(NtUserDestroyCaret, 0x13DD, sys_NtUserDestroyCaret);
REGISTER_NT_SYSCALL(NtUserDrawMenuBar, 0x13F4, sys_NtUserDrawMenuBar);
REGISTER_NT_SYSCALL(NtUserGetCaretPos, 0x141C, sys_NtUserGetCaretPos);
REGISTER_NT_SYSCALL(NtUserGetCursorPos, 0x1427, sys_NtUserGetCursorPos);
REGISTER_NT_SYSCALL(NtUserGetProp2, 0x1463, sys_NtUserGetProp2);
REGISTER_NT_SYSCALL(NtUserLoadCursorsAndIcons, 0x14B5, sys_NtUserLoadCursorsAndIcons);
REGISTER_NT_SYSCALL(NtUserSetCaretPos, 0x1530, sys_NtUserSetCaretPos);
REGISTER_NT_SYSCALL(NtUserSetDialogPointer, 0x153B, sys_NtUserSetDialogPointer);
REGISTER_NT_SYSCALL(NtUserSetMenu, 0x1553, sys_NtUserSetMenu);
REGISTER_NT_SYSCALL(NtUserSetProp2, 0x1565, sys_NtUserSetProp2);
}

void link_syscalls_win32k_user() {}
}
