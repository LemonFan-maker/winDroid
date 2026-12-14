#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/win32k.hpp"
#include "ntkernel/remote_display.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/mman.h>
#include <unordered_map>

namespace ntkernel {
namespace {
bool is_mapped_user_va(uint64_t addr) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFF0000ULL) return false;
    unsigned char vec = 0;
    return ::mincore(reinterpret_cast<void*>(addr & ~0xFFFULL), 4096, &vec) == 0;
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
    return 0;
}

NTSTATUS sys_NtUserRegisterWindowMessage(TrapFrame& tf) {
    static std::unordered_map<std::string, uint32_t> msg_atoms;
    static uint32_t next_atom = 0xC100;

    auto* us = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 0));
    if (!us) return 0;
    std::string name = NtVfs::utf16_to_utf8(*us);
    auto it = msg_atoms.find(name);
    if (it != msg_atoms.end()) {
        return static_cast<NTSTATUS>(it->second);
    }
    uint32_t atom = next_atom++;
    msg_atoms[name] = atom;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [WIN32K] RegisterWindowMessage('%s') -> 0x%x\n", name.c_str(), atom);
    }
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
                static_cast<int32_t>(Win32kState::instance().height() - 40)};
        std::memcpy(pv, rc, sizeof(rc));
        return 1;
    }
    if (pv && param > 0 && param <= 64) {
        std::memset(pv, 0, param);
    }
    return 1;
}

NTSTATUS sys_NtUserSetProcessDpiAwarenessContext(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserGetDpiForCurrentProcess(TrapFrame& /*tf*/) { return 96; }
NTSTATUS sys_NtUserTraceLoggingSendMixedModeTelemetry(TrapFrame&) { return STATUS_SUCCESS; }

std::string read_large_string_or_atom(uint64_t val) {
    if (val == 0) return {};
    if (val <= 0xFFFFULL) {
        switch (val) {
            case 0x8000: return "#32768";
            case 0x8001: return "#32769";
            case 0x8002: return "#32770";
            case 0xC080: return "Button";
            case 0xC081: return "Edit";
            case 0xC082: return "Static";
            case 0xC083: return "ListBox";
            case 0xC084: return "ScrollBar";
            case 0xC085: return "ComboBox";
            default: {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "#%u", static_cast<unsigned int>(val));
                return buf;
            }
        }
    }
    if (!is_mapped_user_va(val)) return {};
    struct LARGE_STRING {
        ULONG Length;
        ULONG MaximumLength;
        PVOID Buffer;
    };
    const auto* ls = reinterpret_cast<const LARGE_STRING*>(val);
    if (ls->Length == 0 || !is_mapped_user_va(ls->Buffer)) return {};
    bool is_ansi = (ls->MaximumLength & 0x80000000u) != 0;
    if (is_ansi) {
        std::string s(reinterpret_cast<const char*>(ls->Buffer),
            std::min<size_t>(ls->Length, 1024));
        auto nul = s.find('\0');
        if (nul != std::string::npos) s.resize(nul);
        return s;
    }
    UNICODE_STRING us{};
    us.Length = static_cast<USHORT>(std::min<ULONG>(ls->Length, 2048));
    us.MaximumLength = us.Length;
    us.Buffer = ls->Buffer;
    std::string s = NtVfs::utf16_to_utf8(us);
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

    if (ls->Length <= 0x4000u && max_l <= 0x8000u && max_l >= ls->Length &&
        (is_ansi || (ls->Length & 1u) == 0) &&
        (ls->Length == 0 || is_mapped_user_va(ls->Buffer))) {
        return read_large_string_or_atom(lparam);
    }

    const auto* w = reinterpret_cast<const uint16_t*>(lparam);
    size_t len = 0;
    while (len < 1024 && w[len] != 0) ++len;
    UNICODE_STRING us{static_cast<USHORT>(len * 2), static_cast<USHORT>(len * 2), 0, lparam};
    return NtVfs::utf16_to_utf8(us);
}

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

    std::string name;
    switch (atom) {
        case 0x8000: name = "#32768"; break;
        case 0x8001: name = "#32769"; break;
        case 0x8002: name = "#32770"; break;
        case 0x8003: name = "#32771"; break;
        case 0x8004: name = "#32772"; break;
        case 0xC080: name = "Button"; break;
        case 0xC081: name = "Edit"; break;
        case 0xC082: name = "Static"; break;
        case 0xC083: name = "ListBox"; break;
        case 0xC084: name = "ScrollBar"; break;
        case 0xC085: name = "ComboBox"; break;
        default: {
            char tmp[32];
            std::snprintf(tmp, sizeof(tmp), "#%u", atom);
            name = tmp;
            break;
        }
    }
    size_t max_chars = (us->MaximumLength / 2) - 1;
    size_t n = std::min(name.size(), max_chars);
    auto* dst = reinterpret_cast<uint16_t*>(us->Buffer);
    for (size_t i = 0; i < n; ++i) dst[i] = static_cast<uint8_t>(name[i]);
    dst[n] = 0;
    us->Length = static_cast<USHORT>(n * 2);
    return static_cast<NTSTATUS>(n);
}

NTSTATUS sys_NtUserCreateWindowEx(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);

    Win32Window spec{};
    spec.ex_style = static_cast<uint32_t>(arg_at(tf, 0));
    spec.class_name = read_large_string_or_atom(arg_at(tf, 1));
    spec.title = read_large_string_or_atom(arg_at(tf, 3));
    spec.style = static_cast<uint32_t>(arg_at(tf, 4));
    spec.x = static_cast<int32_t>(arg_at(tf, 5));
    spec.y = static_cast<int32_t>(arg_at(tf, 6));
    spec.w = static_cast<int32_t>(arg_at(tf, 7));
    spec.h = static_cast<int32_t>(arg_at(tf, 8));
    spec.parent = arg_at(tf, 9);
    spec.menu_or_id = arg_at(tf, 10);
    spec.hinstance = arg_at(tf, 11);

    if (spec.x == static_cast<int32_t>(0x80000000u)) spec.x = 120;
    if (spec.y == static_cast<int32_t>(0x80000000u)) spec.y = 80;
    if (spec.w == static_cast<int32_t>(0x80000000u) || spec.w <= 0) spec.w = 460;
    if (spec.h == static_cast<int32_t>(0x80000000u) || spec.h <= 0) spec.h = 380;
    if ((spec.style & 0x10000000u) != 0) spec.visible = true;

    uint64_t hwnd = Win32kState::instance().create_window(spec, pti);
    auto* created = Win32kState::instance().get_window(hwnd);
    std::fprintf(stderr,
        "[ntkernel][WIN32K] CreateWindowEx hwnd=0x%llx class='%s' title='%s' rect=(%d,%d %dx%d) style=0x%x parent=0x%llx\n",
        static_cast<unsigned long long>(hwnd),
        spec.class_name.c_str(),
        created ? created->title.c_str() : spec.title.c_str(),
        spec.x, spec.y, spec.w, spec.h,
        spec.style,
        static_cast<unsigned long long>(spec.parent));

    tf.x[0] = hwnd;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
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

NTSTATUS sys_NtUserSetDialogSystemMenu(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDestroyWindow(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserShowWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t cmd = static_cast<int32_t>(arg_at(tf, 1));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return 0;
    bool prev = win->visible;
    win->visible = (cmd != 0);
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
        if (!(flags & 0x0002u)) { win->x = x; win->y = y; }
        if (!(flags & 0x0001u)) { win->w = cx; win->h = cy; }
        if (flags & 0x0040u) win->visible = true;
        if (flags & 0x0080u) win->visible = false;
        if (win->wnd_struct) {
            int32_t rc[4] = {win->x, win->y, win->x + win->w, win->y + win->h};
            auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
            std::memcpy(ws + 0x58, rc, 16);
            std::memcpy(ws + 0x68, rc, 16);
        }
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
        win->x = x; win->y = y; win->w = w; win->h = h;
        if (win->wnd_struct) {
            int32_t rc[4] = {win->x, win->y, win->x + win->w, win->y + win->h};
            auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
            std::memcpy(ws + 0x58, rc, 16);
            std::memcpy(ws + 0x68, rc, 16);
        }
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
    rc[0] = rc[1] = 0; rc[2] = 640; rc[3] = 480;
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
    return 1;
}

NTSTATUS sys_NtUserInvalidateRect(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserRedrawWindow(TrapFrame& /*tf*/) { return 1; }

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
        uint32_t fErase = 1;
        std::memcpy(ps + 8, &fErase, 4);
        if (auto* win = Win32kState::instance().get_window(hwnd)) {
            int32_t rc[4] = {0, 0, win->w, win->h};
            std::memcpy(ps + 12, rc, 16);
        }
    }
    tf.x[0] = hdc;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserPeekMessage(TrapFrame& tf) {
    auto& remote = RemoteDisplayServer::instance();
    if (remote.is_active()) {
        remote.pump_once(0);
        if (remote.consume_quit_request()) {
            Win32kState::instance().present_frame();
            auto* msg = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
            if (msg) {
                std::memset(msg, 0, 48);
                uint32_t wm_quit = 0x0012;
                std::memcpy(msg + 8, &wm_quit, 4);
            }
            return 1;
        }
        return 0;
    }

    static int peek_count = 0;
    ++peek_count;
    int max_frames = Win32kState::instance().headless_frames();
    if (max_frames > 0 && peek_count >= max_frames) {
        Win32kState::instance().present_frame();
        auto* msg = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
        if (msg) {
            std::memset(msg, 0, 48);
            uint32_t wm_quit = 0x0012;
            std::memcpy(msg + 8, &wm_quit, 4);
        }
        return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserGetMessage(TrapFrame& tf) {
    auto& remote = RemoteDisplayServer::instance();
    if (remote.is_active()) {
        while (!remote.consume_quit_request()) {
            Win32kState::instance().present_frame();
            remote.pump_once(30);
        }
    }
    Win32kState::instance().present_frame();
    auto* msg = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    if (msg) {
        std::memset(msg, 0, 48);
        uint32_t wm_quit = 0x0012;
        std::memcpy(msg + 8, &wm_quit, 4);
    }
    return 0;
}

NTSTATUS sys_NtUserWaitMessage(TrapFrame& /*tf*/) {
    Win32kState::instance().present_frame();
    if (RemoteDisplayServer::instance().is_active()) {
        RemoteDisplayServer::instance().pump_once(30);
    }
    return 1;
}

NTSTATUS sys_NtUserMessageCall(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wparam = arg_at(tf, 2);
    uint64_t lparam = arg_at(tf, 3);

    auto* win = Win32kState::instance().get_window(hwnd);

    if (msg == 0x000C && lparam > 0x10000) {
        if (win) {
            std::string raw = read_settext_lparam(lparam);
            win->title = Win32kState::instance().expand_branding_tokens(raw);
            std::fprintf(stderr, "[ntkernel][WIN32K] WM_SETTEXT hwnd=0x%llx (id=%llu class='%s') -> '%s'\n",
                static_cast<unsigned long long>(hwnd),
                static_cast<unsigned long long>(win->menu_or_id),
                win->class_name.c_str(),
                win->title.c_str());
        }
        return 1;
    }

    if (msg == 0x0030 && win) {
        win->font_handle = wparam;
        return 0;
    }

    if (msg == 0x000D && win && lparam > 0x10000) {
        size_t max_chars = static_cast<size_t>(wparam);
        if (max_chars == 0 || max_chars > 32768) max_chars = 1024;
        auto* dst = reinterpret_cast<uint16_t*>(lparam);
        size_t written = utf8_to_utf16_buf(win->title, dst, max_chars);
        return static_cast<NTSTATUS>(written);
    }

    if (msg == 0x000E && win) {
        uint16_t tmp[1024];
        size_t n = utf8_to_utf16_buf(win->title, tmp, 1024);
        return static_cast<NTSTATUS>(n);
    }

    if (msg == 0x0110 && win && win->wnd_struct) {
        uint64_t dlg_proc = 0;
        std::memcpy(&dlg_proc, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x1A0, 8);
        if (dlg_proc > 0x10000ULL) {
            volatile uint64_t stack_anchor = 0;
            uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x2000ULL) & ~0xFULL;
            std::fprintf(stderr,
                "[ntkernel][WIN32K] Dispatching WM_INITDIALOG -> DlgProc @ 0x%llx (hwnd=0x%llx lParam=0x%llx)\n",
                static_cast<unsigned long long>(dlg_proc),
                static_cast<unsigned long long>(hwnd),
                static_cast<unsigned long long>(lparam));
            uint64_t res = windroid_call_guest4(dlg_proc, cb_sp, tf.x[18], hwnd, msg, wparam, lparam);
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
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win || !win->wnd_struct) return 0;

    uint64_t old_val = 0;
    auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
    if (index >= 0 && index <= 56) {
        std::memcpy(&old_val, ws + 0x160 + index, 8);
        std::memcpy(ws + 0x160 + index, &new_val, 8);
    } else if (index == -16) {
        old_val = win->style;
        win->style = static_cast<uint32_t>(new_val);
        std::memcpy(ws + 0x1C, &win->style, 4);
    } else if (index == -20) {
        old_val = win->ex_style;
        win->ex_style = static_cast<uint32_t>(new_val);
        std::memcpy(ws + 0x18, &win->ex_style, 4);
    } else if (index == -12) {
        old_val = win->menu_or_id;
        win->menu_or_id = new_val;
        std::memcpy(ws + 0x140, &win->menu_or_id, 8);
    }
    tf.x[0] = old_val;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetWindowLong(TrapFrame& tf) {
    return sys_NtUserSetWindowLongPtr(tf);
}

NTSTATUS sys_NtUserDefSetText(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t text = arg_at(tf, 1);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (win && text > 0x10000) {
        std::string raw = read_settext_lparam(text);
        win->title = Win32kState::instance().expand_branding_tokens(raw);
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
    if (win && win->wnd_struct) {
        uint64_t dlg_proc = 0;
        std::memcpy(&dlg_proc, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x1A0, 8);
        if (dlg_proc > 0x10000ULL) {
            volatile uint64_t stack_anchor = 0;
            uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x4000ULL) & ~0xFULL;
            std::fprintf(stderr,
                "[ntkernel][WIN32K] UpdateWindow -> Dispatching WM_PAINT to DlgProc @ 0x%llx (hwnd=0x%llx)\n",
                static_cast<unsigned long long>(dlg_proc),
                static_cast<unsigned long long>(hwnd));
            windroid_call_guest4(dlg_proc, cb_sp, tf.x[18], hwnd, 0x000F /*WM_PAINT*/, 0, 0);
        }
    }
    return 1;
}

NTSTATUS sys_NtUserPostQuitMessage(TrapFrame& /*tf*/) { return 1; }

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
}

void link_syscalls_win32k_user() {}
}
