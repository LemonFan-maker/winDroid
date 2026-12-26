#include "ntkernel/desktop_trace.hpp"
#include "ntkernel/gdi_clip.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/remote_display.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ntkernel {
namespace {
bool is_folder_view(const Win32Window& win) {
    return win.title == "FolderView" && win.class_name.ends_with("SysListView32");
}

void trace_shell_window_message(const Win32Window& win, const char* route, uint32_t msg,
    uint64_t wp) {
    if (!desktop_trace_enabled()) return;
    static std::atomic_uint list_events{0};
    static std::atomic_uint start_events{0};
    if (msg == 0x102fu && is_folder_view(win) && sample_desktop_trace(list_events)) {
        std::fprintf(stderr, "[FOLDERVIEW] phase=item-count route=%s hwnd=0x%llx count=%llu\n",
            route, static_cast<unsigned long long>(win.hwnd), static_cast<unsigned long long>(wp));
    }
    if ((msg == 0x0201u || msg == 0x0202u) && win.class_name == "Start" &&
        sample_desktop_trace(start_events)) {
        std::fprintf(stderr, "[STARTINPUT] route=%s hwnd=0x%llx msg=0x%x\n",
            route, static_cast<unsigned long long>(win.hwnd), msg);
    }
}

bool queue_trace_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_QUEUE");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

bool trace_queue_event(std::atomic_uint& budget) {
    if (!queue_trace_enabled()) return false;
    unsigned remaining = budget.load(std::memory_order_relaxed);
    while (remaining != 0) {
        if (budget.compare_exchange_weak(remaining, remaining - 1, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}

uint64_t read_dialog_proc(const Win32Window* win) {
    if (!win || !win->wnd_struct) return 0;
    uint64_t dlg_ptr = 0;
    std::memcpy(&dlg_ptr, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x168, 8);
    if (!readable_user_buffer(reinterpret_cast<const void*>(dlg_ptr), 8)) return 0;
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
        uint32_t ci_flags = 0;
        std::memcpy(&ci_flags, teb + 0x81c, 4);
        ci_flags |= 0x08u; // user32 GetWindow gates tree walk on this bit
        std::memcpy(teb + 0x81c, &ci_flags, 4);
        std::memcpy(teb + 0x820, &pdi, 8);
        std::memcpy(teb + 0x828, &zero, 8);
    }
    return pti;
}

std::string read_utf16_raw_va(uint64_t va, size_t max_chars = 1024) {
    if (!va) return {};
    size_t len = 0;
    while (len < max_chars) {
        uint64_t p = va + len * 2;
        size_t chunk = (0x1000u - static_cast<size_t>(p & 0xFFFu)) / 2;
        if (chunk == 0) chunk = 1;
        if (chunk > max_chars - len) chunk = max_chars - len;
        if (!readable_user_buffer(reinterpret_cast<const void*>(p), chunk * 2)) break;
        const auto* w = reinterpret_cast<const uint16_t*>(p);
        bool done = false;
        for (size_t i = 0; i < chunk; ++i) {
            if (w[i] == 0) { done = true; break; }
            ++len;
        }
        if (done) break;
    }
    UNICODE_STRING us{static_cast<USHORT>(len * 2), static_cast<USHORT>(len * 2), 0, va};
    return NtVfs::utf16_to_utf8(us);
}

std::string read_ansi_raw_va(uint64_t va, size_t max_chars = 1024) {
    if (!va) return {};
    size_t len = 0;
    while (len < max_chars) {
        uint64_t p = va + len;
        size_t chunk = 0x1000u - static_cast<size_t>(p & 0xFFFu);
        if (chunk > max_chars - len) chunk = max_chars - len;
        if (!readable_user_buffer(reinterpret_cast<const void*>(p), chunk)) break;
        const auto* c = reinterpret_cast<const char*>(p);
        bool done = false;
        for (size_t i = 0; i < chunk; ++i) {
            if (c[i] == 0) { done = true; break; }
            ++len;
        }
        if (done) break;
    }
    return std::string(reinterpret_cast<const char*>(va), len);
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
    struct LARGE_STRING {
        ULONG Length;
        ULONG MaximumLength;
        PVOID Buffer;
    };
    if (!readable_user_buffer(reinterpret_cast<const void*>(val), sizeof(LARGE_STRING))) return {};
    const auto* ls = reinterpret_cast<const LARGE_STRING*>(val);
    if (ls->Length == 0 && ls->Buffer > 0 && ls->Buffer <= 0xFFFFULL) {
        return resolve_atom_to_name(static_cast<uint32_t>(ls->Buffer));
    }
    bool is_ansi = (ls->MaximumLength & 0x80000000u) != 0;
    size_t keep = is_ansi ? std::min<size_t>(ls->Length, 4096)
        : std::min<size_t>(ls->Length, 8192);
    if (ls->Length == 0 || !ls->Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(ls->Buffer), keep)) return {};
    if (is_ansi) {
        std::string s(reinterpret_cast<const char*>(ls->Buffer), keep);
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
    if (!readable_user_buffer(reinterpret_cast<const void*>(us_va), sizeof(UNICODE_STRING)))
        return {};
    const auto* us = reinterpret_cast<const UNICODE_STRING*>(us_va);
    if (us->Length == 0 && us->Buffer > 0 && us->Buffer <= 0xFFFFULL) {
        return resolve_atom_to_name(static_cast<uint32_t>(us->Buffer));
    }
    if (us->Length == 0 || !us->Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(us->Buffer), us->Length))
        return {};
    std::string s = NtVfs::utf16_to_utf8(*us);
    auto nul = s.find('\0');
    if (nul != std::string::npos) s.resize(nul);
    return s;
}

std::string read_settext_lparam(uint64_t lparam) {
    struct LARGE_STRING {
        ULONG Length;
        ULONG MaximumLength;
        PVOID Buffer;
    };
    if (!readable_user_buffer(reinterpret_cast<const void*>(lparam), sizeof(LARGE_STRING)))
        return {};
    const auto* ls = reinterpret_cast<const LARGE_STRING*>(lparam);
    bool is_ansi = (ls->MaximumLength & 0x80000000u) != 0;
    uint32_t max_l = ls->MaximumLength & 0x7FFFFFFFu;
    size_t probe_len = is_ansi ? std::min<ULONG>(ls->Length, 4096)
        : std::min<ULONG>(ls->Length, 8192);

    if (ls->Length <= 0x8000u && max_l <= 0x10000u && max_l >= ls->Length &&
        (is_ansi || (ls->Length & 1u) == 0) &&
        (ls->Length == 0 || (ls->Buffer &&
            readable_user_buffer(reinterpret_cast<const void*>(ls->Buffer), probe_len)))) {
        return read_large_string_or_atom(lparam);
    }
    return read_utf16_raw_va(lparam, 4096);
}

std::string prop_key_from_arg(uint64_t key_arg) {
    if (key_arg == 0) return {};
    std::string s;
    if (key_arg <= 0x1FFFFULL) {
        const uint16_t atom = static_cast<uint16_t>(key_arg & 0xFFFFu);
        s = lookup_global_atom(atom);
        if (s.empty()) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "#%u", static_cast<unsigned int>(atom));
            return buf;
        }
    } else {
        s = read_unicode_string_or_atom(key_arg);
        if (s.empty()) s = read_utf16_raw_va(key_arg, 256);
    }
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

struct FolderImagePaint {
    uint64_t hwnd = 0;
    uint64_t dc = 0;
    uint32_t tid = 0;
    unsigned host_depth = 0;
    bool ended = false;
};

thread_local FolderImagePaint folder_image_paint;

struct FolderPaintInvocation {
    const bool active = folder_image_paint.hwnd != 0;

    FolderPaintInvocation() {
        if (active) ++folder_image_paint.host_depth;
    }

    ~FolderPaintInvocation() {
        if (active) --folder_image_paint.host_depth;
    }
};

uint64_t invoke_guest_wndproc(TrapFrame& tf, uint64_t proc_va,
    uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam) {
    if (proc_va <= 0x10000ULL) return 0;
    FolderPaintInvocation folder_paint_invocation;
    volatile uint64_t stack_anchor = 0;
    uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x2000ULL) & ~0xFULL;
    return windroid_call_guest4(proc_va, cb_sp, tf.x[18], hwnd, msg, wparam, lparam);
}

struct GuestWindowPos {
    uint64_t hwnd;
    uint64_t after;
    int32_t x;
    int32_t y;
    int32_t cx;
    int32_t cy;
    uint32_t flags;
    uint32_t pad;
};

struct GuestNcCalcSize {
    GdiRect rect[3];
    GuestWindowPos* pos;
};
static_assert(sizeof(GuestNcCalcSize) == 56);

GdiRect inset_client_rect(GdiRect rect, WindowInsets insets) {
    rect.left += std::min<int64_t>(insets.left, int64_t(rect.right) - rect.left);
    rect.top += std::min<int64_t>(insets.top, int64_t(rect.bottom) - rect.top);
    rect.right -= std::min<int64_t>(insets.right, int64_t(rect.right) - rect.left);
    rect.bottom -= std::min<int64_t>(insets.bottom, int64_t(rect.bottom) - rect.top);
    return rect;
}

int32_t outer_extent(int32_t client, int32_t leading, int32_t trailing) {
    return static_cast<int32_t>(std::min<int64_t>(INT32_MAX, int64_t(client) + leading + trailing));
}

Win32Window* recalculate_client(TrapFrame& tf, const Win32Window& win,
    int32_t outer_w, int32_t outer_h, GuestWindowPos* pos) {
    auto& w32 = Win32kState::instance();
    const uint64_t hwnd = win.hwnd;
    const GdiRect outer{win.x, win.y,
        static_cast<int32_t>(std::min<int64_t>(INT32_MAX, int64_t(win.x) + outer_w)),
        static_cast<int32_t>(std::min<int64_t>(INT32_MAX, int64_t(win.y) + outer_h))};
    GuestNcCalcSize calc{{outer, {}, {}}, pos};
    if (pos && win.wnd_struct) {
        std::memcpy(calc.rect + 1, reinterpret_cast<const void*>(win.wnd_struct + 0x58), 32);
    }
    const uint64_t result = invoke_guest_wndproc(tf, win.wnd_proc, hwnd, 0x0083u, pos != nullptr,
        reinterpret_cast<uint64_t>(&calc));
    auto* current = w32.get_window(hwnd);
    if (!current || current->destroyed) return nullptr;
    if (result & 0x0400u) std::fprintf(stderr, "[WIN32K] WM_NCCALCSIZE WVR_VALIDRECTS unsupported\n");
    const auto rc = calc.rect[0];
    if (!pos && rc.left == outer.left && rc.top == outer.top &&
        rc.right == outer.right && rc.bottom == outer.bottom) return current;

    const int32_t left = std::clamp(rc.left, outer.left, outer.right);
    const int32_t top = std::clamp(rc.top, outer.top, outer.bottom);
    const int32_t right = std::clamp(rc.right, left, outer.right);
    const int32_t bottom = std::clamp(rc.bottom, top, outer.bottom);
    const WindowInsets insets{left - outer.left, top - outer.top,
        outer.right - right, outer.bottom - bottom};
    if (insets == w32.default_window_insets(*current)) current->nonclient_insets.reset();
    else current->nonclient_insets = insets;
    current->resize_client(right - left, bottom - top);
    return current;
}

constexpr uint16_t kWndProcProbeSsn = 0xfffe;

bool wndproc_probe_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_WNDPROC");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

bool folder_imagelist_trace_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_FOLDER_IMAGELIST");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

bool folder_imagelist_state_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_FOLDER_IMAGESTATE");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

std::atomic_bool folder_image_state_taken{false};

// GetClassInfoEx returns pointers to the class and menu names. Keep a
// persistent UTF-16 copy in guest address space for each unique name so
// callers can read them after the syscall returns.
uint64_t intern_guest_utf16_string(const std::string& value) {
    if (value.empty()) return 0;
    static std::mutex mu;
    static std::unordered_map<std::string, uint64_t> cache;
    std::lock_guard lock(mu);
    auto it = cache.find(value);
    if (it != cache.end()) return it->second;

    const size_t page = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    const size_t bytes = (value.size() + 2) * sizeof(uint16_t);
    const size_t map_size = (bytes + page - 1) & ~(page - 1);
    void* mem = mmap_win_va(map_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return 0;
    utf8_to_utf16_buf(value, static_cast<uint16_t*>(mem), value.size() + 2);
    const uint64_t va = reinterpret_cast<uint64_t>(mem);
    cache.emplace(value, va);
    return va;
}

uint32_t current_guest_tid(const TrapFrame& tf);

struct WndProcProbe {
    uint64_t entry;
    uint64_t original;
};

std::mutex wndproc_probe_mu;
std::vector<WndProcProbe> wndproc_probes;

uint64_t wndproc_probe_address(const TrapFrame& tf, const Win32Window& win, uint64_t original) {
    if (original <= 0x10000) return original;
    const bool wndproc = wndproc_probe_enabled() &&
        (win.class_name == "Start" || is_folder_view(win));
    if (!wndproc && !(folder_imagelist_trace_enabled() &&
        Win32kState::instance().folder_imagelist_proc(win.hwnd, current_guest_tid(tf)) == original))
        return original;

    std::lock_guard lock(wndproc_probe_mu);
    for (const auto& item : wndproc_probes) {
        if (item.original == original) return item.entry;
        if (item.entry == original) return original;
    }
    if (wndproc_probes.size() >= 64) return original;
    const size_t page = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    void* mem = mmap_win_va(page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return original;
    const uint32_t code[] = {
        0xd503245fu, // BTI c
        0xd4200000u | (static_cast<uint32_t>(kWndProcProbeSsn) << 5),
    };
    std::memcpy(mem, code, sizeof(code));
    __builtin___clear_cache(static_cast<char*>(mem), static_cast<char*>(mem) + sizeof(code));
    if (host_mprotect(mem, page, PROT_READ | PROT_EXEC) != 0) {
        host_munmap(mem, page);
        return original;
    }
    const auto entry = reinterpret_cast<uint64_t>(mem);
    wndproc_probes.push_back({entry, original});
    return entry;
}

void trace_folder_imagelist_entry(const TrapFrame& tf, uint64_t original) {
    if (!folder_imagelist_trace_enabled()) return;
    const auto tid = current_guest_tid(tf);
    const auto hwnd = tf.x[0];
    if (Win32kState::instance().folder_imagelist_proc(hwnd, tid) != original) return;

    static std::atomic_uint budget{16};
    auto remaining = budget.load(std::memory_order_relaxed);
    while (remaining && !budget.compare_exchange_weak(
        remaining, remaining - 1, std::memory_order_relaxed)) {}
    if (!remaining) return;
    std::fprintf(stderr, "[FOLDERIMAGELIST] phase=set-entry route=guest hwnd=0x%llx "
        "tid=%u slot=0x%llx list=0x%llx\n",
        static_cast<unsigned long long>(hwnd), tid,
        static_cast<unsigned long long>(tf.x[2]), static_cast<unsigned long long>(tf.x[3]));
}

void trace_folder_imagelist_state(TrapFrame& tf, uint64_t hwnd, uint32_t tid,
    DesktopFolderView target, uint64_t count) {
    auto& state = Win32kState::instance();
    const auto current = [&] { return state.desktop_folder_view(hwnd, tid) == target; };
    if (tf.x[18] <= 0x10000 || !current() ||
        folder_image_state_taken.exchange(true, std::memory_order_relaxed)) return;
    auto get = [&](uint32_t msg, uint64_t wp, uint64_t& result) {
        if (!current()) return false;
        result = invoke_guest_wndproc(tf, target.proc, hwnd, msg, wp, 0);
        return true;
    };

    auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
    const auto last_error = teb->LastErrorValue;
    uint64_t view = 0;
    uint64_t normal = 0;
    uint64_t small = 0;
    const bool read = get(0x108fu, 0, view) && get(0x1002u, 0, normal) && get(0x1002u, 1, small);
    teb->LastErrorValue = last_error;
    if (!read || !current()) return;
    std::fprintf(stderr, "[FOLDERIMAGESTATE] role=desktop phase=after-paint "
        "count=%llu view=%u normal=%u small=%u scope=host\n",
        static_cast<unsigned long long>(count), static_cast<unsigned>(view),
        static_cast<unsigned>(normal != 0), static_cast<unsigned>(small != 0));
}

void trace_wndproc_entry(TrapFrame& tf, const Win32Window& win, uint64_t original,
    const char* route, uint32_t msg, uint64_t wp, uint64_t* paint_count = nullptr) {
    if (msg == 0x0202u && win.class_name == "Start") mark_shell_activation();
    if (!wndproc_probe_enabled()) return;
    static std::atomic_uint start_events{0};
    static std::atomic_uint folder_events{0};
    static std::atomic_uint paint_events{0};
    static std::atomic_uint click_events{0};
    if (win.class_name == "Start" && (msg == 0x0201u || msg == 0x0202u) &&
        sample_desktop_trace(start_events)) {
        std::fprintf(stderr, "[WNDPROC] role=Start route=%s hwnd=0x%llx msg=0x%x\n",
            route, static_cast<unsigned long long>(win.hwnd), msg);
    } else if (is_folder_view(win)) {
        if (msg == 0x102fu && sample_desktop_trace(folder_events)) {
            std::fprintf(stderr, "[WNDPROC] role=FolderView phase=set-count route=%s "
                "hwnd=0x%llx count=%llu\n", route, static_cast<unsigned long long>(win.hwnd),
                static_cast<unsigned long long>(wp));
        }
        static thread_local bool reading_count = false;
        if ((msg == 0x000fu || msg == 0x0202u) && !reading_count &&
            win.owner_tid == current_guest_tid(tf) &&
            sample_desktop_trace(msg == 0x000fu ? paint_events : click_events)) {
            const uint64_t hwnd = win.hwnd;
            reading_count = true;
            const uint64_t count = invoke_guest_wndproc(tf, original, hwnd, 0x1004u, 0, 0);
            reading_count = false;
            if (paint_count && msg == 0x000fu) *paint_count = count;
            std::fprintf(stderr, "[WNDPROC] role=FolderView phase=%s route=%s "
                "hwnd=0x%llx count=%llu\n", msg == 0x000fu ? "paint-count" : "click-count",
                route, static_cast<unsigned long long>(hwnd),
                static_cast<unsigned long long>(count));
        }
    }
}

NTSTATUS sys_WindroidWndProcProbe(TrapFrame& tf) {
    uint64_t original = 0;
    {
        std::lock_guard lock(wndproc_probe_mu);
        for (const auto& item : wndproc_probes) {
            if (item.entry + 8 == tf.pc) {
                original = item.original;
                break;
            }
        }
    }
    if (!original) return STATUS_INVALID_PARAMETER;
    const auto msg = static_cast<uint32_t>(tf.x[1]);
    if (msg == 0x1003u) trace_folder_imagelist_entry(tf, original);
    if (auto* win = Win32kState::instance().get_window(tf.x[0])) {
        trace_wndproc_entry(tf, *win, original, "guest", msg, tf.x[2]);
    }
    tf.pc = original;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(WindroidWndProcProbe, kWndProcProbeSsn, sys_WindroidWndProcProbe);

NTSTATUS sys_NtUserProcessConnect(TrapFrame& tf) {
    auto* buf = reinterpret_cast<void*>(arg_at(tf, 1));
    ULONG len = static_cast<ULONG>(arg_at(tf, 2));
    if (buf && len >= 0x28 && !writable_user_buffer(buf, len))
        return STATUS_ACCESS_VIOLATION;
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
    if (routine == 0x00) {
        tf.x[0] = Win32kState::instance().focused_hwnd();
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (routine == 0x01) {
        auto& w32 = Win32kState::instance();
        uint64_t cur = w32.focused_hwnd();
        while (cur) {
            auto* w = w32.get_window(cur);
            if (!w || !w->parent || w->parent == 0x10000ULL) break;
            cur = w->parent;
        }
        if (!cur) {
            for (auto h : w32.window_order()) {
                auto* w = w32.get_window(h);
                if (w && !w->parent && w->visible && !w->minimized) cur = h;
            }
        }
        tf.x[0] = cur;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (routine == 0x0E) {
        tf.x[0] = pti;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (routine == 0x02) {
        tf.x[0] = Win32kState::instance().capture_hwnd(current_guest_tid(tf));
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
    if (!readable_user_buffer(us, sizeof(*us)) ||
        (us->Length && !readable_user_buffer(reinterpret_cast<const void*>(us->Buffer),
            us->Length))) return 0;
    std::string name = NtVfs::utf16_to_utf8(*us);
    auto it = msg_atoms.find(name);
    if (it != msg_atoms.end()) return static_cast<NTSTATUS>(it->second);
    uint32_t atom = next_atom++;
    msg_atoms[name] = atom;
    return static_cast<NTSTATUS>(atom);
}

void write_default_logfontw(uint8_t* dst, int32_t height = -12, int32_t weight = 400) {
    std::memset(dst, 0, 92);
    std::memcpy(dst + 0, &height, 4);
    std::memcpy(dst + 16, &weight, 4);
    dst[23] = 1;
    const char16_t face[] = u"Segoe UI";
    std::memcpy(dst + 28, face, sizeof(face));
}

NTSTATUS user_failure(TrapFrame& tf, ULONG error, NTSTATUS status);

bool user_buffer(uint64_t address, size_t bytes, int access) {
    if (address < 0x10000 || address > 0x00007fffffff0000ULL - bytes) return false;
    auto& vm = VirtualMemoryManager::instance();
    const uint64_t end = address + bytes;
    while (address < end) {
        VmRegion region{};
        if (vm.query(address, region) != STATUS_SUCCESS || !(region.state & MEM_COMMIT) ||
            !(vm.nt_protect_to_posix(region.protect) & access)) return false;
        address = region.base + region.size;
    }
    return true;
}

std::u16string initial_wallpaper() {
    RegistryValue value;
    if (!RegistryManager::instance().query_value_ex(
        "\\Registry\\User\\S-1-5-18\\Control Panel\\Desktop", 0, 0, "WallPaper", value) ||
        value.type != 1 || value.data.empty() || value.data.size() % 2 || value.data.size() > 65536)
        return {};
    std::u16string path(value.data.size() / 2, 0);
    std::memcpy(path.data(), value.data.data(), value.data.size());
    const auto nul = path.find(u'\0');
    if (nul != path.npos) path.resize(nul);
    return path;
}

NTSTATUS wallpaper_info(TrapFrame& tf, ULONG action, ULONG param) {
    static std::mutex mutex;
    static std::u16string path = initial_wallpaper();
    static bool changed = false;
    const auto pv = arg_at(tf, 2);
    if (action == 0x73) {
        std::unique_lock lock(mutex);
        // user32 reserves the terminator
        const size_t bytes = std::min<size_t>(param, path.size() + 1) * 2;
        NTSTATUS result = 1;
        if (!user_buffer(pv, bytes ? bytes : 2, PROT_WRITE))
            result = user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        else if (bytes)
            std::memcpy(reinterpret_cast<void*>(pv), path.c_str(), bytes);

        static const bool trace = [] {
            const char* value = std::getenv("WINDROID_TRACE_WALLPAPER");
            return value && std::strcmp(value, "1") == 0;
        }();
        static unsigned budget = 32;
        if (trace && budget) {
            --budget;
            const char* source = changed ? "spi-set" : "initial-overlay";
            const char* value = path.empty() ? "empty" : "other";
            if (path == u"C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg") value = "default-image";
            lock.unlock();
            const bool ok = result == 1;
            std::fprintf(stderr, "[WALLPAPER] op=spi-get return=%u status=0x%08x source=%s value=%s\n",
                ok ? 1u : 0u, static_cast<unsigned>(ok ? STATUS_SUCCESS : result), source, value);
        }
        return result;
    }
    if (param || static_cast<ULONG>(arg_at(tf, 3)))
        return user_failure(tf, 50, STATUS_NOT_SUPPORTED);
    UNICODE_STRING us{};
    if (!user_buffer(pv, sizeof(us), PROT_READ))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    std::memcpy(&us, reinterpret_cast<const void*>(pv), sizeof(us));
    if (us.Length > us.MaximumLength || us.Length % 2)
        return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
    std::u16string next(us.Length / 2, 0);
    if (us.Length) {
        if (!user_buffer(us.Buffer, us.Length, PROT_READ))
            return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        std::memcpy(next.data(), reinterpret_cast<const void*>(us.Buffer), us.Length);
        if (next.find(u'\0') != next.npos)
            return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
        us.Buffer = reinterpret_cast<uint64_t>(next.data());
        std::string host;
        struct stat st{};
        if (!NtVfs::instance().resolve_nt_path(NtVfs::utf16_to_utf8(us), host) ||
            ::stat(host.c_str(), &st) || !S_ISREG(st.st_mode))
            return user_failure(tf, 2, STATUS_OBJECT_NAME_NOT_FOUND);
    }
    {
        std::lock_guard lock(mutex);
        path = std::move(next);
        changed = true;
    }
    auto& w32 = Win32kState::instance();
    uint64_t shell = w32.shell_hwnd();
    if (!shell) shell = w32.progman_hwnd();
    if (auto* win = shell ? w32.get_window(shell) : nullptr; win && !win->destroyed) {
        w32.post_message(shell, 0x0034u, 4, 0, win->owner_tid);
    }
    return 1;
}

std::mutex g_user_api_hook_mu;
std::string g_user_api_hook_dll;
std::string g_user_api_hook_func;
std::atomic<bool> g_user_api_hook_init_started{false};

uint64_t resolve_pe_export(uint64_t base, size_t size, const std::string& fn_name) {
    if (!base || size < 0x100 || fn_name.empty()) return 0;
    const auto* img = reinterpret_cast<const uint8_t*>(base);
    uint16_t mz = 0;
    std::memcpy(&mz, img, 2);
    if (mz != 0x5A4Du) return 0;
    uint32_t pe_off = 0;
    std::memcpy(&pe_off, img + 0x3C, 4);
    if (static_cast<size_t>(pe_off) + 0x80 > size) return 0;
    uint32_t pe_sig = 0;
    std::memcpy(&pe_sig, img + pe_off, 4);
    if (pe_sig != 0x00004550u) return 0;
    uint16_t opt_magic = 0;
    std::memcpy(&opt_magic, img + pe_off + 24, 2);
    const size_t dd_off = static_cast<size_t>(pe_off) + 24 + (opt_magic == 0x20Bu ? 112 : 96);
    if (dd_off + 8 > size) return 0;
    uint32_t exp_rva = 0, exp_sz = 0;
    std::memcpy(&exp_rva, img + dd_off, 4);
    std::memcpy(&exp_sz, img + dd_off + 4, 4);
    if (!exp_rva || static_cast<size_t>(exp_rva) + 40 > size) return 0;
    uint32_t num_names = 0, funcs_rva = 0, names_rva = 0, ords_rva = 0;
    std::memcpy(&num_names, img + exp_rva + 24, 4);
    std::memcpy(&funcs_rva, img + exp_rva + 28, 4);
    std::memcpy(&names_rva, img + exp_rva + 32, 4);
    std::memcpy(&ords_rva, img + exp_rva + 36, 4);
    if (!num_names || names_rva + static_cast<size_t>(num_names) * 4 > size ||
        ords_rva + static_cast<size_t>(num_names) * 2 > size) {
        return 0;
    }
    for (uint32_t i = 0; i < num_names; ++i) {
        uint32_t name_rva = 0;
        std::memcpy(&name_rva, img + names_rva + i * 4, 4);
        if (!name_rva || name_rva >= size) continue;
        const char* ename = reinterpret_cast<const char*>(img + name_rva);
        size_t max_len = size - name_rva;
        if (::strnlen(ename, max_len) == fn_name.size() &&
            std::memcmp(ename, fn_name.data(), fn_name.size()) == 0) {
            uint16_t ord = 0;
            std::memcpy(&ord, img + ords_rva + i * 2, 2);
            if (funcs_rva + static_cast<size_t>(ord) * 4 + 4 > size) return 0;
            uint32_t fn_rva = 0;
            std::memcpy(&fn_rva, img + funcs_rva + static_cast<size_t>(ord) * 4, 4);
            if (!fn_rva || fn_rva >= size) return 0;
            if (fn_rva >= exp_rva && fn_rva < static_cast<size_t>(exp_rva) + exp_sz) return 0;
            return base + fn_rva;
        }
    }
    return 0;
}

void maybe_init_user_api_hook(TrapFrame& tf) {
    if (g_user_api_hook_init_started.load(std::memory_order_acquire)) return;
    std::string dll, func;
    {
        std::lock_guard lock(g_user_api_hook_mu);
        dll = g_user_api_hook_dll;
        func = g_user_api_hook_func;
    }
    if ((dll.empty() || func.empty()) && SessionClient::instance().is_connected()) {
        if (SessionClient::instance().query_user_api_hook(dll, func)) {
            std::lock_guard lock(g_user_api_hook_mu);
            g_user_api_hook_dll = dll;
            g_user_api_hook_func = func;
        }
    }
    if (dll.empty() || func.empty()) return;
    uint64_t base = 0;
    size_t size = 0;
    if (!VirtualMemoryManager::instance().find_view_by_basename(dll, base, size)) return;
    uint64_t fn_va = resolve_pe_export(base, size, func);
    if (!fn_va) return;
    if (g_user_api_hook_init_started.exchange(true, std::memory_order_acq_rel)) return;
    alignas(16) uint8_t uah[512] = {};
    uint32_t cb_size = 248;
    std::memcpy(uah, &cb_size, 4);
    volatile uint64_t stack_anchor = 0;
    uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x2000ULL) & ~0xFULL;
    windroid_call_guest4(fn_va, cb_sp, tf.x[18], 0, reinterpret_cast<uint64_t>(uah), 0, 0);
}

NTSTATUS sys_NtUserSystemParametersInfo(TrapFrame& tf) {
    ULONG action = static_cast<ULONG>(arg_at(tf, 0));
    ULONG param = static_cast<ULONG>(arg_at(tf, 1));
    auto* pv = reinterpret_cast<uint8_t*>(arg_at(tf, 2));

    if (action == 0x42 && pv && param >= 16) {
        if (!writable_user_buffer(pv, param)) return 0;
        maybe_init_user_api_hook(tf);
        std::memset(pv, 0, param);
        uint32_t cb = 16;
        std::memcpy(pv, &cb, 4);
        return 1;
    }
    if (action == 0x29 && pv && param >= 0x1F4) {
        if (!writable_user_buffer(pv, param)) return 0;
        std::memset(pv, 0, param);
        std::memcpy(pv, &param, 4);
        int32_t border = 1, scroll = 17, caption = 24, menu = 20;
        std::memcpy(pv + 4, &border, 4);
        std::memcpy(pv + 8, &scroll, 4);
        std::memcpy(pv + 12, &scroll, 4);
        std::memcpy(pv + 16, &caption, 4);
        std::memcpy(pv + 20, &caption, 4);
        write_default_logfontw(pv + 24);
        std::memcpy(pv + 116, &caption, 4);
        std::memcpy(pv + 120, &caption, 4);
        write_default_logfontw(pv + 124);
        std::memcpy(pv + 216, &menu, 4);
        std::memcpy(pv + 220, &menu, 4);
        write_default_logfontw(pv + 224);
        write_default_logfontw(pv + 316);
        write_default_logfontw(pv + 408);
        return 1;
    }
    if (action == 0x1F && pv && param >= 92) {
        if (!writable_user_buffer(pv, 92)) return 0;
        write_default_logfontw(pv);
        return 1;
    }
    if (action == 0x30 && pv) {
        if (!writable_user_buffer(pv, 16)) return 0;
        int32_t rc[4] = {0, 0,
            static_cast<int32_t>(Win32kState::instance().width()),
            static_cast<int32_t>(Win32kState::instance().height() - 44)};
        std::memcpy(pv, rc, sizeof(rc));
        return 1;
    }
    if (action == 0x73 || action == 0x14) return wallpaper_info(tf, action, param);
    if (pv && param > 0 && param <= 64) {
        if (!writable_user_buffer(pv, param)) return 0;
        std::memset(pv, 0, param);
    }
    return 1;
}

HANDLE interactive_object(NtObjectType type) {
    static std::mutex mutex;
    static HANDLE station = 0, desktop = 0;
    std::lock_guard lock(mutex);
    auto& objects = ObjectManager::instance();
    HANDLE& handle = type == NtObjectType::WindowStation ? station : desktop;
    if (!objects.get(handle)) {
        auto obj = std::make_shared<NtObject>();
        obj->type = type;
        obj->name = type == NtObjectType::WindowStation ? "WinSta0" : "Default";
        handle = objects.insert(std::move(obj));
    }
    return handle;
}

NTSTATUS user_failure(TrapFrame& tf, ULONG error, NTSTATUS status) {
    reinterpret_cast<TEB*>(tf.x[18])->LastErrorValue = error;
    tf.x[0] = 0;
    tf.preserve_x0 = true;
    return status;
}

NTSTATUS sys_NtUserRegisterUserApiHook(TrapFrame& tf) {
    const uint64_t dll_va = arg_at(tf, 0);
    const uint64_t fn_va = arg_at(tf, 1);
    if (!dll_va || !fn_va || !user_buffer(dll_va, sizeof(UNICODE_STRING), PROT_READ) ||
        !user_buffer(fn_va, sizeof(UNICODE_STRING), PROT_READ)) {
        return user_failure(tf, 120, STATUS_NOT_IMPLEMENTED);
    }
    UNICODE_STRING dll_us{}, fn_us{};
    std::memcpy(&dll_us, reinterpret_cast<const void*>(dll_va), sizeof(dll_us));
    std::memcpy(&fn_us, reinterpret_cast<const void*>(fn_va), sizeof(fn_us));
    if ((dll_us.Length && (!dll_us.Buffer ||
            !readable_user_buffer(reinterpret_cast<const void*>(dll_us.Buffer), dll_us.Length))) ||
        (fn_us.Length && (!fn_us.Buffer ||
            !readable_user_buffer(reinterpret_cast<const void*>(fn_us.Buffer), fn_us.Length)))) {
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    }
    std::string dll = NtVfs::utf16_to_utf8(dll_us);
    std::string func = NtVfs::utf16_to_utf8(fn_us);
    if (dll.empty() || func.empty()) {
        return user_failure(tf, 120, STATUS_NOT_IMPLEMENTED);
    }
    {
        std::lock_guard lock(g_user_api_hook_mu);
        g_user_api_hook_dll = dll;
        g_user_api_hook_func = func;
    }
    if (SessionClient::instance().is_connected()) {
        SessionClient::instance().register_user_api_hook(dll, func);
    }
    return 1;
}

NTSTATUS sys_NtUserOpenDesktop(TrapFrame& tf) {
    HANDLE base = interactive_object(NtObjectType::Desktop);
    HANDLE dup = ObjectManager::instance().duplicate(base);
    if (!dup) return user_failure(tf, 6, STATUS_INVALID_HANDLE);
    tf.x[0] = dup;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserCloseDesktop(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Desktop) {
        return user_failure(tf, 6, STATUS_INVALID_HANDLE);
    }
    ObjectManager::instance().close(h);
    return 1;
}

NTSTATUS sys_NtUserBuildNameList(TrapFrame& tf) {
    uint64_t hwinsta = arg_at(tf, 0);
    ULONG cb_buf = static_cast<ULONG>(arg_at(tf, 1));
    uint64_t out_va = arg_at(tf, 2);
    uint64_t needed_va = arg_at(tf, 3);
    const char16_t* name = (hwinsta == 0) ? u"WinSta0" : u"Default";
    constexpr uint32_t kLen = 7;
    constexpr uint32_t kTotal = 8 + (kLen + 2) * 2;
    if (needed_va && !writable_user_buffer(reinterpret_cast<const void*>(needed_va), 4))
        return STATUS_ACCESS_VIOLATION;
    if (needed_va) std::memcpy(reinterpret_cast<void*>(needed_va), &kTotal, 4);
    if (!out_va || cb_buf < kTotal) return STATUS_BUFFER_TOO_SMALL;
    if (!user_buffer(out_va, kTotal, PROT_WRITE)) return STATUS_ACCESS_VIOLATION;
    auto* dst = reinterpret_cast<uint8_t*>(out_va);
    std::memset(dst, 0, kTotal);
    uint32_t count = 1;
    std::memcpy(dst + 0, &kTotal, 4);
    std::memcpy(dst + 4, &count, 4);
    std::memcpy(dst + 8, name, kLen * 2);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetProcessWindowStation(TrapFrame& tf) {
    tf.x[0] = interactive_object(NtObjectType::WindowStation);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetThreadDesktop(TrapFrame& tf) {
    const auto tid = static_cast<uint32_t>(arg_at(tf, 0));
    if (!is_local_guest_thread(tid)) return user_failure(tf, 1444, STATUS_INVALID_CID);
    tf.x[0] = interactive_object(NtObjectType::Desktop);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetObjectInformation(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    const auto index = static_cast<ULONG>(arg_at(tf, 1));
    const auto dst = arg_at(tf, 2);
    const auto capacity = static_cast<ULONG>(arg_at(tf, 3));
    const auto needed = arg_at(tf, 4);
    if (!obj || (obj->type != NtObjectType::WindowStation && obj->type != NtObjectType::Desktop))
        return user_failure(tf, 6, STATUS_INVALID_HANDLE);
    std::u16string value;
    uint8_t flags[12]{};
    ULONG bytes = 0;
    if (index == 1) {
        uint32_t visible = 1; // WSF_VISIBLE for interactive station and desktop
        std::memcpy(flags + 8, &visible, sizeof(visible));
        bytes = sizeof(flags);
    } else if (index == 2) {
        value.assign(obj->name.begin(), obj->name.end());
        bytes = (value.size() + 1) * sizeof(char16_t);
    } else if (index == 3) {
        value = obj->type == NtObjectType::Desktop ? u"Desktop" : u"WindowStation";
        bytes = (value.size() + 1) * sizeof(char16_t);
    } else {
        std::fprintf(stderr, "[ntkernel] NtUserGetObjectInformation unsupported index %u\n", index);
        return user_failure(tf, 87, STATUS_INVALID_INFO_CLASS);
    }
    if (needed) {
        if (!writable_user_buffer(reinterpret_cast<const void*>(needed), sizeof(bytes)))
            return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        std::memcpy(reinterpret_cast<void*>(needed), &bytes, sizeof(bytes));
    }
    if (capacity < bytes) return user_failure(tf, 122, STATUS_BUFFER_TOO_SMALL);
    if (!writable_user_buffer(reinterpret_cast<const void*>(dst), bytes))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (index == 1) std::memcpy(reinterpret_cast<void*>(dst), flags, bytes);
    else std::memcpy(reinterpret_cast<void*>(dst), value.c_str(), bytes);
    return 1;
}

std::atomic<uint32_t> g_process_dpi_context{0x6010u}; // NTUSER_DPI_UNAWARE (96 dpi)
std::mutex g_input_state_mu;
std::unordered_set<uint64_t> g_attached_threads;
std::unordered_set<uint32_t> g_blocked_input_threads;
std::atomic<uint32_t> g_allowed_fg_pid{0};

NTSTATUS sys_NtUserSetProcessDpiAwarenessContext(TrapFrame& tf) {
    uint64_t ctx = arg_at(tf, 0);
    if (ctx == static_cast<uint64_t>(-1)) ctx = 0x6010u;
    else if (ctx == static_cast<uint64_t>(-2)) ctx = 0x6011u;
    else if (ctx == static_cast<uint64_t>(-3)) ctx = 0x0012u;
    else if (ctx == static_cast<uint64_t>(-4)) ctx = 0x0022u;
    else if (ctx == static_cast<uint64_t>(-5)) ctx = 0x40006010u;
    if (ctx) g_process_dpi_context.store(static_cast<uint32_t>(ctx));
    return 1;
}

NTSTATUS sys_NtUserGetProcessDpiAwarenessContext(TrapFrame& tf) {
    tf.x[0] = g_process_dpi_context.load();
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetCPD(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t data = arg_at(tf, 2);
    if (!data) {
        if (auto* win = Win32kState::instance().get_window(hwnd)) data = win->wnd_proc;
    }
    tf.x[0] = data;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetClassLongPtr(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t index = static_cast<int32_t>(arg_at(tf, 1));
    uint64_t new_val = arg_at(tf, 2);
    bool is_ansi = arg_at(tf, 3) != 0;
    tf.x[0] = Win32kState::instance().set_class_long_ptr(hwnd, index, new_val, is_ansi);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetClassLong(TrapFrame& tf) {
    return sys_NtUserSetClassLongPtr(tf);
}

NTSTATUS sys_NtUserGetWindowPlacement(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t dst = arg_at(tf, 1);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    if (!writable_user_buffer(reinterpret_cast<const void*>(dst), 44))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    uint32_t in_len = 0;
    std::memcpy(&in_len, reinterpret_cast<const void*>(dst), sizeof(in_len));
    if (in_len != 44) {
        std::fprintf(stderr, "[ntkernel] NtUserGetWindowPlacement invalid length %u\n", in_len);
        return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
    }
    uint8_t wp[44]{};
    uint32_t len = 44;
    uint32_t flags = 0;
    uint32_t show_cmd = win->minimized ? 2u : (win->maximized ? 3u : 1u);
    int32_t pt_min[2] = {-1, -1};
    int32_t pt_max[2] = {-1, -1};
    int32_t nx = win->restore_w > 0 ? win->restore_x : win->x;
    int32_t ny = win->restore_h > 0 ? win->restore_y : win->y;
    int32_t nw = win->restore_w > 0 ? win->restore_w : win->w;
    int32_t nh = win->restore_h > 0 ? win->restore_h : win->h;
    int32_t rc[4] = {nx, ny, nx + nw, ny + nh};
    std::memcpy(wp + 0, &len, 4);
    std::memcpy(wp + 4, &flags, 4);
    std::memcpy(wp + 8, &show_cmd, 4);
    std::memcpy(wp + 12, pt_min, 8);
    std::memcpy(wp + 20, pt_max, 8);
    std::memcpy(wp + 28, rc, 16);
    std::memcpy(reinterpret_cast<void*>(dst), wp, sizeof(wp));
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDoInitMessagePumpHook(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserAttachThreadInput(TrapFrame& tf) {
    uint32_t t1 = static_cast<uint32_t>(arg_at(tf, 0));
    uint32_t t2 = static_cast<uint32_t>(arg_at(tf, 1));
    bool attach = arg_at(tf, 2) != 0;
    if (!t1 || !t2 || t1 == t2) return 0;
    uint64_t key = (static_cast<uint64_t>(t1) << 32) | t2;
    std::lock_guard lk(g_input_state_mu);
    if (attach) g_attached_threads.insert(key);
    else g_attached_threads.erase(key);
    return 1;
}

NTSTATUS sys_NtUserThreadMessageQueueAttached(TrapFrame& tf) {
    uint32_t tid = static_cast<uint32_t>(arg_at(tf, 0));
    if (!tid) tid = static_cast<uint32_t>(::syscall(SYS_gettid));
    std::lock_guard lk(g_input_state_mu);
    for (uint64_t key : g_attached_threads) {
        if (static_cast<uint32_t>(key >> 32) == tid || static_cast<uint32_t>(key) == tid) return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserSetThreadInputBlocked(TrapFrame& tf) {
    uint32_t tid = static_cast<uint32_t>(arg_at(tf, 0));
    bool blocked = arg_at(tf, 1) != 0;
    std::lock_guard lk(g_input_state_mu);
    if (blocked) g_blocked_input_threads.insert(tid);
    else g_blocked_input_threads.erase(tid);
    return 1;
}

NTSTATUS sys_NtUserAllowSetForegroundWindow(TrapFrame& tf) {
    g_allowed_fg_pid.store(static_cast<uint32_t>(arg_at(tf, 0)));
    return 1;
}

NTSTATUS sys_NtUserRegisterRawInputDevices(TrapFrame& tf) {
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t cb_size = static_cast<uint32_t>(arg_at(tf, 2));
    if (cb_size != 16) return 0;
    if (count > 0 && !readable_user_buffer(
        reinterpret_cast<const void*>(arg_at(tf, 0)), static_cast<size_t>(count) * 16))
        return 0;
    return 1;
}

NTSTATUS sys_NtUserGetProcessUIContextInformation(TrapFrame& tf) {
    uint64_t dst = arg_at(tf, 1);
    if (!writable_user_buffer(reinterpret_cast<const void*>(dst), 8)) return 0;
    uint32_t info[2] = {0, 0}; // PROCESS_UICONTEXT_DESKTOP
    std::memcpy(reinterpret_cast<void*>(dst), info, sizeof(info));
    return 1;
}

NTSTATUS sys_NtUserChangeWindowMessageFilter(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserGetGUIThreadInfo(TrapFrame& tf) {
    uint64_t dst = arg_at(tf, 1);
    if (!readable_user_buffer(reinterpret_cast<const void*>(dst), 4) ||
        !writable_user_buffer(reinterpret_cast<const void*>(dst), 72)) return 0;
    uint32_t cb = 0;
    std::memcpy(&cb, reinterpret_cast<const void*>(dst), 4);
    if (cb < 72) return 0;
    uint8_t info[72]{};
    std::memcpy(info, &cb, 4);
    uint64_t focus = Win32kState::instance().focused_hwnd();
    std::memcpy(info + 8, &focus, 8);
    std::memcpy(info + 16, &focus, 8);
    std::memcpy(reinterpret_cast<void*>(dst), info, sizeof(info));
    return 1;
}

NTSTATUS sys_NtUserSetWindowRgn(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserEndMenu(TrapFrame& /*tf*/) {
    Win32kState::instance().close_menu_popup();
    return 1;
}

NTSTATUS sys_NtUserSetMenuDefaultItem(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserBitBltSysBmp(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserGetOemBitmapSize(TrapFrame& tf) {
    uint64_t dst = arg_at(tf, 1);
    if (!writable_user_buffer(reinterpret_cast<const void*>(dst), 8)) return 0;
    int32_t sz[2] = {16, 16};
    std::memcpy(reinterpret_cast<void*>(dst), sz, sizeof(sz));
    return 1;
}

std::mutex g_hooks_mu;
std::unordered_set<uint64_t> g_hooks;

NTSTATUS sys_NtUserSetWindowsHookEx(TrapFrame& tf) {
    static std::atomic<uint64_t> s_hook_id{0x50001ULL};
    uint64_t h = s_hook_id.fetch_add(1);
    {
        std::lock_guard<std::mutex> lk(g_hooks_mu);
        g_hooks.insert(h);
    }
    tf.x[0] = h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserUnhookWindowsHookEx(TrapFrame& tf) {
    uint64_t h = arg_at(tf, 0);
    bool removed = false;
    {
        std::lock_guard<std::mutex> lk(g_hooks_mu);
        removed = g_hooks.erase(h) != 0;
    }
    if (!removed) return user_failure(tf, 1404, 0);
    return 1;
}

NTSTATUS sys_NtUserAddClipboardFormatListener(TrapFrame& tf) {
    int r = Win32kState::instance().add_clipboard_listener(arg_at(tf, 0));
    if (r < 0) return user_failure(tf, 1400, 0);
    if (r == 0) return user_failure(tf, 87, 0);
    return 1;
}

NTSTATUS sys_NtUserRemoveClipboardFormatListener(TrapFrame& tf) {
    int r = Win32kState::instance().remove_clipboard_listener(arg_at(tf, 0));
    if (r < 0) return user_failure(tf, 1400, 0);
    if (r == 0) return user_failure(tf, 87, 0);
    return 1;
}

NTSTATUS sys_NtUserGetClipboardSequenceNumber(TrapFrame& /*tf*/) {
    return static_cast<NTSTATUS>(Win32kState::instance().clipboard_seq());
}

NTSTATUS sys_NtUserGetClipboardOwner(TrapFrame& tf) {
    tf.x[0] = Win32kState::instance().clipboard_owner();
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}
NTSTATUS sys_NtUserGetDpiForCurrentProcess(TrapFrame& /*tf*/) { return 96; }
NTSTATUS sys_NtUserTraceLoggingSendMixedModeTelemetry(TrapFrame& /*tf*/) { return STATUS_SUCCESS; }

NTSTATUS sys_NtUserGetForegroundWindow(TrapFrame& tf) {
    uint64_t fg = 0;
    if (SessionClient::instance().is_connected()) {
        fg = SessionClient::instance().get_foreground();
    }
    if (fg == 0 && !SessionClient::instance().is_connected()) {
        auto& w32 = Win32kState::instance();
        for (auto h : w32.window_order()) {
            auto* window = w32.get_window(h);
            if (window && !window->parent && window->visible && !window->minimized) fg = h;
        }
    }
    tf.x[0] = fg;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetAtomName(TrapFrame& tf) {
    uint32_t atom = static_cast<uint32_t>(arg_at(tf, 0) & 0xFFFFu);
    auto* us = reinterpret_cast<UNICODE_STRING*>(arg_at(tf, 1));
    if (!us || !readable_user_buffer(us, sizeof(*us)) ||
        !writable_user_buffer(us, sizeof(*us))) return 0;
    if (!us->Buffer || us->MaximumLength < 4) return 0;
    size_t max_chars = us->MaximumLength / 2;
    if (!writable_user_buffer(reinterpret_cast<const void*>(us->Buffer), max_chars * 2))
        return 0;

    std::string name = resolve_atom_to_name(atom);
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
    if (!readable_user_buffer(reinterpret_cast<const void*>(wcx_va), sizeof(GuestWNDCLASSEXW)))
        return 0;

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

    std::string base_name = read_unicode_string_or_atom(cname_va);
    std::string ver_name = read_unicode_string_or_atom(arg_at(tf, 2));
    cls.class_name = !ver_name.empty() ? ver_name : base_name;
    if (cls.class_name.empty()) {
        if (wcx->lpszClassName <= 0xFFFFULL && wcx->lpszClassName > 0) {
            cls.class_name = resolve_atom_to_name(static_cast<uint32_t>(wcx->lpszClassName));
        } else {
            cls.class_name = read_utf16_raw_va(wcx->lpszClassName, 256);
        }
    }
    if (wcx->lpszMenuName > 0xFFFFULL) {
        cls.menu_name = read_utf16_raw_va(wcx->lpszMenuName, 256);
    } else if (wcx->lpszMenuName > 0) {
        cls.menu_res_id = static_cast<uint16_t>(wcx->lpszMenuName);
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
    const uint64_t hinstance_arg = arg_at(tf, 0);
    const uint64_t cname_va = arg_at(tf, 1);
    uint64_t wcx_va = arg_at(tf, 2);
    uint64_t menu_out_va = arg_at(tf, 3);
    if (!cname_va) return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
    if (!writable_user_buffer(reinterpret_cast<const void*>(wcx_va),
            sizeof(GuestWNDCLASSEXW)))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (menu_out_va && !writable_user_buffer(
            reinterpret_cast<const void*>(menu_out_va), sizeof(uint64_t)))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);

    std::string cname = read_unicode_string_or_atom(cname_va);
    const auto* cls = Win32kState::instance().find_window_class(cname);
    if (!cls) {
        // ERROR_CLASS_DOES_NOT_EXIST
        return user_failure(tf, 1411, STATUS_SUCCESS);
    }

    auto* wcx = reinterpret_cast<GuestWNDCLASSEXW*>(wcx_va);
    wcx->cbSize = sizeof(GuestWNDCLASSEXW);
    wcx->style = cls->style;
    wcx->lpfnWndProc = cls->wnd_proc;
    wcx->cbClsExtra = cls->cb_cls_extra;
    wcx->cbWndExtra = cls->cb_wnd_extra;
    // Win32k echoes the requested instance (NULL for the client/user32
    // module) rather than the instance stored at registration time.
    wcx->hInstance = hinstance_arg;
    wcx->hIcon = cls->hicon;
    wcx->hCursor = cls->hcursor;
    wcx->hbrBackground = cls->hbr_background;
    uint64_t menu_ptr = 0;
    if (!cls->menu_name.empty()) {
        menu_ptr = intern_guest_utf16_string(cls->menu_name);
    } else if (cls->menu_res_id != 0) {
        menu_ptr = cls->menu_res_id;
    }
    const uint64_t class_ptr = intern_guest_utf16_string(
        !cname.empty() ? cname : cls->class_name);
    wcx->lpszMenuName = menu_ptr;
    wcx->lpszClassName = class_ptr;
    wcx->hIconSm = cls->hicon_sm;
    if (menu_out_va) {
        std::memcpy(reinterpret_cast<void*>(menu_out_va), &menu_ptr,
            sizeof(menu_ptr));
    }
    tf.x[0] = cls->atom;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetClassName(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* us = reinterpret_cast<UNICODE_STRING*>(arg_at(tf, 2));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win || !us || !readable_user_buffer(us, sizeof(*us)) ||
        !writable_user_buffer(us, sizeof(*us))) return 0;
    if (!us->Buffer || us->MaximumLength < 4) return 0;
    size_t max_chars = us->MaximumLength / 2;
    if (!writable_user_buffer(reinterpret_cast<const void*>(us->Buffer), max_chars * 2)) return 0;
    size_t n = utf8_to_utf16_buf(win->class_name,
        reinterpret_cast<uint16_t*>(us->Buffer), max_chars);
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

uint64_t parse_rt_menu_resource(const uint8_t* data, size_t size, uint64_t pti) {
    if (!data || size < 4) return 0;
    uint16_t ver = 0, off = 0;
    std::memcpy(&ver, data + 0, 2);
    std::memcpy(&off, data + 2, 2);
    size_t pos = 4u + off;
    if (pos >= size) return 0;

    auto read_u16_str = [&](bool align4) -> std::string {
        std::vector<uint16_t> wchars;
        while (pos + 2 <= size) {
            uint16_t ch = 0;
            std::memcpy(&ch, data + pos, 2);
            pos += 2;
            if (ch == 0) break;
            wchars.push_back(ch);
        }
        if (align4) pos = (pos + 3u) & ~3u;
        if (wchars.empty()) return {};
        UNICODE_STRING us{static_cast<USHORT>(wchars.size() * 2),
            static_cast<USHORT>(wchars.size() * 2), 0,
            reinterpret_cast<uint64_t>(wchars.data())};
        return NtVfs::utf16_to_utf8(us);
    };

    auto parse_menuex = [&](auto&& self, bool is_popup, int depth) -> uint64_t {
        if (depth > 6) return 0;
        uint64_t hm = Win32kState::instance().create_menu(is_popup, pti);
        auto* menu = Win32kState::instance().get_menu(hm);
        if (!menu) return 0;
        while (pos + 14 <= size) {
            pos = (pos + 3u) & ~3u;
            if (pos + 14 > size) break;
            uint32_t dw_type = 0, dw_state = 0, u_id = 0;
            uint16_t res_info = 0;
            std::memcpy(&dw_type, data + pos + 0, 4);
            std::memcpy(&dw_state, data + pos + 4, 4);
            std::memcpy(&u_id, data + pos + 8, 4);
            std::memcpy(&res_info, data + pos + 12, 2);
            pos += 14;
            std::string txt = read_u16_str(true);
            Win32MenuItem item{};
            item.f_type = dw_type;
            item.f_state = dw_state;
            item.w_id = u_id;
            item.text = std::move(txt);
            if ((res_info & 0x0001u) != 0) {
                if (pos + 4 <= size) pos += 4;
                item.h_sub_menu = self(self, true, depth + 1);
            }
            menu->items.push_back(std::move(item));
            if ((res_info & 0x0080u) != 0) break;
        }
        return hm;
    };

    auto parse_menu_std = [&](auto&& self, bool is_popup, int depth) -> uint64_t {
        if (depth > 6) return 0;
        uint64_t hm = Win32kState::instance().create_menu(is_popup, pti);
        auto* menu = Win32kState::instance().get_menu(hm);
        if (!menu) return 0;
        while (pos + 4 <= size) {
            uint16_t opt = 0;
            std::memcpy(&opt, data + pos, 2);
            pos += 2;
            uint16_t uid = 0;
            if ((opt & 0x0010u) == 0) {
                std::memcpy(&uid, data + pos, 2);
                pos += 2;
            }
            std::string txt = read_u16_str(false);
            Win32MenuItem item{};
            item.f_type = (txt.empty() && uid == 0 && (opt & 0x0010u) == 0) ? 0x0800u : 0u;
            item.f_state = opt;
            item.w_id = uid;
            item.text = std::move(txt);
            if ((opt & 0x0010u) != 0) {
                item.h_sub_menu = self(self, true, depth + 1);
            }
            menu->items.push_back(std::move(item));
            if ((opt & 0x0080u) != 0) break;
        }
        return hm;
    };

    if (ver == 1) {
        return parse_menuex(parse_menuex, false, 0);
    }
    if (ver == 0) {
        return parse_menu_std(parse_menu_std, false, 0);
    }
    return 0;
}

uint64_t load_class_menu_from_image(TrapFrame& tf, uint16_t res_id, uint64_t pti) {
    if (res_id == 0 || !tf.x[18]) return 0;
    if (!readable_user_buffer(reinterpret_cast<const void*>(tf.x[18] + 0x60), 8)) return 0;
    uint64_t peb_va = 0, params_va = 0;
    std::memcpy(&peb_va, reinterpret_cast<const uint8_t*>(tf.x[18]) + 0x60, 8);
    if (!peb_va || !readable_user_buffer(reinterpret_cast<const void*>(peb_va + 0x20), 8))
        return 0;
    std::memcpy(&params_va, reinterpret_cast<const uint8_t*>(peb_va) + 0x20, 8);
    if (!params_va ||
        !readable_user_buffer(reinterpret_cast<const void*>(params_va + 0x60), sizeof(UNICODE_STRING)))
        return 0;
    UNICODE_STRING img_us{};
    std::memcpy(&img_us, reinterpret_cast<const uint8_t*>(params_va) + 0x60, sizeof(img_us));
    if (img_us.Length && (!img_us.Buffer ||
            !readable_user_buffer(reinterpret_cast<const void*>(img_us.Buffer), img_us.Length)))
        return 0;
    std::string nt_img = NtVfs::utf16_to_utf8(img_us);
    if (nt_img.empty()) return 0;

    std::string host_img;
    if (!NtVfs::instance().resolve_nt_path(nt_img, host_img)) return 0;
    auto slash = host_img.find_last_of('/');
    std::string dir = (slash != std::string::npos) ? host_img.substr(0, slash) : ".";
    std::string base = (slash != std::string::npos) ? host_img.substr(slash + 1) : host_img;

    std::vector<uint8_t> raw;
    for (const std::string& cand : {
        dir + "/zh-CN/" + base + ".mui",
        dir + "/en-US/" + base + ".mui",
        host_img,
    }) {
        if (extract_pe_resource(cand, "", 4, res_id, raw) && !raw.empty()) {
            return parse_rt_menu_resource(raw.data(), raw.size(), pti);
        }
    }
    return 0;
}

NTSTATUS sys_NtUserCreateWindowEx(TrapFrame& tf) {
    uint64_t pti = ensure_gui_thread(tf);
    maybe_init_user_api_hook(tf);

    Win32Window spec{};
    spec.ex_style = static_cast<uint32_t>(arg_at(tf, 0));
    std::string raw_cls = read_large_string_or_atom(arg_at(tf, 1));
    std::string ver_cls = read_large_string_or_atom(arg_at(tf, 2));
    std::string lookup_cls = !ver_cls.empty() ? ver_cls : raw_cls;
    spec.class_name = !raw_cls.empty() ? raw_cls : ver_cls;

    // let user32!CreateWindowExW retry via VersionRegisterClass -> comctl32!RegisterClassNameW
    if (!lookup_cls.empty() && lookup_cls[0] != '#' &&
        Win32kState::instance().find_window_class(lookup_cls) == nullptr) {
        auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
        bool has_activation_ctx = false;
        if (teb && teb->ProcessEnvironmentBlock) {
            const uint64_t peb_va = teb->ProcessEnvironmentBlock;
            if (readable_user_buffer(reinterpret_cast<const void*>(peb_va), sizeof(PEB))) {
                uint64_t acd = 0;
                std::memcpy(&acd, reinterpret_cast<const uint8_t*>(peb_va) +
                    offsetof(PEB, ActivationContextData), sizeof(acd));
                has_activation_ctx = acd != 0;
            }
        }
        if (has_activation_ctx) {
            static std::unordered_map<std::string, int> sxs_tries;
            std::string k = lookup_cls;
            for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (++sxs_tries[k] <= 2) {
                teb->LastErrorValue = 1407u; // ERROR_CANNOT_FIND_WND_CLASS
                tf.x[0] = 0;
                tf.preserve_x0 = true;
                return STATUS_SUCCESS;
            }
        }
    }
    if (!ver_cls.empty() && Win32kState::instance().find_window_class(ver_cls) != nullptr) {
        spec.class_name = ver_cls;
    }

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

    if (spec.parent == 0 && spec.menu_or_id == 0) {
        if (const auto* cls = Win32kState::instance().find_window_class(spec.class_name)) {
            if (cls->menu_res_id != 0) {
                uint64_t loaded_hm = load_class_menu_from_image(tf, cls->menu_res_id, pti);
                if (loaded_hm != 0) spec.menu_or_id = loaded_hm;
            }
        }
    }

    if (spec.x == static_cast<int32_t>(0x80000000u)) spec.x = 150;
    if (spec.y == static_cast<int32_t>(0x80000000u)) spec.y = 48;
    if (spec.w == static_cast<int32_t>(0x80000000u)) spec.w = 960;
    if (spec.h == static_cast<int32_t>(0x80000000u)) spec.h = 530;
    if (spec.w < 0) spec.w = 0;
    if (spec.h < 0) spec.h = 0;
    if ((spec.style & 0x10000000u) != 0) spec.visible = true;
    if (tf.x[18] > 0x10000ULL) {
        spec.owner_tid = static_cast<uint32_t>(
            reinterpret_cast<const TEB*>(tf.x[18])->ClientId.UniqueThread);
    }

    if ((spec.style & 0x40000000u) != 0 && (spec.style & 0x80000000u) == 0 && spec.parent == 0) {
        return user_failure(tf, 1406, STATUS_INVALID_PARAMETER); // ERROR_TLW_WITH_WSCHILD
    }
    uint64_t hwnd = Win32kState::instance().create_window(spec, pti);
    auto* created = Win32kState::instance().get_window(hwnd);
    if (created && created->wnd_struct) {
        auto* ws = reinterpret_cast<uint8_t*>(created->wnd_struct);
        const uint64_t original = created->wnd_proc;
        const uint64_t guest_proc = wndproc_probe_address(tf, *created, original);
        if (guest_proc != original) {
            std::memcpy(ws + 0x78, &guest_proc, sizeof(guest_proc));
            if (wndproc_probe_enabled()) {
                std::fprintf(stderr, "[WNDPROBE] class='%s' hwnd=0x%llx\n",
                    created->class_name.c_str(), static_cast<unsigned long long>(hwnd));
            }
        }
        uint32_t cb_extra = 64;
        std::memcpy(ws + 0xC8, &cb_extra, 4);
        if (auto* teb = reinterpret_cast<const TEB*>(tf.x[18])) {
            uint32_t pid = static_cast<uint32_t>(teb->ClientId.UniqueProcess);
            uint32_t tid = static_cast<uint32_t>(teb->ClientId.UniqueThread);
            std::memcpy(ws + 0x148, &tid, 4);
            std::memcpy(ws + 0x14C, &pid, 4);
        }
    }

    std::fprintf(stderr,
        "[ntkernel][WIN32K] CreateWindowEx hwnd=0x%llx class='%s' title='%s' rect=(%d,%d %dx%d) style=0x%x parent=0x%llx id=0x%llx\n",
        static_cast<unsigned long long>(hwnd),
        created ? created->class_name.c_str() : spec.class_name.c_str(),
        created ? created->title.c_str() : spec.title.c_str(),
        spec.x, spec.y, spec.w, spec.h,
        spec.style,
        static_cast<unsigned long long>(spec.parent),
        static_cast<unsigned long long>(spec.menu_or_id));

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
                std::fprintf(stderr, "[ntkernel][WIN32K] CreateWindowEx aborted: WM_NCCREATE returned 0 (hwnd=0x%llx)\n",
                    static_cast<unsigned long long>(hwnd));
                Win32kState::instance().destroy_window(hwnd);
                tf.x[0] = 0;
                tf.preserve_x0 = true;
                return STATUS_SUCCESS;
            }

            if (auto* w_after_nc = Win32kState::instance().get_window(hwnd)) {
                auto& w32 = Win32kState::instance();
                if (!w_after_nc->parent) {
                    const auto insets = w32.window_insets(*w_after_nc);
                    w_after_nc = recalculate_client(tf, *w_after_nc,
                        outer_extent(w_after_nc->w, insets.left, insets.right),
                        outer_extent(w_after_nc->h, insets.top, insets.bottom), nullptr);
                    if (!w_after_nc) return 0;
                    w32.sync_window_rects(hwnd);
                }
                wnd_proc = w_after_nc->wnd_proc;
            }
            uint64_t cr_res = invoke_guest_wndproc(tf, wnd_proc, hwnd, 0x0001u, 0, slot_va);
            if (static_cast<int64_t>(cr_res) == -1 || static_cast<int32_t>(cr_res) == -1) {
                std::fprintf(stderr, "[ntkernel][WIN32K] CreateWindowEx aborted: WM_CREATE returned -1 (hwnd=0x%llx)\n",
                    static_cast<unsigned long long>(hwnd));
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
            if ((spec.style & 0x40000000u) != 0 && (spec.ex_style & 0x00000004u) == 0 && spec.parent != 0) {
                uint64_t notify_p = spec.parent;
                for (int d = 0; d < 16 && notify_p != 0; ++d) {
                    auto* pw = Win32kState::instance().get_window(notify_p);
                    if (!pw) break;
                    if (pw->wnd_proc > 0x10000ULL) {
                        uint64_t wp = ((spec.menu_or_id & 0xFFFFULL) << 16) | 0x0001u;
                        invoke_guest_wndproc(tf, pw->wnd_proc, notify_p, 0x0210u, wp, hwnd);
                    }
                    if ((pw->style & 0x40000000u) == 0 || (pw->ex_style & 0x00000004u) != 0) break;
                    notify_p = pw->parent;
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
        if (win->destroyed || win->owner_tid != current_guest_tid(tf)) return 0;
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

bool window_dirty(const Win32Window* win) {
    if (!win || win->destroyed || !win->wnd_struct) return false;
    uint64_t region = 0;
    std::memcpy(&region, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x88, 8);
    return region != 0;
}

void mark_window_dirty(Win32Window* win, bool dirty, bool erase = true) {
    if (!win || win->destroyed || !win->wnd_struct) return;
    win->erase_pending = dirty && (win->erase_pending || erase);
    uint64_t rgn = dirty ? 1ULL : 0ULL;
    std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x88, &rgn, 8);
}

void queue_paint_descendants(uint64_t root_hwnd) {
    auto& w32 = Win32kState::instance();
    std::vector<uint64_t> stack = {root_hwnd};
    while (!stack.empty()) {
        uint64_t cur = stack.back();
        stack.pop_back();
        for (uint64_t h : w32.window_order()) {
            auto* ch = w32.get_window(h);
            if (!ch || ch->parent != cur || !ch->visible) continue;
            if (ch->wnd_proc > 0x10000ULL) {
                mark_window_dirty(ch, true);
                w32.post_message(h, 0x000Fu, 0, 0);
            }
            stack.push_back(h);
        }
    }
}

}

void Win32kState::apply_window_action(TrapFrame& tf, uint64_t hwnd, WindowAction action, int w, int h) {
    auto* win = get_window(hwnd);
    if (!win || win->parent || !win->visible) return;
    if (action == WindowAction::Close) {
        post_message(hwnd, 0x0010u, 0, 0);
        return;
    }
    if (action == WindowAction::Activate && !win->minimized) {
        raise_window(hwnd);
        return;
    }
    const auto insets = window_insets(*win);
    const int chrome = insets.top + insets.bottom;
    const int fw = width(), fh = height();
    if (action == WindowAction::Minimize) {
        if (win->minimized) return;
        win->minimized = true;
    } else {
        if (action == WindowAction::Maximize || action == WindowAction::Resize) {
            if (action == WindowAction::Resize && (win->minimized || win->maximized)) return;
            struct Point { int32_t x, y; };
            struct MinMaxInfo { Point reserved, max_size, max_pos, min_track, max_track; };
            static_assert(sizeof(MinMaxInfo) == 40);
            MinMaxInfo bounds{{}, {fw, fh}, {}, {120, 60 + chrome}, {fw, fh}};
            if (win->wnd_proc > 0x10000ULL) {
                invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0024u, 0,
                    reinterpret_cast<uint64_t>(&bounds));
                win = get_window(hwnd);
                if (!win || !win->visible) return;
            }
            if (action == WindowAction::Maximize) {
                if (!win->maximized) {
                    win->restore_x = win->x;
                    win->restore_y = win->y;
                    win->restore_w = win->w;
                    win->restore_h = win->h;
                }
                win->maximized = true;
                win->x = bounds.max_pos.x;
                win->y = bounds.max_pos.y;
                w = bounds.max_size.x;
                h = bounds.max_size.y;
            }
            int min_w = std::clamp(bounds.min_track.x, 120, fw);
            const int min_h = std::clamp<int64_t>(bounds.min_track.y,
                std::min<int64_t>(60LL + chrome, fh), fh);
            w = std::clamp(w, min_w, std::clamp(bounds.max_track.x, min_w, fw));
            h = std::clamp(h, min_h, std::clamp(bounds.max_track.y, min_h, fh));
            if (win->nonclient_insets && win->wnd_proc > 0x10000ULL) {
                GuestWindowPos wp{hwnd, 0, win->x, win->y, w, h, 0x0014u, 0};
                win = recalculate_client(tf, *win, w, h, &wp);
                if (!win) return;
            } else {
                win->resize_client(w, h - chrome);
            }
        } else if (win->maximized && (!win->minimized || action == WindowAction::Normal)) {
            win->maximized = false;
            win->x = win->restore_x;
            win->y = win->restore_y;
            win->resize_client(win->restore_w, win->restore_h);
        } else if (!win->minimized) {
            return;
        }
        win->minimized = false;
        raise_window(hwnd);
    }

    win->style &= ~(0x20000000u | 0x01000000u);
    if (win->minimized) win->style |= 0x20000000u;
    else if (win->maximized) win->style |= 0x01000000u;
    if (win->wnd_struct) std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x1c, &win->style, 4);
    sync_window_rects(hwnd);
    if (win->wnd_proc > 0x10000ULL) {
        uint32_t type = win->minimized ? 1 : (win->maximized ? 2 : 0);
        uint32_t size = win->minimized ? 0 : (static_cast<uint32_t>(win->h) << 16) | (win->w & 0xffff);
        invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0005u, type, size);
        if (auto* current = get_window(hwnd); current && current->visible && !current->minimized) {
            mark_window_dirty(current, true);
            post_message(hwnd, 0x000fu, 0, 0);
            queue_paint_descendants(hwnd);
        }
    }
    RemoteDisplayServer::instance().bump_revision();
}

namespace {
NTSTATUS sys_NtUserShowWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t cmd = static_cast<int32_t>(arg_at(tf, 1));
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return 0;
    bool prev = win->visible;
    win->visible = (cmd != 0);
    if (win->visible) win->style |= 0x10000000u;
    else win->style &= ~0x10000000u;
    if (win->wnd_struct) {
        std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x1C, &win->style, 4);
    }
    if (prev != win->visible && win->wnd_proc > 0x10000ULL) {
        uint64_t proc = win->wnd_proc;
        invoke_guest_wndproc(tf, proc, hwnd, 0x0018u, win->visible ? 1 : 0, 0);
        win = Win32kState::instance().get_window(hwnd);
        if (!win) return prev ? 1 : 0;
        GuestWindowPos wp{hwnd, 0, win->x, win->y, win->w, win->h,
            static_cast<uint32_t>(0x0017u | (win->visible ? 0x0040u : 0x0080u)), 0};
        proc = win->wnd_proc;
        if (proc > 0x10000ULL) {
            invoke_guest_wndproc(tf, proc, hwnd, 0x0046u, 0, reinterpret_cast<uint64_t>(&wp));
            win = Win32kState::instance().get_window(hwnd);
            if (!win) return prev ? 1 : 0;
            proc = win->wnd_proc;
            if (proc > 0x10000ULL) {
                invoke_guest_wndproc(tf, proc, hwnd, 0x0047u, 0, reinterpret_cast<uint64_t>(&wp));
                win = Win32kState::instance().get_window(hwnd);
                if (!win) return prev ? 1 : 0;
            }
        }
    }
    if (win->visible && !win->parent) {
        auto& w32 = Win32kState::instance();
        switch (cmd) {
        case 2: case 6: case 7: case 11:
            w32.apply_window_action(tf, hwnd, WindowAction::Minimize);
            break;
        case 3:
            w32.apply_window_action(tf, hwnd, WindowAction::Maximize);
            break;
        case 1: case 4:
            w32.apply_window_action(tf, hwnd, WindowAction::Normal);
            break;
        case 9:
            w32.apply_window_action(tf, hwnd, WindowAction::Restore);
            break;
        }
        win = w32.get_window(hwnd);
        if (!win) return prev ? 1 : 0;
    }
    if (win->visible && !win->minimized) {
        if (win->wnd_proc > 0x10000ULL && !win->initial_paint_queued) {
            win->initial_paint_queued = true;
            mark_window_dirty(win, true);
            Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
        }
        queue_paint_descendants(hwnd);
    }
    RemoteDisplayServer::instance().bump_revision();
    std::fprintf(stderr, "[ntkernel][WIN32K] ShowWindow hwnd=0x%llx cmd=%d title='%s'\n",
        static_cast<unsigned long long>(hwnd), cmd, win->title.c_str());
    return prev ? 1 : 0;
}

void apply_window_pos_change(TrapFrame& tf, uint64_t hwnd, uint64_t after,
    int32_t x, int32_t y, int32_t cx, int32_t cy, uint32_t flags, bool force_repaint) {
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return;
    GuestWindowPos wp{hwnd, after, x, y, cx, cy, flags, 0};
    if (win->wnd_proc > 0x10000ULL && !(flags & 0x0400u)) {
        uint64_t proc = win->wnd_proc;
        invoke_guest_wndproc(tf, proc, hwnd, 0x0046u, 0, reinterpret_cast<uint64_t>(&wp));
        win = Win32kState::instance().get_window(hwnd);
        if (!win) return;
    }
    bool move_changed = false;
    bool size_changed = false;
    if (!(wp.flags & 0x0002u)) {
        move_changed = (win->x != wp.x || win->y != wp.y);
        win->x = wp.x;
        win->y = wp.y;
    }
    const bool frame_changed = wp.flags & 0x0020u;
    const bool resize = !(wp.flags & 0x0001u);
    if (!win->parent && win->wnd_proc > 0x10000ULL &&
        (frame_changed || (resize && win->nonclient_insets))) {
        auto& w32 = Win32kState::instance();
        const auto insets = w32.window_insets(*win);
        const int32_t old_w = win->w, old_h = win->h;
        GuestWindowPos proposed = wp;
        proposed.x = win->x;
        proposed.y = win->y;
        proposed.cx = resize ? std::max(0, wp.cx) : outer_extent(old_w, insets.left, insets.right);
        proposed.cy = resize ? std::max(0, wp.cy) : outer_extent(old_h, insets.top, insets.bottom);
        win = recalculate_client(tf, *win, proposed.cx, proposed.cy, &proposed);
        if (!win) return;
        size_changed = win->w != old_w || win->h != old_h;
        if (size_changed) wp.flags &= ~0x0001u;
    } else if (resize) {
        int32_t nw = std::max(0, wp.cx);
        int32_t nh = std::max(0, wp.cy);
        size_changed = (win->w != nw || win->h != nh);
        win->resize_client(nw, nh);
    }
    bool vis_changed = false;
    if (wp.flags & 0x0040u) {
        if (!win->visible) vis_changed = true;
        win->visible = true;
        win->style |= 0x10000000u;
    }
    if (wp.flags & 0x0080u) {
        if (win->visible) vis_changed = true;
        win->visible = false;
        win->style &= ~0x10000000u;
    }
    if (!(wp.flags & 0x0004u)) {
        if (wp.after == static_cast<uint64_t>(-1LL)) win->ex_style |= 0x00000008u;
        else if (wp.after == static_cast<uint64_t>(-2LL)) win->ex_style &= ~0x00000008u;
    }
    if (win->wnd_struct) {
        auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
        std::memcpy(ws + 0x18, &win->ex_style, 4);
        std::memcpy(ws + 0x1C, &win->style, 4);
    }
    Win32kState::instance().sync_window_rects(hwnd);
    static std::atomic_uint folder_layout_events{0};
    if (desktop_trace_enabled() && (move_changed || size_changed || vis_changed) &&
        is_folder_view(*win) && sample_desktop_trace(folder_layout_events)) {
        std::fprintf(stderr, "[FOLDERVIEW] phase=layout hwnd=0x%llx rect=(%d,%d %dx%d) visible=%d\n",
            static_cast<unsigned long long>(hwnd), win->x, win->y, win->w, win->h, win->visible);
    }
    if (win->wnd_proc > 0x10000ULL && (move_changed || size_changed || vis_changed || (wp.flags & 0x0020u))) {
        uint64_t proc = win->wnd_proc;
        if (!size_changed) wp.flags |= 0x0001u;
        if (!move_changed) wp.flags |= 0x0002u;
        invoke_guest_wndproc(tf, proc, hwnd, 0x0047u, 0, reinterpret_cast<uint64_t>(&wp));
    }
    win = Win32kState::instance().get_window(hwnd);
    if (win && win->visible && win->w > 0 && win->h > 0 &&
        (size_changed || frame_changed || vis_changed || force_repaint) && !(wp.flags & 0x0008u)) {
        mark_window_dirty(win, true);
        if (win->wnd_proc > 0x10000ULL) {
            Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
        }
    }
    RemoteDisplayServer::instance().bump_revision();
}

NTSTATUS sys_NtUserSetWindowPos(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t after = arg_at(tf, 1);
    int32_t x = static_cast<int32_t>(arg_at(tf, 2));
    int32_t y = static_cast<int32_t>(arg_at(tf, 3));
    int32_t cx = static_cast<int32_t>(arg_at(tf, 4));
    int32_t cy = static_cast<int32_t>(arg_at(tf, 5));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 6));
    apply_window_pos_change(tf, hwnd, after, x, y, cx, cy, flags, false);
    return 1;
}

NTSTATUS sys_NtUserMoveWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    int32_t x = static_cast<int32_t>(arg_at(tf, 1));
    int32_t y = static_cast<int32_t>(arg_at(tf, 2));
    int32_t w = static_cast<int32_t>(arg_at(tf, 3));
    int32_t h = static_cast<int32_t>(arg_at(tf, 4));
    bool repaint = (arg_at(tf, 5) != 0);
    apply_window_pos_change(tf, hwnd, 0, x, y, w, h, 0x0014u, repaint);
    return 1;
}

NTSTATUS sys_NtUserGetClientRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!rc || !writable_user_buffer(rc, 16))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    rc[0] = 0; rc[1] = 0; rc[2] = win->w; rc[3] = win->h;
    return 1;
}

NTSTATUS sys_NtUserGetWindowRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!rc || !writable_user_buffer(rc, 16))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    if (win->wnd_struct) {
        std::memcpy(rc, reinterpret_cast<const uint8_t*>(win->wnd_struct) + 0x58, 16);
    } else {
        rc[0] = win->x; rc[1] = win->y; rc[2] = win->x + win->w; rc[3] = win->y + win->h;
    }
    return 1;
}

NTSTATUS sys_NtUserFillRect(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    const auto* rc = reinterpret_cast<const int32_t*>(arg_at(tf, 1));
    uint64_t hbr = arg_at(tf, 2);
    if (!dc || !rc || !readable_user_buffer(rc, 16)) return 0;
    flush_dc_batch(tf, arg_at(tf, 0));

    uint32_t col = 0xFFF0F0F0u;
    if (hbr > 0 && hbr <= 32) {
        col = (hbr == 6) ? 0xFFFFFFFFu : 0xFFF3F3F3u;
    } else if (auto* br = Win32kState::instance().get_gdi_object(hbr)) {
        col = br->color;
    }
    if ((col >> 24) == 0) return 1;

    dc->sync_from_dc_attr();
    uint32_t* dst = nullptr;
    int dw = 0, dh = 0;
    std::shared_ptr<GdiObject> dst_bmp;
    if (dc->sel_bmp) {
        if (auto bmp = Win32kState::instance().get_bitmap(dc->sel_bmp)) {
            if (bmp->width > 0 && bmp->height > 0) {
                bmp->sync_from_dib();
                if (bmp->pixels.size() != static_cast<size_t>(bmp->width) * bmp->height) {
                    bmp->pixels.assign(static_cast<size_t>(bmp->width) * bmp->height, 0x00000000u);
                }
                dst = bmp->pixels.data();
                dw = bmp->width;
                dh = bmp->height;
                dst_bmp = bmp;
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
        int ox = dc->vp_org_x - dc->win_org_x;
        int oy = dc->vp_org_y - dc->win_org_y;
        int x0 = std::max(0, rc[0] + ox);
        int y0 = std::max(0, rc[1] + oy);
        int x1 = std::min(dw, rc[2] + ox);
        int y1 = std::min(dh, rc[3] + oy);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = dst + static_cast<size_t>(y) * dw;
            for (int x = x0; x < x1; ++x) row[x] = col;
        }
        if (dst_bmp) dst_bmp->sync_to_dib();
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserInvalidateRect(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    mark_window_dirty(win, true, arg_at(tf, 2) != 0);
    if (win->visible && win->wnd_proc > 0x10000ULL) {
        Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserInvalidateRgn(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t hrgn_h = arg_at(tf, 1);
    bool erase = arg_at(tf, 2) != 0;
    auto& state = Win32kState::instance();
    auto* win = state.get_window(hwnd);
    if (!win || win->destroyed) return 0;
    if (hrgn_h != 0) {
        auto* hrgn = state.get_gdi_object(hrgn_h);
        if (!hrgn || hrgn->type != 4) return 0;
        GdiRect box{};
        if (auto r = hrgn->region(); r && r->complexity(box) == 1) return 1;
    }
    mark_window_dirty(win, true, erase);
    if (win->visible && win->wnd_proc > 0x10000ULL) {
        state.post_message(hwnd, 0x000Fu, 0, 0);
    }
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS sys_NtUserRedrawWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    mark_window_dirty(win, true);
    if (win->visible && win->wnd_proc > 0x10000ULL) {
        Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
    }
    queue_paint_descendants(hwnd);
    RemoteDisplayServer::instance().bump_revision();
    return 1;
}

NTSTATUS get_dc(TrapFrame& tf, bool window) {
    uint64_t hwnd = arg_at(tf, 0);
    if (window) {
        if (hwnd) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    } else if (hwnd && !Win32kState::instance().get_window(hwnd)) {
        return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    }
    GdiObject dc{};
    if (window) dc.paint_tid = current_guest_tid(tf);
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

NTSTATUS sys_NtUserGetDC(TrapFrame& tf) {
    return get_dc(tf, false);
}

NTSTATUS sys_NtUserGetWindowDC(TrapFrame& tf) {
    return get_dc(tf, true);
}

NTSTATUS sys_NtUserReleaseDC(TrapFrame& tf) {
    const uint64_t hdc = arg_at(tf, 0);
    auto& state = Win32kState::instance();
    auto* dc = state.get_gdi_object(hdc);
    if (!dc || dc->type != 1) return 0;
    flush_dc_batch(tf, hdc);
    if (!dc->paint_tid) return state.delete_dc(hdc);
    return !dc->hwnd && state.release_paint_dc(0, hdc, current_guest_tid(tf), false);
}

uint64_t create_paint_dc(uint64_t hwnd, uint32_t tid, bool internal) {
    GdiObject dc{};
    dc.type = 1;
    dc.hwnd = hwnd;
    dc.paint_tid = tid;
    dc.internal_paint = internal;
    dc.sel_brush = Win32kState::instance().get_stock_object(0);
    dc.sel_pen = Win32kState::instance().get_stock_object(7);
    dc.sel_font = Win32kState::instance().get_stock_object(17);
    return Win32kState::instance().create_gdi_object(dc);
}

bool end_paint(TrapFrame& tf, uint64_t hwnd, uint64_t hdc, uint32_t tid, bool internal) {
    flush_dc_batch(tf, hdc);
    if (!hwnd || !Win32kState::instance().release_paint_dc(hwnd, hdc, tid, internal)) return false;
    RemoteDisplayServer::instance().bump_revision();
    Win32kState::instance().present_frame();
    if (!internal && folder_image_paint.host_depth == 1 && folder_image_paint.hwnd == hwnd &&
        folder_image_paint.tid == tid && folder_image_paint.dc && folder_image_paint.dc == hdc)
        folder_image_paint.ended = true;
    return true;
}

NTSTATUS sys_NtUserEndPaint(TrapFrame& tf) {
    uint64_t hdc = 0;
    uint64_t ps = arg_at(tf, 1);
    if (!user_buffer(ps, sizeof(hdc), PROT_READ)) return 0;
    std::memcpy(&hdc, reinterpret_cast<const void*>(ps), sizeof(hdc));
    return end_paint(tf, arg_at(tf, 0), hdc, current_guest_tid(tf), false);
}

uint64_t begin_paint(TrapFrame& tf, uint64_t hwnd, uint8_t* ps) {
    auto* win = Win32kState::instance().get_window(hwnd);
    uint32_t tid = current_guest_tid(tf);
    if (!win || win->destroyed || win->owner_tid != tid) return 0;
    uint64_t hdc = create_paint_dc(hwnd, tid, !ps);
    if (!hdc) return 0;
    uint32_t f_erase = win->erase_pending;
    mark_window_dirty(win, false);
    if (f_erase && win->wnd_proc > 0x10000ULL) {
        uint64_t erased = invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0014u, hdc, 0);
        if (erased != 0) f_erase = 0;
        win = Win32kState::instance().get_window(hwnd);
        if (!win || win->destroyed || Win32kState::instance().window_from_dc(hdc) != hwnd) return 0;
        if (ps && !user_buffer(reinterpret_cast<uint64_t>(ps), 72, PROT_WRITE)) {
            Win32kState::instance().release_paint_dc(hwnd, hdc, tid, false);
            return 0;
        }
    }

    if (ps) {
        std::memset(ps, 0, 72);
        std::memcpy(ps, &hdc, 8);
        std::memcpy(ps + 8, &f_erase, 4);
        int32_t rc[4] = {0, 0, win->w, win->h};
        std::memcpy(ps + 12, rc, 16);
    }
    return hdc;
}

NTSTATUS sys_NtUserBeginPaint(TrapFrame& tf) {
    uint64_t ps = arg_at(tf, 1);
    if (!user_buffer(ps, 72, PROT_WRITE)) return 0;
    const uint64_t hwnd = arg_at(tf, 0);
    const uint64_t dc = begin_paint(tf, hwnd, reinterpret_cast<uint8_t*>(ps));
    if (dc && folder_image_paint.host_depth == 1 && folder_image_paint.hwnd == hwnd &&
        !folder_image_paint.dc && folder_image_paint.tid == current_guest_tid(tf)) folder_image_paint.dc = dc;
    tf.x[0] = dc;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

thread_local uint32_t last_message_pos = 0;

void write_guest_msg(uint8_t* msg_buf, const Win32Msg& m) {
    if (!msg_buf) return;
    std::memset(msg_buf, 0, 48);
    std::memcpy(msg_buf + 0x00, &m.hwnd, 8);
    std::memcpy(msg_buf + 0x08, &m.message, 4);
    std::memcpy(msg_buf + 0x10, &m.wparam, 8);
    std::memcpy(msg_buf + 0x18, &m.lparam, 8);
    const auto data = m.sequence ? m.data : Win32kState::instance().message_data();
    std::memcpy(msg_buf + 0x20, &data, sizeof(data));
    last_message_pos = (static_cast<uint32_t>(static_cast<uint16_t>(data.y)) << 16) |
        static_cast<uint16_t>(data.x);
}

uint32_t current_guest_tid(const TrapFrame& tf) {
    if (tf.x[18] > 0x10000ULL) {
        uint32_t tid = static_cast<uint32_t>(
            reinterpret_cast<const TEB*>(tf.x[18])->ClientId.UniqueThread);
        if (tid != 0) return tid;
    }
    return static_cast<uint32_t>(::syscall(SYS_gettid));
}

void trace_core_timer(const TrapFrame& tf, std::atomic_uint& budget, const char* phase,
    uint64_t hwnd, uint64_t id, uint64_t result, uint64_t callback) {
    if (id != 1 || !queue_trace_enabled()) return;
    const uint32_t tid = current_guest_tid(tf);
    if (!Win32kState::instance().is_core_messaging_window(hwnd, tid) ||
        !trace_queue_event(budget)) return;
    std::fprintf(stderr,
        "[ntkernel][CMTIMER] phase=%s tid=%u hwnd=0x%llx id=%llu result=0x%llx callback=0x%llx\n",
        phase, tid, static_cast<unsigned long long>(hwnd), static_cast<unsigned long long>(id),
        static_cast<unsigned long long>(result), static_cast<unsigned long long>(callback));
}

bool wallpaper_post_view(uint64_t lr) {
    uint64_t base = 0;
    size_t size = 0;
    std::string path;
    if (!VirtualMemoryManager::instance().find_view(lr, base, size, path) ||
        size != 0x26f000 || lr - base != 0x2f168)
        return false;
    const auto slash = path.find_last_of("/\\");
    const auto file = std::string_view(path).substr(slash == path.npos ? 0 : slash + 1);
    return ObjectManager::equal_name_ci(file, "user32.dll");
}

void trace_wallpaper_post(const TrapFrame& tf, uint64_t hwnd, uint32_t msg,
    uint64_t wp, uint64_t lp) {
    if (!hwnd || lp || (msg != 0x52d && msg != 0x532)) return;
    const char* kind = nullptr;
    if (msg == 0x52d && wp <= 1) kind = wp ? "refresh-1" : "refresh-0";
    if (msg == 0x532 && wp == 2) kind = "followup-2";
    if (!kind) return;
    static const bool trace = [] {
        const char* value = std::getenv("WINDROID_TRACE_WALLPAPER_POST");
        return value && std::strcmp(value, "1") == 0;
    }();
    if (!trace) return;
    static std::atomic_uint budget{8};
    unsigned left = budget.load(std::memory_order_relaxed);
    if (!left || !Win32kState::instance().is_parentless_progman(hwnd) ||
        !wallpaper_post_view(tf.x[30])) return;
    while (left) {
        if (budget.compare_exchange_weak(left, left - 1, std::memory_order_relaxed)) {
            std::fprintf(stderr, "[WALLPAPERPOST] candidate=%s route=user32-post accepted=1\n", kind);
            break;
        }
    }
}

NTSTATUS sys_NtUserPostMessage(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wparam = arg_at(tf, 2);
    uint64_t lparam = arg_at(tf, 3);
    if (hwnd != 0 && !Win32kState::instance().get_window(hwnd)) {
        auto& session = SessionClient::instance();
        return session.is_connected() && session.post_message(hwnd, msg, wparam, lparam) ? 1 : 0;
    }
    uint32_t target_tid = (hwnd == 0) ? current_guest_tid(tf) : 0;
    Win32kState::instance().post_message(hwnd, msg, wparam, lparam, target_tid);
    trace_wallpaper_post(tf, hwnd, msg, wparam, lparam);
    return 1;
}

NTSTATUS sys_NtUserPostQuitMessage(TrapFrame& tf) {
    uint32_t cur_tid = current_guest_tid(tf);
    Win32kState::instance().post_quit(arg_at(tf, 0), cur_tid);
    return 1;
}

NTSTATUS sys_NtUserTranslateMessage(TrapFrame& tf) {
    uint64_t msg_va = arg_at(tf, 0);
    if (!readable_user_buffer(reinterpret_cast<const void*>(msg_va), 48)) return 0;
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
        auto& w32 = Win32kState::instance();
        bool is_ctrl_char = (wparam == 0x0D || wparam == 0x08 || wparam == 0x09);
        bool is_alnum = (wparam == 0x20 || (wparam >= 0x30 && wparam <= 0x39) ||
            (wparam >= 0x41 && wparam <= 0x5A));
        if (!w32.is_key_down(0x11) && !w32.peek_next_is_char(hwnd) && (is_ctrl_char || is_alnum)) {
            w32.post_message(hwnd, 0x0102u, wparam, lparam);
            return 1;
        }
    }
    return 0;
}

NTSTATUS sys_NtUserDispatchMessage(TrapFrame& tf) {
    uint64_t msg_va = arg_at(tf, 0);
    if (!readable_user_buffer(reinterpret_cast<const void*>(msg_va), 48)) return 0;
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
            trace_shell_window_message(*win, "dispatch", msg, wparam);
            const auto proc = win->wnd_proc;
            const bool snapshot = msg == 0x000fu && !folder_image_paint.hwnd &&
                folder_imagelist_state_enabled() &&
                !folder_image_state_taken.load(std::memory_order_relaxed);
            uint64_t paint_count = 0;
            trace_wndproc_entry(tf, *win, proc, "dispatch", msg, wparam,
                snapshot ? &paint_count : nullptr);
            const uint32_t tid = paint_count && paint_count <= 0x7fffffffu ? current_guest_tid(tf) : 0;
            const auto target = tid ? Win32kState::instance().desktop_folder_view(hwnd, tid) : DesktopFolderView{};
            const bool observe = target.proc == proc;
            if (observe) folder_image_paint = {hwnd, 0, tid};
            uint64_t res = invoke_guest_wndproc(tf, proc, hwnd, msg, wparam, lparam);
            if (observe) {
                const bool ended = folder_image_paint.ended;
                folder_image_paint = {};
                if (ended) trace_folder_imagelist_state(tf, hwnd, tid, target, paint_count);
            }
            if (msg == 0x0113u) {
                static std::atomic_uint budget{256};
                trace_core_timer(tf, budget, "dispatch-return", hwnd, wparam, res, lparam);
            }
            tf.x[0] = res;
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
    }
    return 0;
}

void trace_callback(const Win32Callback& call, const char* phase) {
    static std::atomic_uint budget{128};
    if (!trace_queue_event(budget)) return;
    std::fprintf(stderr, "[ntkernel][CALLBACK] phase=%s sender=%u target=%u hwnd=0x%llx "
        "msg=0x%x proc=0x%llx data=0x%llx result=0x%llx\n", phase, call.sender_tid,
        call.msg.target_tid, static_cast<unsigned long long>(call.msg.hwnd), call.msg.message,
        static_cast<unsigned long long>(call.proc), static_cast<unsigned long long>(call.data),
        static_cast<unsigned long long>(call.result));
}

void complete_callback(TrapFrame& tf, const Win32Callback& call) {
    trace_callback(call, "complete");
    invoke_guest_wndproc(tf, call.proc, call.msg.hwnd, call.msg.message, call.data, call.result);
}

bool pump_callbacks(TrapFrame& tf, uint32_t tid) {
    auto& state = Win32kState::instance();
    Win32Callback call{};
    unsigned count = 0;
    while (count < 64 && state.pop_callback(tid, call)) {
        ++count;
        if (call.phase == Win32Callback::Phase::Reply) {
            complete_callback(tf, call);
            continue;
        }
        auto& msg = call.msg;
        auto* win = state.get_window(msg.hwnd);
        if (win && win->owner_tid == tid) {
            const auto proc = win->wnd_proc;
            trace_callback(call, "dispatch");
            trace_wndproc_entry(tf, *win, proc, "callback", msg.message, msg.wparam);
            call.result = invoke_guest_wndproc(tf, proc, msg.hwnd, msg.message, msg.wparam, msg.lparam);
        }
        state.reply_callback(call);
    }
    return count != 0;
}

NTSTATUS sys_NtUserPeekMessage(TrapFrame& tf) {
    auto* msg_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    if (!msg_buf || !writable_user_buffer(msg_buf, 48)) return 0;
    uint64_t hwnd_filter = arg_at(tf, 1);
    uint32_t msg_min = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t msg_max = static_cast<uint32_t>(arg_at(tf, 3));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 4));
    bool remove = (flags & 0x0001u) != 0;
    uint32_t qs_mask = (flags >> 16) & 0xFFFFu;
    if (qs_mask == 0) qs_mask = 0xFFFFu;
    uint32_t cur_tid = current_guest_tid(tf);

    if (qs_mask & 0x0040u) pump_callbacks(tf, cur_tid);

    auto report = [&](const Win32Msg& msg, const char* source) {
        static std::atomic_uint budget{4096};
        if (trace_queue_event(budget)) {
            std::fprintf(stderr,
                "[ntkernel][PEEK] source=%s seq=%llu tid=%u hwnd=0x%llx msg=0x%x target=%u "
                "filter=0x%llx min=0x%x max=0x%x flags=0x%x\n",
                source, static_cast<unsigned long long>(msg.sequence), cur_tid,
                static_cast<unsigned long long>(msg.hwnd), msg.message,
                msg.target_tid, static_cast<unsigned long long>(hwnd_filter), msg_min,
                msg_max, flags);
        }
        write_guest_msg(msg_buf, msg);
        return 1;
    };

    auto& w32 = Win32kState::instance();
    Win32Msg qmsg{};
    if (w32.pop_message(qmsg, remove, cur_tid, hwnd_filter, msg_min, msg_max, qs_mask)) {
        return report(qmsg, "queue");
    }
    if (w32.pop_due_timer(qmsg, remove, cur_tid, hwnd_filter, msg_min, msg_max, qs_mask)) {
        return report(qmsg, "timer");
    }

    auto& remote = RemoteDisplayServer::instance();
    if (remote.is_active()) {
        remote.pump_once(0);
        if (Win32kState::instance().pop_message(qmsg, remove, cur_tid, hwnd_filter, msg_min, msg_max, qs_mask)) {
            return report(qmsg, "remote-queue");
        }
        if (remote.consume_quit_request()) {
            Win32kState::instance().present_frame();
            return report(Win32Msg{0, 0x0012u, 0, 0}, "remote-quit");
        }
        return 0;
    }

    auto& sess = SessionClient::instance();
    if (sess.is_connected()) {
        Win32kState::instance().sync_session_surfaces();
        sess.pump_once(tf, 15);
        if (Win32kState::instance().pop_message(qmsg, remove, cur_tid, hwnd_filter, msg_min, msg_max, qs_mask)) {
            return report(qmsg, "session-queue");
        }
        if (sess.quit_requested()) {
            return report(Win32Msg{0, 0x0012u, 0, 0}, "session-quit");
        }
        return 0;
    }

    static thread_local int peek_count = 0;
    const int max_frames = w32.headless_frames();
    if (max_frames > 0 && tf.x[18] == kernel_launch_config().main_teb_addr &&
        peek_count < max_frames && ++peek_count == max_frames) {
        w32.present_frame();
        w32.post_quit(0, cur_tid);
        if (w32.pop_message(qmsg, remove, cur_tid, hwnd_filter, msg_min, msg_max, qs_mask)) {
            return report(qmsg, "headless-queue");
        }
    }
    return 0;
}

NTSTATUS sys_NtUserGetMessage(TrapFrame& tf) {
    auto* msg_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    if (!msg_buf || !writable_user_buffer(msg_buf, 48)) return 0;
    uint64_t hwnd_filter = arg_at(tf, 1);
    uint32_t msg_min = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t msg_max = static_cast<uint32_t>(arg_at(tf, 3));
    uint32_t cur_tid = current_guest_tid(tf);

    pump_callbacks(tf, cur_tid);
    Win32Msg qmsg{};
    if (Win32kState::instance().pop_message(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max) ||
        Win32kState::instance().pop_due_timer(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max)) {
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
            pump_callbacks(tf, cur_tid);
            if (Win32kState::instance().pop_message(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max) ||
                Win32kState::instance().pop_due_timer(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max)) {
                write_guest_msg(msg_buf, qmsg);
                if (qmsg.message == 0x0012u) {
                    Win32kState::instance().present_frame();
                    return 0;
                }
                return 1;
            }
        }
    }

    auto& sess = SessionClient::instance();
    if (sess.is_connected()) {
        while (!sess.quit_requested()) {
            Win32kState::instance().sync_session_surfaces();
            sess.pump_once(tf, 25);
            pump_callbacks(tf, cur_tid);
            if (Win32kState::instance().pop_message(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max) ||
                Win32kState::instance().pop_due_timer(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max)) {
                write_guest_msg(msg_buf, qmsg);
                if (qmsg.message == 0x0012u) {
                    Win32kState::instance().present_frame();
                    return 0;
                }
                return 1;
            }
        }
        write_guest_msg(msg_buf, Win32Msg{0, 0x0012u, 0, 0});
        return 0;
    }

    bool unlimited_headless = (Win32kState::instance().headless_frames() == 0);
    if (unlimited_headless || active_guest_thread_count() > 0) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        auto last_present = std::chrono::steady_clock::now();
        while (unlimited_headless || std::chrono::steady_clock::now() < deadline) {
            pump_callbacks(tf, cur_tid);
            if (Win32kState::instance().pop_message(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max) ||
                Win32kState::instance().pop_due_timer(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max)) {
                write_guest_msg(msg_buf, qmsg);
                if (qmsg.message == 0x0012u) {
                    Win32kState::instance().present_frame();
                    return 0;
                }
                return 1;
            }
            if (!unlimited_headless && active_guest_thread_count() == 0) break;
            auto now = std::chrono::steady_clock::now();
            if (now - last_present >= std::chrono::milliseconds(500)) {
                Win32kState::instance().present_frame();
                last_present = now;
            }
            std::unique_lock<std::mutex> lk(global_sync_mutex());
            global_sync_cv().wait_for(lk, std::chrono::milliseconds(15));
        }
        if (Win32kState::instance().pop_message(qmsg, true, cur_tid, hwnd_filter, msg_min, msg_max)) {
            write_guest_msg(msg_buf, qmsg);
            if (qmsg.message == 0x0012u) {
                Win32kState::instance().present_frame();
                return 0;
            }
            return 1;
        }
    }

    Win32kState::instance().present_frame();
    write_guest_msg(msg_buf, Win32Msg{0, 0x0012u, Win32kState::instance().quit_code(), 0});
    return 0;
}

NTSTATUS sys_NtUserWaitMessage(TrapFrame& tf) {
    uint32_t cur_tid = current_guest_tid(tf);
    if (pump_callbacks(tf, cur_tid)) return 1;
    auto& w32 = Win32kState::instance();
    w32.present_frame();
    auto& remote = RemoteDisplayServer::instance();
    auto& sess = SessionClient::instance();
    if (w32.headless_frames() == 0 && !remote.is_active() && !sess.is_connected() &&
        kernel_launch_config().session_sock.empty()) {
        w32.wait_for_new_message(cur_tid);
        pump_callbacks(tf, cur_tid);
    } else if (!w32.has_queued_messages(cur_tid)) {
        if (remote.is_active()) remote.pump_once(30);
        else if (sess.is_connected()) sess.pump_once(tf, 25);
    }
    return 1;
}

NTSTATUS sys_NtUserMsgWaitForMultipleObjectsEx(TrapFrame& tf) {
    ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    const auto* handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    uint32_t timeout_ms = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t wake_mask = static_cast<uint32_t>(arg_at(tf, 3));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 4));
    bool wait_all = (flags & 1u) != 0;
    bool input_available = (flags & 4u) != 0;
    uint32_t cur_tid = current_guest_tid(tf);
    if (count > 64 || (count > 0 && !handles)) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    if (count > 0 && !readable_user_buffer(handles, static_cast<size_t>(count) * sizeof(HANDLE)))
        return STATUS_ACCESS_VIOLATION;

    auto check_msg = [&]() -> bool {
        if (wake_mask == 0) return false;
        if (Win32kState::instance().has_queued_messages(cur_tid, wake_mask, input_available)) return true;
        if (RemoteDisplayServer::instance().is_active()) {
            RemoteDisplayServer::instance().pump_once(0);
            if (Win32kState::instance().has_queued_messages(cur_tid, wake_mask, input_available)) return true;
        } else if (SessionClient::instance().is_connected()) {
            SessionClient::instance().pump_once(tf, 0);
            if (Win32kState::instance().has_queued_messages(cur_tid, wake_mask, input_available)) return true;
        }
        return false;
    };

    if (wake_mask != 0) {
        Win32kState::instance().present_frame();
    }
    if (count > 0) {
        NTSTATUS st = wait_for_objects_timeout_ms(count, handles, wait_all, 0);
        if (st != STATUS_TIMEOUT) return st;
    }
    if (!wait_all && check_msg()) return static_cast<NTSTATUS>(count);
    if (timeout_ms == 0) return STATUS_TIMEOUT;

    auto start = std::chrono::steady_clock::now();
    bool infinite = (timeout_ms == 0xFFFFFFFFu);
    for (;;) {
        uint32_t slice = 20;
        if (!infinite) {
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= static_cast<int64_t>(timeout_ms)) return STATUS_TIMEOUT;
            uint32_t rem = timeout_ms - static_cast<uint32_t>(elapsed);
            if (rem < slice) slice = rem;
        }
        if (count > 0) {
            NTSTATUS st = wait_for_objects_timeout_ms(count, handles, wait_all, slice);
            if (st != STATUS_TIMEOUT) return st;
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(slice));
        }
        if (!wait_all && check_msg()) return static_cast<NTSTATUS>(count);
    }
}

NTSTATUS send_remote_message(TrapFrame& tf, uint64_t hwnd, uint32_t msg, uint64_t wp, uint64_t lp) {
    tf.preserve_x0 = true;
    tf.x[0] = 0;
    auto fail = [&](NTSTATUS status, uint32_t error) {
        reinterpret_cast<TEB*>(tf.x[18])->LastErrorValue = error;
        std::fprintf(stderr, "[ntkernel][SESSION] SendMessage hwnd=%llx msg=%x status=%08x\n",
            static_cast<unsigned long long>(hwnd), msg, static_cast<unsigned>(status));
        return status;
    };
    SessionMessage call{hwnd, msg, wp, lp, {}};
    if (!SessionMessage::supported(msg)) return fail(STATUS_NOT_IMPLEMENTED, 120);
    if (msg == 0x000c || msg == 0x000d) {
        if (arg_at(tf, 6)) return fail(STATUS_NOT_IMPLEMENTED, 120);
        call.lparam = 0;
        if (msg == 0x000c) {
            if (lp & 1) return fail(STATUS_ACCESS_VIOLATION, 998);
            bool terminated = false;
            while (call.text_w.size() < kMaxMessageChars) {
                const size_t len = call.text_w.size();
                const uint64_t addr = lp + 2 * len;
                size_t chunk = (0x1000u - static_cast<size_t>(addr & 0xFFFu)) / 2;
                if (chunk == 0) chunk = 1;
                if (chunk > kMaxMessageChars - len) chunk = kMaxMessageChars - len;
                if (!readable_user_buffer(reinterpret_cast<const void*>(addr), chunk * 2))
                    return fail(STATUS_ACCESS_VIOLATION, 998);
                const auto* chars = reinterpret_cast<const uint16_t*>(addr);
                for (size_t i = 0; i < chunk; ++i) {
                    call.text_w.push_back(chars[i]);
                    if (!chars[i]) { terminated = true; break; }
                }
                if (terminated) break;
            }
            if (!terminated) return fail(STATUS_INVALID_PARAMETER, 87);
        } else {
            if (wp > kMaxMessageChars) return fail(STATUS_INVALID_PARAMETER, 87);
            if (wp) {
                if ((lp & 1) ||
                    !writable_user_buffer(reinterpret_cast<const void*>(lp), wp * 2))
                    return fail(STATUS_ACCESS_VIOLATION, 998);
            }
        }
    }
    uint64_t result = 0;
    if (!SessionClient::instance().send_message(tf, call, result))
        return fail(STATUS_INVALID_HANDLE, 1400);
    if (msg == 0x000d && !call.text_w.empty())
        std::memcpy(reinterpret_cast<void*>(lp), call.text_w.data(), call.text_w.size() * 2);
    tf.x[0] = result;
    return STATUS_SUCCESS;
}
}

uint64_t dispatch_session_message(TrapFrame& tf, SessionMessage& call) {
    auto* win = Win32kState::instance().get_window(call.hwnd);
    if (!win) return 0;
    uint64_t lp = call.text_w.empty() ? call.lparam : reinterpret_cast<uint64_t>(call.text_w.data());
    uint64_t result = 0;
    if (win->wnd_proc > 0x10000ULL) {
        result = invoke_guest_wndproc(tf, win->wnd_proc, call.hwnd, call.msg, call.wparam, lp);
    } else if (call.msg == 0x000c) {
        result = 1;
    } else if (call.msg == 0x000d) {
        return utf8_to_utf16_buf(win->title, call.text_w.data(), call.text_w.size());
    } else if (call.msg == 0x000e) {
        std::vector<uint16_t> tmp(win->title.size() + 1);
        return utf8_to_utf16_buf(win->title, tmp.data(), tmp.size());
    }
    if (call.msg == 0x000c && result) {
        if (auto* current = Win32kState::instance().get_window(call.hwnd)) {
            const auto end = std::find(call.text_w.begin(), call.text_w.end(), 0);
            const auto len = static_cast<USHORT>((end - call.text_w.begin()) * 2);
            current->title = NtVfs::utf16_to_utf8({len, len, 0, lp});
            RemoteDisplayServer::instance().bump_revision();
        }
    }
    return result;
}

namespace {
thread_local uint64_t core_retry_hwnd = 0;

NTSTATUS sys_NtUserMessageCall(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wparam = arg_at(tf, 2);
    uint64_t lparam = arg_at(tf, 3);
    uint32_t fnid = static_cast<uint32_t>(arg_at(tf, 5) & 0xFFFFu);

    auto* win = Win32kState::instance().get_window(hwnd);
    if (win) trace_shell_window_message(*win, "message-call", msg, wparam);

    if (!win && fnid == 0x02B1u && hwnd > 0xffff && SessionClient::instance().is_connected()) {
        return send_remote_message(tf, hwnd, msg, wparam, lparam);
    }
    if (win && win->wnd_proc > 0x10000ULL &&
        (fnid == 0x02B1u || fnid == 0x02B2u || fnid == 0x02B3u ||
        fnid == 0x02B7u || fnid == 0x02B8u)) {
        Win32Callback call{};
        if (fnid == 0x02B3u) {
            auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
            if (info && !writable_user_buffer(info + 8, 8))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        }
        if (fnid == 0x02B8u && arg_at(tf, 4)) {
            const auto ptr = arg_at(tf, 4);
            if (!readable_user_buffer(reinterpret_cast<const void*>(ptr), 16))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
            std::memcpy(&call.proc, reinterpret_cast<const void*>(ptr), 8);
            std::memcpy(&call.data, reinterpret_cast<const void*>(ptr + 8), 8);
            call.sender_tid = current_guest_tid(tf);
            call.msg = {hwnd, msg, wparam, lparam, win->owner_tid};
            trace_callback(call, "send");
            if (!call.proc && call.data == 1 && !core_retry_hwnd &&
                msg == 0x0060u && wparam == 7 && !lparam &&
                Win32kState::instance().is_core_messaging_window(hwnd, call.sender_tid)) {
                core_retry_hwnd = hwnd;
                invoke_guest_wndproc(tf, win->wnd_proc, hwnd, msg, wparam, lparam);
                core_retry_hwnd = 0;
                return 1;
            }
            if (call.proc && win->owner_tid && win->owner_tid != call.sender_tid) {
                auto error = Win32kState::instance().queue_callback(call);
                if (error) return user_failure(tf, error, error == 1444 ? STATUS_INVALID_CID : STATUS_NO_MEMORY);
                return 1;
            }
        }
        if (!call.proc && (fnid == 0x02B7u || fnid == 0x02B8u) &&
            (msg == 0x0060u || (win->owner_tid != 0 &&
                win->owner_tid != current_guest_tid(tf)))) {
            static std::atomic_uint budget{1024};
            if (trace_queue_event(budget)) {
                std::fprintf(stderr,
                    "[ntkernel][MSGDEFER] tid=%u target=%u hwnd=0x%llx msg=0x%x "
                    "fnid=0x%x wp=0x%llx lp=0x%llx\n",
                    current_guest_tid(tf), win->owner_tid, static_cast<unsigned long long>(hwnd),
                    msg, fnid, static_cast<unsigned long long>(wparam),
                    static_cast<unsigned long long>(lparam));
            }
            Win32kState::instance().post_message(hwnd, msg, wparam, lparam, win->owner_tid);
            tf.x[0] = 1;
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        uint64_t wp = win->wnd_proc;
        if (msg == 0x000Cu && lparam > 0x10000ULL) {
            win->title = read_settext_lparam(lparam);
            RemoteDisplayServer::instance().bump_revision();
        }
        trace_wndproc_entry(tf, *win, wp, "message-call", msg, wparam);
        uint64_t res = invoke_guest_wndproc(tf, wp, hwnd, msg, wparam, lparam);
        if (fnid == 0x02B3u) {
            auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
            if (info) std::memcpy(info + 8, &res, 8);
            tf.x[0] = 1;
        } else if (fnid == 0x02B7u || fnid == 0x02B8u) {
            if (call.proc) {
                call.result = res;
                complete_callback(tf, call);
            }
            tf.x[0] = 1;
        } else {
            tf.x[0] = res;
        }
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }

    if (fnid == 0x029eu && msg == 0x000fu && win) {
        uint32_t tid = current_guest_tid(tf);
        if (win->owner_tid != tid || !window_dirty(win)) return 0;
        TrapFrame paint = tf;
        uint64_t hdc = begin_paint(paint, hwnd, nullptr);
        if (hdc) end_paint(paint, hwnd, hdc, tid, true);
        return 0;
    }

    if (msg >= 0x0132u && msg <= 0x0138u) {
        auto* dc = Win32kState::instance().get_gdi_object(wparam);
        bool is_window_bg = (msg == 0x0133u || msg == 0x0134u);
        if (dc) {
            dc->sync_from_dc_attr();
            dc->text_color = 0xFF000000u;
            dc->bk_color = is_window_bg ? 0xFFFFFFFFu : 0xFFF0F0F0u;
            dc->sync_to_dc_attr();
        }
        tf.x[0] = Win32kState::instance().get_sys_color_brush(is_window_bg ? 5 : 15);
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }

    if (msg == 0x000Bu) {
        if (win && wparam != 0) {
            win->visible = true;
            win->style |= 0x10000000u;
            if (win->wnd_struct) {
                std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x1C, &win->style, 4);
            }
            mark_window_dirty(win, true);
            if (win->wnd_proc > 0x10000ULL) {
                Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
            }
            queue_paint_descendants(hwnd);
            RemoteDisplayServer::instance().bump_revision();
        }
        return 0;
    }
    if (msg == 0x0047u && win && win->wnd_proc > 0x10000ULL && lparam > 0x10000ULL) {
        GuestWindowPos wp{};
        if (!readable_user_buffer(reinterpret_cast<const void*>(lparam), sizeof(wp)))
            return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        std::memcpy(&wp, reinterpret_cast<const void*>(lparam), sizeof(wp));
        uint64_t proc = win->wnd_proc;
        if (!(wp.flags & 0x0002u)) {
            uint64_t move_lp = ((static_cast<uint64_t>(static_cast<uint16_t>(win->y))) << 16) |
                static_cast<uint16_t>(win->x);
            invoke_guest_wndproc(tf, proc, hwnd, 0x0003u, 0, move_lp);
        }
        win = Win32kState::instance().get_window(hwnd);
        if (win && !(wp.flags & 0x0001u)) {
            uint64_t size_lp = ((static_cast<uint64_t>(win->h) & 0xFFFFULL) << 16) |
                (static_cast<uint64_t>(win->w) & 0xFFFFULL);
            invoke_guest_wndproc(tf, proc, hwnd, 0x0005u, 0, size_lp);
        }
        return 0;
    }
    if (msg == 0x0055u) {
        if (lparam == 3) {
            tf.x[0] = (win && win->is_ansi) ? 1ULL : 2ULL;
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        return 0;
    }
    if (msg == 0x0081u) return 1;
    if (msg == 0x0083u && win) {
        auto* rect = reinterpret_cast<GdiRect*>(lparam);
        if (!writable_user_buffer(rect, sizeof(*rect))) return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        if (!rect->empty()) *rect = inset_client_rect(*rect, Win32kState::instance().default_window_insets(*win));
        return 0;
    }
    if (msg == 0x0014u) {
        if (!win || win->hbr_background == 0) return 0;
        uint32_t col = 0xFFF0F0F0u;
        if (win->hbr_background <= 32) {
            int idx = static_cast<int>(win->hbr_background) - 1;
            if (idx == 5 || idx == 7 || idx == 20) col = 0xFFFFFFFFu;
            else if (idx == 15) col = 0xFFF0F0F0u;
            else if (idx == 1 || idx == 12) col = 0xFF808080u;
        } else if (auto* br = Win32kState::instance().get_gdi_object(win->hbr_background)) {
            col = br->color;
        }
        // NULL_BRUSH / HOLLOW_BRUSH has zero alpha; erase is a no-op.
        if ((col >> 24) == 0) return 1;
        win->ensure_canvas();
        std::fill(win->client_canvas.begin(), win->client_canvas.end(), col);
        return 1;
    }
    if (msg == 0x0084u) return 1;
    if (msg == 0x0086u) return 1;
    if (msg == 0x0010u && win) {
        if (win->destroyed || win->owner_tid != current_guest_tid(tf)) return 0;
        if (win->wnd_proc > 0x10000ULL) {
            invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0002u, 0, 0);
            invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0082u, 0, 0);
        }
        Win32kState::instance().destroy_window(hwnd);
        RemoteDisplayServer::instance().bump_revision();
        return 0;
    }
    if (msg == 0x0112u && (wparam & 0xFFF0ULL) == 0xF060ULL && win) {
        if (win->wnd_proc > 0x10000ULL) {
            invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0010u, 0, 0);
        }
        return 0;
    }

    if (msg == 0x000Cu && lparam > 0x10000ULL) {
        if (win) {
            win->title = read_settext_lparam(lparam);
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
        if (!writable_user_buffer(dst, max_chars * 2))
            return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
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
            if ((wparam && !writable_user_buffer(reinterpret_cast<const void*>(wparam), 4)) ||
                (lparam && !writable_user_buffer(reinterpret_cast<const void*>(lparam), 4)))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
            if (wparam) *reinterpret_cast<uint32_t*>(wparam) = static_cast<uint32_t>(win->sel_start);
            if (lparam) *reinterpret_cast<uint32_t*>(lparam) = static_cast<uint32_t>(win->sel_end);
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
            std::vector<uint16_t> tmp(1024);
            size_t written = utf8_to_utf16_buf(win->items[idx], tmp.data(), tmp.size());
            if (!writable_user_buffer(reinterpret_cast<const void*>(lparam), (written + 1) * 2))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
            std::memcpy(reinterpret_cast<void*>(lparam), tmp.data(), (written + 1) * 2);
            return static_cast<NTSTATUS>(written);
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

        if ((msg == 0x1061u || msg == 0x101Bu) &&
            readable_user_buffer(reinterpret_cast<const void*>(lparam), 0x18)) {
            const auto* col = reinterpret_cast<const uint8_t*>(lparam);
            int32_t cx = 140;
            uint64_t psz = 0;
            std::memcpy(&cx, col + 0x08, 4);
            std::memcpy(&psz, col + 0x10, 8);
            Win32ListViewColumn c{};
            c.width = (cx > 24) ? cx : 140;
            c.text = (msg == 0x1061u) ? read_utf16_raw_va(psz, 256)
                : read_ansi_raw_va(psz, 1024);
            size_t idx = std::min<size_t>(wparam, win->lv_columns.size());
            win->lv_columns.insert(win->lv_columns.begin() + static_cast<ptrdiff_t>(idx), std::move(c));
            RemoteDisplayServer::instance().bump_revision();
            return static_cast<NTSTATUS>(idx);
        }
        if ((msg == 0x104Du || msg == 0x104Cu || msg == 0x1074u) &&
            readable_user_buffer(reinterpret_cast<const void*>(lparam), 0x20)) {
            const auto* lvi = reinterpret_cast<const uint8_t*>(lparam);
            int32_t item_idx = 0, sub_idx = 0;
            uint64_t psz = 0;
            std::memcpy(&item_idx, lvi + 0x04, 4);
            std::memcpy(&sub_idx, lvi + 0x08, 4);
            std::memcpy(&psz, lvi + 0x18, 8);
            if (msg == 0x1074u) item_idx = static_cast<int32_t>(wparam);
            if (item_idx < 0) item_idx = 0;
            if (sub_idx < 0) sub_idx = 0;
            if (psz > 0x10000ULL && !readable_user_buffer(reinterpret_cast<const void*>(psz), 2))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
            std::string text = (psz > 0x10000ULL) ? read_utf16_raw_va(psz, 512) : std::string();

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
            if (psz > 0x10000ULL) win->lv_rows[r][c] = text;
            RemoteDisplayServer::instance().bump_revision();
            return item_idx;
        }
        if (msg == 0x1004u) return static_cast<NTSTATUS>(win->lv_rows.size());
        if (msg == 0x1009u) { win->lv_rows.clear(); return 1; }

        if (msg == 0x1132u &&
            readable_user_buffer(reinterpret_cast<const void*>(lparam), 0x30)) {
            const auto* tvis = reinterpret_cast<const uint8_t*>(lparam);
            uint64_t h_parent = 0, psz = 0;
            std::memcpy(&h_parent, tvis + 0x00, 8);
            std::memcpy(&psz, tvis + 0x28, 8);
            if (psz > 0x10000ULL && !readable_user_buffer(reinterpret_cast<const void*>(psz), 2))
                return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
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
        old_val = Win32kState::instance().set_window_proc(hwnd, new_val, is_ansi != 0);
        const uint64_t guest_proc = wndproc_probe_address(tf, *win, new_val);
        std::memcpy(ws + 0x78, &guest_proc, sizeof(guest_proc));
        ws[0x12] = (new_val != 0) ? (is_ansi ? 0x08u : 0x00u) : 0x04u;
    } else if (index == -6) {
        old_val = win->hinstance;
        win->hinstance = new_val;
        std::memcpy(ws + 0x20, &new_val, 8);
    } else if (index == -8) {
        if (win->style & 0x40000000u) {
            old_val = Win32kState::instance().reparent_window(hwnd, new_val);
        } else {
            old_val = win->owner_hwnd;
            win->owner_hwnd = new_val;
        }
    } else if (index == -12) {
        old_val = win->menu_or_id;
        win->menu_or_id = new_val;
        std::memcpy(ws + 0x140, &win->menu_or_id, 8);
    } else if (index == -16) {
        old_val = win->style;
        win->style = static_cast<uint32_t>(new_val);
        bool was_vis = win->visible;
        win->visible = (win->style & 0x10000000u) != 0;
        std::memcpy(ws + 0x1C, &win->style, 4);
        if (!was_vis && win->visible && win->w > 0 && win->h > 0) {
            mark_window_dirty(win, true);
            if (win->wnd_proc > 0x10000ULL) {
                Win32kState::instance().post_message(hwnd, 0x000Fu, 0, 0);
            }
        }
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
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    const uint64_t key_arg = arg_at(tf, 1);
    std::string key = prop_key_from_arg(key_arg);
    if (!win || key.empty()) return 0;
    if (key_arg > 0xFFFFULL) add_global_atom(key);
    win->props[key] = arg_at(tf, 2);
    return 1;
}

NTSTATUS sys_NtUserInitThreadCoreMessagingIocp2(TrapFrame& tf) {
    auto* out_mode = reinterpret_cast<uint32_t*>(arg_at(tf, 1));
    if (out_mode && !writable_user_buffer(out_mode, 4))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (out_mode) *out_mode = 0;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::IoCompletion;
    obj->name = "\\CoreMessagingIocp";
    HANDLE h = ObjectManager::instance().insert(std::move(obj));
    tf.x[0] = h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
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
        win->title = read_settext_lparam(text);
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
    uint64_t target = arg_at(tf, 0);
    auto& w32 = Win32kState::instance();
    uint64_t prev = w32.focused_hwnd();
    w32.set_focus(target);
    if (prev != target) {
        if (prev != 0) {
            if (auto* pw = w32.get_window(prev); pw && pw->wnd_proc > 0x10000ULL) {
                invoke_guest_wndproc(tf, pw->wnd_proc, prev, 0x0008u, target, 0);
            }
        }
        if (target != 0) {
            if (auto* tw = w32.get_window(target); tw && tw->wnd_proc > 0x10000ULL) {
                invoke_guest_wndproc(tf, tw->wnd_proc, target, 0x0007u, prev, 0);
            }
        }
    }
    tf.x[0] = prev;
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
    if (!menu || !readable_user_buffer(reinterpret_cast<const void*>(lpmii_va), 0x40)) return 0;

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

    Win32kState::instance().sync_menu_struct(hmenu);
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
            Win32kState::instance().sync_menu_struct(arg_at(tf, 0));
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
            Win32kState::instance().sync_menu_struct(arg_at(tf, 0));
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
            Win32kState::instance().sync_menu_struct(arg_at(tf, 0));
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
    if (!pt || !writable_user_buffer(pt, 8)) return 0;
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
    if (!data_va || cb_data == 0 ||
        !readable_user_buffer(reinterpret_cast<const void*>(data_va), cb_data)) return 0;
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
    if (out_cb_va && !writable_user_buffer(reinterpret_cast<const void*>(out_cb_va), 4))
        return STATUS_ACCESS_VIOLATION;
    const bool too_small = !dst_va || cb_dst < blob->size();
    if (dst_va) {
        if (too_small) {
            if (cb_dst > 0 && !writable_user_buffer(reinterpret_cast<const void*>(dst_va), cb_dst))
                return STATUS_ACCESS_VIOLATION;
        } else if (!blob->empty() &&
            !writable_user_buffer(reinterpret_cast<const void*>(dst_va), blob->size())) {
            return STATUS_ACCESS_VIOLATION;
        }
    }
    if (out_cb_va) {
        uint32_t total = static_cast<uint32_t>(blob->size());
        std::memcpy(reinterpret_cast<void*>(out_cb_va), &total, 4);
    }
    if (too_small) {
        if (dst_va && cb_dst > 0) {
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
    uint64_t res = Win32kState::instance().set_clipboard_data(fmt, data);
    if (SessionClient::instance().is_connected()) {
        if (const auto* blob = Win32kState::instance().find_clipboard_mem(data)) {
            SessionClient::instance().set_clipboard(fmt, blob->data(), blob->size());
        }
    }
    tf.x[0] = res;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetClipboardData(TrapFrame& tf) {
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 0));
    uint64_t out_param = arg_at(tf, 1);
    if (out_param && !writable_user_buffer(reinterpret_cast<const void*>(out_param), 16))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    uint64_t data = Win32kState::instance().get_clipboard_data(fmt);
    if (SessionClient::instance().is_connected()) {
        std::vector<uint8_t> remote_blob;
        if (SessionClient::instance().get_clipboard(fmt, remote_blob) && !remote_blob.empty()) {
            data = Win32kState::instance().convert_clipboard_mem(remote_blob.data(), remote_blob.size());
            Win32kState::instance().set_clipboard_data(fmt, data);
        }
    }
    if (out_param) {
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
    if (Win32kState::instance().is_clipboard_format_available(fmt)) return 1;
    if (SessionClient::instance().is_connected()) {
        std::vector<uint8_t> tmp;
        if (SessionClient::instance().get_clipboard(fmt, tmp) && !tmp.empty()) return 1;
    }
    return 0;
}

NTSTATUS sys_NtUserSetScrollInfo(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    int32_t bar = static_cast<int32_t>(arg_at(tf, 1));
    uint64_t lpsi = arg_at(tf, 2);
    if (!win || !readable_user_buffer(reinterpret_cast<const void*>(lpsi), 24)) return 0;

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
    if (psbi && !writable_user_buffer(reinterpret_cast<const void*>(psbi), 60))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (psbi) {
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
    uint64_t lookup = arg_at(tf, 2);
    uint32_t type = 0;
    if (readable_user_buffer(reinterpret_cast<const void*>(lookup), 12)) {
        std::memcpy(&type, reinterpret_cast<const void*>(lookup + 8), sizeof(type));
    }
    // RT_CURSOR, not IMAGE_CURSOR
    tf.x[0] = type == 1 ? Win32kState::instance().default_cursor_handle() : 0;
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
    if (!pt || !writable_user_buffer(pt, 8)) return 0;
    pt[0] = Win32kState::instance().cursor_x();
    pt[1] = Win32kState::instance().cursor_y();
    return 1;
}

struct Win32IconData {
    uint64_t hbm_mask = 0;
    uint64_t hbm_color = 0;
    int32_t cx = 16;
    int32_t cy = 16;
};

std::mutex g_icon_mu;
std::unordered_map<uint64_t, Win32IconData> g_icons;
std::atomic<uint64_t> g_next_icon{0x00030001ULL};

NTSTATUS sys_NtUserCreateEmptyCursorObject(TrapFrame& tf) {
    uint64_t h = g_next_icon.fetch_add(1, std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(g_icon_mu);
        g_icons[h] = Win32IconData{};
    }
    tf.x[0] = h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetCursorIconDataEx(TrapFrame& tf) {
    uint64_t hcur = arg_at(tf, 0);
    uint64_t cd_va = arg_at(tf, 3);
    if (!cd_va) return 1;
    if (!readable_user_buffer(reinterpret_cast<const void*>(cd_va), 0x5C))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    const auto* cd = reinterpret_cast<const uint8_t*>(cd_va);
    Win32IconData ic{};
    std::memcpy(&ic.hbm_mask, cd + 0x20, 8);
    std::memcpy(&ic.hbm_color, cd + 0x28, 8);
    int32_t cx = 0, cy = 0;
    std::memcpy(&cx, cd + 0x54, 4);
    std::memcpy(&cy, cd + 0x58, 4);
    if (cx > 0 && cx <= 256) ic.cx = cx;
    if (cy > 0 && cy <= 512) ic.cy = (cy == cx * 2) ? cx : cy;
    {
        std::lock_guard<std::mutex> lk(g_icon_mu);
        g_icons[hcur] = ic;
    }
    return 1;
}

NTSTATUS sys_NtUserGetIconSize(TrapFrame& tf) {
    uint64_t hcur = arg_at(tf, 0);
    auto* out_w = reinterpret_cast<int32_t*>(arg_at(tf, 2));
    auto* out_h = reinterpret_cast<int32_t*>(arg_at(tf, 3));
    if ((out_w && !writable_user_buffer(out_w, 4)) ||
        (out_h && !writable_user_buffer(out_h, 4)))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    int32_t w = 16, h = 16;
    {
        std::lock_guard<std::mutex> lk(g_icon_mu);
        auto it = g_icons.find(hcur);
        if (it != g_icons.end()) {
            w = it->second.cx;
            h = it->second.cy;
        }
    }
    if (out_w) *out_w = w;
    if (out_h) *out_h = h * 2;
    return 1;
}

NTSTATUS sys_NtUserGetIconInfo(TrapFrame& tf) {
    uint64_t hcur = arg_at(tf, 0);
    uint64_t pii = arg_at(tf, 1);
    if (pii && !writable_user_buffer(reinterpret_cast<const void*>(pii), 32))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (pii) {
        uint64_t hbm_mask = 0;
        uint64_t hbm_color = 0;
        {
            std::lock_guard<std::mutex> lk(g_icon_mu);
            auto it = g_icons.find(hcur);
            if (it != g_icons.end()) {
                hbm_mask = it->second.hbm_mask;
                hbm_color = it->second.hbm_color;
            }
        }
        uint64_t out_mask = hbm_mask ? Win32kState::instance().clone_bitmap(hbm_mask) : 0;
        uint64_t out_color = hbm_color ? Win32kState::instance().clone_bitmap(hbm_color) : 0;
        if (hbm_mask && !out_mask) out_mask = hbm_mask;
        if (hbm_color && !out_color) out_color = hbm_color;
        auto* out = reinterpret_cast<uint8_t*>(pii);
        std::memset(out, 0, 32);
        uint32_t f_icon = 1;
        std::memcpy(out + 0, &f_icon, 4);
        std::memcpy(out + 16, &out_mask, 8);
        std::memcpy(out + 24, &out_color, 8);
    }
    return 1;
}

NTSTATUS sys_NtUserDrawIconEx(TrapFrame& tf) {
    flush_dc_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int x_dst = static_cast<int>(arg_at(tf, 1));
    int y_dst = static_cast<int>(arg_at(tf, 2));
    uint64_t hicon = arg_at(tf, 3);
    int dw = static_cast<int>(arg_at(tf, 4));
    int dh = static_cast<int>(arg_at(tf, 5));
    if (!dc) return 1;

    Win32IconData ic{};
    {
        std::lock_guard<std::mutex> lk(g_icon_mu);
        auto it = g_icons.find(hicon);
        if (it == g_icons.end()) return 1;
        ic = it->second;
    }
    if (dw <= 0) dw = ic.cx;
    if (dh <= 0) dh = ic.cy;

    bool mask = (arg_at(tf, 8) & 3) == 1;
    auto src_bmp = Win32kState::instance().get_bitmap(mask ? ic.hbm_mask : ic.hbm_color);
    if (!src_bmp || src_bmp->width <= 0 || src_bmp->height <= 0) return 0;
    int source_height = mask ? std::min(ic.cy, src_bmp->height) : src_bmp->height;
    src_bmp->sync_from_dib();
    if (src_bmp->pixels.empty()) return 1;

    uint32_t* dst_px = nullptr;
    int dst_w = 0, dst_h = 0;
    std::shared_ptr<GdiObject> dst_bmp_obj;
    if (dc->sel_bmp) {
        if (auto bm = Win32kState::instance().get_bitmap(dc->sel_bmp)) {
            if (bm->width > 0 && bm->height > 0) {
                bm->sync_from_dib();
                if (bm->pixels.size() != static_cast<size_t>(bm->width) * bm->height) {
                    bm->pixels.assign(static_cast<size_t>(bm->width) * bm->height, 0x00000000u);
                }
                dst_px = bm->pixels.data();
                dst_w = bm->width;
                dst_h = bm->height;
                dst_bmp_obj = bm;
            }
        }
    } else if (dc->hwnd) {
        if (auto* win = Win32kState::instance().get_window(dc->hwnd)) {
            win->ensure_canvas();
            dst_px = win->client_canvas.data();
            dst_w = win->w;
            dst_h = win->h;
        }
    }
    if (!dst_px) return 1;
    auto clip = dc->clip();

    for (int py = 0; py < dh; ++py) {
        int ty = y_dst + py;
        if (ty < 0 || ty >= dst_h) continue;
        int sy = (py * source_height) / dh;
        for (int px = 0; px < dw; ++px) {
            int tx = x_dst + px;
            if (tx < 0 || tx >= dst_w || (clip && !clip->contains(tx, ty))) continue;
            int sx = (px * src_bmp->width) / dw;
            uint32_t sp = src_bmp->pixels[static_cast<size_t>(sy) * src_bmp->width + sx];
            uint32_t a = (sp >> 24) & 0xFFu;
            if (a == 0) continue;
            if (dst_bmp_obj) {
                dst_px[static_cast<size_t>(ty) * dst_w + tx] = sp;
            } else if (a == 255u) {
                dst_px[static_cast<size_t>(ty) * dst_w + tx] = sp;
            } else {
                uint32_t dp = dst_px[static_cast<size_t>(ty) * dst_w + tx];
                uint32_t inv = 255u - a;
                uint32_t r = (((sp >> 16) & 0xFFu) * a + ((dp >> 16) & 0xFFu) * inv) / 255u;
                uint32_t g = (((sp >> 8) & 0xFFu) * a + ((dp >> 8) & 0xFFu) * inv) / 255u;
                uint32_t b = ((sp & 0xFFu) * a + (dp & 0xFFu) * inv) / 255u;
                dst_px[static_cast<size_t>(ty) * dst_w + tx] = 0xFF000000u | (r << 16) | (g << 8) | b;
            }
        }
    }
    if (dst_bmp_obj) dst_bmp_obj->sync_to_dib();
    return 1;
}

NTSTATUS sys_NtUserDestroyCursor(TrapFrame& tf) {
    std::lock_guard<std::mutex> lk(g_icon_mu);
    g_icons.erase(arg_at(tf, 0));
    return 1;
}

NTSTATUS sys_NtUserLoadCursorsAndIcons(TrapFrame& /*tf*/) { return 1; }

REGISTER_NT_SYSCALL(NtUserTranslateMessage, 0x100B, sys_NtUserTranslateMessage);
REGISTER_NT_SYSCALL(NtUserGetProp, 0x100C, sys_NtUserGetProp);
REGISTER_NT_SYSCALL(NtUserPostMessage, 0x100D, sys_NtUserPostMessage);
REGISTER_NT_SYSCALL(NtUserSetCursor, 0x1018, sys_NtUserSetCursor);
REGISTER_NT_SYSCALL(NtUserGetProcessWindowStation, 0x101F, sys_NtUserGetProcessWindowStation);
REGISTER_NT_SYSCALL(NtUserGetObjectInformation, 0x1065, sys_NtUserGetObjectInformation);
REGISTER_NT_SYSCALL(NtUserGetThreadDesktop, 0x107B, sys_NtUserGetThreadDesktop);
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
REGISTER_NT_SYSCALL(NtUserGetIconSize, 0x1080, sys_NtUserGetIconSize);
REGISTER_NT_SYSCALL(NtUserGetDCEx, 0x108A, sys_NtUserGetDC);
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
REGISTER_NT_SYSCALL(NtUserGetWindowDC, 0x105E, sys_NtUserGetWindowDC);
REGISTER_NT_SYSCALL(NtUserReleaseDC, 0x1111, sys_NtUserReleaseDC);
REGISTER_NT_SYSCALL(NtUserBeginPaint, 0x1112, sys_NtUserBeginPaint);
REGISTER_NT_SYSCALL(NtUserEndPaint, 0x1113, sys_NtUserEndPaint);
REGISTER_NT_SYSCALL(NtUserPeekMessage, 0x1114, sys_NtUserPeekMessage);
REGISTER_NT_SYSCALL(NtUserGetMessage, 0x1115, sys_NtUserGetMessage);
REGISTER_NT_SYSCALL(NtUserWaitMessage, 0x1116, sys_NtUserWaitMessage);
REGISTER_NT_SYSCALL(NtUserMsgWaitForMultipleObjectsEx, 0x14CC, sys_NtUserMsgWaitForMultipleObjectsEx);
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

NTSTATUS sys_NtUserFindWindowEx(TrapFrame& tf) {
    uint64_t parent = arg_at(tf, 0);
    uint64_t after = arg_at(tf, 1);
    std::string cls_want = read_large_string_or_atom(arg_at(tf, 2));
    std::string title_want = read_large_string_or_atom(arg_at(tf, 3));
    auto lower_s = [](std::string s) {
        for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return s;
    };
    cls_want = lower_s(cls_want);
    title_want = lower_s(title_want);

    bool seen_after = (after == 0);
    uint64_t found = 0;
    auto& w32 = Win32kState::instance();
    for (uint64_t h : w32.window_order()) {
        if (!seen_after) {
            if (h == after) seen_after = true;
            continue;
        }
        auto* w = w32.get_window(h);
        if (!w) continue;
        if (parent != 0 && w->parent != parent) continue;
        if (parent == 0 && w->parent != 0) continue;
        if (!cls_want.empty() && lower_s(w->class_name) != cls_want) continue;
        if (!title_want.empty() && lower_s(w->title) != title_want) continue;
        found = h;
        break;
    }
    if (found == 0 && parent == 0 && SessionClient::instance().is_connected()) {
        found = SessionClient::instance().find_window(cls_want, title_want);
    }
    tf.x[0] = found;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetForegroundWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    if (hwnd != 0) {
        Win32kState::instance().set_focus(hwnd);
        if (SessionClient::instance().is_connected()) {
            SessionClient::instance().raise_focus(hwnd);
        }
    }
    return 1;
}

struct Win32AccelEntry {
    uint8_t f_virt;
    uint8_t pad;
    uint16_t key;
    uint16_t cmd;
};

std::mutex g_accel_mu;
std::unordered_map<uint64_t, std::vector<Win32AccelEntry>> g_accels;

NTSTATUS sys_NtUserCreateAcceleratorTable(TrapFrame& tf) {
    static std::atomic<uint64_t> next_accel{0x00010000ULL};
    uint64_t tbl_va = arg_at(tf, 0);
    int count = static_cast<int>(arg_at(tf, 1));
    if (tbl_va && count > 0 && count <= 4096 &&
        !readable_user_buffer(reinterpret_cast<const void*>(tbl_va),
            static_cast<size_t>(count) * sizeof(Win32AccelEntry)))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    uint64_t h = next_accel.fetch_add(1, std::memory_order_relaxed);
    if (tbl_va && count > 0 && count <= 4096) {
        std::vector<Win32AccelEntry> entries(static_cast<size_t>(count));
        std::memcpy(entries.data(), reinterpret_cast<const void*>(tbl_va),
            static_cast<size_t>(count) * sizeof(Win32AccelEntry));
        std::lock_guard<std::mutex> lk(g_accel_mu);
        g_accels[h] = std::move(entries);
    }
    tf.x[0] = h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDestroyAcceleratorTable(TrapFrame& tf) {
    uint64_t haccel = arg_at(tf, 0);
    if (!haccel) return 0;
    std::lock_guard<std::mutex> lk(g_accel_mu);
    return g_accels.erase(haccel) ? 1 : 0;
}

NTSTATUS sys_NtUserTranslateAccelerator(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t haccel = arg_at(tf, 1);
    uint64_t msg_va = arg_at(tf, 2);
    if (!readable_user_buffer(reinterpret_cast<const void*>(msg_va), 48)) return 0;

    const auto* buf = reinterpret_cast<const uint8_t*>(msg_va);
    uint32_t msg = 0;
    uint64_t wparam = 0;
    std::memcpy(&msg, buf + 0x08, 4);
    std::memcpy(&wparam, buf + 0x10, 8);
    if (msg != 0x0100u && msg != 0x0104u && msg != 0x0102u && msg != 0x0106u) return 0;

    std::vector<Win32AccelEntry> entries;
    {
        std::lock_guard<std::mutex> lk(g_accel_mu);
        auto it = g_accels.find(haccel);
        if (it == g_accels.end()) return 0;
        entries = it->second;
    }

    auto& w32 = Win32kState::instance();
    bool ctrl = w32.is_key_down(0x11);
    bool shift = w32.is_key_down(0x10);
    bool alt = w32.is_key_down(0x12) || msg == 0x0104u || msg == 0x0106u;
    uint16_t key = static_cast<uint16_t>(wparam & 0xFFFFu);

    for (const auto& e : entries) {
        bool is_vk = (e.f_virt & 0x01u) != 0;
        bool want_shift = (e.f_virt & 0x04u) != 0;
        bool want_ctrl = (e.f_virt & 0x08u) != 0;
        bool want_alt = (e.f_virt & 0x10u) != 0;
        bool matched = false;
        if (is_vk) {
            if ((msg == 0x0100u || msg == 0x0104u) && e.key == key &&
                ctrl == want_ctrl && shift == want_shift && alt == want_alt) {
                matched = true;
            }
        } else {
            if ((msg == 0x0102u || msg == 0x0106u) && e.key == key &&
                alt == want_alt && !ctrl) {
                matched = true;
            }
        }
        if (matched) {
            if (auto* win = w32.get_window(hwnd); win && win->wnd_proc > 0x10000ULL) {
                invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0111u,
                    (1ULL << 16) | e.cmd, 0);
            }
            return 1;
        }
    }
    return 0;
}

NTSTATUS sys_NtUserKillTimer(TrapFrame& tf) {
    const auto hwnd = arg_at(tf, 0);
    const auto id = arg_at(tf, 1);
    const bool killed = Win32kState::instance().kill_timer(hwnd, id);
    static std::atomic_uint budget{256};
    trace_core_timer(tf, budget, "cancel", hwnd, id, killed, 0);
    return killed ? 1 : 0;
}

NTSTATUS sys_NtUserValidateTimerCallback(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserGetMessagePos(TrapFrame& tf) {
    tf.x[0] = last_message_pos;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetProcessDefaultLayout(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint32_t*>(arg_at(tf, 0));
    if (out && !writable_user_buffer(out, 4))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (out) *out = 0;
    return 1;
}

NTSTATUS sys_NtUserIsTopLevelWindow(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    return (win && win->parent == 0) ? 1 : 0;
}

NTSTATUS sys_NtUserIsWindowBroadcastingDpiToChildren(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtUserEnableChildWindowDpiMessage(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserGetDoubleClickTime(TrapFrame& /*tf*/) { return 500; }
NTSTATUS sys_NtUserTransformRect(TrapFrame& /*tf*/) { return 1; }

constexpr uint64_t keyboard_layout = 0x08040804;
constexpr char16_t keyboard_layout_name[] = u"00000804";

NTSTATUS sys_NtUserGetKeyboardLayout(TrapFrame& tf) {
    tf.x[0] = keyboard_layout;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetKeyboardLayoutList(TrapFrame& tf) {
    auto count = static_cast<int32_t>(arg_at(tf, 0));
    if (count < 0) return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
    if (count) {
        auto dest = arg_at(tf, 1);
        if (!user_buffer(dest, sizeof(keyboard_layout), PROT_WRITE))
            return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
        std::memcpy(reinterpret_cast<void*>(dest), &keyboard_layout, sizeof(keyboard_layout));
    }
    return 1;
}

NTSTATUS sys_NtUserGetKeyboardLayoutName(TrapFrame& tf) {
    auto address = arg_at(tf, 0);
    UNICODE_STRING name{};
    if (!user_buffer(address, sizeof(name), PROT_READ) ||
        !user_buffer(address, sizeof(name.Length), PROT_WRITE))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    std::memcpy(&name, reinterpret_cast<const void*>(address), sizeof(name));
    if (name.MaximumLength < sizeof(keyboard_layout_name))
        return user_failure(tf, 122, STATUS_BUFFER_TOO_SMALL);
    if (!user_buffer(name.Buffer, sizeof(keyboard_layout_name), PROT_WRITE))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    std::memcpy(reinterpret_cast<void*>(name.Buffer), keyboard_layout_name,
        sizeof(keyboard_layout_name));
    name.Length = sizeof(keyboard_layout_name) - sizeof(char16_t);
    std::memcpy(reinterpret_cast<void*>(address), &name.Length, sizeof(name.Length));
    return 1;
}

NTSTATUS sys_NtUserActivateKeyboardLayout(TrapFrame& tf) {
    const auto target = arg_at(tf, 0);
    const auto flags = static_cast<ULONG>(arg_at(tf, 1));
    if (target <= 1 || (flags & ~0x80u))
        return user_failure(tf, 50, STATUS_NOT_SUPPORTED);
    if (target != keyboard_layout) return user_failure(tf, 1457, STATUS_INVALID_HANDLE);
    return sys_NtUserGetKeyboardLayout(tf);
}

NTSTATUS sys_NtUserBeginDeferWindowPos(TrapFrame& tf) {
    static std::atomic<uint64_t> next_hdwp{0x00020000ULL};
    tf.x[0] = next_hdwp.fetch_add(1, std::memory_order_relaxed);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDeferWindowPosAndBand(TrapFrame& tf) {
    uint64_t hdwp = arg_at(tf, 0);
    uint64_t hwnd = arg_at(tf, 1);
    uint64_t after = arg_at(tf, 2);
    int32_t x = static_cast<int32_t>(arg_at(tf, 3));
    int32_t y = static_cast<int32_t>(arg_at(tf, 4));
    int32_t cx = static_cast<int32_t>(arg_at(tf, 5));
    int32_t cy = static_cast<int32_t>(arg_at(tf, 6));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 7));
    apply_window_pos_change(tf, hwnd, after, x, y, cx, cy, flags, false);
    tf.x[0] = hdwp;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserEndDeferWindowPosEx(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserGetTopLevelWindow(TrapFrame& tf) {
    uint64_t h = arg_at(tf, 0);
    for (int depth = 0; depth < 32; ++depth) {
        auto* w = Win32kState::instance().get_window(h);
        if (!w || w->parent == 0) break;
        h = w->parent;
    }
    tf.x[0] = h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserIsChildWindowDpiMessageEnabled(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtUserRegisterTouchHitTestingWindow(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserSetTimer(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t id = arg_at(tf, 1);
    uint32_t elapse = static_cast<uint32_t>(arg_at(tf, 2));
    uint64_t proc = arg_at(tf, 3);
    tf.x[0] = Win32kState::instance().set_timer(hwnd, id, elapse, proc, current_guest_tid(tf));
    static std::atomic_uint budget{256};
    trace_core_timer(tf, budget, "arm", hwnd, id, tf.x[0], proc);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserWindowFromDC(TrapFrame& tf) {
    tf.x[0] = Win32kState::instance().window_from_dc(arg_at(tf, 0));
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

void erase_update_region(TrapFrame& tf, Win32Window* win) {
    uint32_t tid = current_guest_tid(tf);
    if (!win->erase_pending || win->owner_tid != tid || win->wnd_proc <= 0x10000ULL) return;
    uint64_t hwnd = win->hwnd;
    uint64_t hdc = create_paint_dc(hwnd, tid, true);
    if (!hdc) return;
    win->erase_pending = false;
    uint64_t erased = invoke_guest_wndproc(tf, win->wnd_proc, hwnd, 0x0014u, hdc, 0);
    flush_dc_batch(tf, hdc);
    Win32kState::instance().release_paint_dc(hwnd, hdc, tid, true);
    win = Win32kState::instance().get_window(hwnd);
    if (!erased && window_dirty(win)) win->erase_pending = true;
}

NTSTATUS sys_NtUserGetUpdateRgn(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    auto* hrgn = Win32kState::instance().get_gdi_object(arg_at(tf, 1));
    bool erase = (arg_at(tf, 2) != 0);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!hrgn || hrgn->type != 4 || !win || win->destroyed) return 0;
    bool dirty = window_dirty(win) && win->w > 0 && win->h > 0;
    if (!hrgn->set_region_rect(0, 0, dirty ? win->w : 0, dirty ? win->h : 0)) return 0;
    if (dirty && erase) erase_update_region(tf, win);
    return dirty ? 2 : 1;
}

NTSTATUS sys_NtUserGetClassIcoCur(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtUserSetShellChangeNotifyHWND(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetWindowMessageCapability(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetWindowCompositionTransition(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetGestureConfig(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetBrokeredForeground(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserRegisterPrecisionTouchpadWindow(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserEnableWindowResizeOptimization(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserEnableMouseInputForCursorSuppression(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserEnableMouseInPointer(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDdeInitialize(TrapFrame& /*tf*/) { return 0; }

NTSTATUS sys_NtUserGetUpdateRect(TrapFrame& tf) {
    auto* win = Win32kState::instance().get_window(arg_at(tf, 0));
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (rc && !writable_user_buffer(rc, 16))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (window_dirty(win)) {
        if (rc) { rc[0] = 0; rc[1] = 0; rc[2] = win->w; rc[3] = win->h; }
        if (arg_at(tf, 2)) erase_update_region(tf, win);
        return 1;
    }
    if (rc) { rc[0] = 0; rc[1] = 0; rc[2] = 0; rc[3] = 0; }
    return 0;
}

NTSTATUS sys_NtUserValidateRect(TrapFrame& tf) {
    if (auto* win = Win32kState::instance().get_window(arg_at(tf, 0))) {
        mark_window_dirty(win, false);
    }
    return 1;
}

NTSTATUS sys_NtUserSelectPalette(TrapFrame& tf) {
    tf.x[0] = arg_at(tf, 1);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetDpiForMonitor(TrapFrame& tf) {
    auto* dx = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    auto* dy = reinterpret_cast<uint32_t*>(arg_at(tf, 3));
    if ((dx && !writable_user_buffer(dx, 4)) || (dy && !writable_user_buffer(dy, 4)))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    if (dx) *dx = 96;
    if (dy) *dy = 96;
    return 1;
}

NTSTATUS sys_NtUserSetWinEventHook(TrapFrame& tf) {
    static std::atomic<uint64_t> next_hook{0x00040001ULL};
    tf.x[0] = next_hook.fetch_add(1, std::memory_order_relaxed);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserUnhookWinEvent(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserModifyUserStartupInfoFlags(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtUserGetAncestor(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 1));
    auto& w32 = Win32kState::instance();
    auto* win = w32.get_window(hwnd);
    uint64_t res = 0;
    if (win) {
        if (flags == 1) {
            res = win->parent;
        } else if (flags == 2 || flags == 3) {
            uint64_t cur = hwnd;
            for (int depth = 0; depth < 64; ++depth) {
                auto* cw = w32.get_window(cur);
                if (!cw || cw->parent == 0) break;
                cur = cw->parent;
            }
            res = cur;
        }
    }
    tf.x[0] = res;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserEnableWindow(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    bool enable = (arg_at(tf, 1) != 0);
    auto* win = Win32kState::instance().get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    uint32_t was_disabled = (win->style & 0x08000000u) ? 1u : 0u;
    if (enable) win->style &= ~0x08000000u;
    else win->style |= 0x08000000u;
    if (win->wnd_struct) {
        std::memcpy(reinterpret_cast<uint8_t*>(win->wnd_struct) + 0x1C, &win->style, 4);
    }
    tf.x[0] = was_disabled;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetWindowPlacement(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    const auto* wp = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    auto& w32 = Win32kState::instance();
    auto* win = w32.get_window(hwnd);
    if (!win) return user_failure(tf, 1400, STATUS_INVALID_HANDLE);
    if (!wp || !readable_user_buffer(wp, 44))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    uint32_t in_len = 0;
    std::memcpy(&in_len, wp, sizeof(in_len));
    if (in_len != 44) {
        std::fprintf(stderr, "[ntkernel] NtUserSetWindowPlacement invalid length %u\n", in_len);
        return user_failure(tf, 87, STATUS_INVALID_PARAMETER);
    }
    int32_t rc[4] = {0, 0, 0, 0};
    std::memcpy(rc, wp + 28, 16);
    if (rc[2] > rc[0] && rc[3] > rc[1]) {
        win->x = rc[0];
        win->y = rc[1];
        win->resize_client(rc[2] - rc[0], rc[3] - rc[1]);
        w32.sync_window_rects(hwnd);
    }
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetWindowCompositionAttribute(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetProgmanWindow(TrapFrame& tf) {
    Win32kState::instance().set_progman_hwnd(arg_at(tf, 0));
    return 1;
}
NTSTATUS sys_NtUserSetShellWindowEx(TrapFrame& tf) {
    Win32kState::instance().set_shell_hwnd(arg_at(tf, 0));
    return 1;
}
NTSTATUS sys_NtUserSetTaskmanWindow(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserRegisterShellHookWindow(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserRegisterHotKey(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetLayeredWindowAttributes(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserSetChildWindowNoActivate(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserGhostWindowFromHungWindow(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtUserGetCaretBlinkTime(TrapFrame& /*tf*/) { return 530; }
NTSTATUS sys_NtUserChangeWindowMessageFilterEx(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDrainThreadCoreMessagingCompletions2(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserScheduleDispatchNotification(TrapFrame& tf) {
    static const bool timer_experiment = [] {
        const char* value = std::getenv("WINDROID_COREMSG_TIMER");
        return value && std::strcmp(value, "1") == 0;
    }();
    const uint64_t hwnd = arg_at(tf, 0);
    const bool retry = hwnd && hwnd == core_retry_hwnd;
    if (!timer_experiment && !retry && !queue_trace_enabled()) return 1;
    const uint32_t tid = current_guest_tid(tf);
    const bool use_timer = (retry || timer_experiment) &&
        Win32kState::instance().is_core_messaging_window(hwnd, tid);
    const NTSTATUS result = use_timer ? 2 : 1;
    static std::atomic_uint budget{1024};
    if (trace_queue_event(budget)) {
        std::fprintf(stderr, "[ntkernel][MSGNOTIFY] tid=%u hwnd=0x%llx result=%u retry=%u\n",
            tid, static_cast<unsigned long long>(hwnd), static_cast<unsigned>(result), unsigned(retry));
    }
    return result;
}

NTSTATUS sys_NtUserSetParent(TrapFrame& tf) {
    uint64_t hwnd = arg_at(tf, 0);
    uint64_t new_parent = arg_at(tf, 1);
    tf.x[0] = Win32kState::instance().reparent_window(hwnd, new_parent);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetQueueStatus(TrapFrame& tf) {
    const auto flags = static_cast<uint32_t>(arg_at(tf, 0));
    tf.x[0] = Win32kState::instance().take_queue_status(current_guest_tid(tf), flags);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetQueueStatusReadonly(TrapFrame& tf) {
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 0));
    uint32_t cur_tid = current_guest_tid(tf);
    tf.x[0] = Win32kState::instance().query_queue_status(cur_tid, flags);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserPostThreadMessage(TrapFrame& tf) {
    uint32_t target_tid = static_cast<uint32_t>(arg_at(tf, 0));
    uint32_t msg = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t wp = arg_at(tf, 2);
    uint64_t lp = arg_at(tf, 3);
    Win32kState::instance().post_message(0, msg, wp, lp, target_tid);
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserEnumDisplayDevices(TrapFrame& tf) {
    struct Device {
        uint32_t size;
        char16_t name[32];
        char16_t description[128];
        uint32_t flags;
        char16_t id[128];
        char16_t key[128];
    };
    static_assert(sizeof(Device) == 840);
    uint64_t adapter = arg_at(tf, 0);
    uint32_t index = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t output = arg_at(tf, 2);
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 3));
    if (flags) return flags == 1 ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
    if (index) return STATUS_NO_MORE_ENTRIES;
    uint32_t size;
    if (!user_buffer(output, sizeof(size), PROT_READ)) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&size, reinterpret_cast<const void*>(output), sizeof(size));
    if (size != sizeof(Device)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!user_buffer(output, sizeof(Device), PROT_WRITE)) return STATUS_ACCESS_VIOLATION;

    auto& w32 = Win32kState::instance();
    w32.ensure_initialized();
    if (!w32.framebuffer()) return STATUS_NO_MORE_ENTRIES;
    Device device{};
    device.size = sizeof(device);
    std::memcpy(device.name, Win32kState::display_name, sizeof(Win32kState::display_name));
    if (adapter) {
        UNICODE_STRING us{};
        if (!user_buffer(adapter, sizeof(us), PROT_READ)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&us, reinterpret_cast<const void*>(adapter), sizeof(us));
        if (us.Length > us.MaximumLength || us.Length % 2) return STATUS_INVALID_PARAMETER;
        if (us.Length != sizeof(Win32kState::display_name) - 2) return STATUS_OBJECT_NAME_NOT_FOUND;
        if (!user_buffer(us.Buffer, us.Length, PROT_READ)) return STATUS_ACCESS_VIOLATION;
        char16_t name[std::size(Win32kState::display_name) - 1];
        std::memcpy(name, reinterpret_cast<const void*>(us.Buffer), sizeof(name));
        for (size_t i = 0; i < std::size(name); ++i) {
            if (name[i] >= u'a' && name[i] <= u'z') name[i] -= u'a' - u'A';
            if (name[i] != device.name[i]) return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        constexpr char16_t suffix[] = u"\\Monitor0";
        static_assert(std::size(name) + std::size(suffix) <= std::size(device.name));
        std::memcpy(device.name + std::size(name), suffix, sizeof(suffix));
        constexpr char16_t description[] = u"winDroid virtual monitor";
        std::memcpy(device.description, description, sizeof(description));
        device.flags = 1;
    } else {
        constexpr char16_t description[] = u"winDroid framebuffer";
        std::memcpy(device.description, description, sizeof(description));
        device.flags = 1 | 4;
    }
    std::memcpy(reinterpret_cast<void*>(output), &device, sizeof(device));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetHDevName(TrapFrame& tf) {
    auto& w32 = Win32kState::instance();
    w32.ensure_initialized();
    if (arg_at(tf, 0) != Win32kState::primary_monitor || !w32.framebuffer())
        return user_failure(tf, 1461, STATUS_INVALID_HANDLE);
    uint64_t output = arg_at(tf, 1);
    if (!user_buffer(output, sizeof(Win32kState::display_name), PROT_WRITE))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    std::memcpy(reinterpret_cast<void*>(output), Win32kState::display_name, sizeof(Win32kState::display_name));
    return 1;
}

NTSTATUS sys_NtUserEnumDisplayMonitors(TrapFrame& tf) {
    uint64_t hdc = arg_at(tf, 0);
    const auto* clip = reinterpret_cast<const int32_t*>(arg_at(tf, 1));
    uint64_t cb_va = arg_at(tf, 2);
    uint64_t dw_data = arg_at(tf, 3);
    if (cb_va <= 0x10000ULL) {
        tf.x[0] = 0;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    auto& w32 = Win32kState::instance();
    w32.ensure_initialized();
    if (clip && !readable_user_buffer(clip, 16))
        return user_failure(tf, 998, STATUS_ACCESS_VIOLATION);
    int32_t rc[4] = {0, 0, static_cast<int32_t>(w32.width()), static_cast<int32_t>(w32.height())};
    if (clip) {
        rc[0] = std::max(rc[0], clip[0]);
        rc[1] = std::max(rc[1], clip[1]);
        rc[2] = std::min(rc[2], clip[2]);
        rc[3] = std::min(rc[3], clip[3]);
    }
    if (rc[2] > rc[0] && rc[3] > rc[1]) {
        volatile uint64_t stack_anchor = 0;
        uint64_t cb_sp = (reinterpret_cast<uint64_t>(&stack_anchor) - 0x2000ULL) & ~0xFULL;
        uint64_t rc_va = cb_sp + 0x40ULL;
        std::memcpy(reinterpret_cast<void*>(rc_va), rc, sizeof(rc));
        windroid_call_guest4(cb_va, cb_sp, tf.x[18], Win32kState::primary_monitor, hdc, rc_va, dw_data);
    }
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserBuildHwndList(TrapFrame& tf) {
    uint64_t parent = arg_at(tf, 1);
    bool b_children = (arg_at(tf, 2) != 0);
    uint32_t max_cnt = static_cast<uint32_t>(arg_at(tf, 5));
    auto* out_list = reinterpret_cast<uint64_t*>(arg_at(tf, 6));
    auto* out_needed = reinterpret_cast<uint32_t*>(arg_at(tf, 7));

    auto& w32 = Win32kState::instance();
    std::vector<uint64_t> matched;
    const auto order = w32.window_order();
    for (uint64_t h : order) {
        auto* w = w32.get_window(h);
        if (!w) continue;
        if (!b_children) {
            if (w->parent == 0) matched.push_back(h);
        } else if (parent != 0) {
            uint64_t cur = w->parent;
            for (int depth = 0; depth < 64 && cur != 0; ++depth) {
                if (cur == parent) {
                    matched.push_back(h);
                    break;
                }
                auto* pw = w32.get_window(cur);
                cur = pw ? pw->parent : 0;
            }
        }
    }
    matched.push_back(1); // user32 expects trailing sentinel and subtracts 1
    uint32_t needed = static_cast<uint32_t>(matched.size());
    if (out_needed && !writable_user_buffer(out_needed, 4))
        return STATUS_ACCESS_VIOLATION;
    if (out_list && max_cnt >= needed &&
        !writable_user_buffer(out_list, matched.size() * sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    if (out_needed) *out_needed = needed;
    if (!out_list || max_cnt < needed) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    std::memcpy(out_list, matched.data(), matched.size() * sizeof(uint64_t));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserSetCapture(TrapFrame& tf) {
    auto& w32 = Win32kState::instance();
    const auto hwnd = arg_at(tf, 0);
    const auto tid = current_guest_tid(tf);
    const auto* win = w32.get_window(hwnd);
    const auto prev = w32.capture_hwnd(tid);
    if (hwnd && (!win || win->owner_tid != tid)) {
        tf.x[0] = 0;
    } else {
        if (hwnd || prev) w32.set_capture(hwnd);
        tf.x[0] = prev;
    }
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserReleaseCapture(TrapFrame& tf) {
    auto& w32 = Win32kState::instance();
    if (w32.capture_hwnd(0) && !w32.capture_hwnd(current_guest_tid(tf))) return 0;
    w32.set_capture(0);
    return 1;
}

NTSTATUS sys_NtUserGetKeyState(TrapFrame& tf) {
    int vk = static_cast<int>(arg_at(tf, 0)) & 0xFF;
    int16_t st = Win32kState::instance().is_key_down(vk) ? static_cast<int16_t>(0x8000) : 0;
    tf.x[0] = static_cast<uint64_t>(static_cast<int64_t>(st));
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetAsyncKeyState(TrapFrame& tf) {
    return sys_NtUserGetKeyState(tf);
}

NTSTATUS sys_NtUserGetKeyboardState(TrapFrame& tf) {
    uint64_t dst = arg_at(tf, 0);
    if (!dst || !writable_user_buffer(reinterpret_cast<const void*>(dst), 256)) {
        tf.x[0] = 0;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    auto& w32 = Win32kState::instance();
    uint8_t state[256]{};
    for (int vk = 0; vk < 256; ++vk) {
        if (w32.is_key_down(vk)) state[vk] = 0x80u;
    }
    std::memcpy(reinterpret_cast<void*>(dst), state, sizeof(state));
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetCursorInfo(TrapFrame& tf) {
    uint64_t dst = arg_at(tf, 0);
    if (!dst || !readable_user_buffer(reinterpret_cast<const void*>(dst), 4) ||
        !writable_user_buffer(reinterpret_cast<const void*>(dst), 24)) {
        tf.x[0] = 0;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    uint32_t cb = 0;
    std::memcpy(&cb, reinterpret_cast<const void*>(dst), 4);
    if (cb < 24u) {
        tf.x[0] = 0;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    auto& w32 = Win32kState::instance();
    uint8_t ci[24]{};
    uint32_t flags = 1u; // CURSOR_SHOWING
    uint64_t hcur = w32.default_cursor_handle();
    int32_t px = w32.cursor_x();
    int32_t py = w32.cursor_y();
    std::memcpy(ci + 0, &cb, 4);
    std::memcpy(ci + 4, &flags, 4);
    std::memcpy(ci + 8, &hcur, 8);
    std::memcpy(ci + 16, &px, 4);
    std::memcpy(ci + 20, &py, 4);
    std::memcpy(reinterpret_cast<void*>(dst), ci, sizeof(ci));
    tf.x[0] = 1;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserGetDisplayConfigBufferSizes(TrapFrame& tf) {
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 0));
    uint64_t paths_va = arg_at(tf, 1);
    uint64_t modes_va = arg_at(tf, 2);
    if (!paths_va || !modes_va ||
        !writable_user_buffer(reinterpret_cast<const void*>(paths_va), sizeof(uint32_t)) ||
        !writable_user_buffer(reinterpret_cast<const void*>(modes_va), sizeof(uint32_t))) {
        tf.x[0] = 87u; // ERROR_INVALID_PARAMETER
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    uint32_t retrieve = flags & 0x7u;
    if (retrieve != 1u && retrieve != 2u && retrieve != 4u) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    uint32_t paths = 1u;
    uint32_t modes = (flags & 0x10u) ? 3u : 2u; // QDC_VIRTUAL_MODE_AWARE
    std::memcpy(reinterpret_cast<void*>(paths_va), &paths, 4);
    std::memcpy(reinterpret_cast<void*>(modes_va), &modes, 4);
    tf.x[0] = 0u;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserQueryDisplayConfig(TrapFrame& tf) {
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 0));
    uint64_t paths_cnt_va = arg_at(tf, 1);
    uint64_t paths_va = arg_at(tf, 2);
    uint64_t modes_cnt_va = arg_at(tf, 3);
    uint64_t modes_va = arg_at(tf, 4);
    uint64_t topo_va = arg_at(tf, 5);
    if (!paths_cnt_va ||
        !readable_user_buffer(reinterpret_cast<const void*>(paths_cnt_va), sizeof(uint32_t)) ||
        !writable_user_buffer(reinterpret_cast<const void*>(paths_cnt_va), sizeof(uint32_t))) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (modes_cnt_va &&
        (!readable_user_buffer(reinterpret_cast<const void*>(modes_cnt_va), sizeof(uint32_t)) ||
        !writable_user_buffer(reinterpret_cast<const void*>(modes_cnt_va), sizeof(uint32_t)))) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    uint32_t retrieve = flags & 0x7u;
    if (retrieve != 1u && retrieve != 2u && retrieve != 4u) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (retrieve == 4u && (!topo_va ||
        !writable_user_buffer(reinterpret_cast<const void*>(topo_va), sizeof(uint32_t)))) {
        tf.x[0] = 87u; // ERROR_INVALID_PARAMETER
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    uint32_t paths_cap = 0, modes_cap = 0;
    std::memcpy(&paths_cap, reinterpret_cast<const void*>(paths_cnt_va), 4);
    if (modes_cnt_va) std::memcpy(&modes_cap, reinterpret_cast<const void*>(modes_cnt_va), 4);
    const bool virt = (flags & 0x10u) != 0;
    const uint32_t need_modes = virt ? 3u : 2u;
    const bool want_modes = modes_cnt_va != 0 && modes_va != 0;
    if (!paths_cap || !paths_va || (modes_cnt_va && (!modes_cap || !modes_va))) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (paths_cap < 1u || (want_modes && modes_cap < need_modes)) {
        tf.x[0] = 122u; // ERROR_INSUFFICIENT_BUFFER
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }
    if (!writable_user_buffer(reinterpret_cast<const void*>(paths_va), 72u) ||
        (want_modes && !writable_user_buffer(reinterpret_cast<const void*>(modes_va),
            need_modes * 64u))) {
        tf.x[0] = 87u;
        tf.preserve_x0 = true;
        return STATUS_SUCCESS;
    }

    const uint32_t w = Win32kState::instance().width();
    const uint32_t h = Win32kState::instance().height();
    const uint64_t adapter_luid = 0x0000000157415250ULL; // matches kWarpLuid

    uint8_t path[72]{};
    // sourceInfo (20 bytes)
    std::memcpy(path + 0, &adapter_luid, 8);
    uint32_t src_id = 0, src_mode_idx = virt ? 0x0000FFFFu : 0u, src_status = 1u;
    std::memcpy(path + 8, &src_id, 4);
    std::memcpy(path + 12, &src_mode_idx, 4);
    std::memcpy(path + 16, &src_status, 4);
    // targetInfo (48 bytes at +20)
    std::memcpy(path + 20, &adapter_luid, 8);
    uint32_t tgt_id = 1u;
    uint32_t tgt_mode_field = virt ? ((1u << 16) | 2u) : 1u;
    uint32_t tech = 0x80000000u; // internal
    uint32_t rot = 1u, scale = 1u;
    uint32_t refresh_num = 60u, refresh_den = 1u;
    uint32_t scan = 1u, avail = 1u, tgt_status = 1u;
    std::memcpy(path + 28, &tgt_id, 4);
    std::memcpy(path + 32, &tgt_mode_field, 4);
    std::memcpy(path + 36, &tech, 4);
    std::memcpy(path + 40, &rot, 4);
    std::memcpy(path + 44, &scale, 4);
    std::memcpy(path + 48, &refresh_num, 4);
    std::memcpy(path + 52, &refresh_den, 4);
    std::memcpy(path + 56, &scan, 4);
    std::memcpy(path + 60, &avail, 4);
    std::memcpy(path + 64, &tgt_status, 4);
    uint32_t pflags = virt ? 0x9u : 0x1u; // ACTIVE | SUPPORT_VIRTUAL_MODE
    std::memcpy(path + 68, &pflags, 4);
    std::memcpy(reinterpret_cast<void*>(paths_va), path, sizeof(path));

    if (want_modes) {
        uint8_t modes[3 * 64]{};
        // mode 0: SOURCE (infoType=1)
        uint32_t m0_type = 1u, m0_id = 0u, m0_fmt = 4u; // 32bpp
        std::memcpy(modes + 0, &m0_type, 4);
        std::memcpy(modes + 4, &m0_id, 4);
        std::memcpy(modes + 8, &adapter_luid, 8);
        std::memcpy(modes + 16, &w, 4);
        std::memcpy(modes + 20, &h, 4);
        std::memcpy(modes + 24, &m0_fmt, 4);

        // mode 1: TARGET (infoType=2)
        uint8_t* m1 = modes + 64;
        uint32_t m1_type = 2u;
        uint64_t prate = static_cast<uint64_t>(w) * h * 60u;
        uint32_t hsync = h * 60u, vsync = 60u, one = 1u, vstd = 255u;
        std::memcpy(m1 + 0, &m1_type, 4);
        std::memcpy(m1 + 4, &tgt_id, 4);
        std::memcpy(m1 + 8, &adapter_luid, 8);
        std::memcpy(m1 + 16, &prate, 8);
        std::memcpy(m1 + 24, &hsync, 4);
        std::memcpy(m1 + 28, &one, 4);
        std::memcpy(m1 + 32, &vsync, 4);
        std::memcpy(m1 + 36, &one, 4);
        std::memcpy(m1 + 40, &w, 4);
        std::memcpy(m1 + 44, &h, 4);
        std::memcpy(m1 + 48, &w, 4);
        std::memcpy(m1 + 52, &h, 4);
        std::memcpy(m1 + 56, &vstd, 4);
        std::memcpy(m1 + 60, &scan, 4);

        if (virt) {
            // mode 2: DESKTOP_IMAGE (infoType=3)
            uint8_t* m2 = modes + 128;
            uint32_t m2_type = 3u;
            int32_t rc[4] = {0, 0, static_cast<int32_t>(w), static_cast<int32_t>(h)};
            std::memcpy(m2 + 0, &m2_type, 4);
            std::memcpy(m2 + 4, &tgt_id, 4);
            std::memcpy(m2 + 8, &adapter_luid, 8);
            std::memcpy(m2 + 16, &w, 4);
            std::memcpy(m2 + 20, &h, 4);
            std::memcpy(m2 + 24, rc, 16);
            std::memcpy(m2 + 40, rc, 16);
        }

        std::memcpy(reinterpret_cast<void*>(modes_va), modes, need_modes * 64u);
        std::memcpy(reinterpret_cast<void*>(modes_cnt_va), &need_modes, 4);
    }
    uint32_t out_paths = 1u;
    std::memcpy(reinterpret_cast<void*>(paths_cnt_va), &out_paths, 4);
    if (retrieve == 4u) {
        uint32_t topo = 1u; // DISPLAYCONFIG_TOPOLOGY_INTERNAL
        std::memcpy(reinterpret_cast<void*>(topo_va), &topo, 4);
    }
    tf.x[0] = 0u;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserDisplayConfigGetDeviceInfo(TrapFrame& tf) {
    uint64_t pkt_va = arg_at(tf, 0);
    if (!pkt_va || !readable_user_buffer(reinterpret_cast<const void*>(pkt_va), 20u)) {
        return STATUS_INVALID_PARAMETER;
    }
    int32_t type = 0;
    uint32_t size = 0, dc_id = 0;
    uint64_t dc_luid = 0;
    std::memcpy(&type, reinterpret_cast<const void*>(pkt_va), 4);
    std::memcpy(&size, reinterpret_cast<const void*>(pkt_va + 4), 4);
    std::memcpy(&dc_luid, reinterpret_cast<const void*>(pkt_va + 8), 8);
    std::memcpy(&dc_id, reinterpret_cast<const void*>(pkt_va + 16), 4);
    if (size < 20u ||
        !writable_user_buffer(reinterpret_cast<const void*>(pkt_va), size))
        return STATUS_INVALID_PARAMETER;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [DisplayConfig] type=%d size=%u luid=0x%llx id=%u\n",
            type, size, static_cast<unsigned long long>(dc_luid), dc_id);
    }
    auto* pkt = reinterpret_cast<uint8_t*>(pkt_va);
    const uint32_t w = Win32kState::instance().width();
    const uint32_t h = Win32kState::instance().height();

    if (type == 1) { // GET_SOURCE_NAME
        if (size < 84u) return STATUS_INVALID_PARAMETER;
        std::memset(pkt + 20, 0, 64);
        utf8_to_utf16_buf("\\\\.\\DISPLAY1", reinterpret_cast<uint16_t*>(pkt + 20), 32);
        return STATUS_SUCCESS;
    }
    if (type == 2) { // GET_TARGET_NAME
        if (size < 420u) return STATUS_INVALID_PARAMETER;
        std::memset(pkt + 20, 0, 400);
        uint32_t tech = 0x80000000u;
        std::memcpy(pkt + 24, &tech, 4);
        utf8_to_utf16_buf("winDroid Display", reinterpret_cast<uint16_t*>(pkt + 36), 64);
        utf8_to_utf16_buf("\\\\?\\DISPLAY#WINDROID#1", reinterpret_cast<uint16_t*>(pkt + 164), 128);
        return STATUS_SUCCESS;
    }
    if (type == 3) { // GET_TARGET_PREFERRED_MODE
        if (size < 76u) return STATUS_INVALID_PARAMETER;
        std::memset(pkt + 20, 0, 56);
        uint64_t prate = static_cast<uint64_t>(w) * h * 60u;
        uint32_t hsync = h * 60u, vsync = 60u, one = 1u, vstd = 255u, scan = 1u;
        std::memcpy(pkt + 20, &w, 4);
        std::memcpy(pkt + 24, &h, 4);
        std::memcpy(pkt + 28, &prate, 8);
        std::memcpy(pkt + 36, &hsync, 4);
        std::memcpy(pkt + 40, &one, 4);
        std::memcpy(pkt + 44, &vsync, 4);
        std::memcpy(pkt + 48, &one, 4);
        std::memcpy(pkt + 52, &w, 4);
        std::memcpy(pkt + 56, &h, 4);
        std::memcpy(pkt + 60, &w, 4);
        std::memcpy(pkt + 64, &h, 4);
        std::memcpy(pkt + 68, &vstd, 4);
        std::memcpy(pkt + 72, &scan, 4);
        return STATUS_SUCCESS;
    }
    if (type == 4) { // GET_ADAPTER_NAME
        if (size < 276u) return STATUS_INVALID_PARAMETER;
        std::memset(pkt + 20, 0, 256);
        utf8_to_utf16_buf("\\\\?\\PCI#WINDROID_GPU#0", reinterpret_cast<uint16_t*>(pkt + 20), 128);
        return STATUS_SUCCESS;
    }
    if (type == 9) { // GET_ADVANCED_COLOR_INFO
        if (size < 32u) return STATUS_INVALID_PARAMETER;
        std::memset(pkt + 20, 0, 12);
        uint32_t bpc = 8u;
        std::memcpy(pkt + 28, &bpc, 4);
        return STATUS_SUCCESS;
    }
    if (type == -3 && size >= 32u) { // dpi scale info
        std::memset(pkt + 20, 0, 12);
        return STATUS_SUCCESS;
    }
    if (type == -14 && size >= 40u) {
        return STATUS_INVALID_PARAMETER;
    }
    if (type == -21 && size >= 2056u) {
        std::memset(pkt + 20, 0, 2036u);
        auto write_block = [&](size_t off) {
            uint32_t bus_type = 3u, vendor = 0x1414u, device = 0x008cu, wddm = 0x0c80u;
            std::memcpy(pkt + off + 0x00, &bus_type, 4);
            std::memcpy(pkt + off + 0x04, &vendor, 4);
            std::memcpy(pkt + off + 0x08, &device, 4);
            std::memcpy(pkt + off + 0x18, &wddm, 4);
            utf8_to_utf16_buf("Microsoft Basic Render Driver",
                reinterpret_cast<uint16_t*>(pkt + off + 0x1c), 128);
            utf8_to_utf16_buf("\\\\?\\ROOT#BasicRender#0000#{1024e4c9-47c9-48d3-b4a8-f9df78523b53}",
                reinterpret_cast<uint16_t*>(pkt + off + 0x11c), 264);
        };
        write_block(0x14);
        write_block(0x340);
        return STATUS_SUCCESS;
    }
    if (type == -34 && size >= 776u) {
        std::memset(pkt + 20, 0, 756u);
        uint32_t one = 1u, two = 2u, four = 4u;
        std::memcpy(pkt + 0x18, &four, 4);
        std::memcpy(pkt + 0x1c, &one, 4);
        std::memcpy(pkt + 0x20, &four, 4);
        std::memcpy(pkt + 0x24, &one, 4);
        std::memcpy(pkt + 0x30, &one, 4);
        std::memcpy(pkt + 0x34, &two, 4);
        std::memcpy(pkt + 0x194, &one, 4);
        std::memcpy(pkt + 0x198, &two, 4);
        std::memcpy(pkt + 0x2f8, &one, 4);
        return STATUS_SUCCESS;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [DisplayConfig] unsupported type=%d size=%u\n", type, size);
    }
    return type < 0 ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
}

NTSTATUS sys_NtUserEnumDisplaySettings(TrapFrame& tf) {
    uint64_t device_va = arg_at(tf, 0);
    uint32_t mode = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t devmode_va = arg_at(tf, 2);
    if (device_va) {
        UNICODE_STRING us{};
        if (!user_buffer(device_va, sizeof(us), PROT_READ)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&us, reinterpret_cast<const void*>(device_va), sizeof(us));
        if (us.Length > us.MaximumLength || (us.Length & 1u)) return STATUS_INVALID_PARAMETER;
        if (us.Length) {
            if (us.Length != sizeof(Win32kState::display_name) - 2) return STATUS_OBJECT_NAME_NOT_FOUND;
            if (!user_buffer(us.Buffer, us.Length, PROT_READ)) return STATUS_ACCESS_VIOLATION;
            char16_t name[std::size(Win32kState::display_name) - 1];
            std::memcpy(name, reinterpret_cast<const void*>(us.Buffer), sizeof(name));
            for (size_t i = 0; i < std::size(name); ++i) {
                char16_t c = name[i];
                if (c >= u'a' && c <= u'z') c -= u'a' - u'A';
                if (c != Win32kState::display_name[i]) return STATUS_OBJECT_NAME_NOT_FOUND;
            }
        }
    }
    if (!user_buffer(devmode_va, 188, PROT_READ | PROT_WRITE)) return STATUS_ACCESS_VIOLATION;
    uint16_t in_size = 0;
    std::memcpy(&in_size, reinterpret_cast<const void*>(devmode_va + 68), sizeof(in_size));
    if (in_size < 188) return STATUS_INVALID_PARAMETER;
    const size_t copy_size = std::min<size_t>(in_size, 220);
    if (!user_buffer(devmode_va, copy_size, PROT_WRITE)) return STATUS_ACCESS_VIOLATION;
    if (mode != 0u && mode != 0xFFFFFFFFu && mode != 0xFFFFFFFEu)
        return STATUS_NO_MORE_ENTRIES;
    auto& w32 = Win32kState::instance();
    w32.ensure_initialized();
    if (!w32.framebuffer()) return STATUS_NO_MORE_ENTRIES;
    uint8_t dm[220]{};
    const uint16_t spec_ver = 0x0401u, drv_ver = 0x0400u, dm_size = static_cast<uint16_t>(copy_size);
    const uint32_t fields = 0x005C0020u; // position|bpp|width|height|flags|freq
    const uint32_t bpp = 32u, w = w32.width(), h = w32.height(), freq = 60u;
    std::memcpy(dm, Win32kState::display_name, sizeof(Win32kState::display_name));
    std::memcpy(dm + 64, &spec_ver, sizeof(spec_ver));
    std::memcpy(dm + 66, &drv_ver, sizeof(drv_ver));
    std::memcpy(dm + 68, &dm_size, sizeof(dm_size));
    std::memcpy(dm + 72, &fields, sizeof(fields));
    std::memcpy(dm + 168, &bpp, sizeof(bpp));
    std::memcpy(dm + 172, &w, sizeof(w));
    std::memcpy(dm + 176, &h, sizeof(h));
    std::memcpy(dm + 184, &freq, sizeof(freq));
    std::memcpy(reinterpret_cast<void*>(devmode_va), dm, copy_size);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserTrackMouseEvent(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserDragDetect(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtUserDrawAnimatedRects(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserMessageBeep(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtUserShowCursor(TrapFrame& tf) {
    static int s_cur_count = 0;
    s_cur_count += (arg_at(tf, 0) != 0) ? 1 : -1;
    tf.x[0] = static_cast<uint64_t>(static_cast<int64_t>(s_cur_count));
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserWindowFromPoint(TrapFrame& tf) {
    uint64_t packed = arg_at(tf, 0);
    int px = static_cast<int32_t>(packed & 0xFFFFFFFFULL);
    int py = static_cast<int32_t>(packed >> 32);
    auto& w32 = Win32kState::instance();
    uint64_t found = 0;
    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* w = w32.get_window(*it);
        if (!w || w->parent != 0 || !w->visible) continue;
        const auto insets = w32.window_insets(*w);
        const int64_t cx = int64_t(px) - w->x - insets.left;
        const int64_t cy = int64_t(py) - w->y - insets.top;
        if (cx >= -insets.left && cx < int64_t(w->w) + insets.right &&
            cy >= -insets.top && cy < int64_t(w->h) + insets.bottom) {
            int rx = 0, ry = 0;
            found = cx >= 0 && cy >= 0 && cx < w->w && cy < w->h
                ? w32.hit_test_child(w->hwnd, static_cast<int>(cx), static_cast<int>(cy), rx, ry)
                : w->hwnd;
            break;
        }
    }
    tf.x[0] = found;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserChildWindowFromPointEx(TrapFrame& tf) {
    uint64_t parent = arg_at(tf, 0);
    uint64_t packed = arg_at(tf, 1);
    int px = static_cast<int32_t>(packed & 0xFFFFFFFFULL);
    int py = static_cast<int32_t>(packed >> 32);
    auto& w32 = Win32kState::instance();
    uint64_t found = parent;
    const auto& order = w32.window_order();
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
        auto* ch = w32.get_window(*it);
        if (!ch || ch->parent != parent || !ch->visible) continue;
        if (px >= ch->x && px < ch->x + ch->w && py >= ch->y && py < ch->y + ch->h) {
            found = ch->hwnd;
            break;
        }
    }
    tf.x[0] = found;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtUserSetCapture, 0x1601, sys_NtUserSetCapture);
REGISTER_NT_SYSCALL(NtUserReleaseCapture, 0x1602, sys_NtUserReleaseCapture);
REGISTER_NT_SYSCALL(NtUserGetKeyState, 0x1603, sys_NtUserGetKeyState);
REGISTER_NT_SYSCALL(NtUserGetAsyncKeyState, 0x1604, sys_NtUserGetAsyncKeyState);
REGISTER_NT_SYSCALL(NtUserTrackMouseEvent, 0x1605, sys_NtUserTrackMouseEvent);
REGISTER_NT_SYSCALL(NtUserDragDetect, 0x1606, sys_NtUserDragDetect);
REGISTER_NT_SYSCALL(NtUserDrawAnimatedRects, 0x13F1, sys_NtUserDrawAnimatedRects);
REGISTER_NT_SYSCALL(NtUserMessageBeep, 0x14C8, sys_NtUserMessageBeep);
REGISTER_NT_SYSCALL(NtUserShowCursor, 0x158A, sys_NtUserShowCursor);
REGISTER_NT_SYSCALL(NtUserWindowFromPoint, 0x1607, sys_NtUserWindowFromPoint);
REGISTER_NT_SYSCALL(NtUserChildWindowFromPointEx, 0x1608, sys_NtUserChildWindowFromPointEx);
REGISTER_NT_SYSCALL(NtUserRealChildWindowFromPoint, 0x1609, sys_NtUserChildWindowFromPointEx);

REGISTER_NT_SYSCALL(NtUserSetTimer, 0x1016, sys_NtUserSetTimer);
REGISTER_NT_SYSCALL(NtUserKillTimer, 0x1019, sys_NtUserKillTimer);
REGISTER_NT_SYSCALL(NtUserValidateTimerCallback, 0x1014, sys_NtUserValidateTimerCallback);
REGISTER_NT_SYSCALL(NtUserTranslateAccelerator, 0x100F, sys_NtUserTranslateAccelerator);
REGISTER_NT_SYSCALL(NtUserSelectPalette, 0x101B, sys_NtUserSelectPalette);
REGISTER_NT_SYSCALL(NtUserGetUpdateRect, 0x104B, sys_NtUserGetUpdateRect);
REGISTER_NT_SYSCALL(NtUserValidateRect, 0xFFFF, sys_NtUserValidateRect);
REGISTER_NT_SYSCALL(NtUserEndDeferWindowPosEx, 0x1023, sys_NtUserEndDeferWindowPosEx);
REGISTER_NT_SYSCALL(NtUserGetKeyboardLayoutList, 0x1053, sys_NtUserGetKeyboardLayoutList);
REGISTER_NT_SYSCALL(NtUserGetDoubleClickTime, 0x10A8, sys_NtUserGetDoubleClickTime);
REGISTER_NT_SYSCALL(NtUserCreateAcceleratorTable, 0x10DE, sys_NtUserCreateAcceleratorTable);
REGISTER_NT_SYSCALL(NtUserSetWinEventHook, 0x10F1, sys_NtUserSetWinEventHook);
REGISTER_NT_SYSCALL(NtUserUnhookWinEvent, 0x10F2, sys_NtUserUnhookWinEvent);
REGISTER_NT_SYSCALL(NtUserModifyUserStartupInfoFlags, 0x10FA, sys_NtUserModifyUserStartupInfoFlags);
REGISTER_NT_SYSCALL(NtUserFindWindowEx, 0x1067, sys_NtUserFindWindowEx);
REGISTER_NT_SYSCALL(NtUserBeginDeferWindowPos, 0x13AB, sys_NtUserBeginDeferWindowPos);
REGISTER_NT_SYSCALL(NtUserDeferWindowPosAndBand, 0x13D7, sys_NtUserDeferWindowPosAndBand);
REGISTER_NT_SYSCALL(NtUserEnableChildWindowDpiMessage, 0x13FD, sys_NtUserEnableChildWindowDpiMessage);
REGISTER_NT_SYSCALL(NtUserGetDpiForMonitor, 0x1431, sys_NtUserGetDpiForMonitor);
REGISTER_NT_SYSCALL(NtUserGetKeyboardLayout, 0x1445, sys_NtUserGetKeyboardLayout);
REGISTER_NT_SYSCALL(NtUserGetKeyboardLayoutName, 0xFFFF, sys_NtUserGetKeyboardLayoutName);
REGISTER_NT_SYSCALL(NtUserActivateKeyboardLayout, 0xFFFF, sys_NtUserActivateKeyboardLayout);
REGISTER_NT_SYSCALL(NtUserGetProcessDefaultLayout, 0x1460, sys_NtUserGetProcessDefaultLayout);
REGISTER_NT_SYSCALL(NtUserGetTopLevelWindow, 0x1475, sys_NtUserGetTopLevelWindow);
REGISTER_NT_SYSCALL(NtUserIsChildWindowDpiMessageEnabled, 0x14A7, sys_NtUserIsChildWindowDpiMessageEnabled);
REGISTER_NT_SYSCALL(NtUserIsTopLevelWindow, 0x14AC, sys_NtUserIsTopLevelWindow);
REGISTER_NT_SYSCALL(NtUserIsWindowBroadcastingDpiToChildren, 0x14AE, sys_NtUserIsWindowBroadcastingDpiToChildren);
REGISTER_NT_SYSCALL(NtUserRegisterTouchHitTestingWindow, 0x1502, sys_NtUserRegisterTouchHitTestingWindow);
REGISTER_NT_SYSCALL(NtUserRegisterUserApiHook, 0x1504, sys_NtUserRegisterUserApiHook);
REGISTER_NT_SYSCALL(NtUserOpenDesktop, 0xFFFF, sys_NtUserOpenDesktop);
REGISTER_NT_SYSCALL(NtUserCloseDesktop, 0xFFFF, sys_NtUserCloseDesktop);
REGISTER_NT_SYSCALL(NtUserBuildNameList, 0xFFFF, sys_NtUserBuildNameList);
REGISTER_NT_SYSCALL(NtUserSetForegroundWindow, 0x1545, sys_NtUserSetForegroundWindow);
REGISTER_NT_SYSCALL(NtUserSystemParametersInfoForDpi, 0x159A, sys_NtUserSystemParametersInfo);
REGISTER_NT_SYSCALL(NtUserTransformRect, 0x15A0, sys_NtUserTransformRect);
REGISTER_NT_SYSCALL(NtUserWindowFromDC, 0x15BB, sys_NtUserWindowFromDC);
REGISTER_NT_SYSCALL(NtUserCreateEmptyCursorObject, 0x13CB, sys_NtUserCreateEmptyCursorObject);
REGISTER_NT_SYSCALL(NtUserCreateMenu, 0x13CD, sys_NtUserCreateMenu);
REGISTER_NT_SYSCALL(NtUserCreatePopupMenu, 0x13CF, sys_NtUserCreatePopupMenu);
REGISTER_NT_SYSCALL(NtUserDestroyCaret, 0x13DD, sys_NtUserDestroyCaret);
REGISTER_NT_SYSCALL(NtUserDrawMenuBar, 0x13F4, sys_NtUserDrawMenuBar);
REGISTER_NT_SYSCALL(NtUserGetCaretPos, 0x141C, sys_NtUserGetCaretPos);
REGISTER_NT_SYSCALL(NtUserGetMessagePos, 0x144C, sys_NtUserGetMessagePos);
REGISTER_NT_SYSCALL(NtUserGetCursorPos, 0x1427, sys_NtUserGetCursorPos);
REGISTER_NT_SYSCALL(NtUserGetProp2, 0x1463, sys_NtUserGetProp2);
REGISTER_NT_SYSCALL(NtUserLoadCursorsAndIcons, 0x14B5, sys_NtUserLoadCursorsAndIcons);
REGISTER_NT_SYSCALL(NtUserSetCaretPos, 0x1530, sys_NtUserSetCaretPos);
REGISTER_NT_SYSCALL(NtUserSetCursorIconDataEx, 0x1536, sys_NtUserSetCursorIconDataEx);
REGISTER_NT_SYSCALL(NtUserSetDialogPointer, 0x153B, sys_NtUserSetDialogPointer);
REGISTER_NT_SYSCALL(NtUserSetMenu, 0x1553, sys_NtUserSetMenu);
REGISTER_NT_SYSCALL(NtUserSetProp2, 0x1565, sys_NtUserSetProp2);
REGISTER_NT_SYSCALL(NtUserInitThreadCoreMessagingIocp2, 0x1496, sys_NtUserInitThreadCoreMessagingIocp2);
REGISTER_NT_SYSCALL(NtUserBuildHwndList, 0x101A, sys_NtUserBuildHwndList);
REGISTER_NT_SYSCALL(NtUserEnumDisplayDevices, 0x10E4, sys_NtUserEnumDisplayDevices);
REGISTER_NT_SYSCALL(NtUserEnumDisplaySettings, 0xFFFF, sys_NtUserEnumDisplaySettings);
REGISTER_NT_SYSCALL(NtUserGetHDevName, 0x1438, sys_NtUserGetHDevName);
REGISTER_NT_SYSCALL(NtUserEnumDisplayMonitors, 0x1045, sys_NtUserEnumDisplayMonitors);
REGISTER_NT_SYSCALL(NtUserPostThreadMessage, 0x1059, sys_NtUserPostThreadMessage);
REGISTER_NT_SYSCALL(NtUserGetAncestor, 0x10A4, sys_NtUserGetAncestor);
REGISTER_NT_SYSCALL(NtUserSetWindowPlacement, 0x10CF, sys_NtUserSetWindowPlacement);
REGISTER_NT_SYSCALL(NtUserEnableWindow, 0x140A, sys_NtUserEnableWindow);
REGISTER_NT_SYSCALL(NtUserSetProgmanWindow, 0x1564, sys_NtUserSetProgmanWindow);
REGISTER_NT_SYSCALL(NtUserSetShellWindowEx, 0x1568, sys_NtUserSetShellWindowEx);
REGISTER_NT_SYSCALL(NtUserSetWindowCompositionAttribute, 0x1579, sys_NtUserSetWindowCompositionAttribute);
REGISTER_NT_SYSCALL(NtUserChangeWindowMessageFilterEx, 0x13B7, sys_NtUserChangeWindowMessageFilterEx);
REGISTER_NT_SYSCALL(NtUserDrainThreadCoreMessagingCompletions2, 0x13F0, sys_NtUserDrainThreadCoreMessagingCompletions2);
REGISTER_NT_SYSCALL(NtUserGetQueueStatus, 0x1465, sys_NtUserGetQueueStatus);
REGISTER_NT_SYSCALL(NtUserGetQueueStatusReadonly, 0x1466, sys_NtUserGetQueueStatusReadonly);
REGISTER_NT_SYSCALL(NtUserScheduleDispatchNotification, 0x1523, sys_NtUserScheduleDispatchNotification);
REGISTER_NT_SYSCALL(NtUserSetParent, 0x1070, sys_NtUserSetParent);
REGISTER_NT_SYSCALL(NtUserGetCaretBlinkTime, 0x10E1, sys_NtUserGetCaretBlinkTime);
REGISTER_NT_SYSCALL(NtUserGhostWindowFromHungWindow, 0x1488, sys_NtUserGhostWindowFromHungWindow);
REGISTER_NT_SYSCALL(NtUserRegisterHotKey, 0x14F4, sys_NtUserRegisterHotKey);
REGISTER_NT_SYSCALL(NtUserRegisterShellHookWindow, 0x14FE, sys_NtUserRegisterShellHookWindow);
REGISTER_NT_SYSCALL(NtUserSetChildWindowNoActivate, 0x1531, sys_NtUserSetChildWindowNoActivate);
REGISTER_NT_SYSCALL(NtUserSetLayeredWindowAttributes, 0x1550, sys_NtUserSetLayeredWindowAttributes);
REGISTER_NT_SYSCALL(NtUserSetTaskmanWindow, 0x1570, sys_NtUserSetTaskmanWindow);
REGISTER_NT_SYSCALL(NtUserGetUpdateRgn, 0x107E, sys_NtUserGetUpdateRgn);
REGISTER_NT_SYSCALL(NtUserDdeInitialize, 0x10F9, sys_NtUserDdeInitialize);
REGISTER_NT_SYSCALL(NtUserEnableMouseInPointer, 0x1400, sys_NtUserEnableMouseInPointer);
REGISTER_NT_SYSCALL(NtUserEnableMouseInputForCursorSuppression, 0x1403, sys_NtUserEnableMouseInputForCursorSuppression);
REGISTER_NT_SYSCALL(NtUserEnableWindowResizeOptimization, 0x140C, sys_NtUserEnableWindowResizeOptimization);
REGISTER_NT_SYSCALL(NtUserGetClassIcoCur, 0x141D, sys_NtUserGetClassIcoCur);
REGISTER_NT_SYSCALL(NtUserRegisterPrecisionTouchpadWindow, 0x14FA, sys_NtUserRegisterPrecisionTouchpadWindow);
REGISTER_NT_SYSCALL(NtUserSetBrokeredForeground, 0x152C, sys_NtUserSetBrokeredForeground);
REGISTER_NT_SYSCALL(NtUserSetGestureConfig, 0x1548, sys_NtUserSetGestureConfig);
REGISTER_NT_SYSCALL(NtUserSetShellChangeNotifyHWND, 0x1567, sys_NtUserSetShellChangeNotifyHWND);
REGISTER_NT_SYSCALL(NtUserSetWindowCompositionTransition, 0x157A, sys_NtUserSetWindowCompositionTransition);
REGISTER_NT_SYSCALL(NtUserSetWindowMessageCapability, 0x157E, sys_NtUserSetWindowMessageCapability);
REGISTER_NT_SYSCALL(NtUserGetCPD, 0xFFFF, sys_NtUserGetCPD);
REGISTER_NT_SYSCALL(NtUserSetClassLongPtr, 0xFFFF, sys_NtUserSetClassLongPtr);
REGISTER_NT_SYSCALL(NtUserSetClassLong, 0xFFFF, sys_NtUserSetClassLong);
REGISTER_NT_SYSCALL(NtUserGetWindowPlacement, 0xFFFF, sys_NtUserGetWindowPlacement);
REGISTER_NT_SYSCALL(NtUserGetProcessDpiAwarenessContext, 0xFFFF, sys_NtUserGetProcessDpiAwarenessContext);
REGISTER_NT_SYSCALL(NtUserDoInitMessagePumpHook, 0xFFFF, sys_NtUserDoInitMessagePumpHook);
REGISTER_NT_SYSCALL(NtUserAttachThreadInput, 0xFFFF, sys_NtUserAttachThreadInput);
REGISTER_NT_SYSCALL(NtUserThreadMessageQueueAttached, 0xFFFF, sys_NtUserThreadMessageQueueAttached);
REGISTER_NT_SYSCALL(NtUserSetThreadInputBlocked, 0xFFFF, sys_NtUserSetThreadInputBlocked);
REGISTER_NT_SYSCALL(NtUserAllowSetForegroundWindow, 0xFFFF, sys_NtUserAllowSetForegroundWindow);
REGISTER_NT_SYSCALL(NtUserRegisterRawInputDevices, 0xFFFF, sys_NtUserRegisterRawInputDevices);
REGISTER_NT_SYSCALL(NtUserGetProcessUIContextInformation, 0xFFFF, sys_NtUserGetProcessUIContextInformation);
REGISTER_NT_SYSCALL(NtUserChangeWindowMessageFilter, 0xFFFF, sys_NtUserChangeWindowMessageFilter);
REGISTER_NT_SYSCALL(NtUserGetGUIThreadInfo, 0xFFFF, sys_NtUserGetGUIThreadInfo);
REGISTER_NT_SYSCALL(NtUserSetWindowRgn, 0xFFFF, sys_NtUserSetWindowRgn);
REGISTER_NT_SYSCALL(NtUserEndMenu, 0xFFFF, sys_NtUserEndMenu);
REGISTER_NT_SYSCALL(NtUserSetMenuDefaultItem, 0xFFFF, sys_NtUserSetMenuDefaultItem);
REGISTER_NT_SYSCALL(NtUserBitBltSysBmp, 0xFFFF, sys_NtUserBitBltSysBmp);
REGISTER_NT_SYSCALL(NtUserGetOemBitmapSize, 0xFFFF, sys_NtUserGetOemBitmapSize);
REGISTER_NT_SYSCALL(NtUserSetWindowsHookEx, 0xFFFF, sys_NtUserSetWindowsHookEx);
REGISTER_NT_SYSCALL(NtUserAddClipboardFormatListener, 0xFFFF, sys_NtUserAddClipboardFormatListener);
REGISTER_NT_SYSCALL(NtUserGetDisplayConfigBufferSizes, 0xFFFF, sys_NtUserGetDisplayConfigBufferSizes);
REGISTER_NT_SYSCALL(NtUserQueryDisplayConfig, 0xFFFF, sys_NtUserQueryDisplayConfig);
REGISTER_NT_SYSCALL(NtUserDisplayConfigGetDeviceInfo, 0xFFFF, sys_NtUserDisplayConfigGetDeviceInfo);
REGISTER_NT_SYSCALL(NtUserGetKeyboardState, 0xFFFF, sys_NtUserGetKeyboardState);
REGISTER_NT_SYSCALL(NtUserGetCursorInfo, 0xFFFF, sys_NtUserGetCursorInfo);
REGISTER_NT_SYSCALL(NtUserInvalidateRgn, 0xFFFF, sys_NtUserInvalidateRgn);
REGISTER_NT_SYSCALL(NtUserDestroyAcceleratorTable, 0xFFFF, sys_NtUserDestroyAcceleratorTable);
REGISTER_NT_SYSCALL(NtUserUnhookWindowsHookEx, 0xFFFF, sys_NtUserUnhookWindowsHookEx);
REGISTER_NT_SYSCALL(NtUserRemoveClipboardFormatListener, 0xFFFF, sys_NtUserRemoveClipboardFormatListener);
REGISTER_NT_SYSCALL(NtUserGetClipboardSequenceNumber, 0xFFFF, sys_NtUserGetClipboardSequenceNumber);
REGISTER_NT_SYSCALL(NtUserGetClipboardOwner, 0xFFFF, sys_NtUserGetClipboardOwner);
}

void link_syscalls_win32k_user() {}
}
