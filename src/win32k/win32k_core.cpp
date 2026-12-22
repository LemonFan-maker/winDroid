#include "ntkernel/win32k.hpp"
#include "ntkernel/desktop_trace.hpp"
#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/gdi_clip.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/fb.h>
#include <map>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <tuple>
#include <unistd.h>

namespace ntkernel {
namespace {
struct RgnAttr {
    uint32_t flags;
    uint32_t kind;
    GdiRect box;
};
static_assert(sizeof(RgnAttr) == 24);

constexpr uint32_t rgn_dirty = 0x20;
constexpr uint64_t dc_attr_stride = 0x400ULL;
constexpr size_t dc_attr_slots = 4096;
constexpr size_t dc_pool = 0x190000;
constexpr size_t paint_pool = dc_pool + dc_attr_slots * dc_attr_stride;
constexpr size_t rgn_pool = paint_pool + 128 * dc_attr_stride;
constexpr size_t rgn_stride = 32;

inline void blend_px(uint32_t* fb, int fw, int fh, int x, int y, uint32_t argb) {
    if (x < 0 || y < 0 || x >= fw || y >= fh) return;
    uint32_t a = (argb >> 24) & 0xFFu;
    if (a == 0) return;
    uint32_t& dst = fb[static_cast<size_t>(y) * fw + x];
    if (a == 255u) {
        dst = 0xFF000000u | (argb & 0x00FFFFFFu);
        return;
    }
    uint32_t sr = (argb >> 16) & 0xFFu;
    uint32_t sg = (argb >> 8) & 0xFFu;
    uint32_t sb = argb & 0xFFu;
    uint32_t dr = (dst >> 16) & 0xFFu;
    uint32_t dg = (dst >> 8) & 0xFFu;
    uint32_t db = dst & 0xFFu;
    uint32_t inv = 255u - a;
    dst = 0xFF000000u |
        (((sr * a + dr * inv) / 255u) << 16) |
            (((sg * a + dg * inv) / 255u) << 8) |
        ((sb * a + db * inv) / 255u);
}

void fill_rect_alpha(uint32_t* fb, int fw, int fh, int rx, int ry, int rw, int rh, uint32_t argb) {
    int x0 = std::max(0, rx);
    int y0 = std::max(0, ry);
    int x1 = std::min(fw, rx + rw);
    int y1 = std::min(fh, ry + rh);
    if (x0 >= x1 || y0 >= y1) return;
    uint32_t a = (argb >> 24) & 0xFFu;
    if (a == 255u) {
        uint32_t solid = 0xFF000000u | (argb & 0x00FFFFFFu);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = fb + static_cast<size_t>(y) * fw;
            for (int x = x0; x < x1; ++x) row[x] = solid;
        }
    } else if (a > 0) {
        for (int y = y0; y < y1; ++y) {
            for (int x = x0; x < x1; ++x) blend_px(fb, fw, fh, x, y, argb);
        }
    }
}

void draw_rect_border(uint32_t* fb, int fw, int fh, int rx, int ry, int rw, int rh, uint32_t argb) {
    if (rw <= 0 || rh <= 0) return;
    fill_rect_alpha(fb, fw, fh, rx, ry, rw, 1, argb);
    fill_rect_alpha(fb, fw, fh, rx, ry + rh - 1, rw, 1, argb);
    fill_rect_alpha(fb, fw, fh, rx, ry, 1, rh, argb);
    fill_rect_alpha(fb, fw, fh, rx + rw - 1, ry, 1, rh, argb);
}

std::string strip_menu_mnemonic(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '&') {
            if (i + 1 < s.size() && s[i + 1] == '&') {
                out.push_back('&');
                ++i;
            }
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::vector<std::string> split_text_lines(const std::string& s) {
    std::vector<std::string> lines;
    std::string cur;
    for (size_t i = 0; i < s.size(); ++i) {
        char ch = s[i];
        if (ch == '\r') {
            if (i + 1 < s.size() && s[i + 1] == '\n') ++i;
            lines.push_back(cur);
            cur.clear();
        } else if (ch == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else if (ch == '\t') {
            cur.append("    ");
        } else {
            cur.push_back(ch);
        }
    }
    lines.push_back(cur);
    return lines;
}
}

std::string Win32kState::lower_ascii(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        if (ch == '\0') break;
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

void Win32Window::ensure_canvas() {
    if (w <= 0 || h <= 0 || w > 4096 || h > 4096) return;
    size_t target = static_cast<size_t>(w) * static_cast<size_t>(h);
    if (client_canvas.size() != target) {
        client_canvas.assign(target, 0x00000000u);
    }
}

void Win32Window::resize_client(int32_t width, int32_t height) {
    if (w == width && h == height) return;
    if (!client_canvas.empty()) {
        std::vector<uint32_t> next;
        if (width > 0 && height > 0 && width <= 4096 && height <= 4096 &&
            w > 0 && h > 0 && client_canvas.size() == static_cast<size_t>(w) * h) {
            next.resize(static_cast<size_t>(width) * height);
            for (int row = 0; row < std::min(h, height); ++row) {
                std::copy_n(client_canvas.data() + static_cast<size_t>(row) * w,
                    std::min(w, width), next.data() + static_cast<size_t>(row) * width);
            }
        }
        client_canvas.swap(next);
    }
    w = width;
    h = height;
}

std::shared_ptr<const GdiClip> GdiObject::region() const {
    std::lock_guard lock(clip_mutex_);
    if (!rgn_attr_va) return clip_;
    RgnAttr attr{};
    std::memcpy(&attr, reinterpret_cast<const void*>(rgn_attr_va), sizeof(attr));
    if (!(attr.flags & rgn_dirty)) return clip_;
    if (attr.kind == 1) return std::make_shared<const GdiClip>();
    if (attr.kind != 2 || attr.box.empty() || !valid_region_box(attr.box)) return {};
    auto next = std::make_shared<GdiClip>();
    next->add(attr.box);
    return next;
}

void GdiObject::set_region(std::shared_ptr<const GdiClip> next) {
    std::lock_guard lock(clip_mutex_);
    clip_ = std::move(next);
    if (!rgn_attr_va) return;
    auto* dest = reinterpret_cast<void*>(rgn_attr_va);
    RgnAttr attr{};
    std::memcpy(&attr.flags, dest, sizeof(attr.flags));
    attr.flags &= ~rgn_dirty;
    attr.kind = clip_ ? clip_->complexity(attr.box) : 1;
    std::memcpy(dest, &attr, sizeof(attr));
}

bool GdiObject::set_region_rect(int32_t l, int32_t t, int32_t r, int32_t b) {
    GdiRect rc{std::min(l, r), std::min(t, b), std::max(l, r), std::max(t, b)};
    if (!valid_region_box(rc)) return false;
    auto next = std::make_shared<GdiClip>();
    next->add(rc);
    set_region(std::move(next));
    return true;
}

void GdiObject::sync_from_dib(bool preserve_alpha) {
    if (type != 5 || dib_bits_va == 0 || width <= 0 || height <= 0) return;
    size_t total = static_cast<size_t>(width) * static_cast<size_t>(height);
    if (pixels.size() != total) pixels.assign(total, 0xFF000000u);

    const auto* src_bytes = reinterpret_cast<const uint8_t*>(dib_bits_va);
    if (dib_bpp == 32) {
        bool has_alpha = preserve_alpha || dib_mapping != nullptr;
        bool has_rgb = false;
        for (int y = 0; y < height && !has_alpha; ++y) {
            const auto* srow = reinterpret_cast<const uint32_t*>(src_bytes + static_cast<size_t>(y) * width * 4);
            for (int x = 0; x < width; ++x) {
                if ((srow[x] >> 24) != 0) { has_alpha = true; break; }
                if ((srow[x] & 0x00FFFFFFu) != 0) has_rgb = true;
            }
        }
        for (int y = 0; y < height; ++y) {
            int sy = dib_top_down ? y : (height - 1 - y);
            const auto* srow = reinterpret_cast<const uint32_t*>(src_bytes + static_cast<size_t>(sy) * width * 4);
            uint32_t* drow = pixels.data() + static_cast<size_t>(y) * width;
            for (int x = 0; x < width; ++x) {
                uint32_t v = srow[x];
                if (has_alpha) drow[x] = v;
                else if (has_rgb) drow[x] = 0xFF000000u | (v & 0x00FFFFFFu);
                else drow[x] = 0x00000000u;
            }
        }
    } else if (dib_bpp == 24) {
        size_t stride = ((static_cast<size_t>(width) * 3 + 3) & ~3ULL);
        for (int y = 0; y < height; ++y) {
            int sy = dib_top_down ? y : (height - 1 - y);
            const uint8_t* srow = src_bytes + static_cast<size_t>(sy) * stride;
            uint32_t* drow = pixels.data() + static_cast<size_t>(y) * width;
            for (int x = 0; x < width; ++x) {
                uint8_t b = srow[x * 3 + 0];
                uint8_t g = srow[x * 3 + 1];
                uint8_t r = srow[x * 3 + 2];
                drow[x] = 0xFF000000u | (static_cast<uint32_t>(r) << 16) |
                    (static_cast<uint32_t>(g) << 8) | b;
            }
        }
    }
}

void GdiObject::sync_to_dib() const {
    if (dib_bits_va <= 0x10000ULL || width <= 0 || height <= 0) return;
    if (pixels.size() != static_cast<size_t>(width) * height) return;
    auto* dst_bytes = reinterpret_cast<uint8_t*>(dib_bits_va);
    if (dib_bpp == 32) {
        for (int y = 0; y < height; ++y) {
            int dy = dib_top_down ? y : (height - 1 - y);
            auto* drow = reinterpret_cast<uint32_t*>(dst_bytes + static_cast<size_t>(dy) * width * 4);
            const uint32_t* srow = pixels.data() + static_cast<size_t>(y) * width;
            std::memcpy(drow, srow, static_cast<size_t>(width) * 4);
        }
    } else if (dib_bpp == 24) {
        size_t stride = ((static_cast<size_t>(width) * 3 + 3) & ~3ULL);
        for (int y = 0; y < height; ++y) {
            int dy = dib_top_down ? y : (height - 1 - y);
            uint8_t* drow = dst_bytes + static_cast<size_t>(dy) * stride;
            const uint32_t* srow = pixels.data() + static_cast<size_t>(y) * width;
            for (int x = 0; x < width; ++x) {
                drow[x * 3 + 0] = static_cast<uint8_t>(srow[x] & 0xFFu);
                drow[x * 3 + 1] = static_cast<uint8_t>((srow[x] >> 8) & 0xFFu);
                drow[x * 3 + 2] = static_cast<uint8_t>((srow[x] >> 16) & 0xFFu);
            }
        }
    }
}

GdiRect GdiObject::surface_bounds() const {
    auto& state = Win32kState::instance();
    if (sel_bmp) {
        auto bmp = state.get_bitmap(sel_bmp);
        if (bmp && bmp->type == 5) return {0, 0, bmp->width, bmp->height};
    }
    if (hwnd) {
        auto* window = state.get_window(hwnd);
        if (window) return {0, 0, window->w, window->h};
    }
    return {0, 0, width, height};
}

void GdiObject::sync_visible_bounds() const {
    if (type != 1 || !dc_attr_va) return;
    auto box = surface_bounds();
    int32_t kind = box.empty() ? 1 : 2;
    std::memcpy(reinterpret_cast<void*>(dc_attr_va + 0x74), &kind, sizeof(kind));
    std::memcpy(reinterpret_cast<void*>(dc_attr_va + 0x78), &box, sizeof(box));
}

void GdiObject::sync_from_dc_attr() {
    if (type != 1 || dc_attr_va <= 0x10000ULL) return;
    const auto* da = reinterpret_cast<const uint8_t*>(dc_attr_va);
    uint64_t hbr = 0, hp = 0, hf = 0;
    uint32_t cr_bg = 0, cr_fg = 0, cr_br = 0, cr_pn = 0, ta = 0;
    int32_t bm = 0, wo[2] = {0, 0}, vo[2] = {0, 0};
    std::memcpy(&hbr, da + 0xA0, 8);
    std::memcpy(&hp, da + 0xA8, 8);
    std::memcpy(&cr_bg, da + 0xB4, 4);
    std::memcpy(&cr_fg, da + 0xBC, 4);
    std::memcpy(&cr_br, da + 0xC4, 4);
    std::memcpy(&cr_pn, da + 0xCC, 4);
    std::memcpy(&bm, da + 0xE0, 4);
    std::memcpy(&ta, da + 0x114, 4);
    std::memcpy(&hf, da + 0x128, 8);
    std::memcpy(wo, da + 0x134, 8);
    std::memcpy(vo, da + 0x144, 8);
    if (hbr != 0) sel_brush = hbr;
    if (hp != 0) sel_pen = hp;
    if (hf != 0) sel_font = hf;
    bk_color = colorref_to_argb(cr_bg);
    text_color = colorref_to_argb(cr_fg);
    dc_brush_color = colorref_to_argb(cr_br);
    dc_pen_color = colorref_to_argb(cr_pn);
    if (bm == 1 || bm == 2) bk_mode = bm;
    text_align = ta;
    win_org_x = wo[0];
    win_org_y = wo[1];
    vp_org_x = vo[0];
    vp_org_y = vo[1];
}

void GdiObject::sync_to_dc_attr() const {
    if (type != 1 || dc_attr_va <= 0x10000ULL) return;
    auto* da = reinterpret_cast<uint8_t*>(dc_attr_va);
    auto argb_to_cr = [](uint32_t c) -> uint32_t {
        return ((c >> 16) & 0xFFu) | (c & 0xFF00u) | ((c & 0xFFu) << 16);
    };
    uint32_t cr_bg = argb_to_cr(bk_color);
    uint32_t cr_fg = argb_to_cr(text_color);
    uint32_t cr_br = argb_to_cr(dc_brush_color);
    uint32_t cr_pn = argb_to_cr(dc_pen_color);
    int32_t wo[2] = {win_org_x, win_org_y};
    int32_t vo[2] = {vp_org_x, vp_org_y};
    std::memcpy(da + 0xA0, &sel_brush, 8);
    std::memcpy(da + 0xA8, &sel_pen, 8);
    std::memcpy(da + 0xB0, &cr_bg, 4);
    std::memcpy(da + 0xB4, &cr_bg, 4);
    std::memcpy(da + 0xB8, &cr_fg, 4);
    std::memcpy(da + 0xBC, &cr_fg, 4);
    std::memcpy(da + 0xC0, &cr_br, 4);
    std::memcpy(da + 0xC4, &cr_br, 4);
    std::memcpy(da + 0xC8, &cr_pn, 4);
    std::memcpy(da + 0xCC, &cr_pn, 4);
    std::memcpy(da + 0xE0, &bk_mode, 4);
    std::memcpy(da + 0x114, &text_align, 4);
    std::memcpy(da + 0x128, &sel_font, 8);
    std::memcpy(da + 0x134, wo, 8);
    std::memcpy(da + 0x144, vo, 8);
}

Win32kState& Win32kState::instance() {
    static Win32kState st;
    return st;
}

void Win32kState::ensure_initialized() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if (initialized_) return;
    initialized_ = true;

    constexpr size_t kSharedWin32kSize = 2 * 1024 * 1024;
    void* mem = mmap_win_va(kSharedWin32kSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (mem == MAP_FAILED) {
        std::fprintf(stderr, "[ntkernel][WIN32K][ERROR] Failed to allocate shared Win32k region\n");
        return;
    }
    std::memset(mem, 0, kSharedWin32kSize);

    auto base = reinterpret_cast<uint64_t>(mem);
    server_info_addr_ = base;
    handle_table_addr_ = base + 0x8000;
    disp_info_addr_ = base + 0x28000;
    callback_scratch_addr_ = base + 0x30000;
    desktop_heap_addr_ = base + 0x40000;

    // win11 24h2 offsets, don't ask
    auto* si = reinterpret_cast<uint8_t*>(server_info_addr_);
    uint32_t srv_flags = 0;
    constexpr uint64_t c_handles = 4096;
    static_assert(primary_monitor_slot < c_handles);
    std::memcpy(si + 0x00, &srv_flags, 4);
    std::memcpy(si + 0x08, &c_handles, 8);
    for (uint16_t i = 0; i < 25; ++i) {
        uint16_t atom = static_cast<uint16_t>(0xC080u + i);
        std::memcpy(si + 0x364 + i * 2, &atom, 2);
    }
    int32_t cx_char = 8, cy_char = 16, dpi_96 = 96;
    std::memcpy(si + 0x1450 + 0x00, &dpi_96, 4);
    std::memcpy(si + 0x1450 + 0x20, &cx_char, 4);
    std::memcpy(si + 0x1450 + 0x24, &cy_char, 4);

    // gpsi aiSysMet (+0x768) and DPI-bucketed metrics (+0x8EC, 30 slots/bucket)
    int32_t sm[96] = {};
    sm[0] = static_cast<int32_t>(fb_width_);
    sm[1] = static_cast<int32_t>(fb_height_);
    sm[2] = 17; sm[3] = 17; sm[4] = 23; sm[5] = 1; sm[6] = 1;
    sm[7] = 3; sm[8] = 3; sm[9] = 17; sm[10] = 17;
    sm[11] = 32; sm[12] = 32; sm[13] = 32; sm[14] = 32; sm[15] = 20;
    sm[16] = static_cast<int32_t>(fb_width_);
    sm[17] = static_cast<int32_t>(fb_height_);
    sm[20] = 17; sm[21] = 17; sm[28] = 136; sm[29] = 39;
    sm[30] = 36; sm[31] = 22; sm[32] = 4; sm[33] = 4;
    sm[34] = 136; sm[35] = 39; sm[36] = 4; sm[37] = 4;
    sm[38] = 75; sm[39] = 75; sm[45] = 2; sm[46] = 2;
    sm[49] = 16; sm[50] = 16; sm[51] = 22; sm[52] = 22;
    sm[53] = 22; sm[54] = 20; sm[55] = 20; sm[71] = 15; sm[72] = 15;
    sm[78] = static_cast<int32_t>(fb_width_);
    sm[79] = static_cast<int32_t>(fb_height_);
    sm[80] = 1; sm[92] = 4;
    std::memcpy(si + 0x768, sm, sizeof(sm));

    static const int32_t kDpiSlots[30] = {
        17, 17, 23, 17, 17, 32, 32, 32, 32, 20,
        17, 17, 36, 22, 4, 4, 136, 39, 75, 75,
        16, 16, 22, 22, 22, 20, 20, 15, 15, 4,
    };
    for (int b = 0; b < 12; ++b) {
        std::memcpy(si + 0x8EC + b * 30 * 4, kDpiSlots, sizeof(kDpiSlots));
    }

    auto* di = reinterpret_cast<uint8_t*>(disp_info_addr_);
    uint64_t primary_mon_addr = disp_info_addr_ + 0x200;
    uint32_t c_monitors = 1;
    int32_t rc_screen[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_)};
    std::memcpy(di + 0x00, &c_monitors, 4);
    std::memcpy(di + 0x08, &primary_mon_addr, 8);
    std::memcpy(di + 0x10, &primary_mon_addr, 8);
    std::memcpy(di + 0x18, rc_screen, 16);
    std::memcpy(di + 0x58, &c_monitors, 4);

    auto* mon = reinterpret_cast<uint8_t*>(primary_mon_addr);
    uint32_t mon_flags = 1;
    int32_t rc_mon[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_)};
    int32_t rc_work[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_)};
    uint16_t dpi = 96;
    std::memcpy(mon + 0x00, &primary_monitor, 8);
    std::memcpy(mon + 0x18, &mon_flags, 4);
    std::memcpy(mon + 0x1C, rc_mon, 16);
    std::memcpy(mon + 0x2C, rc_work, 16);
    std::memcpy(mon + 0x3C, &dpi, 2);

    auto* monitor_entry = reinterpret_cast<uint8_t*>(handle_table_addr_ + primary_monitor_slot * 32);
    std::memcpy(monitor_entry, &primary_mon_addr, 8);
    monitor_entry[0x18] = 12;
    uint16_t monitor_generation = primary_monitor >> 16;
    std::memcpy(monitor_entry + 0x1A, &monitor_generation, 2);

    auto* desk_info = reinterpret_cast<uint8_t*>(disp_info_addr_ + 0x1800);
    std::memcpy(desk_info + 0x00, &desktop_heap_addr_, 8);

    // slot 0 on desktop heap is pwndDesktop (FNID_DESKTOP + WS_VISIBLE) so IsWindowVisible terminates
    {
        auto* dw = reinterpret_cast<uint8_t*>(desktop_heap_addr_);
        uint64_t desk_hwnd = 0x10000ULL;
        uint32_t desk_style = 0x10000000u;
        uint16_t fnid_desk = 0x029Du;
        int32_t drc[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_)};
        std::memcpy(dw + 0x00, &desk_hwnd, 8);
        std::memcpy(dw + 0x08, &desktop_heap_addr_, 8);
        std::memcpy(dw + 0x1C, &desk_style, 4);
        std::memcpy(dw + 0x2A, &fnid_desk, 2);
        std::memcpy(dw + 0x58, drc, 16);
        std::memcpy(dw + 0x68, drc, 16);
    }

    // DefWindowMsgs bitmap for user32!RealDefWindowProcWorker -> NtUserMessageCall
    auto* def_bits = reinterpret_cast<uint8_t*>(disp_info_addr_ + 0x2000);
    auto set_def_bit = [&](uint32_t m) {
        if (m < 0x400u) def_bits[m >> 3] |= static_cast<uint8_t>(1u << (m & 7u));
    };
    for (uint32_t m : {0x000Bu, 0x000Cu, 0x000Du, 0x000Eu, 0x000Fu, 0x0010u, 0x0014u, 0x0047u, 0x0055u,
        0x0081u, 0x0082u, 0x0083u, 0x0084u, 0x0085u, 0x0086u, 0x0112u,
        0x0132u, 0x0133u, 0x0134u, 0x0135u, 0x0136u, 0x0137u, 0x0138u}) {
        set_def_bit(m);
    }

    {
        uint32_t cur_slot = 1;
        uint64_t cur_h = (1ULL << 16) | cur_slot;
        uint64_t cur_obj = desktop_heap_addr_ + static_cast<uint64_t>(cur_slot) * 512ULL;
        uint64_t pti = disp_info_addr_ + 0x1000;
        auto* cs = reinterpret_cast<uint8_t*>(cur_obj);
        std::memset(cs, 0, 512);
        std::memcpy(cs + 0x00, &cur_h, 8);
        std::memcpy(cs + 0x08, &cur_obj, 8);
        auto* he = reinterpret_cast<uint8_t*>(handle_table_addr_ + static_cast<uint64_t>(cur_slot) * 32ULL);
        std::memset(he, 0, 32);
        std::memcpy(he + 0x00, &cur_obj, 8);
        std::memcpy(he + 0x08, &pti, 8);
        std::memcpy(he + 0x10, &desktop_heap_addr_, 8);
        he[0x18] = 3;
        uint16_t uniq = 1;
        std::memcpy(he + 0x1A, &uniq, 2);
        default_cursor_handle_ = cur_h;
        current_cursor_ = cur_h;
    }

    constexpr size_t kGdiSharedSize = rgn_pool + 65536 * rgn_stride;
    void* gdi_mem = mmap_win_va(kGdiSharedSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (gdi_mem != MAP_FAILED) {
        gdi_shared_table_addr_ = reinterpret_cast<uint64_t>(gdi_mem);
    }

    auto make_stock_brush = [&](int idx, uint32_t argb) {
        GdiObject b{};
        b.type = 0x10;
        b.color = argb;
        stock_objects_[idx] = create_gdi_object(b);
    };
    make_stock_brush(0, 0xFFFFFFFFu);
    make_stock_brush(1, 0xFFC0C0C0u);
    make_stock_brush(2, 0xFF808080u);
    make_stock_brush(3, 0xFF404040u);
    make_stock_brush(4, 0xFF000000u);
    make_stock_brush(5, 0x00000000u);
    make_stock_brush(18, 0xFFFFFFFFu);

    auto make_stock_pen = [&](int idx, uint32_t argb) {
        GdiObject p{};
        p.type = 0x30;
        p.color = argb;
        stock_objects_[idx] = create_gdi_object(p);
    };
    make_stock_pen(6, 0xFFFFFFFFu);
    make_stock_pen(7, 0xFF000000u);
    make_stock_pen(8, 0x00000000u);
    make_stock_pen(19, 0xFF000000u);

    for (int fi : {10, 11, 12, 13, 14, 16, 17}) {
        GdiObject fn{};
        fn.type = 0x0A;
        fn.font_name = "Segoe UI";
        fn.font_height = 14;
        stock_objects_[fi] = create_gdi_object(fn);
    }

    {
        GdiObject bm{};
        bm.type = 0x05;
        bm.width = 1;
        bm.height = 1;
        bm.pixels.assign(1, 0xFF000000u);
        stock_objects_[21] = create_gdi_object(bm);
    }

    // gpsi argbSystem (+0x11D8) and ahbrSystem (+0x1258) for GetSysColor/GetSysColorBrush
    static const uint32_t kSysColorRef[31] = {
        0xC8C8C8u, 0x000000u, 0xD1B499u, 0xDBCDBFu, 0xF0F0F0u,
        0xFFFFFFu, 0x646464u, 0x000000u, 0x000000u, 0x000000u,
        0xB4B4B4u, 0xFCF7F4u, 0xABABABu, 0xD77800u, 0xFFFFFFu,
        0xF0F0F0u, 0xA0A0A0u, 0x6D6D6Du, 0x000000u, 0x000000u,
        0xFFFFFFu, 0x696969u, 0xE3E3E3u, 0x000000u, 0xE1FFFFu,
        0xB4B4B4u, 0xCC6600u, 0xEAD1B9u, 0xF2E4D7u, 0xFF9933u,
        0xF0F0F0u,
    };
    std::memcpy(si + 0x11D8, kSysColorRef, sizeof(kSysColorRef));
    for (int i = 0; i < 31; ++i) {
        uint32_t cr = kSysColorRef[i];
        uint32_t argb = 0xFF000000u |
            ((cr & 0xFFu) << 16) | (cr & 0xFF00u) | ((cr >> 16) & 0xFFu);
        GdiObject sb{};
        sb.type = 0x10;
        sb.color = argb;
        uint64_t hbr = create_gdi_object(sb);
        sys_color_brushes_[i] = hbr;
        std::memcpy(si + 0x1258 + i * 8, &hbr, 8);
    }

    if (gdi_shared_table_addr_ != 0) {
        auto* stock_mem = reinterpret_cast<uint64_t*>(gdi_shared_table_addr_ + 0x180000ULL);
        constexpr int stock_count = 22;
        for (int i = 0; i < stock_count; ++i) {
            stock_mem[i] = stock_objects_[i];
            stock_mem[stock_count + i] = stock_objects_[i];
        }
        for (int i : {10, 13, 16, 17}) {
            stock_mem[2 * stock_count + i] = stock_objects_[i];
        }
    }

    fb_.assign(static_cast<size_t>(fb_width_) * fb_height_, 0xFF1E1E1Eu);
    PanthorDrmBackend::instance().allocate_scanout_bo(fb_width_, fb_height_);
    FontEngine::instance().init(NtVfs::instance().root(), custom_font_);

    std::fprintf(stderr,
        "[ntkernel][WIN32K] Initialized shared Win32k state (psi=0x%llx aheList=0x%llx disp=0x%llx %ux%u)\n",
        static_cast<unsigned long long>(server_info_addr_),
        static_cast<unsigned long long>(handle_table_addr_),
        static_cast<unsigned long long>(disp_info_addr_),
        fb_width_, fb_height_);
}

void Win32kState::fill_shared_info(void* shared_info_buf, size_t len) {
    ensure_initialized();
    if (!shared_info_buf || len < 0x20) return;
    auto* out = reinterpret_cast<uint8_t*>(shared_info_buf);
    std::memset(out, 0, len);
    uint64_t he_entry_size = 32;
    uint64_t zero = 0;
    std::memcpy(out + 0x00, &server_info_addr_, 8);
    std::memcpy(out + 0x08, &handle_table_addr_, 8);
    std::memcpy(out + 0x10, &he_entry_size, 8);
    std::memcpy(out + 0x18, &disp_info_addr_, 8);
    if (len >= 0x28) std::memcpy(out + 0x20, &zero, 8);
    if (len >= 0x228) {
        uint32_t max_msgs = 0x3FFu;
        uint64_t def_bits_va = disp_info_addr_ + 0x2000;
        std::memcpy(out + 0x218, &max_msgs, 4);
        std::memcpy(out + 0x220, &def_bits_va, 8);
    }
}

void Win32kState::fill_user_connect_info(void* user_connect_buf, size_t len) {
    ensure_initialized();
    if (!user_connect_buf || len < 0x28) return;
    auto* out = reinterpret_cast<uint8_t*>(user_connect_buf);
    fill_shared_info(out + 0x08, len - 0x08);
}

uint16_t Win32kState::register_window_class(const Win32WindowClass& cls) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    if (cls.class_name.empty()) return 0;

    std::string key = lower_ascii(cls.class_name);
    auto it = class_atoms_by_name_.find(key);
    uint16_t atom = 0;
    if (it != class_atoms_by_name_.end()) {
        atom = it->second;
    } else {
        atom = next_class_atom_++;
        if (next_class_atom_ >= 0xFFFEu) next_class_atom_ = 0xC200u;
        class_atoms_by_name_[key] = atom;
    }

    Win32WindowClass stored = cls;
    stored.atom = atom;
    classes_by_atom_[atom] = std::move(stored);
    return atom;
}

bool Win32kState::unregister_window_class(const std::string& name_or_atom) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    const auto* cls = find_window_class(name_or_atom);
    if (!cls) return false;
    uint16_t atom = cls->atom;
    std::string key = lower_ascii(cls->class_name);
    class_atoms_by_name_.erase(key);
    classes_by_atom_.erase(atom);
    return true;
}

const Win32WindowClass* Win32kState::find_window_class_by_atom(uint16_t atom) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = classes_by_atom_.find(atom);
    return (it != classes_by_atom_.end()) ? &it->second : nullptr;
}

const Win32WindowClass* Win32kState::find_window_class(const std::string& name_or_atom) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if (name_or_atom.empty()) return nullptr;
    if (name_or_atom[0] == '#' && name_or_atom.size() > 1) {
        long parsed = std::strtol(name_or_atom.c_str() + 1, nullptr, 10);
        if (parsed > 0 && parsed <= 0xFFFFL) {
            if (const auto* by_atom = find_window_class_by_atom(static_cast<uint16_t>(parsed))) {
                return by_atom;
            }
        }
    }
    std::string key = lower_ascii(name_or_atom);
    auto it = class_atoms_by_name_.find(key);
    if (it == class_atoms_by_name_.end()) return nullptr;
    return find_window_class_by_atom(it->second);
}

uint64_t Win32kState::set_class_long_ptr(uint64_t hwnd, int32_t index, uint64_t new_val, bool ansi) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto wit = windows_.find(hwnd);
    if (wit == windows_.end()) return 0;
    auto& win = wit->second;
    auto cit = classes_by_atom_.find(win.class_atom);
    if (cit == classes_by_atom_.end()) return 0;
    auto& cls = cit->second;
    uint64_t old_val = 0;
    switch (index) {
        case -10: // GCLP_HBRBACKGROUND
            old_val = cls.hbr_background;
            cls.hbr_background = new_val;
            win.hbr_background = new_val;
            break;
        case -12: // GCLP_HCURSOR
            old_val = cls.hcursor;
            cls.hcursor = new_val;
            break;
        case -14: // GCLP_HICON
            old_val = cls.hicon;
            cls.hicon = new_val;
            break;
        case -16: // GCLP_HMODULE
            old_val = cls.hinstance;
            cls.hinstance = new_val;
            break;
        case -24: // GCLP_WNDPROC
            old_val = cls.wnd_proc;
            cls.wnd_proc = new_val;
            cls.is_ansi = ansi;
            break;
        case -26: // GCL_STYLE
            old_val = cls.style;
            cls.style = static_cast<uint32_t>(new_val);
            win.class_style = cls.style;
            break;
        case -34: // GCLP_HICONSM
            old_val = cls.hicon_sm;
            cls.hicon_sm = new_val;
            break;
        default:
            break;
    }
    return old_val;
}

uint64_t Win32kState::create_menu(bool is_popup, uint64_t pti) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    uint32_t slot = next_hwnd_slot_++;
    uint64_t hmenu = (1ULL << 16) | slot;

    Win32Menu m{};
    m.hmenu = hmenu;
    m.is_popup = is_popup;

    if (slot < 3584 && desktop_heap_addr_ != 0) {
        m.menu_struct = desktop_heap_addr_ + static_cast<uint64_t>(slot) * 512ULL;
        auto* ms = reinterpret_cast<uint8_t*>(m.menu_struct);
        std::memset(ms, 0, 512);
        std::memcpy(ms + 0x00, &hmenu, 8);
        std::memcpy(ms + 0x08, &m.menu_struct, 8);
        uint32_t flags = is_popup ? 1u : 0u;
        std::memcpy(ms + 0x28, &flags, 4);

        auto* he = reinterpret_cast<uint8_t*>(handle_table_addr_ + static_cast<uint64_t>(slot) * 32ULL);
        std::memset(he, 0, 32);
        std::memcpy(he + 0x00, &m.menu_struct, 8);
        std::memcpy(he + 0x08, &pti, 8);
        std::memcpy(he + 0x10, &desktop_heap_addr_, 8);
        he[0x18] = 2;
        uint16_t uniq = 1;
        std::memcpy(he + 0x1A, &uniq, 2);
    }

    menus_[hmenu] = std::move(m);
    return hmenu;
}

bool Win32kState::destroy_menu(uint64_t hmenu) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = menus_.find(hmenu);
    if (it == menus_.end()) return false;
    if (it->second.items_va && it->second.items_cap) {
        host_munmap(reinterpret_cast<void*>(it->second.items_va), it->second.items_cap);
    }
    menus_.erase(it);
    return true;
}

void Win32kState::sync_menu_struct(uint64_t hmenu) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = menus_.find(hmenu);
    if (it == menus_.end() || !it->second.menu_struct) return;
    auto& menu = it->second;
    const uint32_t count = static_cast<uint32_t>(menu.items.size());
    constexpr size_t item_stride = 0x70;

    size_t str_bytes = 0;
    for (const auto& item : menu.items) {
        str_bytes += (item.text.size() + 2) * 2;
    }
    const size_t needed = count ? ((count * item_stride + str_bytes + 4095) & ~size_t(4095)) : 0;
    if (needed > menu.items_cap) {
        if (menu.items_va && menu.items_cap) {
            host_munmap(reinterpret_cast<void*>(menu.items_va), menu.items_cap);
            menu.items_va = 0;
            menu.items_cap = 0;
        }
        void* p = mmap_win_va(needed, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 4096);
        if (p != MAP_FAILED) {
            menu.items_va = reinterpret_cast<uint64_t>(p);
            menu.items_cap = needed;
        }
    }

    uint64_t rg_items = 0;
    if (count && menu.items_va) {
        rg_items = menu.items_va;
        auto* base = reinterpret_cast<uint8_t*>(menu.items_va);
        std::memset(base, 0, menu.items_cap);
        size_t str_off = count * item_stride;
        for (size_t i = 0; i < menu.items.size(); ++i) {
            const auto& item = menu.items[i];
            auto* dst = base + i * item_stride;
            std::memcpy(dst + 0x00, &item.f_type, 4);
            std::memcpy(dst + 0x04, &item.f_state, 4);
            std::memcpy(dst + 0x08, &item.w_id, 4);
            uint64_t sub_ptr = 0;
            if (item.h_sub_menu) {
                auto sit = menus_.find(item.h_sub_menu);
                if (sit != menus_.end()) sub_ptr = sit->second.menu_struct;
            }
            std::memcpy(dst + 0x10, &sub_ptr, 8);
            if (!item.text.empty()) {
                uint64_t s_va = menu.items_va + str_off;
                auto* w = reinterpret_cast<uint16_t*>(base + str_off);
                size_t chars = 0;
                for (size_t j = 0; j < item.text.size();) {
                    uint8_t c = static_cast<uint8_t>(item.text[j]);
                    uint32_t cp = c;
                    if (c < 0x80) {
                        j += 1;
                    } else if ((c & 0xE0) == 0xC0 && j + 1 < item.text.size()) {
                        cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(item.text[j + 1]) & 0x3Fu);
                        j += 2;
                    } else if ((c & 0xF0) == 0xE0 && j + 2 < item.text.size()) {
                        cp = ((c & 0x0Fu) << 12) |
                            ((static_cast<uint8_t>(item.text[j + 1]) & 0x3Fu) << 6) |
                            (static_cast<uint8_t>(item.text[j + 2]) & 0x3Fu);
                        j += 3;
                    } else {
                        cp = '?';
                        j += 1;
                    }
                    w[chars++] = static_cast<uint16_t>(cp);
                }
                w[chars] = 0;
                str_off += (chars + 1) * 2;
                uint32_t cch = static_cast<uint32_t>(chars);
                std::memcpy(dst + 0x28, &s_va, 8);
                std::memcpy(dst + 0x30, &cch, 4);
            }
            std::memcpy(dst + 0x38, &item.item_data, 8);
        }
    }

    auto* ms = reinterpret_cast<uint8_t*>(menu.menu_struct);
    std::memcpy(ms + 0x20, &rg_items, 8);
    std::memcpy(ms + 0x2C, &count, 4);
    std::memcpy(ms + 0x30, &count, 4);
}

Win32Menu* Win32kState::get_menu(uint64_t hmenu) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = menus_.find(hmenu);
    return (it != menus_.end()) ? &it->second : nullptr;
}

const Win32Menu* Win32kState::get_menu(uint64_t hmenu) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = menus_.find(hmenu);
    return (it != menus_.end()) ? &it->second : nullptr;
}

uint64_t Win32kState::set_cursor(uint64_t hcur) {
    uint64_t prev = current_cursor_;
    if (hcur != 0) current_cursor_ = hcur;
    return prev;
}

bool Win32kState::open_clipboard(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    clipboard_open_ = true;
    clipboard_owner_ = hwnd;
    return true;
}

bool Win32kState::close_clipboard() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    clipboard_open_ = false;
    return true;
}

bool Win32kState::empty_clipboard() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    clipboard_data_.clear();
    clipboard_blobs_.clear();
    ++clipboard_seq_;
    return true;
}

uint64_t Win32kState::clipboard_owner() const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    return clipboard_owner_;
}

uint32_t Win32kState::clipboard_seq() const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    return clipboard_seq_;
}

int Win32kState::add_clipboard_listener(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end() || it->second.destroyed) return -1;
    if (!clipboard_listeners_.insert(hwnd).second) return 0;
    return 1;
}

int Win32kState::remove_clipboard_listener(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end() || it->second.destroyed) return -1;
    return clipboard_listeners_.erase(hwnd) ? 1 : 0;
}

uint64_t Win32kState::set_clipboard_data(uint32_t format, uint64_t data_handle) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    clipboard_data_[format] = data_handle;
    ++clipboard_seq_;
    return data_handle;
}

uint64_t Win32kState::get_clipboard_data(uint32_t format) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = clipboard_data_.find(format);
    return (it != clipboard_data_.end()) ? it->second : 0;
}

bool Win32kState::is_clipboard_format_available(uint32_t format) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    return clipboard_data_.find(format) != clipboard_data_.end();
}

uint64_t Win32kState::convert_clipboard_mem(const uint8_t* data, size_t len) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if (!data || len == 0 || len > 16 * 1024 * 1024) return 0;
    uint64_t h = next_clip_mem_handle_++;
    clipboard_blobs_[h].assign(data, data + len);
    return h;
}

const std::vector<uint8_t>* Win32kState::find_clipboard_mem(uint64_t handle) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = clipboard_blobs_.find(handle);
    return (it != clipboard_blobs_.end()) ? &it->second : nullptr;
}

static uint32_t msg_to_qs_bit(const Win32Msg& entry) {
    const uint32_t msg = entry.message;
    if (msg == 0x000Fu) return 0x0020u; // QS_PAINT
    if (msg == 0x0113u) return 0x0010u; // QS_TIMER
    if (msg == 0x0312u) return 0x0080u; // QS_HOTKEY
    if (entry.input) {
        if (msg >= 0x0100u && msg <= 0x0109u) return 0x0001u;
        if (msg == 0x0200u) return 0x0002u;
        if (msg >= 0x0201u && msg <= 0x020Eu) return 0x0004u;
    }
    return 0x0008u | 0x0100u; // QS_POSTMESSAGE | QS_ALLPOSTMESSAGE
}

static void trace_queue_locked(const char* phase, const Win32Msg& m) {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_QUEUE");
        return value && std::strcmp(value, "1") == 0;
    }();
    if (!enabled) return;

    using Key = std::tuple<std::string_view, uint32_t, uint64_t, uint32_t>;
    static std::map<Key, uint64_t> counts;
    Key key{phase, m.target_tid, m.hwnd, m.message};
    if (counts.size() >= 512 && !counts.contains(key)) return;
    uint64_t n = ++counts[key];
    if (n > 4 && (n & (n - 1))) return;
    std::fprintf(stderr,
        "[ntkernel][QUEUE] phase=%s seq=%llu tid=%u hwnd=0x%llx msg=0x%x "
        "wp=0x%llx lp=0x%llx qs=0x%x n=%llu host_tid=%ld\n",
        phase, static_cast<unsigned long long>(m.sequence), m.target_tid,
        static_cast<unsigned long long>(m.hwnd), m.message,
        static_cast<unsigned long long>(m.wparam), static_cast<unsigned long long>(m.lparam),
        msg_to_qs_bit(m), static_cast<unsigned long long>(n), ::syscall(SYS_gettid));
}

static uint64_t win32k_now_ms() {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

Win32MessageData Win32kState::message_data() const {
    const uint64_t pos = cursor_.load(std::memory_order_relaxed);
    return {static_cast<uint32_t>(win32k_now_ms()), static_cast<int32_t>(pos),
        static_cast<int32_t>(pos >> 32)};
}

void Win32kState::enqueue_locked(Win32Msg msg) {
    msg.sequence = next_msg_sequence_++;
    msg.data = message_data();
    msg_queue_.push_back(msg);
    trace_queue_locked("post", msg);
    msg_cv_.notify_all();
}

void Win32kState::post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam,
    uint32_t target_tid, bool input) {
    if (target_tid == 0 && hwnd != 0) {
        if (auto* w = get_window(hwnd)) {
            target_tid = w->owner_tid;
        }
    }
    {
        std::lock_guard<std::mutex> lk(msg_mu_);
        if (msg == 0x000Fu) {
            for (const auto& existing : msg_queue_) {
                if (existing.message == 0x000Fu && existing.hwnd == hwnd) return;
            }
        }
        if (msg == 0x0012u) {
            quit_posted_ = true;
            quit_code_ = wparam;
        }
        Win32Msg queued{hwnd, msg, wparam, lparam, target_tid};
        queued.input = input;
        enqueue_locked(queued);
    }
    notify_all_sync_waiters();
}

uint32_t Win32kState::queue_callback(Win32Callback call) {
    {
        std::lock_guard lock(msg_mu_);
        if (!is_local_guest_thread(call.msg.target_tid)) return 1444;
        if (callback_queue_.size() >= 10000) return 1816;
        call.msg.sequence = next_msg_sequence_++;
        callback_queue_.push_back(call);
    }
    msg_cv_.notify_all();
    notify_all_sync_waiters();
    return 0;
}

bool Win32kState::pop_callback(uint32_t tid, Win32Callback& call) {
    std::lock_guard lock(msg_mu_);
    for (auto it = callback_queue_.begin(); it != callback_queue_.end(); ++it) {
        if (it->msg.target_tid != tid || it->phase == Win32Callback::Phase::Running) continue;
        call = *it;
        if (call.phase == Win32Callback::Phase::Reply) callback_queue_.erase(it);
        else it->phase = Win32Callback::Phase::Running;
        return true;
    }
    return false;
}

void Win32kState::reply_callback(Win32Callback call) {
    {
        std::lock_guard lock(msg_mu_);
        auto it = std::find_if(callback_queue_.begin(), callback_queue_.end(),
            [&](const auto& item) { return item.msg.sequence == call.msg.sequence; });
        if (it == callback_queue_.end()) return; // Sender exited
        callback_queue_.erase(it);
        call.phase = Win32Callback::Phase::Reply;
        call.msg.target_tid = call.sender_tid;
        call.msg.sequence = next_msg_sequence_++;
        callback_queue_.push_back(call);
    }
    msg_cv_.notify_all();
    notify_all_sync_waiters();
}

void Win32kState::discard_callbacks(uint32_t tid) {
    std::lock_guard lock(msg_mu_);
    std::erase_if(callback_queue_, [tid](const auto& call) {
        return call.sender_tid == tid || call.msg.target_tid == tid;
    });
}

void Win32kState::post_quit(uint64_t exit_code, uint32_t target_tid) {
    {
        std::lock_guard<std::mutex> lk(msg_mu_);
        if (target_tid == 0) quit_posted_ = true;
        quit_code_ = exit_code;
        enqueue_locked({0, 0x0012u, exit_code, 0, target_tid});
    }
    notify_all_sync_waiters();
}

uint64_t Win32kState::set_timer(uint64_t hwnd, uint64_t id, uint32_t elapse_ms, uint64_t proc, uint32_t caller_tid) {
    uint32_t otid = caller_tid ? caller_tid : static_cast<uint32_t>(::syscall(SYS_gettid));
    if (hwnd != 0) {
        if (auto* w = get_window(hwnd)) {
            if (w->owner_tid != 0) otid = w->owner_tid;
        }
    }
    std::lock_guard<std::mutex> lk(msg_mu_);
    uint64_t tid = (hwnd != 0 && id != 0) ? id : next_timer_id_++;
    uint32_t period = std::clamp(elapse_ms, 10u, 60000u);
    uint64_t due = win32k_now_ms() + period;
    for (auto& t : timers_) {
        if (t.hwnd == hwnd && t.id == tid) {
            t.elapse_ms = period;
            t.proc = proc;
            t.next_fire_ms = due;
            t.owner_tid = otid;
            t.sequence = 0;
            msg_cv_.notify_all();
            return tid;
        }
    }
    timers_.push_back(Win32Timer{hwnd, tid, period, proc, due, otid});
    msg_cv_.notify_all();
    return tid;
}

bool Win32kState::kill_timer(uint64_t hwnd, uint64_t id) {
    std::lock_guard<std::mutex> lk(msg_mu_);
    for (auto it = timers_.begin(); it != timers_.end(); ++it) {
        if (it->hwnd == hwnd && it->id == id) {
            timers_.erase(it);
            msg_cv_.notify_all();
            return true;
        }
    }
    return false;
}

bool Win32kState::matches_window_filter(uint64_t hwnd, uint64_t filter) {
    if (filter == 0) return true;
    if (filter == ~0ULL) return hwnd == 0;
    for (int depth = 0; hwnd && depth < 32; ++depth) {
        if (hwnd == filter) return true;
        auto* win = get_window(hwnd);
        if (!win) break;
        hwnd = win->parent;
    }
    return false;
}

bool Win32kState::pop_due_timer(Win32Msg& out_msg, bool remove, uint32_t filter_tid,
    uint64_t hwnd_filter, uint32_t msg_min, uint32_t msg_max, uint32_t qs_mask) {
    if ((qs_mask & 0x0010u) == 0) return false;
    if ((msg_min != 0 || msg_max != 0) && (0x0113u < msg_min || (msg_max != 0 && 0x0113u > msg_max))) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> slk(state_mu_);
    std::lock_guard<std::mutex> lk(msg_mu_);
    if (timers_.empty()) return false;
    uint64_t now = win32k_now_ms();
    for (auto& t : timers_) {
        if (filter_tid != 0 && t.owner_tid != 0 && t.owner_tid != filter_tid) continue;
        if (now < t.next_fire_ms || !matches_window_filter(t.hwnd, hwnd_filter)) continue;
        const bool first = !t.sequence;
        if (first) {
            t.sequence = next_msg_sequence_++;
            t.data = message_data();
        }
        out_msg = {t.hwnd, 0x0113u, t.id, t.proc, t.owner_tid, t.sequence, t.data};
        if (first) trace_queue_locked("timer", out_msg);
        trace_queue_locked(remove ? "remove" : "peek", out_msg);
        if (remove) {
            t.next_fire_ms = now + t.elapse_ms;
            t.sequence = 0;
        }
        return true;
    }
    return false;
}

bool Win32kState::pop_message(Win32Msg& out_msg, bool remove, uint32_t filter_tid,
    uint64_t hwnd_filter, uint32_t msg_min, uint32_t msg_max, uint32_t qs_mask) {
    if (qs_mask == 0) return false;
    std::lock_guard<std::recursive_mutex> slk(state_mu_);
    std::lock_guard<std::mutex> lk(msg_mu_);
    if (msg_queue_.empty()) return false;
    const bool ranged = msg_min || msg_max;
    auto selected = msg_queue_.end();
    for (auto it = msg_queue_.begin(); it != msg_queue_.end(); ++it) {
        if (filter_tid != 0 && it->target_tid != 0 && it->target_tid != filter_tid) continue;
        if (!(msg_to_qs_bit(*it) & qs_mask)) continue;
        if (it->message != 0x0012u && ranged &&
            (it->message < msg_min || (msg_max && it->message > msg_max))) continue;
        if (!matches_window_filter(it->hwnd, hwnd_filter)) continue;
        if (it->message != 0x000Fu) {
            selected = it;
            break;
        }
        if (selected == msg_queue_.end()) selected = it;
    }

    // A range check ages QS_POSTMESSAGE but not QS_ALLPOSTMESSAGE.
    uint32_t checked = qs_mask & 0xFFFFu;
    if (ranged || hwnd_filter) {
        uint32_t matched = selected == msg_queue_.end() ? 0 : msg_to_qs_bit(*selected);
        checked &= matched | 0x0008u;
    }
    if (ranged) checked &= ~0x0100u;
    else if (checked & 0x0008u) checked |= 0x0100u;
    if (checked) {
        auto& seen = queue_seen_[filter_tid];
        for (; checked; checked &= checked - 1) {
            seen.sequence[std::countr_zero(checked)] = next_msg_sequence_ - 1;
        }
    }
    if (selected == msg_queue_.end()) return false;
    out_msg = *selected;
    trace_queue_locked(remove ? "remove" : "peek", out_msg);
    if (remove) {
        msg_queue_.erase(selected);
        if (out_msg.message == 0x0100u || out_msg.message == 0x0104u) {
            set_key_down(static_cast<int>(out_msg.wparam & 0xFFu), true);
        } else if (out_msg.message == 0x0101u || out_msg.message == 0x0105u) {
            set_key_down(static_cast<int>(out_msg.wparam & 0xFFu), false);
        }
    }
    return true;
}

bool Win32kState::peek_next_is_char(uint64_t hwnd) const {
    std::lock_guard<std::mutex> lk(msg_mu_);
    if (msg_queue_.empty()) return false;
    const auto& m = msg_queue_.front();
    return m.message == 0x0102u && (hwnd == 0 || m.hwnd == hwnd);
}

uint64_t Win32kState::hit_test_child(uint64_t top_hwnd, int client_x, int client_y,
    int& out_rx, int& out_ry) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    uint64_t cur = top_hwnd;
    int rx = client_x;
    int ry = client_y;
    for (int depth = 0; depth < 16; ++depth) {
        uint64_t hit = 0;
        int hx = 0, hy = 0;
        for (auto it = window_order_.rbegin(); it != window_order_.rend(); ++it) {
            auto* ch = get_window(*it);
            if (!ch || ch->parent != cur || !ch->visible) continue;
            if (rx >= ch->x && rx < ch->x + ch->w && ry >= ch->y && ry < ch->y + ch->h) {
                hit = ch->hwnd;
                hx = rx - ch->x;
                hy = ry - ch->y;
                break;
            }
        }
        if (hit == 0) break;
        cur = hit;
        rx = hx;
        ry = hy;
    }
    out_rx = rx;
    out_ry = ry;
    return cur;
}

void Win32kState::post_click_to_window(uint64_t top_hwnd, int client_x, int client_y, bool dblclick,
    bool first_click_sent) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    int rx = 0, ry = 0;
    uint64_t target = hit_test_child(top_hwnd, client_x, client_y, rx, ry);
    if (target == 0) return;
    static std::atomic_uint events{0};
    if (desktop_trace_enabled() && sample_desktop_trace(events)) {
        const auto top = windows_.find(top_hwnd);
        const auto leaf = windows_.find(target);
        std::fprintf(stderr,
            "[SHELLINPUT] top=0x%llx top_class='%s' target=0x%llx target_class='%s' "
            "client=(%d,%d) target_client=(%d,%d) dbl=%d\n",
            static_cast<unsigned long long>(top_hwnd),
            top != windows_.end() ? top->second.class_name.c_str() : "",
            static_cast<unsigned long long>(target),
            leaf != windows_.end() ? leaf->second.class_name.c_str() : "",
            client_x, client_y, rx, ry, dblclick);
    }
    if (auto* w = get_window(top_hwnd)) {
        const auto insets = window_insets(*w);
        set_cursor_pos(w->x + insets.left + client_x, w->y + insets.top + client_y);
    }
    uint64_t lp = (static_cast<uint64_t>(static_cast<uint16_t>(ry)) << 16) |
        static_cast<uint16_t>(rx);
    if (!first_click_sent) {
        post_input(target, 0x0201u, 1, lp);
        post_input(target, 0x0202u, 0, lp);
    }
    if (dblclick) {
        post_input(target, 0x0203u, 1, lp);
        post_input(target, 0x0202u, 0, lp);
    }
}

void Win32kState::post_wheel_to_window(uint64_t top_hwnd, int client_x, int client_y,
    int screen_x, int screen_y, int dy) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    int rx = 0, ry = 0;
    uint64_t target = hit_test_child(top_hwnd, client_x, client_y, rx, ry);
    if (target == 0) target = focused_hwnd_ ? focused_hwnd_ : top_hwnd;
    if (target == 0) return;
    set_cursor_pos(screen_x, screen_y);
    int16_t delta = (dy > 0) ? -120 : 120;
    uint64_t wp = static_cast<uint64_t>(static_cast<uint16_t>(delta)) << 16;
    uint64_t lp = (static_cast<uint64_t>(static_cast<uint16_t>(screen_y)) << 16) |
        static_cast<uint16_t>(screen_x);
    post_input(target, 0x020Au, wp, lp);
}

void Win32kState::post_utf8_chars(uint64_t target_hwnd, const std::string& utf8) {
    if (target_hwnd == 0) return;
    size_t i = 0;
    while (i < utf8.size()) {
        uint8_t b0 = static_cast<uint8_t>(utf8[i]);
        uint32_t cp = 0;
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 12) |
                ((static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(utf8[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            i += 1;
            continue;
        }
        if (cp == '\n') cp = '\r';
        if (cp > 0 && cp <= 0xFFFFu) {
            post_message(target_hwnd, 0x0102u, cp, 1);
        }
    }
}

void Win32kState::raise_window(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = std::find(window_order_.begin(), window_order_.end(), hwnd);
    if (it != window_order_.end()) std::rotate(it, it + 1, window_order_.end());
}

uint64_t Win32kState::find_key_target(uint64_t fallback_top) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto in_target = [&](uint64_t h) {
        for (int depth = 0; h && depth < 64; ++depth) {
            auto* win = get_window(h);
            if (!win || !win->visible || win->minimized) return false;
            if (!win->parent) return !fallback_top || h == fallback_top;
            h = win->parent;
        }
        return false;
    };
    if (in_target(focused_hwnd_)) return focused_hwnd_;
    if (in_target(caret_.hwnd)) return caret_.hwnd;
    for (auto it = window_order_.rbegin(); it != window_order_.rend(); ++it) {
        auto* ch = get_window(*it);
        if (!ch || !in_target(*it)) continue;
        std::string cls = lower_ascii(ch->class_name);
        if (cls == "edit" || cls == "systreeview32" || cls == "syslistview32") {
            return ch->hwnd;
        }
    }
    if (in_target(fallback_top)) return fallback_top;
    for (auto it = window_order_.rbegin(); it != window_order_.rend(); ++it) {
        auto* w = get_window(*it);
        if (w && w->parent == 0 && w->visible && !w->minimized) return w->hwnd;
    }
    return 0;
}

uint32_t Win32kState::query_queue_status(uint32_t filter_tid, uint32_t wake_mask) const {
    if (!wake_mask) return 0;
    std::lock_guard<std::mutex> lk(msg_mu_);
    return query_queue_status_locked(filter_tid, wake_mask,
        (wake_mask & 0x0010u) ? win32k_now_ms() : 0);
}

uint32_t Win32kState::take_queue_status(uint32_t filter_tid, uint32_t wake_mask) {
    wake_mask &= 0xffffu;
    if (!wake_mask) return 0;
    std::lock_guard<std::mutex> lk(msg_mu_);
    const uint64_t now = (wake_mask & 0x0010u) ? win32k_now_ms() : 0;
    const uint32_t status = query_queue_status_locked(filter_tid, wake_mask, now);
    auto& seen = queue_seen_[filter_tid];
    if (wake_mask & 0x0010u) seen.timer_ms = now;
    for (uint32_t mask = wake_mask; mask; mask &= mask - 1) {
        seen.sequence[std::countr_zero(mask)] = next_msg_sequence_ - 1;
    }
    return status;
}

uint32_t Win32kState::query_queue_status_locked(uint32_t filter_tid, uint32_t wake_mask,
    uint64_t now) const {
    uint32_t bits = 0;
    uint32_t fresh = 0;
    auto seen = queue_seen_.find(filter_tid);
    for (const auto& m : msg_queue_) {
        if (filter_tid != 0 && m.target_tid != 0 && m.target_tid != filter_tid) continue;
        uint32_t mask = msg_to_qs_bit(m) & wake_mask;
        bits |= mask;
        for (mask &= ~fresh; mask; mask &= mask - 1) {
            auto bit = std::countr_zero(mask);
            if (seen == queue_seen_.end() || m.sequence > seen->second.sequence[bit]) fresh |= 1u << bit;
        }
    }
    constexpr uint32_t send = 0x0040u;
    if (wake_mask & send) {
        for (const auto& call : callback_queue_) {
            if (call.phase == Win32Callback::Phase::Running) continue;
            const auto& msg = call.msg;
            if (filter_tid && filter_tid != msg.target_tid) continue;
            bits |= send;
            if (seen == queue_seen_.end() ||
                msg.sequence > seen->second.sequence[std::countr_zero(send)]) {
                fresh |= send;
                break;
            }
        }
    }
    if ((wake_mask & 0x0010u) != 0 && !timers_.empty()) {
        for (const auto& t : timers_) {
            if (filter_tid != 0 && t.owner_tid != 0 && t.owner_tid != filter_tid) continue;
            if (now >= t.next_fire_ms) {
                bits |= 0x0010u;
                if (!t.sequence && (seen == queue_seen_.end() || t.next_fire_ms > seen->second.timer_ms)) {
                    fresh |= 0x0010u;
                }
            }
        }
    }
    return (bits << 16) | fresh;
}

bool Win32kState::has_queued_messages(uint32_t filter_tid, uint32_t wake_mask, bool include_seen) const {
    uint32_t status = query_queue_status(filter_tid, wake_mask);
    return include_seen ? (status >> 16) != 0 : (status & 0xFFFFu) != 0;
}

void Win32kState::wait_for_new_message(uint32_t tid) {
    constexpr uint32_t wake_mask = 0xffffu;
    std::unique_lock lk(msg_mu_);
    for (;;) {
        uint64_t now = win32k_now_ms();
        if (query_queue_status_locked(tid, wake_mask, now) & wake_mask) {
            auto& seen = queue_seen_[tid];
            seen.sequence.fill(next_msg_sequence_ - 1);
            seen.timer_ms = now;
            return;
        }

        uint64_t next = UINT64_MAX;
        for (const auto& timer : timers_) {
            if (timer.owner_tid && timer.owner_tid != tid) continue;
            if (timer.next_fire_ms > now) next = std::min(next, timer.next_fire_ms);
        }
        if (next == UINT64_MAX) msg_cv_.wait(lk);
        else msg_cv_.wait_for(lk, std::chrono::milliseconds(next - now));
    }
}

WindowInsets Win32kState::default_window_insets(const Win32Window& win, int* caption, int* menu) const {
    const int caption_height = !win.parent && (win.style & 0x00c00000u) == 0x00c00000u ? 34 : 0;
    const auto* bar = win.parent ? nullptr : get_menu(win.hmenu);
    const int menu_height = bar && !bar->items.empty() ? 28 : 0;
    if (caption) *caption = caption_height;
    if (menu) *menu = menu_height;
    return {0, caption_height + menu_height, 0, 0};
}

WindowInsets Win32kState::window_insets(const Win32Window& win, int* caption, int* menu) const {
    if (!win.nonclient_insets) return default_window_insets(win, caption, menu);
    if (caption) *caption = 0;
    if (menu) *menu = 0;
    return *win.nonclient_insets;
}

void Win32kState::sync_window_rects(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto* win = get_window(hwnd);
    if (!win || !win->wnd_struct) return;
    int sx = win->x;
    int sy = win->y;
    uint64_t parent = win->parent;
    for (int depth = 0; depth < 16 && parent; ++depth) {
        auto* pw = get_window(parent);
        if (!pw) break;
        const auto insets = window_insets(*pw);
        sx += pw->x + insets.left;
        sy += pw->y + insets.top;
        parent = pw->parent;
    }
    const auto insets = window_insets(*win);
    const int cx = sx + insets.left;
    const int cy = sy + insets.top;
    int32_t rc_win[4] = {sx, sy, cx + win->w + insets.right, cy + win->h + insets.bottom};
    int32_t rc_cli[4] = {cx, cy, cx + win->w, cy + win->h};
    auto* ws = reinterpret_cast<uint8_t*>(win->wnd_struct);
    std::memcpy(ws + 0x58, rc_win, 16);
    std::memcpy(ws + 0x68, rc_cli, 16);

    for (uint64_t cid : window_order_) {
        auto* ch = get_window(cid);
        if (ch && ch->parent == hwnd) sync_window_rects(cid);
    }
}

int Win32kState::system_region(uint64_t hwnd, GdiRect& box) const {
    std::lock_guard lock(state_mu_);
    box = {0, 0, int32_t(fb_width_), int32_t(fb_height_)};
    size_t remaining = windows_.size();
    while (hwnd) {
        auto it = windows_.find(hwnd);
        if (!remaining-- || it == windows_.end()) return -1;
        const auto& win = it->second;
        if (win.destroyed || !win.wnd_struct) return -1;
        if (!win.visible || win.minimized) return 0;
        GdiRect client;
        std::memcpy(&client, reinterpret_cast<const void*>(win.wnd_struct + 0x68), sizeof(client));
        box = box.intersect(client);
        if (box.empty()) return 0;
        hwnd = win.parent;
    }
    return 1;
}

uint64_t Win32kState::create_window(const Win32Window& spec, uint64_t pti) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    uint32_t slot = next_hwnd_slot_++;
    uint16_t uniq = SessionClient::instance().is_connected()
        ? static_cast<uint16_t>(SessionClient::instance().client_id())
        : 1u;
    uint64_t hwnd = (static_cast<uint64_t>(uniq) << 16) | slot;

    Win32Window w = spec;
    w.hwnd = hwnd;
    if (w.owner_tid == 0) {
        w.owner_tid = static_cast<uint32_t>(::syscall(SYS_gettid));
    }
    w.title = spec.title;

    if (const auto* reg_cls = find_window_class(w.class_name)) {
        w.class_name = reg_cls->class_name;
        w.class_atom = reg_cls->atom;
        w.class_style = reg_cls->style;
        w.wnd_proc = reg_cls->wnd_proc;
        w.hbr_background = reg_cls->hbr_background;
        w.is_ansi = reg_cls->is_ansi;
    }

    w.folder_view_at_creation = w.title == "FolderView" &&
        (w.class_name == "SysListView32" || w.class_name.ends_with("!SysListView32"));
    if (w.parent == 0 && w.menu_or_id != 0 && get_menu(w.menu_or_id) != nullptr) {
        w.hmenu = w.menu_or_id;
    }
    if ((w.style & 0x00200000u) != 0) w.vscroll.visible = true;
    if ((w.style & 0x00100000u) != 0) w.hscroll.visible = true;

    if (slot < 3584 && desktop_heap_addr_ != 0) {
        w.wnd_struct = desktop_heap_addr_ + static_cast<uint64_t>(slot) * 512ULL;
        auto* ws = reinterpret_cast<uint8_t*>(w.wnd_struct);
        std::memset(ws, 0, 512);

        std::memcpy(ws + 0x00, &hwnd, 8);
        std::memcpy(ws + 0x08, &w.wnd_struct, 8);
        std::memcpy(ws + 0x10, &pti, 8);
        std::memcpy(ws + 0x18, &w.ex_style, 4);
        std::memcpy(ws + 0x1C, &w.style, 4);
        std::memcpy(ws + 0x20, &w.hinstance, 8);

        if (w.wnd_proc != 0) {
            ws[0x12] = w.is_ansi ? 0x08u : 0x00u;
            std::memcpy(ws + 0x78, &w.wnd_proc, 8);
        } else {
            ws[0x12] = 0x04u; // WF_SERVERSIDEPROC routes built-in controls to NtUserMessageCall
        }

        if (w.class_name == "#32770") {
            uint16_t fnid_dialog = 0x02A4;
            std::memcpy(ws + 0x2A, &fnid_dialog, 2);
        }
        int32_t rc[4] = {w.x, w.y, w.x + w.w, w.y + w.h};
        std::memcpy(ws + 0x58, rc, 16);
        std::memcpy(ws + 0x68, rc, 16);

        uint64_t cls_ptr = w.wnd_struct + 0x1E0;
        uint64_t extra_ptr = w.wnd_struct + 0x160;
        uint64_t dlg_ptr = w.wnd_struct + 0x1A0;
        uint16_t dpi = 96;
        uint32_t dpi_ctx = (96u << 8) | 0x11u;
        std::memcpy(ws + 0x080, &cls_ptr, 8);
        std::memcpy(ws + 0x11C, &dpi, 2);
        std::memcpy(ws + 0x11E, &dpi, 2);
        std::memcpy(ws + 0x120, &dpi_ctx, 4);
        std::memcpy(ws + 0x128, &extra_ptr, 8);
        std::memcpy(ws + 0x168, &dlg_ptr, 8);
        std::memcpy(ws + 0x140, &w.menu_or_id, 8);
        uint32_t owner_tid = static_cast<uint32_t>(::getpid());
        uint32_t owner_pid = static_cast<uint32_t>(::getpid());
        std::memcpy(ws + 0x148, &owner_tid, 4);
        std::memcpy(ws + 0x14C, &owner_pid, 4);

        auto* cls_mem = ws + 0x1E0;
        uint16_t atom_val = (w.class_atom != 0) ? w.class_atom : 0xC000u;
        uint16_t fnid_val = (w.class_name == "#32770") ? 0x02A4u : 0x0000u;
        std::memcpy(cls_mem + 0x02, &atom_val, 2);
        std::memcpy(cls_mem + 0x04, &fnid_val, 2);
        std::memcpy(cls_mem + 0x06, &atom_val, 2);
        std::memcpy(cls_mem + 0x08, &w.class_style, 4);

        if (w.parent == 0) {
            std::memcpy(ws + 0x30, &desktop_heap_addr_, 8);
        } else {
            auto pit = windows_.find(w.parent);
            if (pit != windows_.end() && pit->second.wnd_struct != 0) {
                uint64_t parent_wnd = pit->second.wnd_struct;
                std::memcpy(ws + 0x30, &parent_wnd, 8);
                if ((w.style & 0x40000000u) == 0) {
                    std::memcpy(ws + 0x40, &parent_wnd, 8); // spwndOwner for non-child owned window
                }
                auto* pws = reinterpret_cast<uint8_t*>(parent_wnd);
                uint64_t first_child = 0;
                std::memcpy(&first_child, pws + 0x38, 8);
                if (first_child == 0) {
                    std::memcpy(pws + 0x38, &w.wnd_struct, 8);
                } else {
                    uint64_t cur = first_child;
                    for (int guard = 0; guard < 256; ++guard) {
                        uint64_t nxt = 0;
                        std::memcpy(&nxt, reinterpret_cast<uint8_t*>(cur) + 0x48, 8);
                        if (nxt == 0) {
                            std::memcpy(reinterpret_cast<uint8_t*>(cur) + 0x48, &w.wnd_struct, 8);
                            std::memcpy(ws + 0x50, &cur, 8); // spwndPrev
                            break;
                        }
                        cur = nxt;
                    }
                }
            }
        }

        auto* he = reinterpret_cast<uint8_t*>(handle_table_addr_ + static_cast<uint64_t>(slot) * 32ULL);
        std::memset(he, 0, 32);
        std::memcpy(he + 0x00, &w.wnd_struct, 8);
        std::memcpy(he + 0x08, &pti, 8);
        std::memcpy(he + 0x10, &desktop_heap_addr_, 8);
        he[0x18] = 1;
        std::memcpy(he + 0x1A, &uniq, 2);
    }

    windows_[hwnd] = std::move(w);
    window_order_.push_back(hwnd);
    sync_window_rects(hwnd);
    return hwnd;
}

uint64_t Win32kState::capture_hwnd(uint32_t tid) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(capture_hwnd_);
    return it != windows_.end() && (!tid || it->second.owner_tid == tid) ? capture_hwnd_ : 0;
}

uint64_t Win32kState::set_capture(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    const uint64_t prev = capture_hwnd_;
    capture_hwnd_ = hwnd;
    if (server_info_addr_) {
        const uint32_t has_capture = hwnd != 0;
        std::memcpy(reinterpret_cast<uint8_t*>(server_info_addr_) + 0x1b50, &has_capture, 4);
    }
    return prev;
}

bool Win32kState::destroy_window(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end()) return false;
    it->second.destroyed = true;
    it->second.erase_pending = false;
    discard_paint_dcs(it->second.owner_tid, hwnd);
    bool was_top = (it->second.parent == 0);
    it->second.visible = false;
    if (capture_hwnd_ == hwnd) set_capture(0);
    if (clipboard_owner_ == hwnd) clipboard_owner_ = 0;
    clipboard_listeners_.erase(hwnd);
    if (was_top && SessionClient::instance().is_connected()) {
        SessionClient::instance().destroy_surface(hwnd);
    }
    if (it->second.wnd_struct != 0 && it->second.parent != 0) {
        auto pit = windows_.find(it->second.parent);
        if (pit != windows_.end() && pit->second.wnd_struct != 0) {
            auto* pws = reinterpret_cast<uint8_t*>(pit->second.wnd_struct);
            uint64_t cur = 0;
            std::memcpy(&cur, pws + 0x38, 8);
            uint64_t prev = 0;
            for (int g = 0; g < 256 && cur != 0; ++g) {
                uint64_t nxt = 0;
                std::memcpy(&nxt, reinterpret_cast<uint8_t*>(cur) + 0x48, 8);
                if (cur == it->second.wnd_struct) {
                    if (prev == 0) {
                        std::memcpy(pws + 0x38, &nxt, 8);
                    } else {
                        std::memcpy(reinterpret_cast<uint8_t*>(prev) + 0x48, &nxt, 8);
                    }
                    if (nxt != 0) {
                        std::memcpy(reinterpret_cast<uint8_t*>(nxt) + 0x50, &prev, 8);
                    }
                    uint64_t zero = 0;
                    std::memcpy(reinterpret_cast<uint8_t*>(cur) + 0x48, &zero, 8);
                    std::memcpy(reinterpret_cast<uint8_t*>(cur) + 0x50, &zero, 8);
                    break;
                }
                prev = cur;
                cur = nxt;
            }
        }
    }
    if (caret_.hwnd == hwnd) {
        caret_.visible = false;
        caret_.created = false;
        caret_.hwnd = 0;
    }
    return true;
}

uint64_t Win32kState::reparent_window(uint64_t hwnd, uint64_t new_parent) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end()) return 0;
    auto& w = it->second;
    uint64_t old_parent = w.parent;
    if (new_parent == 0x10000ULL) new_parent = 0;
    if (w.wnd_struct != 0) {
        auto* ws = reinterpret_cast<uint8_t*>(w.wnd_struct);
        if (old_parent != 0) {
            auto oit = windows_.find(old_parent);
            if (oit != windows_.end() && oit->second.wnd_struct != 0) {
                auto* ows = reinterpret_cast<uint8_t*>(oit->second.wnd_struct);
                uint64_t cur = 0;
                std::memcpy(&cur, ows + 0x38, 8);
                uint64_t prev = 0;
                for (int g = 0; g < 256 && cur != 0; ++g) {
                    uint64_t nxt = 0;
                    std::memcpy(&nxt, reinterpret_cast<uint8_t*>(cur) + 0x48, 8);
                    if (cur == w.wnd_struct) {
                        if (prev == 0) {
                            std::memcpy(ows + 0x38, &nxt, 8);
                        } else {
                            std::memcpy(reinterpret_cast<uint8_t*>(prev) + 0x48, &nxt, 8);
                        }
                        if (nxt != 0) {
                            std::memcpy(reinterpret_cast<uint8_t*>(nxt) + 0x50, &prev, 8);
                        }
                        break;
                    }
                    prev = cur;
                    cur = nxt;
                }
            }
        }
        uint64_t zero = 0;
        std::memcpy(ws + 0x48, &zero, 8);
        std::memcpy(ws + 0x50, &zero, 8);
        if (new_parent == 0 || new_parent == 0xFFFFFFFFFFFFFFFDULL) {
            std::memcpy(ws + 0x30, &desktop_heap_addr_, 8);
        } else {
            auto nit = windows_.find(new_parent);
            if (nit != windows_.end() && nit->second.wnd_struct != 0) {
                uint64_t p_wnd = nit->second.wnd_struct;
                std::memcpy(ws + 0x30, &p_wnd, 8);
                auto* pws = reinterpret_cast<uint8_t*>(p_wnd);
                uint64_t first = 0;
                std::memcpy(&first, pws + 0x38, 8);
                if (first == 0) {
                    std::memcpy(pws + 0x38, &w.wnd_struct, 8);
                } else {
                    uint64_t cur = first;
                    for (int g = 0; g < 256; ++g) {
                        uint64_t nxt = 0;
                        std::memcpy(&nxt, reinterpret_cast<uint8_t*>(cur) + 0x48, 8);
                        if (nxt == 0) {
                            std::memcpy(reinterpret_cast<uint8_t*>(cur) + 0x48, &w.wnd_struct, 8);
                            std::memcpy(ws + 0x50, &cur, 8);
                            break;
                        }
                        cur = nxt;
                    }
                }
            }
        }
    }
    w.parent = new_parent;
    if (old_parent == 0 && new_parent != 0 && SessionClient::instance().is_connected()) {
        SessionClient::instance().destroy_surface(hwnd);
    }
    sync_window_rects(hwnd);
    return old_parent ? old_parent : 0x10000ULL;
}

Win32Window* Win32kState::get_window(uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    return (it != windows_.end()) ? &it->second : nullptr;
}

uint64_t Win32kState::set_window_proc(uint64_t hwnd, uint64_t proc, bool ansi) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    const auto it = windows_.find(hwnd);
    if (it == windows_.end()) return 0;
    auto& win = it->second;
    const auto original = win.wnd_proc;
    win.wnd_proc = proc;
    win.is_ansi = ansi;
    return original;
}

uint64_t Win32kState::folder_imagelist_proc(uint64_t hwnd, uint32_t tid) const {
    if (!tid) return 0;
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    const auto it = windows_.find(hwnd);
    if (it == windows_.end()) return 0;
    const auto& win = it->second;
    if (!win.folder_view_at_creation || win.destroyed || win.owner_tid != tid) return 0;
    const auto parent = windows_.find(win.parent);
    if (parent == windows_.end() || parent->second.destroyed ||
        parent->second.owner_tid != tid || parent->second.class_name != "SHELLDLL_DefView") return 0;
    return win.wnd_proc;
}

DesktopFolderView Win32kState::desktop_folder_view(uint64_t hwnd, uint32_t tid) const {
    if (!tid) return {};
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    const auto it = windows_.find(hwnd);
    if (it == windows_.end()) return {};
    const auto& win = it->second;
    if (!win.folder_view_at_creation || win.destroyed || win.owner_tid != tid || !win.wnd_proc) return {};
    const auto parent = windows_.find(win.parent);
    if (parent == windows_.end() || parent->second.destroyed || parent->second.owner_tid != tid ||
        parent->second.class_name != "SHELLDLL_DefView") return {};
    const auto desktop = windows_.find(parent->second.parent);
    if (desktop == windows_.end() || desktop->second.destroyed || desktop->second.parent ||
        desktop->second.class_name != "Progman") return {};
    return {win.wnd_proc, parent->first, desktop->first};
}

bool Win32kState::is_parentless_progman(uint64_t hwnd) const {
    std::lock_guard lock(state_mu_);
    const auto it = windows_.find(hwnd);
    if (it == windows_.end()) return false;
    const auto& win = it->second;
    return !win.destroyed && win.parent == 0 && win.class_name == "Progman";
}

bool Win32kState::is_core_messaging_window(uint64_t hwnd, uint32_t owner_tid) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    return it != windows_.end() && owner_tid != 0 && it->second.owner_tid == owner_tid &&
        it->second.parent == static_cast<uint64_t>(-3LL) &&
        it->second.class_name == "SystemUserAdapterWindowClass";
}

bool Win32kState::has_visible_windows() const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    for (uint64_t h : window_order_) {
        auto it = windows_.find(h);
        if (it != windows_.end() && it->second.parent == 0 && it->second.visible && !it->second.minimized) {
            return true;
        }
    }
    return false;
}

uint64_t Win32kState::create_gdi_object(const GdiObject& spec) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    const uint32_t first_paint = 0x10000u - paint_handles_.size();
    uint32_t slot = 0;
    uint32_t handle = 0;
    if (spec.paint_tid) {
        if (spec.paint_tid != static_cast<uint32_t>(::gettid())) return 0;
        for (size_t i = 0; i < paint_handles_.size(); ++i) {
            uint32_t previous = paint_handles_[i];
            if (previous && gdi_objects_.count(previous)) continue;
            slot = first_paint + i;
            uint32_t generation = (previous >> 24) % 255 + 1;
            handle = (generation << 24) | (1u << 16) | slot;
            paint_handles_[i] = handle;
            break;
        }
        if (!handle) return 0;
    } else {
        if (next_gdi_slot_ >= first_paint) return 0;
        slot = next_gdi_slot_++;
        handle = ((spec.type & 0x7Fu) << 16) | (1u << 24) | slot;
    }
    if (spec.type == 1 && !spec.paint_tid && gdi_shared_table_addr_ != 0 &&
        free_dc_attr_slots_.empty() && next_dc_attr_slot_ >= dc_attr_slots) {
        return 0;
    }
    GdiObject obj = spec;
    obj.handle = handle;
    if (spec.type == 5) bitmaps_[handle] = std::make_shared<GdiObject>(std::move(obj));
    else gdi_objects_[handle] = std::move(obj);

    if (gdi_shared_table_addr_ != 0 && slot < 65536) {
        auto* ent = reinterpret_cast<uint8_t*>(gdi_shared_table_addr_ + static_cast<uint64_t>(slot) * 24ULL);
        std::memset(ent, 0, 24);
        uint32_t owner_pid = static_cast<uint32_t>(getpid()) & ~3u;
        uint16_t upper = static_cast<uint16_t>((handle >> 16) & 0xFFFFu);
        std::memcpy(ent + 0x08, &owner_pid, 4);
        std::memcpy(ent + 0x0C, &upper, 2);
        // pens share kernel BRUSH_TYPE (0x10) in GDI_TABLE_ENTRY.Type
        ent[0x0E] = (spec.type == 0x30 || spec.type == 0x50) ? 0x10u : static_cast<uint8_t>(spec.type);
        if (spec.type == 1) {
            uint64_t offset = 0;
            if (spec.paint_tid) {
                offset = paint_pool + (slot - first_paint) * dc_attr_stride;
            } else {
                uint32_t dc_slot = 0;
                if (!free_dc_attr_slots_.empty()) {
                    dc_slot = free_dc_attr_slots_.back();
                    free_dc_attr_slots_.pop_back();
                } else {
                    dc_slot = next_dc_attr_slot_++;
                }
                offset = dc_pool + static_cast<uint64_t>(dc_slot) * dc_attr_stride;
            }
            uint64_t dc_attr_va = gdi_shared_table_addr_ + offset;
            std::memset(reinterpret_cast<void*>(dc_attr_va), 0, dc_attr_stride);
            gdi_objects_[handle].dc_attr_va = dc_attr_va;
            gdi_objects_[handle].sync_to_dc_attr();
            gdi_objects_[handle].sync_visible_bounds();
            uint64_t encoded = dc_attr_va ^ 0x40ULL;
            std::memcpy(ent + 0x10, &encoded, 8);
        } else if (spec.type == 4) {
            auto& rgn = gdi_objects_[handle];
            rgn.rgn_attr_va = gdi_shared_table_addr_ + rgn_pool + slot * rgn_stride;
            rgn.set_region(spec.clip());
            uint64_t encoded = rgn.rgn_attr_va ^ 0x40ULL;
            std::memcpy(ent + 0x10, &encoded, 8);
        }
    }
    return handle;
}

bool Win32kState::delete_dc(uint64_t hdc) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = gdi_objects_.find(hdc);
    if (it == gdi_objects_.end()) return false;
    const auto& dc = it->second;
    if (dc.type != 1 || dc.paint_tid) return false;
    if (gdi_shared_table_addr_) {
        auto entry = gdi_shared_table_addr_ + (hdc & 0xFFFFu) * 24;
        std::memset(reinterpret_cast<void*>(entry), 0, 24);
        if (dc.dc_attr_va >= gdi_shared_table_addr_ + dc_pool &&
            dc.dc_attr_va < gdi_shared_table_addr_ + paint_pool) {
            std::memset(reinterpret_cast<void*>(dc.dc_attr_va), 0, dc_attr_stride);
            uint32_t dc_slot = static_cast<uint32_t>(
                (dc.dc_attr_va - (gdi_shared_table_addr_ + dc_pool)) / dc_attr_stride);
            free_dc_attr_slots_.push_back(dc_slot);
        }
    }
    gdi_objects_.erase(it);
    return true;
}

bool Win32kState::release_paint_dc(uint64_t hwnd, uint64_t hdc, uint32_t tid, bool internal) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = gdi_objects_.find(hdc);
    if (it == gdi_objects_.end()) return false;
    const auto& dc = it->second;
    if (dc.type != 1 || dc.hwnd != hwnd || dc.paint_tid != tid ||
        tid != static_cast<uint32_t>(::gettid()) || dc.internal_paint != internal) return false;
    if (gdi_shared_table_addr_) {
        auto entry = gdi_shared_table_addr_ + (hdc & 0xFFFFu) * 24;
        std::memset(reinterpret_cast<void*>(entry), 0, 24);
        std::memset(reinterpret_cast<void*>(dc.dc_attr_va), 0, 0x400);
    }
    gdi_objects_.erase(it);
    return true;
}

void Win32kState::discard_paint_dcs(uint32_t tid, uint64_t hwnd) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    for (uint32_t hdc : paint_handles_) {
        if (!hdc) continue;
        auto it = gdi_objects_.find(hdc);
        if (it == gdi_objects_.end()) continue;
        const auto& dc = it->second;
        if (dc.paint_tid == tid && (!hwnd || dc.hwnd == hwnd))
            release_paint_dc(dc.hwnd, hdc, tid, dc.internal_paint);
    }
}

uint64_t Win32kState::clone_bitmap(uint64_t h) {
    auto src = get_bitmap(h);
    if (!src || src->type != 5 || src->width <= 0 || src->height <= 0) return 0;
    src->sync_from_dib();
    const size_t expected = static_cast<size_t>(src->width) * static_cast<size_t>(src->height);
    if (src->pixels.size() != expected) return 0;
    GdiObject copy{};
    copy.type = 5;
    copy.width = src->width;
    copy.height = src->height;
    copy.dib_bpp = src->dib_bpp;
    copy.dib_top_down = src->dib_top_down;
    copy.rgb_dib = src->rgb_dib;
    copy.dib_x_ppm = src->dib_x_ppm;
    copy.dib_y_ppm = src->dib_y_ppm;
    copy.dib_colors = src->dib_colors;
    copy.dib_important = src->dib_important;
    copy.pixels = src->pixels;
    return create_gdi_object(copy);
}

std::shared_ptr<GdiObject> Win32kState::get_bitmap(uint64_t h) {
    {
        std::lock_guard lock(state_mu_);
        auto it = bitmaps_.find(h);
        if (it != bitmaps_.end()) return it->second;
    }
    if ((h & 0x800000ULL) == 0 || !SessionClient::instance().is_connected()) return nullptr;
    SessionBitmapMeta meta{};
    int fd = -1;
    if (!SessionClient::instance().query_session_bitmap(h, meta, fd) || fd < 0) return nullptr;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        ::close(fd);
        return nullptr;
    }
    const uint64_t fsize = static_cast<uint64_t>(st.st_size);
    const uint64_t fd_key = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
    if (meta.offset > fsize || meta.bytes > fsize - meta.offset) {
        ::close(fd);
        return nullptr;
    }
    static std::mutex map_mu;
    static std::unordered_map<uint64_t, std::pair<std::shared_ptr<void>, uint64_t>> mapped_sections;
    std::shared_ptr<void> mapping;
    {
        std::lock_guard lock(map_mu);
        auto it = mapped_sections.find(fd_key);
        if (it != mapped_sections.end() && it->second.second >= fsize) {
            mapping = it->second.first;
        } else {
            void* base = mmap_win_va(fsize, PROT_READ, MAP_SHARED, fd, 0, 65536);
            if (base != MAP_FAILED) {
                mapping = std::shared_ptr<void>(base, [len = static_cast<size_t>(fsize)](void* p) {
                    host_munmap(p, len);
                });
                mapped_sections[fd_key] = {mapping, fsize};
            }
        }
    }
    ::close(fd);
    if (!mapping) return nullptr;

    auto obj = std::make_shared<GdiObject>();
    obj->handle = h;
    obj->type = 5;
    obj->width = meta.width;
    obj->height = meta.height;
    obj->dib_bpp = meta.bpp;
    obj->dib_top_down = meta.top_down != 0;
    obj->session_dib = true;
    obj->dib_mapping = mapping;
    obj->dib_bits_va = reinterpret_cast<uint64_t>(mapping.get()) + meta.offset;
    std::lock_guard lock(state_mu_);
    auto [it, inserted] = bitmaps_.emplace(h, std::move(obj));
    return it->second;
}

uint64_t Win32kState::select_bitmap(uint64_t hdc, uint64_t h) {
    auto bmp = get_bitmap(h);
    if (!bmp) return 0;
    std::lock_guard lock(state_mu_);
    auto* dc = get_gdi_object(hdc);
    if (!dc || dc->type != 1) return 0;
    const uint64_t prev = dc->sel_bmp ? dc->sel_bmp : h;
    dc->sel_bmp = h;
    return prev;
}

constexpr uint64_t bitmap_stock = 0x800000;

uint64_t Win32kState::bitmap_attributes(uint64_t h, uint32_t flags, bool set) {
    std::lock_guard lock(state_mu_);
    auto it = bitmaps_.find(h);
    if (flags > 1 || it == bitmaps_.end() || !it->second->session_dib) return 0;
    const uint64_t next = set ? h | bitmap_stock : h & ~bitmap_stock;
    if (!flags || next == h) return h;
    for (const auto& [key, obj] : gdi_objects_) {
        if (obj.type == 1 && obj.sel_bmp == h) return 0;
    }
    auto node = bitmaps_.extract(it);
    node.key() = next;
    node.mapped()->handle = next;
    bitmaps_.insert(std::move(node));
    if (gdi_shared_table_addr_) {
        auto entry = gdi_shared_table_addr_ + (h & 0xffff) * 24;
        uint16_t upper = static_cast<uint16_t>(next >> 16);
        std::memcpy(reinterpret_cast<void*>(entry + 12), &upper, sizeof(upper));
    }
    return next;
}

bool Win32kState::delete_bitmap(uint64_t h) {
    std::lock_guard lock(state_mu_);
    auto it = bitmaps_.find(h);
    if (it == bitmaps_.end()) return false;
    if (!it->second->session_dib) {
        for (int i = 0; i < 32; ++i) {
            if (stock_objects_[i] && stock_objects_[i] == h) return true;
        }
        for (const auto& [key, obj] : gdi_objects_) {
            if (obj.type == 1 && obj.sel_bmp == h) return false;
        }
        if (gdi_shared_table_addr_) {
            auto entry = gdi_shared_table_addr_ + (h & 0xffffu) * 24;
            std::memset(reinterpret_cast<void*>(entry), 0, 24);
        }
        bitmaps_.erase(it);
        return true;
    }
    if (h & bitmap_stock) return false;
    for (const auto& [key, obj] : gdi_objects_) {
        if (obj.type == 1 && obj.sel_bmp == h) return false;
    }
    if (gdi_shared_table_addr_) {
        auto entry = gdi_shared_table_addr_ + (h & 0xffff) * 24;
        std::memset(reinterpret_cast<void*>(entry), 0, 24);
    }
    bitmaps_.erase(it);
    return true;
}

bool Win32kState::delete_gdi_object(uint64_t h) {
    std::lock_guard lock(state_mu_);
    uint64_t resolved = h;
    if ((h & 0x80000000ULL) != 0 && (h & 0x7FFFFFFFULL) < 32)
        resolved = get_stock_object(static_cast<int>(h & 0x1FULL));
    for (int i = 0; i < 32; ++i) {
        if (stock_objects_[i] && (stock_objects_[i] == h || stock_objects_[i] == resolved))
            return true;
    }
    auto it = gdi_objects_.find(resolved);
    if (it == gdi_objects_.end() || it->second.retired) return false;
    if (it->second.type != 0x0A && it->second.type != 0x10 && it->second.type != 0x30)
        return false;
    for (const auto& [key, obj] : gdi_objects_) {
        if (obj.type == 1 && !obj.retired &&
            (obj.sel_font == resolved || obj.sel_brush == resolved || obj.sel_pen == resolved))
            return false;
    }
    if (gdi_shared_table_addr_ && (resolved & 0xffffu) < 65536) {
        auto entry = gdi_shared_table_addr_ + (resolved & 0xffffu) * 24;
        std::memset(reinterpret_cast<void*>(entry), 0, 24);
    }
    gdi_objects_.erase(it);
    return true;
}

uint64_t Win32kState::window_from_dc(uint64_t hdc) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = gdi_objects_.find(hdc);
    return it != gdi_objects_.end() && it->second.type == 1 ? it->second.hwnd : 0;
}

uint64_t Win32kState::get_stock_object(int index) {
    ensure_initialized();
    if (index >= 0 && index < 32 && stock_objects_[index] != 0) {
        return stock_objects_[index];
    }
    return stock_objects_[0];
}

uint64_t Win32kState::get_sys_color_brush(int index) {
    ensure_initialized();
    if (index >= 0 && index < 31 && sys_color_brushes_[index] != 0) {
        return sys_color_brushes_[index];
    }
    return stock_objects_[0];
}

bool Win32kState::retire_region(uint64_t h) {
    std::lock_guard lock(state_mu_);
    auto it = gdi_objects_.find(h);
    if (it == gdi_objects_.end() || it->second.type != 4 || it->second.retired) return false;
    it->second.retired = true;
    if (gdi_shared_table_addr_) {
        auto addr = gdi_shared_table_addr_ + (h & 0xffffu) * 24;
        std::memset(reinterpret_cast<void*>(addr), 0, 24);
    }
    return true;
}

GdiObject* Win32kState::get_gdi_object(uint64_t h) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if ((h & 0x80000000ULL) != 0 && (h & 0x7FFFFFFFULL) < 32) {
        h = get_stock_object(static_cast<int>(h & 0x1FULL));
    }
    auto it = gdi_objects_.find(h);
    if (it == gdi_objects_.end() || it->second.retired) return nullptr;
    // Paint pointers stay on the releasing thread
    if (it->second.paint_tid && it->second.paint_tid != static_cast<uint32_t>(::gettid()))
        return nullptr;
    return &it->second;
}

void Win32kState::compute_top_window_rect(const Win32Window& win, int& out_x, int& out_y,
    int& out_w, int& out_h, int* out_title_h, int* out_menu_h) const {
    const auto insets = window_insets(win, out_title_h, out_menu_h);
    out_w = std::max(0, win.w) + insets.left + insets.right;
    out_h = std::max(0, win.h) + insets.top + insets.bottom;
    out_x = win.x;
    out_y = win.y;
    if (!win.maximized && win.class_name == "#32770" && win.x <= 48 && win.y <= 48) {
        out_x = std::max(24, (static_cast<int>(fb_width_) - out_w) / 2);
        out_y = std::max(24, (static_cast<int>(fb_height_) - out_h) / 2);
    }
}

void Win32kState::composite_top_window(uint32_t* fb, int fw, int fh, const Win32Window& win, int outer_x, int outer_y) {
    int title_h = 0, menu_h = 0;
    const auto insets = window_insets(win, &title_h, &menu_h);
    const auto* top_menu = menu_h ? get_menu(win.hmenu) : nullptr;
    const int client_w = (win.w > 0) ? win.w : 0;
    const int client_h = (win.h > 0) ? win.h : 0;
    if (client_w <= 0 || client_h <= 0) return;
    const int outer_w = client_w + insets.left + insets.right;
    const int outer_h = client_h + insets.top + insets.bottom;
    const bool has_border = !win.nonclient_insets && (win.style & 0x00800000u);

    if (has_border || win.client_canvas.empty()) {
        fill_rect_alpha(fb, fw, fh, outer_x, outer_y, outer_w, outer_h, 0xFFF0F0F0u);
    }
    if (has_border) {
        draw_rect_border(fb, fw, fh, outer_x, outer_y, outer_w, outer_h, 0xFF404040u);
    }

        if (title_h) {
            fill_rect_alpha(fb, fw, fh, outer_x + 1, outer_y + 1, outer_w - 2, title_h - 1, 0xFFDCDCDCu);
            fill_rect_alpha(fb, fw, fh, outer_x + 1, outer_y + title_h - 1, outer_w - 2, 1, 0xFFA0A0A0u);

            if (!win.title.empty()) {
                FontEngine::instance().draw_text_line(
                    fb, fw, fh, outer_x + 10, outer_y + 9, win.title, 14, 0xFF000000u);
            }

            int btn_right = outer_x + outer_w - 24;
            int btn_cy = outer_y + title_h / 2;
            for (int i = -4; i <= 4; ++i) {
                blend_px(fb, fw, fh, btn_right + i, btn_cy + i, 0xFF000000u);
                blend_px(fb, fw, fh, btn_right + i, btn_cy - i, 0xFF000000u);
            }

            if (win.style & 0x00010000u) {
                int mx = btn_right - 46;
                if (win.maximized) {
                    draw_rect_border(fb, fw, fh, mx - 3, btn_cy - 6, 9, 9, 0xFF000000u);
                    fill_rect_alpha(fb, fw, fh, mx - 6, btn_cy - 3, 9, 9, 0xFFDCDCDCu);
                    draw_rect_border(fb, fw, fh, mx - 6, btn_cy - 3, 9, 9, 0xFF000000u);
                } else {
                    draw_rect_border(fb, fw, fh, mx - 5, btn_cy - 5, 10, 10, 0xFF000000u);
                }
            }
            if (win.style & 0x00020000u) {
                int nx = btn_right - 92;
                fill_rect_alpha(fb, fw, fh, nx - 5, btn_cy, 10, 1, 0xFF000000u);
            }
        }

        if (top_menu) {
            int my = outer_y + title_h;
            fill_rect_alpha(fb, fw, fh, outer_x + 1, my, outer_w - 2, menu_h, 0xFFF0F0F0u);
            fill_rect_alpha(fb, fw, fh, outer_x + 1, my + menu_h - 1, outer_w - 2, 1, 0xFFC0C0C0u);

            int mx = outer_x + 12;
            for (size_t mi = 0; mi < top_menu->items.size(); ++mi) {
                const auto& item = top_menu->items[mi];
                if ((item.f_type & 0x0800u) != 0) {
                    fill_rect_alpha(fb, fw, fh, mx + 4, my + 6, 1, menu_h - 12, 0xFFA0A0A0u);
                    mx += 10;
                    continue;
                }
                std::string label = strip_menu_mnemonic(item.text);
                if (label.empty()) continue;
                int tw = FontEngine::instance().measure_text_width(label, 13);
                int item_w = tw + 18;
                if (mx + item_w > outer_x + outer_w - 8) break;
                bool is_open_tab = (menu_popup_.sub_hmenu != 0 &&
                    menu_popup_.owner_hwnd == win.hwnd &&
                    menu_popup_.top_index == static_cast<int32_t>(mi));
                if (is_open_tab) {
                    fill_rect_alpha(fb, fw, fh, mx, my + 2, item_w, menu_h - 4, 0xFFCDE2F7u);
                    draw_rect_border(fb, fw, fh, mx, my + 2, item_w, menu_h - 4, 0xFF808080u);
                }
                uint32_t tc = ((item.f_state & 0x3u) != 0) ? 0xFF808080u : 0xFF000000u;
                FontEngine::instance().draw_text_line(
                    fb, fw, fh, mx + 9, my + 6, label, 13, tc);
                mx += item_w + 4;
            }
        }

        const int client_x = outer_x + insets.left;
        const int client_y = outer_y + insets.top;

        if (win.w > 0 && win.h > 0 && win.client_canvas.size() == static_cast<size_t>(win.w) * win.h) {
            int max_cy = std::min(win.h, client_h);
            int max_cx = std::min(win.w, client_w);
            for (int cy = 0; cy < max_cy; ++cy) {
                const uint32_t* srow = win.client_canvas.data() + static_cast<size_t>(cy) * win.w;
                for (int cx = 0; cx < max_cx; ++cx) {
                    uint32_t px = srow[cx];
                    if ((px >> 24) != 0) {
                        blend_px(fb, fw, fh, client_x + cx, client_y + cy, px);
                    }
                }
            }
        }

        auto draw_children = [&](auto&& self, uint64_t parent_hwnd, int ox, int oy,
            int cl, int ct, int cr, int cb, int depth) -> void {
            if (depth > 16 || cl >= cr || ct >= cb) return;
            for (uint64_t ch_hwnd : window_order_) {
                const auto* ch = get_window(ch_hwnd);
                if (!ch || ch->parent != parent_hwnd || !ch->visible) continue;

                int cx = ox + ch->x;
                int cy = oy + ch->y;
                int cw = ch->w;
                int ch_h = ch->h;
                if (ch->x + cw <= 0 || ch->y + ch_h <= 0 || cw <= 0 || ch_h <= 0) continue;
                int nl = std::max(cl, cx);
                int nt = std::max(ct, cy);
                int nr = std::min(cr, cx + cw);
                int nb = std::min(cb, cy + ch_h);
                if (nl >= nr || nt >= nb) continue;
                std::string cls_lo = lower_ascii(ch->class_name);

                bool has_painted = false;
                if (cw > 0 && ch_h > 0 && ch->client_canvas.size() == static_cast<size_t>(cw) * ch_h) {
                    int py0 = nt - cy;
                    int py1 = nb - cy;
                    int px0 = nl - cx;
                    int px1 = nr - cx;
                    for (int py = py0; py < py1; ++py) {
                        const uint32_t* srow = ch->client_canvas.data() + static_cast<size_t>(py) * cw;
                        for (int px = px0; px < px1; ++px) {
                            if ((srow[px] >> 24) != 0) {
                                has_painted = true;
                                blend_px(fb, fw, fh, cx + px, cy + py, srow[px]);
                            }
                        }
                    }
                }

                // guest wndproc owns its own pixels; never fake-paint over it
                if (ch->wnd_proc > 0x10000ULL) {
                    if (!has_painted && ((ch->style & 0x00800000u) || (ch->ex_style & 0x00000200u))) {
                        int bw = std::min(cw, std::max(0, client_x + client_w - cx));
                        int bh = std::min(ch_h, std::max(0, client_y + client_h - cy));
                        draw_rect_border(fb, fw, fh, cx, cy, bw, bh, 0xFFA0A0A0u);
                    }
                    // descendants keep top-level client clip so overhanging children can paint
                    self(self, ch->hwnd, cx, cy, cl, ct, cr, cb, depth + 1);
                    continue;
                }

                if (cls_lo == "static") {
                    uint32_t st_type = ch->style & 0x1Fu;
                    if (st_type == 0x10u) {
                        fill_rect_alpha(fb, fw, fh, cx, cy, cw, 1, 0xFFA0A0A0u);
                    } else if (st_type != 0x03u && st_type != 0x0Eu && !ch->title.empty()) {
                        if (st_type == 0x0Cu || ch_h <= 24) {
                            FontEngine::instance().draw_text_line(
                                fb, fw, fh, cx, cy + 1, ch->title, 14, 0xFF000000u);
                        } else {
                            FontEngine::instance().draw_text_wrapped(
                                fb, fw, fh, cx, cy, cw, ch_h, ch->title, 14, 0xFF000000u, false);
                        }
                    }
                } else if (cls_lo == "syslink") {
                    if (!ch->title.empty()) {
                        FontEngine::instance().draw_text_wrapped(
                            fb, fw, fh, cx, cy, cw, ch_h, ch->title, 14, 0xFF000000u, true, 0xFF0000EEu);
                    }
                } else if (cls_lo == "button") {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFE1E1E1u);
                    draw_rect_border(fb, fw, fh, cx, cy, cw, ch_h, 0xFF606060u);
                    if (!ch->title.empty()) {
                        std::string label = strip_menu_mnemonic(ch->title);
                        int tw = FontEngine::instance().measure_text_width(label, 14);
                        int tx = cx + std::max(4, (cw - tw) / 2);
                        int ty = cy + std::max(2, (ch_h - 15) / 2);
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, tx, ty, label, 14, 0xFF000000u);
                    }
                } else if (cls_lo == "edit") {
                    bool is_multiline = ((ch->style & 0x0004u) != 0) || (ch_h > 44);
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFFFFFFFu);
                    draw_rect_border(fb, fw, fh, cx, cy, cw, ch_h, 0xFF808080u);
                    if (!is_multiline) {
                        if (!ch->title.empty()) {
                            FontEngine::instance().draw_text_line(
                                fb, fw, fh, cx + 6, cy + std::max(2, (ch_h - 15) / 2),
                                ch->title, 14, 0xFF000000u);
                        }
                    } else {
                        auto lines = split_text_lines(ch->title);
                        const int line_h = 20;
                        int vis_lines = std::max(1, (ch_h - 16) / line_h);
                        int max_scroll = std::max(0, static_cast<int>(lines.size()) - vis_lines);
                        int scroll_line = std::clamp<int>(ch->vscroll.pos, 0, max_scroll);

                        int sb_w = (ch->vscroll.visible || (ch->style & 0x00200000u) != 0) ? 16 : 0;
                        if (sb_w > 0 && cw > 32) {
                            int sx = cx + cw - sb_w - 1;
                            fill_rect_alpha(fb, fw, fh, sx, cy + 1, sb_w, ch_h - 2, 0xFFE8E8E8u);
                            fill_rect_alpha(fb, fw, fh, sx, cy + 1, 1, ch_h - 2, 0xFFC0C0C0u);
                            int track_h = std::max(24, ch_h - 8);
                            int thumb_h = std::clamp(track_h * vis_lines / std::max(vis_lines, static_cast<int>(lines.size())), 20, track_h);
                            int thumb_y = cy + 4 + ((max_scroll > 0) ? ((track_h - thumb_h) * scroll_line / max_scroll) : 0);
                            fill_rect_alpha(fb, fw, fh, sx + 2, thumb_y, sb_w - 4, thumb_h, 0xFFB0B0B0u);
                        }

                        int cur_y = cy + 6;
                        for (size_t li = static_cast<size_t>(scroll_line); li < lines.size(); ++li) {
                            if (cur_y + 15 > cy + ch_h - 4) break;
                            if (!lines[li].empty()) {
                                FontEngine::instance().draw_text_line(
                                    fb, fw, fh, cx + 8, cur_y, lines[li], 14, 0xFF000000u);
                            }
                            cur_y += line_h;
                        }
                    }

                    if (caret_.hwnd == ch->hwnd && caret_.visible) {
                        int car_x = cx + caret_.x;
                        int car_y = cy + caret_.y;
                        fill_rect_alpha(fb, fw, fh, car_x, car_y,
                            std::clamp(caret_.width, 1, 2),
                            std::clamp(caret_.height, 12, 24),
                            0xFF000000u);
                    }
                } else if (cls_lo == "listbox" || cls_lo == "combobox") {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFFFFFFFu);
                    draw_rect_border(fb, fw, fh, cx, cy, cw, ch_h, 0xFF808080u);
                    const int row_h = 22;
                    int ry = cy + 2;
                    for (size_t i = 0; i < ch->items.size(); ++i) {
                        if (ry + row_h > cy + ch_h - 2) break;
                        bool sel = (static_cast<int32_t>(i) == ch->selected_index);
                        if (sel) {
                            fill_rect_alpha(fb, fw, fh, cx + 1, ry, cw - 2, row_h, 0xFF0078D7u);
                        }
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, cx + 6, ry + 3, ch->items[i], 13,
                            sel ? 0xFFFFFFFFu : 0xFF000000u);
                        ry += row_h;
                    }
                } else if (cls_lo == "systreeview32") {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFFFFFFFu);
                    draw_rect_border(fb, fw, fh, cx, cy, cw, ch_h, 0xFF808080u);
                    const int row_h = 22;
                    int ry = cy + 4;
                    for (size_t i = 0; i < ch->items.size(); ++i) {
                        if (ry + row_h > cy + ch_h - 2) break;
                        const std::string& raw_node = ch->items[i];
                        int depth_sp = 0;
                        size_t pos = 0;
                        while (pos < raw_node.size() && raw_node[pos] == ' ') { ++depth_sp; ++pos; }
                        int indent = 8 + (depth_sp / 2) * 14;
                        bool sel = (static_cast<int32_t>(i) == ch->selected_index);
                        if (sel) {
                            fill_rect_alpha(fb, fw, fh, cx + 1, ry, cw - 2, row_h, 0xFF0078D7u);
                        }
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, cx + indent, ry + 3, raw_node.substr(pos), 13,
                            sel ? 0xFFFFFFFFu : 0xFF000000u);
                        ry += row_h;
                    }
                } else if (cls_lo == "syslistview32") {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFFFFFFFu);
                    draw_rect_border(fb, fw, fh, cx, cy, cw, ch_h, 0xFF808080u);
                    const int hdr_h = 24;
                    fill_rect_alpha(fb, fw, fh, cx + 1, cy + 1, cw - 2, hdr_h, 0xFFE8E8E8u);
                    fill_rect_alpha(fb, fw, fh, cx + 1, cy + hdr_h, cw - 2, 1, 0xFFC0C0C0u);

                    int col_x = cx + 8;
                    for (size_t ci = 0; ci < ch->lv_columns.size(); ++ci) {
                        const auto& col = ch->lv_columns[ci];
                        if (col_x >= cx + cw - 8) break;
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, col_x, cy + 5, col.text, 12, 0xFF000000u);
                        col_x += col.width;
                        if (col_x < cx + cw - 4) {
                            fill_rect_alpha(fb, fw, fh, col_x - 4, cy + 2, 1, hdr_h - 4, 0xFFB0B0B0u);
                        }
                    }

                    const int row_h = 22;
                    int ry = cy + hdr_h + 2;
                    for (size_t ri = 0; ri < ch->lv_rows.size(); ++ri) {
                        if (ry + row_h > cy + ch_h - 2) break;
                        bool sel = (static_cast<int32_t>(ri) == ch->selected_index);
                        if (sel) {
                            fill_rect_alpha(fb, fw, fh, cx + 1, ry, cw - 2, row_h, 0xFF0078D7u);
                        }
                        int cell_x = cx + 8;
                        const auto& row = ch->lv_rows[ri];
                        for (size_t ci = 0; ci < row.size(); ++ci) {
                            int col_w = (ci < ch->lv_columns.size()) ? ch->lv_columns[ci].width : 140;
                            if (cell_x >= cx + cw - 8) break;
                            if (!row[ci].empty()) {
                                FontEngine::instance().draw_text_line(
                                    fb, fw, fh, cell_x, ry + 3, row[ci], 13,
                                    sel ? 0xFFFFFFFFu : 0xFF000000u);
                            }
                            cell_x += col_w;
                        }
                        ry += row_h;
                    }
                } else if (cls_lo == "msctls_statusbar32") {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFE8E8E8u);
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, 1, 0xFFC0C0C0u);
                    if (!ch->title.empty()) {
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, cx + 8, cy + std::max(2, (ch_h - 14) / 2),
                            ch->title, 12, 0xFF000000u);
                    }
                }
                self(self, ch->hwnd, cx, cy, cl, ct, cr, cb, depth + 1);
            }
        };
        draw_children(draw_children, win.hwnd, client_x, client_y,
            client_x, client_y, client_x + client_w, client_y + client_h, 0);

        if (caret_.hwnd == win.hwnd && caret_.visible) {
            int car_x = client_x + caret_.x;
            int car_y = client_y + caret_.y;
            fill_rect_alpha(fb, fw, fh, car_x, car_y,
                std::clamp(caret_.width, 1, 2),
                std::clamp(caret_.height, 12, 24),
                0xFF000000u);
        }
}

static SurfaceBand surface_band(const Win32kState& state, const Win32Window& win) {
    if (win.hwnd == state.progman_hwnd() || win.hwnd == state.shell_hwnd() ||
        win.class_name == "Progman") return SurfaceBand::Desktop;
    return (win.ex_style & 0x00000008u) ? SurfaceBand::Topmost : SurfaceBand::Normal;
}

std::vector<uint64_t> Win32kState::visible_top_windows_by_band() const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    std::vector<uint64_t> result;
    result.reserve(window_order_.size());
    for (auto band : {SurfaceBand::Desktop, SurfaceBand::Normal, SurfaceBand::Topmost}) {
        for (uint64_t hwnd : window_order_) {
            auto it = windows_.find(hwnd);
            if (it == windows_.end()) continue;
            const auto& win = it->second;
            if (win.parent == 0 && win.visible && !win.minimized && surface_band(*this, win) == band) {
                result.push_back(hwnd);
            }
        }
    }
    return result;
}

void Win32kState::sync_session_surfaces() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto& sess = SessionClient::instance();
    if (!sess.is_connected() || !initialized_) return;
    FontEngine::instance().init(NtVfs::instance().root(), custom_font_);

    for (uint64_t top_hwnd : window_order_) {
        auto tit = windows_.find(top_hwnd);
        if (tit == windows_.end()) continue;
        const Win32Window& win = tit->second;
        if (win.parent != 0 || (win.style & 0x40000000u) != 0) continue;

        int ox = 0, oy = 0, ow = 0, oh = 0;
        compute_top_window_rect(win, ox, oy, ow, oh);
        if (ow <= 0 || oh <= 0 || ow > 4096 || oh > 4096 + 62) continue;
        if (!win.maximized) {
            ox = std::clamp<int64_t>(static_cast<int64_t>(ox) + win_off_x_, -ow, fb_width_);
            oy = std::clamp<int64_t>(static_cast<int64_t>(oy) + win_off_y_, -oh, fb_height_);
        }
        auto band = surface_band(*this, win);
        const uint32_t surface_style = win.nonclient_insets ? win.style & ~0x00c00000u : win.style;
        if (!win.visible || win.minimized) {
            sess.sync_surface(win.hwnd, ox, oy, ow, oh,
                win.visible, surface_style, band, win.class_name, win.title, nullptr, win.minimized, win.maximized);
            continue;
        }
        std::vector<uint32_t> surf_buf(static_cast<size_t>(ow) * static_cast<size_t>(oh), 0xFFF0F0F0u);
        composite_top_window(surf_buf.data(), ow, oh, win, 0, 0);
        sess.sync_surface(win.hwnd, ox, oy, ow, oh,
            true, surface_style, band, win.class_name, win.title, surf_buf.data(), false, win.maximized);
    }
}

void Win32kState::present_dxgk_fill(uint32_t argb, int32_t x, int32_t y, int32_t w, int32_t h) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    const int fw = static_cast<int>(fb_width_);
    const int fh = static_cast<int>(fb_height_);
    const size_t count = static_cast<size_t>(fw) * fh;
    if (dxgk_layer_.size() != count)
        dxgk_layer_.assign(count, 0xFF1E1E1Eu);
    dxgk_layer_valid_ = true;
    const int x0 = std::max(0, x);
    const int y0 = std::max(0, y);
    const int x1 = std::min(fw, x + w);
    const int y1 = std::min(fh, y + h);
    const uint32_t solid = 0xFF000000u | (argb & 0x00FFFFFFu);
    for (int yy = y0; yy < y1; ++yy) {
        uint32_t* row = dxgk_layer_.data() + static_cast<size_t>(yy) * fw;
        for (int xx = x0; xx < x1; ++xx) row[xx] = solid;
    }
}

void Win32kState::present_dxgk_bgra(const uint32_t* pixels, uint32_t src_height,
    uint32_t src_pitch_px, int32_t src_x, int32_t src_y, int32_t src_w,
    int32_t src_h, int32_t dst_x, int32_t dst_y, uint32_t dst_w, uint32_t dst_h) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    if (!pixels || src_height == 0 || src_pitch_px == 0 || src_w <= 0 || src_h <= 0 ||
        dst_w == 0 || dst_h == 0)
        return;
    if (src_x < 0 || src_y < 0 || src_x + src_w > static_cast<int>(src_pitch_px) ||
        src_y + src_h > static_cast<int>(src_height))
        return;
    const int fw = static_cast<int>(fb_width_);
    const int fh = static_cast<int>(fb_height_);
    const size_t count = static_cast<size_t>(fw) * fh;
    if (dxgk_layer_.size() != count)
        dxgk_layer_.assign(count, 0xFF1E1E1Eu);
    dxgk_layer_valid_ = true;
    for (uint32_t dy = 0; dy < dst_h; ++dy) {
        const int y = dst_y + static_cast<int>(dy);
        if (y < 0 || y >= fh) continue;
        const int sy = src_y + static_cast<int>((static_cast<uint64_t>(dy) * src_h) / dst_h);
        if (sy < 0 || sy >= static_cast<int>(src_height)) continue;
        const uint32_t* srow = pixels + static_cast<size_t>(sy) * src_pitch_px;
        uint32_t* drow = dxgk_layer_.data() + static_cast<size_t>(y) * fw;
        for (uint32_t dx = 0; dx < dst_w; ++dx) {
            const int x = dst_x + static_cast<int>(dx);
            if (x < 0 || x >= fw) continue;
            const int sx = src_x + static_cast<int>((static_cast<uint64_t>(dx) * src_w) / dst_w);
            if (sx < 0 || sx >= static_cast<int>(src_pitch_px)) continue;
            drow[x] = 0xFF000000u | (srow[sx] & 0x00FFFFFFu);
        }
    }
}

bool Win32kState::window_exists(uint64_t hwnd) const {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    return it != windows_.end() && !it->second.destroyed;
}

bool Win32kState::present_dxgk_window_fill(uint64_t hwnd, uint32_t argb) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end() || it->second.destroyed) return false;
    Win32Window& win = it->second;
    if (win.w <= 0 || win.h <= 0 || win.w > 4096 || win.h > 4096) return false;
    win.ensure_canvas();
    if (win.client_canvas.size() != static_cast<size_t>(win.w) * win.h) return false;
    const uint32_t solid = 0xFF000000u | (argb & 0x00FFFFFFu);
    std::fill(win.client_canvas.begin(), win.client_canvas.end(), solid);
    return true;
}

bool Win32kState::present_dxgk_window_bgra(uint64_t hwnd, const uint32_t* pixels,
    uint32_t src_height, uint32_t src_pitch_px, int32_t src_x, int32_t src_y,
    int32_t src_w, int32_t src_h) {
    if (!pixels || src_height == 0 || src_pitch_px == 0 || src_w <= 0 || src_h <= 0)
        return false;
    if (src_x < 0 || src_y < 0 ||
        static_cast<int64_t>(src_x) + src_w > static_cast<int64_t>(src_pitch_px) ||
        static_cast<int64_t>(src_y) + src_h > static_cast<int64_t>(src_height))
        return false;
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    auto it = windows_.find(hwnd);
    if (it == windows_.end() || it->second.destroyed) return false;
    Win32Window& win = it->second;
    if (win.w <= 0 || win.h <= 0 || win.w > 4096 || win.h > 4096) return false;
    win.ensure_canvas();
    const size_t count = static_cast<size_t>(win.w) * win.h;
    if (win.client_canvas.size() != count) return false;
    std::vector<uint32_t> next(count, 0xFF000000u);
    for (int dy = 0; dy < win.h; ++dy) {
        const int sy = src_y + static_cast<int>(
            (static_cast<uint64_t>(dy) * src_h) / static_cast<uint64_t>(win.h));
        if (sy < 0 || sy >= static_cast<int>(src_height)) continue;
        const uint32_t* srow = pixels + static_cast<size_t>(sy) * src_pitch_px;
        uint32_t* drow = next.data() + static_cast<size_t>(dy) * win.w;
        for (int dx = 0; dx < win.w; ++dx) {
            const int sx = src_x + static_cast<int>(
                (static_cast<uint64_t>(dx) * src_w) / static_cast<uint64_t>(win.w));
            if (sx < 0 || sx >= static_cast<int>(src_pitch_px)) continue;
            drow[dx] = 0xFF000000u | (srow[sx] & 0x00FFFFFFu);
        }
    }
    win.client_canvas.swap(next);
    return true;
}

void Win32kState::composite_desktop() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    ensure_initialized();
    FontEngine::instance().init(NtVfs::instance().root(), custom_font_);

    const int fw = static_cast<int>(fb_width_);
    const int fh = static_cast<int>(fb_height_);
    if (fb_.size() != static_cast<size_t>(fw) * fh) {
        fb_.assign(static_cast<size_t>(fw) * fh, 0xFF1E1E1Eu);
    } else {
        std::fill(fb_.begin(), fb_.end(), 0xFF1E1E1Eu);
    }
    if (dxgk_layer_valid_ && dxgk_layer_.size() == fb_.size())
        std::memcpy(fb_.data(), dxgk_layer_.data(), fb_.size() * sizeof(uint32_t));
    uint32_t* fb = fb_.data();

    for (uint64_t hwnd : visible_top_windows_by_band()) {
        const auto& win = windows_.at(hwnd);
        int outer_x = 0, outer_y = 0, outer_w = 0, outer_h = 0;
        compute_top_window_rect(win, outer_x, outer_y, outer_w, outer_h);
        composite_top_window(fb, fw, fh, win, outer_x, outer_y);
    }

    if (menu_popup_.sub_hmenu != 0) {
        if (const auto* pop = get_menu(menu_popup_.sub_hmenu)) {
            int px = menu_popup_.x;
            int py = menu_popup_.y;
            int pw = menu_popup_.w;
            int ph = menu_popup_.h;
            fill_rect_alpha(fb, fw, fh, px, py, pw, ph, 0xFFF2F2F2u);
            draw_rect_border(fb, fw, fh, px, py, pw, ph, 0xFF808080u);

            int iy = py + 5;
            for (size_t i = 0; i < pop->items.size(); ++i) {
                const auto& it = pop->items[i];
                if ((it.f_type & 0x0800u) != 0) {
                    fill_rect_alpha(fb, fw, fh, px + 6, iy + 4, pw - 12, 1, 0xFFC0C0C0u);
                    iy += 9;
                    continue;
                }
                bool hov = (static_cast<int32_t>(i) == menu_popup_.hover_index);
                if (hov) {
                    fill_rect_alpha(fb, fw, fh, px + 2, iy, pw - 4, 26, 0xFFCDE2F7u);
                }
                std::string clean = strip_menu_mnemonic(it.text);
                std::string left_lbl = clean;
                std::string right_accel;
                auto tab = clean.find('\t');
                if (tab != std::string::npos) {
                    left_lbl = clean.substr(0, tab);
                    right_accel = clean.substr(tab + 1);
                }
                uint32_t tc = ((it.f_state & 0x3u) != 0) ? 0xFF808080u : 0xFF000000u;
                FontEngine::instance().draw_text_line(fb, fw, fh, px + 14, iy + 5, left_lbl, 13, tc);
                if (!right_accel.empty()) {
                    int aw = FontEngine::instance().measure_text_width(right_accel, 12);
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, px + pw - aw - 12, iy + 6, right_accel, 12, 0xFF505050u);
                }
                iy += 28;
            }
        }
    }

    PanthorDrmBackend::instance().upload_frame(fb_.data(), fb_.size() * sizeof(uint32_t));
}

bool Win32kState::dump_ppm(const std::string& path) {
    composite_desktop();
    if (fb_.empty()) return false;
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f << "P6\n" << fb_width_ << " " << fb_height_ << "\n255\n";
    std::vector<uint8_t> row(static_cast<size_t>(fb_width_) * 3);
    for (uint32_t y = 0; y < fb_height_; ++y) {
        const uint32_t* src = fb_.data() + static_cast<size_t>(y) * fb_width_;
        for (uint32_t x = 0; x < fb_width_; ++x) {
            uint32_t px = src[x];
            row[x * 3 + 0] = static_cast<uint8_t>((px >> 16) & 0xFF);
            row[x * 3 + 1] = static_cast<uint8_t>((px >> 8) & 0xFF);
            row[x * 3 + 2] = static_cast<uint8_t>(px & 0xFF);
        }
        f.write(reinterpret_cast<const char*>(row.data()), static_cast<std::streamsize>(row.size()));
    }
    return f.good();
}

bool Win32kState::dump_bmp(const std::string& path) {
    composite_desktop();
    if (fb_.empty()) return false;
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;

    uint32_t img_bytes = fb_width_ * fb_height_ * 4u;
    uint32_t file_size = 54u + img_bytes;

    uint8_t hdr[54] = {0};
    hdr[0] = 'B';
    hdr[1] = 'M';
    std::memcpy(hdr + 2, &file_size, 4);
    uint32_t pixel_off = 54;
    std::memcpy(hdr + 10, &pixel_off, 4);
    uint32_t dib_size = 40;
    std::memcpy(hdr + 14, &dib_size, 4);
    int32_t w = static_cast<int32_t>(fb_width_);
    int32_t h = -static_cast<int32_t>(fb_height_);
    uint16_t planes = 1;
    uint16_t bpp = 32;
    std::memcpy(hdr + 18, &w, 4);
    std::memcpy(hdr + 22, &h, 4);
    std::memcpy(hdr + 26, &planes, 2);
    std::memcpy(hdr + 28, &bpp, 2);
    std::memcpy(hdr + 34, &img_bytes, 4);

    f.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    f.write(reinterpret_cast<const char*>(fb_.data()), static_cast<std::streamsize>(img_bytes));
    return f.good();
}

bool Win32kState::present_fbdev(const std::string& dev_path) {
    composite_desktop();
    int fd = ::open(dev_path.c_str(), O_RDWR);
    if (fd < 0) {
        std::fprintf(stderr, "[ntkernel][WIN32K][WARN] Cannot open fbdev '%s'\n", dev_path.c_str());
        return false;
    }

    fb_var_screeninfo vinfo{};
    fb_fix_screeninfo finfo{};
    if (::ioctl(fd, FBIOGET_FSCREENINFO, &finfo) < 0 ||
        ::ioctl(fd, FBIOGET_VSCREENINFO, &vinfo) < 0) {
        ::close(fd);
        return false;
    }

    size_t map_len = finfo.smem_len;
    void* mem = host_mmap(nullptr, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        ::close(fd);
        return false;
    }

    auto* dst_base = static_cast<uint8_t*>(mem);
    uint32_t copy_w = std::min<uint32_t>(fb_width_, vinfo.xres);
    uint32_t copy_h = std::min<uint32_t>(fb_height_, vinfo.yres);

    for (uint32_t y = 0; y < copy_h; ++y) {
        const uint32_t* src_row = fb_.data() + static_cast<size_t>(y) * fb_width_;
        uint8_t* dst_row = dst_base + static_cast<size_t>(y + vinfo.yoffset) * finfo.line_length;
        if (vinfo.bits_per_pixel == 32) {
            auto* d32 = reinterpret_cast<uint32_t*>(dst_row) + vinfo.xoffset;
            for (uint32_t x = 0; x < copy_w; ++x) {
                uint32_t px = src_row[x];
                uint32_t r = (px >> 16) & 0xFFu;
                uint32_t g = (px >> 8) & 0xFFu;
                uint32_t b = px & 0xFFu;
                d32[x] = (r << vinfo.red.offset) |
                    (g << vinfo.green.offset) |
                        (b << vinfo.blue.offset);
            }
        } else if (vinfo.bits_per_pixel == 16) {
            auto* d16 = reinterpret_cast<uint16_t*>(dst_row) + vinfo.xoffset;
            for (uint32_t x = 0; x < copy_w; ++x) {
                uint32_t px = src_row[x];
                uint16_t r5 = static_cast<uint16_t>((px >> 19) & 0x1Fu);
                uint16_t g6 = static_cast<uint16_t>((px >> 10) & 0x3Fu);
                uint16_t b5 = static_cast<uint16_t>((px >> 3) & 0x1Fu);
                d16[x] = static_cast<uint16_t>((r5 << 11) | (g6 << 5) | b5);
            }
        }
    }

    host_munmap(mem, map_len);
    ::close(fd);
    return true;
}

void Win32kState::flush_configured_outputs() {
    bool should_log = !visible_frame_flushed_;
    if (!dump_ppm_path_.empty()) {
        bool ok = dump_ppm(dump_ppm_path_);
        if (should_log) {
            std::fprintf(stderr, "[ntkernel][WIN32K] Presented PPM frame (%ux%u) -> '%s' (%s)\n",
                fb_width_, fb_height_, dump_ppm_path_.c_str(), ok ? "OK" : "FAILED");
        }
    }
    if (!dump_bmp_path_.empty()) {
        bool ok = dump_bmp(dump_bmp_path_);
        if (should_log) {
            std::fprintf(stderr, "[ntkernel][WIN32K] Presented BMP frame (%ux%u) -> '%s' (%s)\n",
                fb_width_, fb_height_, dump_bmp_path_.c_str(), ok ? "OK" : "FAILED");
        }
    }
    if (!fbdev_path_.empty()) {
        bool ok = present_fbdev(fbdev_path_);
        if (should_log) {
            std::fprintf(stderr, "[ntkernel][WIN32K] Presented fbdev frame (%ux%u) -> '%s' (%s)\n",
                fb_width_, fb_height_, fbdev_path_.c_str(), ok ? "OK" : "FAILED");
        }
    }
}

void Win32kState::present_frame(bool force) {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if (!initialized_) return;
    if (SessionClient::instance().is_connected()) {
        sync_session_surfaces();
    }
    if (!has_visible_windows() && !dxgk_layer_valid_) return;
    if (dump_ppm_path_.empty() && dump_bmp_path_.empty() && fbdev_path_.empty()) return;
    static uint64_t last_flush_ms = 0;
    uint64_t now = win32k_now_ms();
    if (!force && visible_frame_flushed_ && now - last_flush_ms < 250) return;
    last_flush_ms = now;
    flush_configured_outputs();
    visible_frame_flushed_ = true;
}

void Win32kState::present_outputs() {
    std::lock_guard<std::recursive_mutex> lk(state_mu_);
    if (outputs_presented_ || !initialized_) return;
    if (dump_ppm_path_.empty() && dump_bmp_path_.empty() && fbdev_path_.empty()) return;
    outputs_presented_ = true;
    if (visible_frame_flushed_ && !has_visible_windows() && !dxgk_layer_valid_) {
        return;
    }
    flush_configured_outputs();
    visible_frame_flushed_ = true;
}
}
