#include "ntkernel/win32k.hpp"
#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/fb.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace ntkernel {
namespace {
inline uint32_t pack_rgb(int r, int g, int b) {
    return 0xFF000000u |
        (static_cast<uint32_t>(std::clamp(r, 0, 255)) << 16) |
            (static_cast<uint32_t>(std::clamp(g, 0, 255)) << 8) |
        static_cast<uint32_t>(std::clamp(b, 0, 255));
}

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

inline float sd_round_rect(float px, float py, float rx, float ry, float rw, float rh, float rad) {
    float cx = rx + rw * 0.5f;
    float cy = ry + rh * 0.5f;
    float hx = rw * 0.5f - rad;
    float hy = rh * 0.5f - rad;
    float dx = std::fabs(px - cx) - hx;
    float dy = std::fabs(py - cy) - hy;
    float out_d = std::hypot(std::max(dx, 0.0f), std::max(dy, 0.0f));
    float in_d = std::min(std::max(dx, dy), 0.0f);
    return out_d + in_d - rad;
}

void draw_rounded_shadow(uint32_t* fb, int fw, int fh,
    int rx, int ry, int rw, int rh, float radius, int spread, int max_alpha) {
    constexpr float kOffsetY = 6.0f;
    int x0 = std::max(0, rx - spread);
    int y0 = std::max(0, ry - spread + static_cast<int>(kOffsetY));
    int x1 = std::min(fw, rx + rw + spread);
    int y1 = std::min(fh, ry + rh + spread + static_cast<int>(kOffsetY) + 2);
    for (int y = y0; y < y1; ++y) {
        for (int x = x0; x < x1; ++x) {
            if (x >= rx + 8 && x < rx + rw - 8 && y >= ry + 8 && y < ry + rh - 8) continue;
            float d = std::max(0.0f,
                sd_round_rect(x + 0.5f, y + 0.5f - kOffsetY,
                static_cast<float>(rx), static_cast<float>(ry),
                static_cast<float>(rw), static_cast<float>(rh), radius));
            if (d < static_cast<float>(spread)) {
                float t = 1.0f - d / static_cast<float>(spread);
                int a = static_cast<int>(std::lround(max_alpha * t * t));
                if (a > 0) {
                    blend_px(fb, fw, fh, x, y, (static_cast<uint32_t>(a) << 24));
                }
            }
        }
    }
}

void fill_round_rect_aa(uint32_t* fb, int fw, int fh,
    int rx, int ry, int rw, int rh, float radius,
    uint32_t fill_argb, uint32_t border_argb, float border_w = 1.0f) {
    int x0 = std::max(0, rx - 1);
    int y0 = std::max(0, ry - 1);
    int x1 = std::min(fw, rx + rw + 1);
    int y1 = std::min(fh, ry + rh + 1);
    uint32_t fill_a = (fill_argb >> 24) & 0xFFu;
    uint32_t border_a = (border_argb >> 24) & 0xFFu;

    for (int y = y0; y < y1; ++y) {
        for (int x = x0; x < x1; ++x) {
            float d = sd_round_rect(x + 0.5f, y + 0.5f,
                static_cast<float>(rx), static_cast<float>(ry),
                static_cast<float>(rw), static_cast<float>(rh), radius);
            if (d < 0.5f) {
                float outer_cov = std::clamp(0.5f - d, 0.0f, 1.0f);
                if (border_w > 0.0f && border_a > 0 && d > -border_w - 0.5f) {
                    float inner_cov = std::clamp(-border_w + 0.5f - d, 0.0f, 1.0f);
                    if (inner_cov > 0.0f && fill_a > 0) {
                        uint32_t fa = static_cast<uint32_t>(std::lround(fill_a * inner_cov));
                        blend_px(fb, fw, fh, x, y, (fa << 24) | (fill_argb & 0x00FFFFFFu));
                    }
                    float b_cov = std::max(0.0f, outer_cov - inner_cov);
                    if (b_cov > 0.0f) {
                        uint32_t ba = static_cast<uint32_t>(std::lround(border_a * b_cov));
                        blend_px(fb, fw, fh, x, y, (ba << 24) | (border_argb & 0x00FFFFFFu));
                    }
                } else if (fill_a > 0) {
                    uint32_t fa = static_cast<uint32_t>(std::lround(fill_a * outer_cov));
                    blend_px(fb, fw, fh, x, y, (fa << 24) | (fill_argb & 0x00FFFFFFu));
                }
            }
        }
    }
}

void blit_rgba_image(uint32_t* fb, int fw, int fh, int dx, int dy, const RgbaImage& img) {
    if (img.width <= 0 || img.height <= 0) return;
    for (int y = 0; y < img.height; ++y) {
        const uint32_t* srow = img.pixels.data() + static_cast<size_t>(y) * img.width;
        for (int x = 0; x < img.width; ++x) {
            blend_px(fb, fw, fh, dx + x, dy + y, srow[x]);
        }
    }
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

std::string reg_value_to_utf8(const RegistryValue& rv) {
    if ((rv.type == 1 || rv.type == 2) && rv.data.size() >= 2) {
        size_t chars = rv.data.size() / 2;
        UNICODE_STRING us{};
        us.Length = static_cast<USHORT>(chars * 2);
        us.MaximumLength = us.Length;
        us.Buffer = reinterpret_cast<uint64_t>(rv.data.data());
        std::string s = NtVfs::utf16_to_utf8(us);
        while (!s.empty() && s.back() == '\0') s.pop_back();
        return s;
    }
    return {};
}

std::string strip_mui_placeholders(std::string s) {
    for (const char* tok : {"%1", "%2", "%3"}) {
        size_t pos = 0;
        while ((pos = s.find(tok, pos)) != std::string::npos) {
            s.erase(pos, 2);
        }
    }
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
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

void GdiObject::sync_from_dib() {
    if (type != 5 || dib_bits_va == 0 || width <= 0 || height <= 0) return;
    size_t total = static_cast<size_t>(width) * static_cast<size_t>(height);
    if (pixels.size() != total) pixels.assign(total, 0xFF000000u);

    const auto* src_bytes = reinterpret_cast<const uint8_t*>(dib_bits_va);
    if (dib_bpp == 32) {
        bool has_alpha = false;
        for (int y = 0; y < height && !has_alpha; ++y) {
            const auto* srow = reinterpret_cast<const uint32_t*>(src_bytes + static_cast<size_t>(y) * width * 4);
            for (int x = 0; x < width; ++x) {
                if ((srow[x] >> 24) != 0) { has_alpha = true; break; }
            }
        }
        for (int y = 0; y < height; ++y) {
            int sy = dib_top_down ? y : (height - 1 - y);
            const auto* srow = reinterpret_cast<const uint32_t*>(src_bytes + static_cast<size_t>(sy) * width * 4);
            uint32_t* drow = pixels.data() + static_cast<size_t>(y) * width;
            for (int x = 0; x < width; ++x) {
                uint32_t v = srow[x];
                drow[x] = has_alpha ? v : (0xFF000000u | (v & 0x00FFFFFFu));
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

Win32kState& Win32kState::instance() {
    static Win32kState st;
    return st;
}

void Win32kState::ensure_initialized() {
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
    uint64_t c_handles = 4096;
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
    sm[17] = static_cast<int32_t>(fb_height_ - 40);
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
    std::memcpy(di + 0x08, &primary_mon_addr, 8);
    uint32_t c_monitors = 1;
    std::memcpy(di + 0x58, &c_monitors, 4);

    auto* mon = reinterpret_cast<uint8_t*>(primary_mon_addr);
    uint64_t hmon = 0x10001ULL;
    uint32_t mon_flags = 1;
    int32_t rc_mon[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_)};
    int32_t rc_work[4] = {0, 0, static_cast<int32_t>(fb_width_), static_cast<int32_t>(fb_height_ - 40)};
    uint16_t dpi = 96;
    std::memcpy(mon + 0x00, &hmon, 8);
    std::memcpy(mon + 0x18, &mon_flags, 4);
    std::memcpy(mon + 0x1C, rc_mon, 16);
    std::memcpy(mon + 0x2C, rc_work, 16);
    std::memcpy(mon + 0x3C, &dpi, 2);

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
    for (uint32_t m : {0x000Cu, 0x000Du, 0x000Eu, 0x000Fu, 0x0010u, 0x0014u,
        0x0081u, 0x0082u, 0x0083u, 0x0084u, 0x0085u, 0x0086u, 0x0112u}) {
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

    constexpr size_t kGdiSharedSize = 2 * 1024 * 1024;
    void* gdi_mem = mmap_win_va(kGdiSharedSize, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (gdi_mem != MAP_FAILED) {
        std::memset(gdi_mem, 0, kGdiSharedSize);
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
        std::memcpy(si + 0x1258 + i * 8, &hbr, 8);
    }

    if (gdi_shared_table_addr_ != 0) {
        auto* stock_mem = reinterpret_cast<uint64_t*>(gdi_shared_table_addr_ + 0x180000ULL);
        for (int i = 0; i < 22; ++i) {
            stock_mem[i] = stock_objects_[i];
        }
    }

    fb_.assign(static_cast<size_t>(fb_width_) * fb_height_, 0xFF0E213Bu);
    PanthorDrmBackend::instance().allocate_scanout_bo(fb_width_, fb_height_);
    load_branding_assets();
    FontEngine::instance().init(NtVfs::instance().root(), custom_font_);

    std::fprintf(stderr,
        "[ntkernel][WIN32K] Initialized shared Win32k state (psi=0x%llx aheList=0x%llx disp=0x%llx %ux%u)\n",
        static_cast<unsigned long long>(server_info_addr_),
        static_cast<unsigned long long>(handle_table_addr_),
        static_cast<unsigned long long>(disp_info_addr_),
        fb_width_, fb_height_);
}

void Win32kState::load_branding_assets() {
    if (branding_loaded_) return;
    branding_loaded_ = true;

    branding_tokens_["%MICROSOFT_COMPANYNAME%"] = "Microsoft";
    branding_tokens_["%WINDOWS_GENERIC%"] = "Windows";
    branding_tokens_["%WINDOWS_SHORT%"] = "Windows 11";
    branding_tokens_["%WINDOWS_LONG%"] = "Windows 11";
    branding_tokens_["%WINDOWS_COPYRIGHT%"] = "Copyright (c) Microsoft Corporation.";

    std::string basebrd_path;
    if (NtVfs::instance().resolve_nt_path("C:\\Windows\\Branding\\Basebrd\\basebrd.dll", basebrd_path)) {
        std::vector<uint8_t> png_bytes;
        if (extract_pe_resource(basebrd_path, "IMAGE", 0, 123, png_bytes)) {
            if (decode_png_rgba(png_bytes.data(), png_bytes.size(), banner_logo_)) {
                std::fprintf(stderr,
                    "[ntkernel][WIN32K] Loaded Windows branding logo from basebrd.dll (%dx%d RGBA)\n",
                    banner_logo_.width, banner_logo_.height);
            }
        }
    }

    std::string edition_id;
    uint32_t hive_id = 0, key_cell = 0;
    if (RegistryManager::instance().open_key(
        0, 0, "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion",
        hive_id, key_cell)) {
        RegistryValue rv{};
        if (RegistryManager::instance().query_value(hive_id, key_cell, "EditionID", rv)) {
            edition_id = reg_value_to_utf8(rv);
        }
    }

    std::string mui_path;
    if (NtVfs::instance().resolve_nt_path("C:\\Windows\\Branding\\Basebrd\\zh-CN\\basebrd.dll.mui", mui_path) ||
        NtVfs::instance().resolve_nt_path("C:\\Windows\\Branding\\Basebrd\\en-US\\basebrd.dll.mui", mui_path)) {
        std::unordered_map<uint32_t, std::string> strs;
        if (extract_pe_string_table(mui_path, strs)) {
            if (strs.count(14)) branding_tokens_["%WINDOWS_COPYRIGHT%"] = strs[14];
            if (strs.count(15)) branding_tokens_["%MICROSOFT_COMPANYNAME%"] = strs[15];
            if (strs.count(12)) branding_tokens_["%WINDOWS_GENERIC%"] = strip_mui_placeholders(strs[12]);
            if (strs.count(13)) branding_tokens_["%WINDOWS_SHORT%"] = strip_mui_placeholders(strs[13]);

            uint32_t long_id = 332;
            if (edition_id.find("Enterprise") != std::string::npos) long_id = 314;
            else if (edition_id == "Core" || edition_id.find("Home") != std::string::npos) long_id = 272;

            if (strs.count(long_id)) {
                branding_tokens_["%WINDOWS_LONG%"] = strip_mui_placeholders(strs[long_id]);
            } else if (strs.count(332)) {
                branding_tokens_["%WINDOWS_LONG%"] = strip_mui_placeholders(strs[332]);
            }
        }
    }
}

std::string Win32kState::expand_branding_tokens(const std::string& text) {
    if (text.find('%') == std::string::npos) return text;
    if (!branding_loaded_) load_branding_assets();
    if (text.rfind("%WINDOWS_COPYRIGHT%", 0) == 0) {
        return branding_tokens_["%WINDOWS_COPYRIGHT%"];
    }
    if (text.rfind("%MICROSOFT_COMPANYNAME% %WINDOWS_GENERIC%", 0) == 0) {
        return branding_tokens_["%MICROSOFT_COMPANYNAME%"] + " " + branding_tokens_["%WINDOWS_GENERIC%"];
    }
    std::string out = text;
    for (const auto& [tok, val] : branding_tokens_) {
        size_t pos = 0;
        while ((pos = out.find(tok, pos)) != std::string::npos) {
            out.replace(pos, tok.size(), val);
            pos += val.size();
        }
    }
    return out;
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
    std::memcpy(out + 0x20, &zero, 8);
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
    const auto* cls = find_window_class(name_or_atom);
    if (!cls) return false;
    uint16_t atom = cls->atom;
    std::string key = lower_ascii(cls->class_name);
    class_atoms_by_name_.erase(key);
    classes_by_atom_.erase(atom);
    return true;
}

const Win32WindowClass* Win32kState::find_window_class_by_atom(uint16_t atom) const {
    auto it = classes_by_atom_.find(atom);
    return (it != classes_by_atom_.end()) ? &it->second : nullptr;
}

const Win32WindowClass* Win32kState::find_window_class(const std::string& name_or_atom) const {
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

uint64_t Win32kState::create_menu(bool is_popup, uint64_t pti) {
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
    return menus_.erase(hmenu) > 0;
}

Win32Menu* Win32kState::get_menu(uint64_t hmenu) {
    auto it = menus_.find(hmenu);
    return (it != menus_.end()) ? &it->second : nullptr;
}

const Win32Menu* Win32kState::get_menu(uint64_t hmenu) const {
    auto it = menus_.find(hmenu);
    return (it != menus_.end()) ? &it->second : nullptr;
}

uint64_t Win32kState::set_cursor(uint64_t hcur) {
    uint64_t prev = current_cursor_;
    if (hcur != 0) current_cursor_ = hcur;
    return prev;
}

bool Win32kState::open_clipboard(uint64_t hwnd) {
    clipboard_open_ = true;
    clipboard_owner_ = hwnd;
    return true;
}

bool Win32kState::close_clipboard() {
    clipboard_open_ = false;
    return true;
}

bool Win32kState::empty_clipboard() {
    clipboard_data_.clear();
    clipboard_blobs_.clear();
    return true;
}

uint64_t Win32kState::set_clipboard_data(uint32_t format, uint64_t data_handle) {
    clipboard_data_[format] = data_handle;
    return data_handle;
}

uint64_t Win32kState::get_clipboard_data(uint32_t format) const {
    auto it = clipboard_data_.find(format);
    return (it != clipboard_data_.end()) ? it->second : 0;
}

bool Win32kState::is_clipboard_format_available(uint32_t format) const {
    return clipboard_data_.find(format) != clipboard_data_.end();
}

uint64_t Win32kState::convert_clipboard_mem(const uint8_t* data, size_t len) {
    if (!data || len == 0 || len > 16 * 1024 * 1024) return 0;
    uint64_t h = next_clip_mem_handle_++;
    clipboard_blobs_[h].assign(data, data + len);
    return h;
}

const std::vector<uint8_t>* Win32kState::find_clipboard_mem(uint64_t handle) const {
    auto it = clipboard_blobs_.find(handle);
    return (it != clipboard_blobs_.end()) ? &it->second : nullptr;
}

void Win32kState::post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam) {
    {
        std::lock_guard<std::mutex> lk(msg_mu_);
        if (msg == 0x0012u) {
            quit_posted_ = true;
            quit_code_ = wparam;
        }
        msg_queue_.push_back(Win32Msg{hwnd, msg, wparam, lparam});
    }
    notify_all_sync_waiters();
}

void Win32kState::post_quit(uint64_t exit_code) {
    {
        std::lock_guard<std::mutex> lk(msg_mu_);
        quit_posted_ = true;
        quit_code_ = exit_code;
        msg_queue_.push_back(Win32Msg{0, 0x0012u, exit_code, 0});
    }
    notify_all_sync_waiters();
}

bool Win32kState::pop_message(Win32Msg& out_msg, bool remove) {
    std::lock_guard<std::mutex> lk(msg_mu_);
    if (msg_queue_.empty()) return false;
    out_msg = msg_queue_.front();
    if (remove) msg_queue_.pop_front();
    return true;
}

bool Win32kState::has_queued_messages() const {
    std::lock_guard<std::mutex> lk(msg_mu_);
    return !msg_queue_.empty();
}

uint64_t Win32kState::create_window(const Win32Window& spec, uint64_t pti) {
    ensure_initialized();
    uint32_t slot = next_hwnd_slot_++;
    uint64_t hwnd = (1ULL << 16) | slot;

    Win32Window w = spec;
    w.hwnd = hwnd;
    w.title = expand_branding_tokens(spec.title);

    if (const auto* reg_cls = find_window_class(w.class_name)) {
        w.class_name = reg_cls->class_name;
        w.class_atom = reg_cls->atom;
        w.class_style = reg_cls->style;
        w.wnd_proc = reg_cls->wnd_proc;
        w.hbr_background = reg_cls->hbr_background;
        w.is_ansi = reg_cls->is_ansi;
    }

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
        uint16_t uniq = 1;
        std::memcpy(he + 0x1A, &uniq, 2);
    }

    windows_[hwnd] = std::move(w);
    window_order_.push_back(hwnd);
    return hwnd;
}

bool Win32kState::destroy_window(uint64_t hwnd) {
    auto it = windows_.find(hwnd);
    if (it == windows_.end()) return false;
    it->second.visible = false;
    if (caret_.hwnd == hwnd) {
        caret_.visible = false;
        caret_.created = false;
        caret_.hwnd = 0;
    }
    return true;
}

Win32Window* Win32kState::get_window(uint64_t hwnd) {
    auto it = windows_.find(hwnd);
    return (it != windows_.end()) ? &it->second : nullptr;
}

bool Win32kState::has_visible_windows() const {
    for (uint64_t h : window_order_) {
        auto it = windows_.find(h);
        if (it != windows_.end() && it->second.parent == 0 && it->second.visible) {
            return true;
        }
    }
    return false;
}

uint64_t Win32kState::create_gdi_object(const GdiObject& spec) {
    ensure_initialized();
    uint32_t slot = next_gdi_slot_++;
    uint64_t handle = (static_cast<uint64_t>(spec.type & 0x7Fu) << 16) | (1ULL << 24) | (slot & 0xFFFFu);
    GdiObject obj = spec;
    obj.handle = handle;
    gdi_objects_[handle] = std::move(obj);

    if (gdi_shared_table_addr_ != 0 && slot < 65536) {
        auto* ent = reinterpret_cast<uint8_t*>(gdi_shared_table_addr_ + static_cast<uint64_t>(slot) * 24ULL);
        std::memset(ent, 0, 24);
        uint32_t owner_pid = static_cast<uint32_t>(getpid()) & ~3u;
        uint16_t upper = static_cast<uint16_t>((handle >> 16) & 0xFFFFu);
        std::memcpy(ent + 0x08, &owner_pid, 4);
        std::memcpy(ent + 0x0C, &upper, 2);
        ent[0x0E] = static_cast<uint8_t>(spec.type);
        if (spec.type == 1) {
            uint64_t dc_attr_va = gdi_shared_table_addr_ + 0x190000ULL +
                static_cast<uint64_t>(slot & 0xFFu) * 0x400ULL;
            std::memset(reinterpret_cast<void*>(dc_attr_va), 0, 0x400);
            uint64_t encoded = dc_attr_va ^ 0x40ULL;
            std::memcpy(ent + 0x10, &encoded, 8);
        }
    }
    return handle;
}

uint64_t Win32kState::get_stock_object(int index) {
    ensure_initialized();
    if (index >= 0 && index < 32 && stock_objects_[index] != 0) {
        return stock_objects_[index];
    }
    return stock_objects_[0];
}

GdiObject* Win32kState::get_gdi_object(uint64_t h) {
    if ((h & 0x80000000ULL) != 0 && (h & 0x7FFFFFFFULL) < 32) {
        h = get_stock_object(static_cast<int>(h & 0x1FULL));
    }
    auto it = gdi_objects_.find(h);
    return (it != gdi_objects_.end()) ? &it->second : nullptr;
}

void Win32kState::composite_desktop() {
    ensure_initialized();
    FontEngine::instance().init(NtVfs::instance().root(), custom_font_);

    const int fw = static_cast<int>(fb_width_);
    const int fh = static_cast<int>(fb_height_);
    const int work_h = fh - 44;
    if (fb_.size() != static_cast<size_t>(fw) * fh) {
        fb_.assign(static_cast<size_t>(fw) * fh, 0xFF0E213Bu);
    }
    uint32_t* fb = fb_.data();

    for (int y = 0; y < fh; ++y) {
        float ny = static_cast<float>(y) / static_cast<float>(fh);
        uint32_t* row = fb + static_cast<size_t>(y) * fw;
        for (int x = 0; x < fw; ++x) {
            float nx = static_cast<float>(x) / static_cast<float>(fw);
            float dx1 = nx - 0.56f, dy1 = ny - 0.44f;
            float g1 = std::exp(-(dx1 * dx1 * 5.2f + dy1 * dy1 * 6.5f));
            float dx2 = nx - 0.36f, dy2 = ny - 0.62f;
            float g2 = std::exp(-(dx2 * dx2 * 7.5f + dy2 * dy2 * 7.5f));

            float r = 10.0f + 16.0f * (1.0f - ny) + 28.0f * g1 + 18.0f * g2;
            float g = 26.0f + 36.0f * (1.0f - ny * 0.6f) + 92.0f * g1 + 54.0f * g2;
            float b = 56.0f + 58.0f * (1.0f - ny * 0.4f) + 158.0f * g1 + 115.0f * g2;
            row[x] = pack_rgb(static_cast<int>(r), static_cast<int>(g), static_cast<int>(b));
        }
    }

    std::string active_app_title;
    for (uint64_t top_hwnd : window_order_) {
        auto tit = windows_.find(top_hwnd);
        if (tit == windows_.end()) continue;
        const Win32Window& win = tit->second;
        if (win.parent != 0 || !win.visible) continue;
        active_app_title = win.title;

        int banner_pad = 0;
        bool draw_about_banner = false;
        if (win.class_name == "#32770" && banner_logo_.width > 0) {
            for (uint64_t ch_id : window_order_) {
                const auto* ch = get_window(ch_id);
                if (ch && ch->parent == win.hwnd && ch->menu_or_id == 13095) {
                    if (!ch->visible && ch->y < 50) {
                        banner_pad = 82;
                        draw_about_banner = true;
                    }
                    break;
                }
            }
        }

        const auto* top_menu = (win.hmenu != 0) ? get_menu(win.hmenu) : nullptr;
        const bool has_menubar = (top_menu != nullptr && !top_menu->items.empty());
        const bool has_caption = (win.style & 0x00C00000u) == 0x00C00000u;
        const int title_h = has_caption ? 34 : 0;
        const int menu_h = has_menubar ? 28 : 0;
        const int client_w = std::max(120, win.w);
        const int client_h = std::max(60, win.h + banner_pad);
        const int outer_w = client_w;
        const int outer_h = title_h + menu_h + client_h;

        int outer_x = win.x;
        int outer_y = win.y;
        if (win.class_name == "#32770" && win.x <= 48 && win.y <= 48) {
            outer_x = std::max(24, (fw - outer_w) / 2);
            outer_y = std::max(24, (work_h - outer_h) / 2);
        }

        draw_rounded_shadow(fb, fw, fh, outer_x, outer_y, outer_w, outer_h, 8.0f, 24, 120);
        fill_round_rect_aa(fb, fw, fh, outer_x, outer_y, outer_w, outer_h, 8.0f,
            0xFFF5F5F5u, 0x55000000u, 1.0f);

        if (has_caption) {
            fill_round_rect_aa(fb, fw, fh, outer_x + 1, outer_y + 1, outer_w - 2, title_h + 6, 7.0f,
                0xFFEFEFEFu, 0x00000000u, 0.0f);
            fill_rect_alpha(fb, fw, fh, outer_x + 1, outer_y + title_h, outer_w - 2, 10, 0xFFF5F5F5u);
            fill_rect_alpha(fb, fw, fh, outer_x + 1, outer_y + title_h - 1, outer_w - 2, 1, 0xFFE3E3E3u);

            int title_tx = outer_x + 16;
            if (win.class_name != "#32770") {
                int ix = outer_x + 12;
                int iy = outer_y + 9;
                fill_round_rect_aa(fb, fw, fh, ix, iy, 16, 16, 3.0f, 0xFF0078D4u, 0xFF005A9Eu, 1.0f);
                fill_rect_alpha(fb, fw, fh, ix + 3, iy + 4, 10, 2, 0xFFFFFFFFu);
                fill_rect_alpha(fb, fw, fh, ix + 3, iy + 8, 10, 2, 0xCCFFFFFFu);
                fill_rect_alpha(fb, fw, fh, ix + 3, iy + 12, 7, 2, 0xAAFFFFFFu);
                title_tx = outer_x + 34;
            }

            if (!win.title.empty()) {
                FontEngine::instance().draw_text_line(
                    fb, fw, fh, title_tx, outer_y + 9, win.title, 14, 0xFF1A1A1Au);
            }

            int btn_right = outer_x + outer_w - 24;
            int btn_cy = outer_y + title_h / 2;
            for (int i = -4; i <= 4; ++i) {
                blend_px(fb, fw, fh, btn_right + i, btn_cy + i, 0xDD1F1F1Fu);
                blend_px(fb, fw, fh, btn_right + i, btn_cy - i, 0xDD1F1F1Fu);
                blend_px(fb, fw, fh, btn_right + i + 1, btn_cy + i, 0x551F1F1Fu);
                blend_px(fb, fw, fh, btn_right + i + 1, btn_cy - i, 0x551F1F1Fu);
            }

            if (win.style & 0x00010000u) {
                int mx = btn_right - 46;
                fill_rect_alpha(fb, fw, fh, mx - 5, btn_cy - 5, 10, 1, 0xCC1F1F1Fu);
                fill_rect_alpha(fb, fw, fh, mx - 5, btn_cy + 4, 10, 1, 0xCC1F1F1Fu);
                fill_rect_alpha(fb, fw, fh, mx - 5, btn_cy - 5, 1, 10, 0xCC1F1F1Fu);
                fill_rect_alpha(fb, fw, fh, mx + 4, btn_cy - 5, 1, 10, 0xCC1F1F1Fu);
            }
            if (win.style & 0x00020000u) {
                int nx = btn_right - 92;
                fill_rect_alpha(fb, fw, fh, nx - 5, btn_cy, 10, 1, 0xCC1F1F1Fu);
            }
        }

        if (has_menubar) {
            int my = outer_y + title_h;
            fill_rect_alpha(fb, fw, fh, outer_x + 1, my, outer_w - 2, menu_h, 0xFFF8F9FAu);
            fill_rect_alpha(fb, fw, fh, outer_x + 1, my + menu_h - 1, outer_w - 2, 1, 0xFFE1E4E8u);

            int mx = outer_x + 12;
            for (size_t mi = 0; mi < top_menu->items.size(); ++mi) {
                const auto& item = top_menu->items[mi];
                if ((item.f_type & 0x0800u) != 0) {
                    fill_rect_alpha(fb, fw, fh, mx + 4, my + 6, 1, menu_h - 12, 0xFFD0D5DDu);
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
                    fill_round_rect_aa(fb, fw, fh, mx, my + 3, item_w, menu_h - 6, 4.0f,
                        0xFFDCEBFAu, 0xFF99C8F2u, 1.0f);
                } else if (mi == 0 && menu_popup_.sub_hmenu == 0) {
                    fill_round_rect_aa(fb, fw, fh, mx, my + 3, item_w, menu_h - 7, 4.0f,
                        0xFFEFF4F9u, 0x00000000u, 0.0f);
                }
                uint32_t tc = ((item.f_state & 0x3u) != 0) ? 0xFF9CA3AFu : 0xFF1F2937u;
                FontEngine::instance().draw_text_line(
                    fb, fw, fh, mx + 9, my + 6, label, 13, tc);
                mx += item_w + 4;
            }
        }

        const int client_x = outer_x;
        const int client_y = outer_y + title_h + menu_h;

        if (!win.client_canvas.empty() && win.w > 0 && win.h > 0) {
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

        if (draw_about_banner) {
            int logo_x = client_x + (client_w - banner_logo_.width) / 2;
            int logo_y = client_y + 12;
            blit_rgba_image(fb, fw, fh, logo_x, logo_y, banner_logo_);

            int sep_x = client_x + 20;
            int sep_y = client_y + 12 + banner_logo_.height + 10;
            int sep_w = client_w - 40;
            fill_rect_alpha(fb, fw, fh, sep_x, sep_y, sep_w, 1, 0xFFD6D6D6u);
            fill_rect_alpha(fb, fw, fh, sep_x, sep_y + 1, sep_w, 1, 0xFFFFFFFFu);
        }

        auto draw_children = [&](auto&& self, uint64_t parent_hwnd, int ox, int oy, int pad, int depth) -> void {
            if (depth > 8) return;
            for (uint64_t ch_hwnd : window_order_) {
                const auto* ch = get_window(ch_hwnd);
                if (!ch || ch->parent != parent_hwnd || !ch->visible) continue;

                int cx = ox + ch->x;
                int cy = oy + ch->y + pad;
                int cw = ch->w;
                int ch_h = ch->h;
                if (ch->x + cw <= 0 || ch->y + ch_h <= 0 || cw <= 0 || ch_h <= 0) continue;
                std::string cls_lo = lower_ascii(ch->class_name);

                bool has_painted = false;
                if (cw > 0 && ch_h > 0 && ch->client_canvas.size() == static_cast<size_t>(cw) * ch_h) {
                    int max_py = std::min(ch_h, std::max(0, client_y + client_h - cy));
                    int max_px = std::min(cw, std::max(0, client_x + client_w - cx));
                    for (int py = 0; py < max_py; ++py) {
                        const uint32_t* srow = ch->client_canvas.data() + static_cast<size_t>(py) * cw;
                        for (int px = 0; px < max_px; ++px) {
                            if ((srow[px] >> 24) != 0) {
                                has_painted = true;
                                blend_px(fb, fw, fh, cx + px, cy + py, srow[px]);
                            }
                        }
                    }
                }

                if (has_painted && ch->wnd_proc > 0x10000ULL) {
                    self(self, ch->hwnd, cx, cy, 0, depth + 1);
                    continue;
                }

            if (cls_lo == "static") {
                uint32_t st_type = ch->style & 0x1Fu;
                if (st_type == 0x10u) {
                    fill_rect_alpha(fb, fw, fh, cx, cy, cw, 1, 0xFFD6D6D6u);
                    fill_rect_alpha(fb, fw, fh, cx, cy + 1, cw, 1, 0xFFFFFFFFu);
                } else if (st_type != 0x03u && st_type != 0x0Eu && !ch->title.empty()) {
                    if (st_type == 0x0Cu || ch_h <= 24) {
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, cx, cy + 1, ch->title, 14, 0xFF1A1A1Au);
                    } else {
                        FontEngine::instance().draw_text_wrapped(
                            fb, fw, fh, cx, cy, cw, ch_h, ch->title, 14, 0xFF1A1A1Au, false);
                    }
                }
            } else if (cls_lo == "syslink") {
                if (!ch->title.empty()) {
                    FontEngine::instance().draw_text_wrapped(
                        fb, fw, fh, cx, cy, cw, ch_h, ch->title, 14, 0xFF1A1A1Au, true, 0xFF0067C0u);
                }
            } else if (cls_lo == "button") {
                bool is_def = (ch->style & 0x0Fu) == 0x01u;
                uint32_t fill_col = is_def ? 0xFF0067C0u : 0xFFFFFFFFu;
                uint32_t border_col = is_def ? 0xFF005A9Eu : 0xFFC8C8C8u;
                uint32_t text_col = is_def ? 0xFFFFFFFFu : 0xFF141414u;
                if (win.class_name == "#32770") {
                    fill_col = 0xFFFFFFFFu;
                    border_col = is_def ? 0xFF0067C0u : 0xFFC8C8C8u;
                    text_col = 0xFF141414u;
                }
                float border_th = is_def ? 1.8f : 1.0f;
                fill_round_rect_aa(fb, fw, fh, cx, cy, cw, ch_h, 4.5f,
                    fill_col, border_col, border_th);
                if (!ch->title.empty()) {
                    std::string label = strip_menu_mnemonic(ch->title);
                    int tw = FontEngine::instance().measure_text_width(label, 14);
                    int tx = cx + std::max(4, (cw - tw) / 2);
                    int ty = cy + std::max(2, (ch_h - 15) / 2);
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, tx, ty, label, 14, text_col);
                }
            } else if (cls_lo == "edit") {
                bool is_multiline = ((ch->style & 0x0004u) != 0) || (ch_h > 44);
                bool has_foc = (focused_hwnd_ == ch->hwnd) || (caret_.hwnd == ch->hwnd && caret_.visible);
                fill_round_rect_aa(fb, fw, fh, cx, cy, cw, ch_h, 4.0f,
                    0xFFFFFFFFu, has_foc ? 0xFF0067C0u : 0xFFD0D5DDu, 1.0f);
                if (!is_multiline) {
                    fill_rect_alpha(fb, fw, fh, cx + 2, cy + ch_h - 2, cw - 4, 2, 0xFF0067C0u);
                    if (!ch->title.empty()) {
                        FontEngine::instance().draw_text_line(
                            fb, fw, fh, cx + 8, cy + std::max(2, (ch_h - 15) / 2),
                            ch->title, 14, 0xFF141414u);
                    }
                } else {
                    auto lines = split_text_lines(ch->title);
                    const int line_h = 20;
                    int vis_lines = std::max(1, (ch_h - 16) / line_h);
                    int max_scroll = std::max(0, static_cast<int>(lines.size()) - vis_lines);
                    int scroll_line = std::clamp<int>(ch->vscroll.pos, 0, max_scroll);

                    int sb_w = (ch->vscroll.visible || (ch->style & 0x00200000u) != 0) ? 14 : 0;
                    if (sb_w > 0 && cw > 32) {
                        int sx = cx + cw - sb_w - 1;
                        fill_rect_alpha(fb, fw, fh, sx, cy + 1, sb_w, ch_h - 2, 0xFFF8F9FAu);
                        fill_rect_alpha(fb, fw, fh, sx, cy + 1, 1, ch_h - 2, 0xFFE5E7EBu);
                        int track_h = std::max(24, ch_h - 12);
                        int thumb_h = std::clamp(track_h * vis_lines / std::max(vis_lines, static_cast<int>(lines.size())), 22, track_h);
                        int thumb_y = cy + 6 + ((max_scroll > 0) ? ((track_h - thumb_h) * scroll_line / max_scroll) : 0);
                        fill_round_rect_aa(fb, fw, fh, sx + 4, thumb_y, 6, thumb_h, 3.0f,
                            0xFFB4BCC8u, 0, 0.0f);
                    }

                    int pad_x = 12;
                    int pad_y = 10;

                    if (caret_.hwnd == ch->hwnd && caret_.visible) {
                        int active_line_y = cy + std::clamp(caret_.y - 2, 2, std::max(2, ch_h - line_h - 2));
                        fill_rect_alpha(fb, fw, fh, cx + 2, active_line_y,
                            std::max(10, cw - sb_w - 4), line_h, 0xFFF3F8FDu);
                    }

                    int cur_y = cy + pad_y;
                    for (size_t li = static_cast<size_t>(scroll_line); li < lines.size(); ++li) {
                        if (cur_y + 15 > cy + ch_h - 4) break;
                        if (!lines[li].empty()) {
                            FontEngine::instance().draw_text_line(
                                fb, fw, fh, cx + pad_x, cur_y, lines[li], 14, 0xFF111827u);
                        }
                        cur_y += line_h;
                    }
                }

                if (caret_.hwnd == ch->hwnd && caret_.visible) {
                    int car_x = cx + caret_.x;
                    int car_y = cy + caret_.y;
                    int car_w = std::clamp(caret_.width, 2, 8);
                    int car_h = std::clamp(caret_.height, 12, 24);
                    fill_rect_alpha(fb, fw, fh, car_x, car_y, car_w, car_h, 0xFF0067C0u);
                }
            } else if (cls_lo == "listbox" || cls_lo == "combobox") {
                fill_round_rect_aa(fb, fw, fh, cx, cy, cw, ch_h, 4.0f,
                    0xFFFFFFFFu, 0xFFD0D5DDu, 1.0f);
                const int row_h = 24;
                int ry = cy + 4;
                for (size_t i = 0; i < ch->items.size(); ++i) {
                    if (ry + row_h > cy + ch_h - 2) break;
                    bool sel = (static_cast<int32_t>(i) == ch->selected_index);
                    if (sel) {
                        fill_round_rect_aa(fb, fw, fh, cx + 4, ry, cw - 8, row_h - 2, 4.0f,
                            0xFFE5F1FBu, 0, 0.0f);
                        fill_round_rect_aa(fb, fw, fh, cx + 4, ry + 4, 3, row_h - 10, 1.5f,
                            0xFF0067C0u, 0, 0.0f);
                    }
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, cx + 14, ry + 4, ch->items[i], 13,
                        sel ? 0xFF0F172Au : 0xFF334155u);
                    ry += row_h;
                }
            } else if (cls_lo == "systreeview32") {
                fill_round_rect_aa(fb, fw, fh, cx, cy, cw, ch_h, 4.0f,
                    0xFFFCFCFDu, 0xFFD0D5DDu, 1.0f);
                const int row_h = 24;
                int ry = cy + 6;
                for (size_t i = 0; i < ch->items.size(); ++i) {
                    if (ry + row_h > cy + ch_h - 4) break;
                    const std::string& raw_node = ch->items[i];
                    int depth = 0;
                    size_t pos = 0;
                    while (pos < raw_node.size() && raw_node[pos] == ' ') { ++depth; ++pos; }
                    int indent = 10 + (depth / 2) * 14;
                    bool sel = (static_cast<int32_t>(i) == ch->selected_index);
                    if (sel) {
                        fill_round_rect_aa(fb, fw, fh, cx + 4, ry, cw - 8, row_h - 2, 4.0f,
                            0xFFE5F1FBu, 0, 0.0f);
                        fill_round_rect_aa(fb, fw, fh, cx + 4, ry + 4, 3, row_h - 10, 1.5f,
                            0xFF0067C0u, 0, 0.0f);
                    }
                    int gx = cx + indent;
                    int gy = ry + 8;
                    fill_rect_alpha(fb, fw, fh, gx, gy + 1, 5, 1, 0xFF64748Bu);
                    fill_rect_alpha(fb, fw, fh, gx + 1, gy + 2, 3, 1, 0xFF64748Bu);
                    fill_rect_alpha(fb, fw, fh, gx + 2, gy + 3, 1, 1, 0xFF64748Bu);
                    fill_round_rect_aa(fb, fw, fh, gx + 9, ry + 5, 12, 10, 2.0f,
                        sel ? 0xFF0284C7u : 0xFFF59E0Bu, 0, 0.0f);

                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, gx + 26, ry + 4, raw_node.substr(pos), 13,
                        sel ? 0xFF0F172Au : 0xFF1E293Bu);
                    ry += row_h;
                }
            } else if (cls_lo == "syslistview32") {
                bool has_header_child = false;
                for (uint64_t sub_h : window_order_) {
                    const auto* sub = get_window(sub_h);
                    if (sub && sub->parent == ch->hwnd && sub->visible &&
                        lower_ascii(sub->class_name) == "sysheader32") {
                        has_header_child = true;
                        break;
                    }
                }
                fill_round_rect_aa(fb, fw, fh, cx, cy, cw, ch_h, has_header_child ? 0.0f : 4.0f,
                    0xFFFFFFFFu, 0xFFD0D5DDu, 1.0f);
                if (has_header_child) {
                    self(self, ch->hwnd, cx, cy, 0, depth + 1);
                    continue;
                }
                const int hdr_h = 26;
                fill_rect_alpha(fb, fw, fh, cx + 1, cy + 1, cw - 2, hdr_h, 0xFFF3F4F6u);
                fill_rect_alpha(fb, fw, fh, cx + 1, cy + hdr_h, cw - 2, 1, 0xFFE2E8F0u);

                int col_x = cx + 10;
                for (size_t ci = 0; ci < ch->lv_columns.size(); ++ci) {
                    const auto& col = ch->lv_columns[ci];
                    if (col_x >= cx + cw - 8) break;
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, col_x, cy + 6, col.text, 12, 0xFF475569u);
                    col_x += col.width;
                    if (col_x < cx + cw - 4) {
                        fill_rect_alpha(fb, fw, fh, col_x - 6, cy + 5, 1, hdr_h - 10, 0xFFD1D5DBu);
                    }
                }

                const int row_h = 23;
                int ry = cy + hdr_h + 2;
                for (size_t ri = 0; ri < ch->lv_rows.size(); ++ri) {
                    if (ry + row_h > cy + ch_h - 2) break;
                    bool sel = (static_cast<int32_t>(ri) == ch->selected_index);
                    if (sel) {
                        fill_rect_alpha(fb, fw, fh, cx + 2, ry, cw - 4, row_h, 0xFFE5F1FBu);
                    } else if ((ri & 1u) == 1u) {
                        fill_rect_alpha(fb, fw, fh, cx + 2, ry, cw - 4, row_h, 0xFFF9FAFBu);
                    }
                    int cell_x = cx + 10;
                    const auto& row = ch->lv_rows[ri];
                    for (size_t ci = 0; ci < row.size(); ++ci) {
                        int col_w = (ci < ch->lv_columns.size()) ? ch->lv_columns[ci].width : 140;
                        if (cell_x >= cx + cw - 8) break;
                        if (!row[ci].empty()) {
                            FontEngine::instance().draw_text_line(
                                fb, fw, fh, cell_x, ry + 4, row[ci], 13, 0xFF1E293Bu);
                        }
                        cell_x += col_w;
                    }
                    ry += row_h;
                }
            } else if (cls_lo == "msctls_statusbar32") {
                fill_rect_alpha(fb, fw, fh, cx, cy, cw, ch_h, 0xFFF1F5F9u);
                fill_rect_alpha(fb, fw, fh, cx, cy, cw, 1, 0xFFE2E8F0u);
                if (!ch->title.empty()) {
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, cx + 12, cy + std::max(2, (ch_h - 14) / 2),
                        ch->title, 12, 0xFF475569u);
                }
            }
                self(self, ch->hwnd, cx, cy, 0, depth + 1);
            }
        };
        draw_children(draw_children, win.hwnd, client_x, client_y, banner_pad, 0);

        if (caret_.hwnd == win.hwnd && caret_.visible) {
            int car_x = client_x + caret_.x;
            int car_y = client_y + caret_.y;
            fill_rect_alpha(fb, fw, fh, car_x, car_y,
                std::clamp(caret_.width, 2, 8),
                std::clamp(caret_.height, 12, 24),
                0xFF0067C0u);
        }
    }

    if (menu_popup_.sub_hmenu != 0) {
        if (const auto* pop = get_menu(menu_popup_.sub_hmenu)) {
            int px = menu_popup_.x;
            int py = menu_popup_.y;
            int pw = menu_popup_.w;
            int ph = menu_popup_.h;
            for (int s = 6; s >= 1; --s) {
                uint32_t sa = static_cast<uint32_t>(11 * (7 - s));
                fill_round_rect_aa(fb, fw, fh, px - s + 2, py - s + 4, pw + s * 2, ph + s * 2,
                    6.0f + static_cast<float>(s), sa << 24, 0, 0.0f);
            }
            fill_round_rect_aa(fb, fw, fh, px, py, pw, ph, 6.0f, 0xFFFFFFFFu, 0xFFCBD5E1u, 1.0f);

            int iy = py + 5;
            for (size_t i = 0; i < pop->items.size(); ++i) {
                const auto& it = pop->items[i];
                if ((it.f_type & 0x0800u) != 0) {
                    fill_rect_alpha(fb, fw, fh, px + 10, iy + 4, pw - 20, 1, 0xFFE2E8F0u);
                    iy += 9;
                    continue;
                }
                bool hov = (static_cast<int32_t>(i) == menu_popup_.hover_index);
                if (hov) {
                    fill_round_rect_aa(fb, fw, fh, px + 5, iy, pw - 10, 26, 4.0f, 0xFFE5F1FBu, 0, 0.0f);
                    fill_round_rect_aa(fb, fw, fh, px + 5, iy + 5, 3, 16, 1.5f, 0xFF0067C0u, 0, 0.0f);
                }
                std::string clean = strip_menu_mnemonic(it.text);
                std::string left_lbl = clean;
                std::string right_accel;
                auto tab = clean.find('\t');
                if (tab != std::string::npos) {
                    left_lbl = clean.substr(0, tab);
                    right_accel = clean.substr(tab + 1);
                }
                uint32_t tc = ((it.f_state & 0x3u) != 0) ? 0xFF94A3B8u : 0xFF0F172Au;
                FontEngine::instance().draw_text_line(fb, fw, fh, px + 16, iy + 5, left_lbl, 13, tc);
                if (!right_accel.empty()) {
                    int aw = FontEngine::instance().measure_text_width(right_accel, 12);
                    FontEngine::instance().draw_text_line(
                        fb, fw, fh, px + pw - aw - 14, iy + 6, right_accel, 12, 0xFF64748Bu);
                }
                iy += 28;
            }
        }
    }

    const int tb_y = work_h;
    fill_rect_alpha(fb, fw, fh, 0, tb_y, fw, 44, 0xDC111927u);
    fill_rect_alpha(fb, fw, fh, 0, tb_y, fw, 1, 0x44FFFFFFu);

    int start_x = fw / 2 - 28;
    int start_y = tb_y + 11;
    fill_round_rect_aa(fb, fw, fh, start_x, start_y, 10, 10, 1.8f, 0xFF38BDF8u, 0, 0.0f);
    fill_round_rect_aa(fb, fw, fh, start_x + 12, start_y, 10, 10, 1.8f, 0xFF0EA5E9u, 0, 0.0f);
    fill_round_rect_aa(fb, fw, fh, start_x, start_y + 12, 10, 10, 1.8f, 0xFF0EA5E9u, 0, 0.0f);
    fill_round_rect_aa(fb, fw, fh, start_x + 12, start_y + 12, 10, 10, 1.8f, 0xFF0284C7u, 0, 0.0f);

    if (!active_app_title.empty()) {
        int app_x = start_x + 40;
        fill_round_rect_aa(fb, fw, fh, app_x - 6, tb_y + 5, 34, 34, 5.0f, 0x26FFFFFFu, 0, 0.0f);
        fill_round_rect_aa(fb, fw, fh, app_x, tb_y + 11, 22, 18, 3.0f, 0xFFF8FAFCu, 0xFF0284C7u, 1.5f);
        fill_rect_alpha(fb, fw, fh, app_x + 2, tb_y + 13, 18, 4, 0xFF0078D4u);
        fill_round_rect_aa(fb, fw, fh, app_x + 3, tb_y + 36, 16, 3, 1.5f, 0xFF38BDF8u, 0, 0.0f);
    }

    const auto& gst = PanthorDrmBackend::instance().stats();
    if (gst.available) {
        FontEngine::instance().draw_text_line(fb, fw, fh, fw - 208, tb_y + 15, "Mali-G610 · ARM64", 12, 0xEE7DD3FCu);
    } else {
        FontEngine::instance().draw_text_line(fb, fw, fh, fw - 154, tb_y + 15, "ARM64", 12, 0xCC94A3B8u);
    }
    FontEngine::instance().draw_text_line(fb, fw, fh, fw - 88, tb_y + 7, "14:45", 12, 0xFFE2E8F0u);
    FontEngine::instance().draw_text_line(fb, fw, fh, fw - 98, tb_y + 23, "2026/12/14", 11, 0xFFCBD5E1u);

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
    void* mem = ::mmap(nullptr, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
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

    ::munmap(mem, map_len);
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

void Win32kState::present_frame() {
    if (!initialized_ || !has_visible_windows()) return;
    if (dump_ppm_path_.empty() && dump_bmp_path_.empty() && fbdev_path_.empty()) return;
    flush_configured_outputs();
    visible_frame_flushed_ = true;
}

void Win32kState::present_outputs() {
    if (outputs_presented_ || !initialized_) return;
    if (dump_ppm_path_.empty() && dump_bmp_path_.empty() && fbdev_path_.empty()) return;
    outputs_presented_ = true;
    if (visible_frame_flushed_ && !has_visible_windows()) {
        return;
    }
    flush_configured_outputs();
    visible_frame_flushed_ = true;
}
}
