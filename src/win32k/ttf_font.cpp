#include "ntkernel/ttf_font.hpp"
#include "ntkernel/gdi_clip.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace ntkernel {
namespace {
bool is_invisible_control(uint32_t codepoint) {
    return (codepoint >= 0x200Bu && codepoint <= 0x200Fu) ||
        (codepoint >= 0x202Au && codepoint <= 0x202Eu) ||
        (codepoint >= 0x2066u && codepoint <= 0x2069u) || codepoint == 0xFEFFu;
}

inline void blend_pixel_argb(uint32_t* dst, int dst_w, int dst_h,
    int x, int y, uint32_t argb_color, uint8_t coverage) {
    if (x < 0 || y < 0 || x >= dst_w || y >= dst_h || coverage == 0) return;
    uint32_t base_a = (argb_color >> 24) & 0xFFu;
    if (base_a == 0) base_a = 0xFFu;
    uint32_t a = (base_a * static_cast<uint32_t>(coverage)) / 255u;
    if (a == 0) return;

    uint32_t sr = (argb_color >> 16) & 0xFFu;
    uint32_t sg = (argb_color >> 8) & 0xFFu;
    uint32_t sb = argb_color & 0xFFu;

    uint32_t& d = dst[static_cast<size_t>(y) * dst_w + x];
    if (a >= 255u) {
        d = 0xFF000000u | (sr << 16) | (sg << 8) | sb;
        return;
    }
    uint32_t dr = (d >> 16) & 0xFFu;
    uint32_t dg = (d >> 8) & 0xFFu;
    uint32_t db = d & 0xFFu;
    uint32_t inv = 255u - a;

    uint32_t or_ = (sr * a + dr * inv) / 255u;
    uint32_t og = (sg * a + dg * inv) / 255u;
    uint32_t ob = (sb * a + db * inv) / 255u;
    d = 0xFF000000u | (or_ << 16) | (og << 8) | ob;
}

const uint8_t kAscii8x8[95][8] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00},
    {0x6C,0x6C,0x24,0x00,0x00,0x00,0x00,0x00},
    {0x6C,0x6C,0xFE,0x6C,0xFE,0x6C,0x6C,0x00},
    {0x18,0x3E,0x60,0x3C,0x06,0x7C,0x18,0x00},
    {0x00,0xC6,0xCC,0x18,0x30,0x66,0xC6,0x00},
    {0x38,0x6C,0x38,0x76,0xDC,0xCC,0x76,0x00},
    {0x18,0x18,0x30,0x00,0x00,0x00,0x00,0x00},
    {0x0C,0x18,0x30,0x30,0x30,0x18,0x0C,0x00},
    {0x30,0x18,0x0C,0x0C,0x0C,0x18,0x30,0x00},
    {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00},
    {0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x30},
    {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00},
    {0x06,0x0C,0x18,0x30,0x60,0xC0,0x80,0x00},
    {0x7C,0xC6,0xCE,0xD6,0xE6,0xC6,0x7C,0x00},
    {0x18,0x38,0x18,0x18,0x18,0x18,0x7E,0x00},
    {0x7C,0xC6,0x06,0x1C,0x30,0x66,0xFE,0x00},
    {0x7C,0xC6,0x06,0x3C,0x06,0xC6,0x7C,0x00},
    {0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x1E,0x00},
    {0xFE,0xC0,0xFC,0x06,0x06,0xC6,0x7C,0x00},
    {0x38,0x60,0xC0,0xFC,0xC6,0xC6,0x7C,0x00},
    {0xFE,0xC6,0x0C,0x18,0x30,0x30,0x30,0x00},
    {0x7C,0xC6,0xC6,0x7C,0xC6,0xC6,0x7C,0x00},
    {0x7C,0xC6,0xC6,0x7E,0x06,0x0C,0x78,0x00},
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x00},
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x30},
    {0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x00},
    {0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00},
    {0x30,0x18,0x0C,0x06,0x0C,0x18,0x30,0x00},
    {0x7C,0xC6,0x0C,0x18,0x18,0x00,0x18,0x00},
    {0x7C,0xC6,0xDE,0xDE,0xDE,0xC0,0x78,0x00},
    {0x38,0x6C,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    {0xFC,0x66,0x66,0x7C,0x66,0x66,0xFC,0x00},
    {0x3C,0x66,0xC0,0xC0,0xC0,0x66,0x3C,0x00},
    {0xF8,0x6C,0x66,0x66,0x66,0x6C,0xF8,0x00},
    {0xFE,0x62,0x68,0x78,0x68,0x62,0xFE,0x00},
    {0xFE,0x62,0x68,0x78,0x68,0x60,0xF0,0x00},
    {0x3C,0x66,0xC0,0xC0,0xCE,0x66,0x3E,0x00},
    {0xC6,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    {0x3C,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    {0x1E,0x0C,0x0C,0x0C,0xCC,0xCC,0x78,0x00},
    {0xE6,0x66,0x6C,0x78,0x6C,0x66,0xE6,0x00},
    {0xF0,0x60,0x60,0x60,0x62,0x66,0xFE,0x00},
    {0xC6,0xEE,0xFE,0xFE,0xD6,0xC6,0xC6,0x00},
    {0xC6,0xE6,0xF6,0xDE,0xCE,0xC6,0xC6,0x00},
    {0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    {0xFC,0x66,0x66,0x7C,0x60,0x60,0xF0,0x00},
    {0x7C,0xC6,0xC6,0xC6,0xD6,0xDE,0x7C,0x06},
    {0xFC,0x66,0x66,0x7C,0x6C,0x66,0xE6,0x00},
    {0x7C,0xC6,0x60,0x38,0x0C,0xC6,0x7C,0x00},
    {0x7E,0x7E,0x5A,0x18,0x18,0x18,0x3C,0x00},
    {0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    {0xC6,0xC6,0xC6,0xC6,0x6C,0x38,0x10,0x00},
    {0xC6,0xC6,0xD6,0xFE,0xFE,0xEE,0xC6,0x00},
    {0xC6,0x6C,0x38,0x38,0x38,0x6C,0xC6,0x00},
    {0x66,0x66,0x66,0x3C,0x18,0x18,0x3C,0x00},
    {0xFE,0xC6,0x8C,0x18,0x32,0x66,0xFE,0x00},
    {0x3C,0x30,0x30,0x30,0x30,0x30,0x3C,0x00},
    {0xC0,0x60,0x30,0x18,0x0C,0x06,0x02,0x00},
    {0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00},
    {0x10,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF},
    {0x30,0x18,0x0C,0x00,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x78,0x0C,0x7C,0xCC,0x76,0x00},
    {0xE0,0x60,0x7C,0x66,0x66,0x66,0xDC,0x00},
    {0x00,0x00,0x7C,0xC6,0xC0,0xC6,0x7C,0x00},
    {0x1C,0x0C,0x7C,0xCC,0xCC,0xCC,0x76,0x00},
    {0x00,0x00,0x7C,0xC6,0xFE,0xC0,0x7C,0x00},
    {0x38,0x6C,0x60,0xF8,0x60,0x60,0xF0,0x00},
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0xF8},
    {0xE0,0x60,0x6C,0x76,0x66,0x66,0xE6,0x00},
    {0x18,0x00,0x38,0x18,0x18,0x18,0x3C,0x00},
    {0x06,0x00,0x06,0x06,0x06,0x66,0x66,0x3C},
    {0xE0,0x60,0x66,0x6C,0x78,0x6C,0xE6,0x00},
    {0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    {0x00,0x00,0xEC,0xFE,0xD6,0xD6,0xC6,0x00},
    {0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x00},
    {0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7C,0x00},
    {0x00,0x00,0xDC,0x66,0x66,0x7C,0x60,0xF0},
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0x1E},
    {0x00,0x00,0xDC,0x76,0x60,0x60,0xF0,0x00},
    {0x00,0x00,0x7E,0xC0,0x7C,0x06,0xFC,0x00},
    {0x30,0x30,0xFC,0x30,0x30,0x36,0x1C,0x00},
    {0x00,0x00,0xCC,0xCC,0xCC,0xCC,0x76,0x00},
    {0x00,0x00,0xC6,0xC6,0xC6,0x6C,0x38,0x00},
    {0x00,0x00,0xC6,0xD6,0xFE,0xFE,0x6C,0x00},
    {0x00,0x00,0xC6,0x6C,0x38,0x6C,0xC6,0x00},
    {0x00,0x00,0xC6,0xC6,0xC6,0x7E,0x06,0xFC},
    {0x00,0x00,0xFE,0x8C,0x18,0x32,0xFE,0x00},
    {0x0E,0x18,0x18,0x70,0x18,0x18,0x0E,0x00},
    {0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x00},
    {0x70,0x18,0x18,0x0E,0x18,0x18,0x70,0x00},
    {0x76,0xDC,0x00,0x00,0x00,0x00,0x00,0x00},
};
}

uint16_t TrueTypeFont::u16(size_t off) const {
    if (off + 2 > buf_.size()) return 0;
    return static_cast<uint16_t>((static_cast<uint16_t>(buf_[off]) << 8) | buf_[off + 1]);
}

int16_t TrueTypeFont::s16(size_t off) const {
    return static_cast<int16_t>(u16(off));
}

uint32_t TrueTypeFont::u32(size_t off) const {
    if (off + 4 > buf_.size()) return 0;
    return (static_cast<uint32_t>(buf_[off]) << 24) |
        (static_cast<uint32_t>(buf_[off + 1]) << 16) |
            (static_cast<uint32_t>(buf_[off + 2]) << 8) |
        static_cast<uint32_t>(buf_[off + 3]);
}

bool TrueTypeFont::load_file(const std::string& path) {
    loaded_ = false;
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    auto sz = f.tellg();
    if (sz <= 64 || sz > 64 * 1024 * 1024) return false;
    buf_.resize(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    f.read(reinterpret_cast<char*>(buf_.data()), sz);
    if (!f) return false;

    size_t sfnt_off = 0;
    uint32_t tag0 = u32(0);
    if (tag0 == 0x74746366u) {
        uint32_t num_fonts = u32(8);
        if (num_fonts == 0) return false;
        sfnt_off = u32(12);
        if (sfnt_off + 12 > buf_.size()) return false;
    }

    uint32_t sfnt_ver = u32(sfnt_off);
    if (sfnt_ver != 0x00010000u && sfnt_ver != 0x74727565u) {
        return false;
    }

    uint16_t num_tables = u16(sfnt_off + 4);
    uint32_t off_head = 0, off_hhea = 0, off_maxp = 0;
    off_cmap_ = off_loca_ = off_glyf_ = off_hmtx_ = 0;

    for (uint16_t i = 0; i < num_tables; ++i) {
        size_t rec = sfnt_off + 12 + static_cast<size_t>(i) * 16;
        if (rec + 16 > buf_.size()) break;
        uint32_t tag = u32(rec);
        uint32_t off = u32(rec + 8);
        uint32_t len = u32(rec + 12);
        if (static_cast<size_t>(off) + len > buf_.size()) continue;

        if (tag == 0x68656164u) off_head = off;
        else if (tag == 0x68686561u) off_hhea = off;
        else if (tag == 0x6D617870u) off_maxp = off;
        else if (tag == 0x636D6170u) { off_cmap_ = off; len_cmap_ = len; }
        else if (tag == 0x6C6F6361u) { off_loca_ = off; len_loca_ = len; }
        else if (tag == 0x676C7966u) { off_glyf_ = off; len_glyf_ = len; }
        else if (tag == 0x686D7478u) { off_hmtx_ = off; len_hmtx_ = len; }
    }

    if (!off_head || !off_hhea || !off_maxp || !off_cmap_ || !off_loca_ || !off_glyf_ || !off_hmtx_) {
        return false;
    }

    units_per_em_ = u16(off_head + 18);
    index_to_loc_fmt_ = s16(off_head + 50);
    if (units_per_em_ < 16) units_per_em_ = 1000;

    ascent_ = s16(off_hhea + 4);
    descent_ = s16(off_hhea + 6);
    num_hmetrics_ = u16(off_hhea + 34);
    num_glyphs_ = u16(off_maxp + 4);
    if (num_glyphs_ == 0 || num_hmetrics_ == 0) return false;

    cmap_sub4_ = cmap_sub12_ = cmap_sym4_ = 0;
    uint16_t cmap_num = u16(off_cmap_ + 2);
    for (uint16_t i = 0; i < cmap_num; ++i) {
        size_t er = off_cmap_ + 4 + static_cast<size_t>(i) * 8;
        if (er + 8 > off_cmap_ + len_cmap_) break;
        uint16_t plat = u16(er);
        uint16_t enc = u16(er + 2);
        uint32_t sub = off_cmap_ + u32(er + 4);
        if (sub + 6 > buf_.size()) continue;
        uint16_t fmt = u16(sub);
        if (plat == 3 && enc == 0 && fmt == 4 && cmap_sym4_ == 0) {
            cmap_sym4_ = sub;
            continue;
        }
        bool is_uni = (plat == 0) || (plat == 3 && (enc == 1 || enc == 10));
        if (!is_uni) continue;
        if (fmt == 12 && cmap_sub12_ == 0) cmap_sub12_ = sub;
        if (fmt == 4 && cmap_sub4_ == 0) cmap_sub4_ = sub;
    }

    if (cmap_sub4_ == 0 && cmap_sub12_ == 0 && cmap_sym4_ == 0) return false;
    loaded_ = true;
    return true;
}

uint32_t TrueTypeFont::map_format4(uint32_t sub, uint32_t cp) const {
    if (sub == 0 || cp > 0xFFFFu) return 0;
    uint16_t seg_count = u16(sub + 6) / 2;
    size_t end_codes = sub + 14;
    size_t start_codes = end_codes + 2 + static_cast<size_t>(seg_count) * 2;
    size_t id_deltas = start_codes + static_cast<size_t>(seg_count) * 2;
    size_t id_roffsets = id_deltas + static_cast<size_t>(seg_count) * 2;
    uint16_t lo = 0, hi = seg_count;
    while (lo < hi) {
        uint16_t mid = static_cast<uint16_t>(lo + (hi - lo) / 2);
        uint16_t end_c = u16(end_codes + static_cast<size_t>(mid) * 2);
        if (cp > end_c) lo = static_cast<uint16_t>(mid + 1);
        else hi = mid;
    }
    if (lo < seg_count) {
        uint16_t end_c = u16(end_codes + static_cast<size_t>(lo) * 2);
        uint16_t start_c = u16(start_codes + static_cast<size_t>(lo) * 2);
        if (cp >= start_c && cp <= end_c) {
            int16_t delta = s16(id_deltas + static_cast<size_t>(lo) * 2);
            size_t ro_pos = id_roffsets + static_cast<size_t>(lo) * 2;
            uint16_t ro = u16(ro_pos);
            uint32_t gid = 0;
            if (ro == 0) {
                gid = (cp + static_cast<int32_t>(delta)) & 0xFFFFu;
            } else {
                size_t glyph_idx_addr = ro_pos + ro + static_cast<size_t>(cp - start_c) * 2;
                uint16_t raw = u16(glyph_idx_addr);
                if (raw != 0) gid = (raw + static_cast<int32_t>(delta)) & 0xFFFFu;
            }
            return (gid < num_glyphs_) ? gid : 0;
        }
    }
    return 0;
}

uint32_t TrueTypeFont::map_codepoint(uint32_t cp) const {
    if (!loaded_) return 0;

    if (cmap_sub12_ != 0) {
        uint32_t ngroups = u32(cmap_sub12_ + 12);
        size_t base = cmap_sub12_ + 16;
        uint32_t lo = 0, hi = ngroups;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            size_t g = base + static_cast<size_t>(mid) * 12;
            if (g + 12 > buf_.size()) break;
            uint32_t start_cp = u32(g);
            uint32_t end_cp = u32(g + 4);
            if (cp < start_cp) {
                hi = mid;
            } else if (cp > end_cp) {
                lo = mid + 1;
            } else {
                uint32_t start_gid = u32(g + 8);
                uint32_t gid = start_gid + (cp - start_cp);
                return (gid < num_glyphs_) ? gid : 0;
            }
        }
    }

    if (cmap_sub4_ != 0) return map_format4(cmap_sub4_, cp);
    if (cmap_sym4_ != 0) {
        uint32_t gid = map_format4(cmap_sym4_, cp);
        if (gid == 0 && cp < 0x100u) gid = map_format4(cmap_sym4_, 0xF000u + cp);
        return gid;
    }
    return 0;
}

uint32_t TrueTypeFont::glyph_offset(uint32_t glyph_id, uint32_t& out_len) const {
    out_len = 0;
    if (glyph_id >= num_glyphs_) return 0;
    uint32_t o0 = 0, o1 = 0;
    if (index_to_loc_fmt_ == 0) {
        o0 = static_cast<uint32_t>(u16(off_loca_ + glyph_id * 2)) * 2u;
        o1 = static_cast<uint32_t>(u16(off_loca_ + (glyph_id + 1) * 2)) * 2u;
    } else {
        o0 = u32(off_loca_ + glyph_id * 4);
        o1 = u32(off_loca_ + (glyph_id + 1) * 4);
    }
    if (o1 <= o0 || o1 > len_glyf_) return 0;
    out_len = o1 - o0;
    return off_glyf_ + o0;
}

void TrueTypeFont::glyph_hmetrics(uint32_t glyph_id, uint16_t& advance, int16_t& lsb) const {
    if (glyph_id < num_hmetrics_) {
        size_t p = off_hmtx_ + static_cast<size_t>(glyph_id) * 4;
        advance = u16(p);
        lsb = s16(p + 2);
    } else {
        advance = u16(off_hmtx_ + static_cast<size_t>(num_hmetrics_ - 1) * 4);
        size_t lsb_off = off_hmtx_ + static_cast<size_t>(num_hmetrics_) * 4 +
            static_cast<size_t>(glyph_id - num_hmetrics_) * 2;
        lsb = s16(lsb_off);
    }
}

int TrueTypeFont::ascent_px(int pixel_height) const {
    return static_cast<int>(std::lround(static_cast<float>(ascent_) * pixel_height / units_per_em_));
}

int TrueTypeFont::descent_px(int pixel_height) const {
    return static_cast<int>(std::lround(static_cast<float>(-descent_) * pixel_height / units_per_em_));
}

bool TrueTypeFont::collect_glyph_segments(uint32_t glyph_id,
    float a, float b, float c, float d,
    float tx, float ty,
    int depth,
    std::vector<Segment>& segs,
    float& min_x, float& min_y,
    float& max_x, float& max_y) const {
    if (depth > 8 || glyph_id >= num_glyphs_) return false;
    uint32_t glen = 0;
    uint32_t goff = glyph_offset(glyph_id, glen);
    if (glen == 0 || goff == 0 || goff + 10 > buf_.size()) {
        return true;
    }

    int16_t num_contours = s16(goff);

    auto add_line = [&](float x0, float y0, float x1, float y1) {
        if (std::fabs(y0 - y1) < 1e-5f && std::fabs(x0 - x1) < 1e-5f) return;
        min_x = std::min({min_x, x0, x1});
        max_x = std::max({max_x, x0, x1});
        min_y = std::min({min_y, y0, y1});
        max_y = std::max({max_y, y0, y1});
        if (std::fabs(y0 - y1) >= 1e-5f) {
            segs.push_back({x0, y0, x1, y1});
        }
    };

    auto add_quad = [&](float x0, float y0, float cx, float cy, float x1, float y1) {
        constexpr int kSteps = 6;
        float px = x0, py = y0;
        for (int s = 1; s <= kSteps; ++s) {
            float t = static_cast<float>(s) / kSteps;
            float mt = 1.0f - t;
            float nx = mt * mt * x0 + 2.0f * mt * t * cx + t * t * x1;
            float ny = mt * mt * y0 + 2.0f * mt * t * cy + t * t * y1;
            add_line(px, py, nx, ny);
            px = nx;
            py = ny;
        }
    };

    if (num_contours > 0) {
        size_t pos = goff + 10;
        if (pos + static_cast<size_t>(num_contours) * 2 + 2 > buf_.size()) return false;
        std::vector<uint16_t> end_pts(static_cast<size_t>(num_contours));
        for (int16_t i = 0; i < num_contours; ++i) {
            end_pts[static_cast<size_t>(i)] = u16(pos + static_cast<size_t>(i) * 2);
        }
        uint16_t num_pts = static_cast<uint16_t>(end_pts.back() + 1);
        pos += static_cast<size_t>(num_contours) * 2;
        uint16_t insn_len = u16(pos);
        pos += 2 + insn_len;
        if (pos >= buf_.size()) return false;

        std::vector<uint8_t> flags(num_pts);
        for (uint16_t i = 0; i < num_pts; ) {
            if (pos >= buf_.size()) return false;
            uint8_t fl = buf_[pos++];
            flags[i++] = fl;
            if (fl & 0x08u) {
                if (pos >= buf_.size()) return false;
                uint8_t rep = buf_[pos++];
                while (rep-- > 0 && i < num_pts) {
                    flags[i++] = fl;
                }
            }
        }

        std::vector<int32_t> xs(num_pts), ys(num_pts);
        int32_t cur_x = 0;
        for (uint16_t i = 0; i < num_pts; ++i) {
            uint8_t fl = flags[i];
            if (fl & 0x02u) {
                if (pos >= buf_.size()) return false;
                int32_t dx = buf_[pos++];
                cur_x += (fl & 0x10u) ? dx : -dx;
            } else if (!(fl & 0x10u)) {
                cur_x += s16(pos);
                pos += 2;
            }
            xs[i] = cur_x;
        }

        int32_t cur_y = 0;
        for (uint16_t i = 0; i < num_pts; ++i) {
            uint8_t fl = flags[i];
            if (fl & 0x04u) {
                if (pos >= buf_.size()) return false;
                int32_t dy = buf_[pos++];
                cur_y += (fl & 0x20u) ? dy : -dy;
            } else if (!(fl & 0x20u)) {
                cur_y += s16(pos);
                pos += 2;
            }
            ys[i] = cur_y;
        }

        std::vector<ContourPoint> pts(num_pts);
        for (uint16_t i = 0; i < num_pts; ++i) {
            float fx = static_cast<float>(xs[i]);
            float fy = static_cast<float>(ys[i]);
            pts[i].x = a * fx + c * fy + tx;
            pts[i].y = -(b * fx + d * fy + ty);
            pts[i].on_curve = (flags[i] & 0x01u) != 0;
        }

        uint16_t start_idx = 0;
        for (int16_t ci = 0; ci < num_contours; ++ci) {
            uint16_t end_idx = end_pts[static_cast<size_t>(ci)];
            if (end_idx >= num_pts || end_idx < start_idx) break;
            uint16_t cnt = static_cast<uint16_t>(end_idx - start_idx + 1);
            if (cnt >= 2) {
                ContourPoint start_pt{};
                uint16_t first_step = 0;
                if (pts[start_idx].on_curve) {
                    start_pt = pts[start_idx];
                    first_step = 1;
                } else if (pts[end_idx].on_curve) {
                    start_pt = pts[end_idx];
                    first_step = 0;
                } else {
                    start_pt.x = 0.5f * (pts[end_idx].x + pts[start_idx].x);
                    start_pt.y = 0.5f * (pts[end_idx].y + pts[start_idx].y);
                    start_pt.on_curve = true;
                    first_step = 0;
                }

                ContourPoint curr = start_pt;
                uint16_t k = first_step;
                while (k < cnt) {
                    const auto& p = pts[start_idx + k];
                    if (p.on_curve) {
                        add_line(curr.x, curr.y, p.x, p.y);
                        curr = p;
                        ++k;
                    } else {
                        const auto& next_p = (k + 1 < cnt) ? pts[start_idx + k + 1] : start_pt;
                        if (next_p.on_curve) {
                            add_quad(curr.x, curr.y, p.x, p.y, next_p.x, next_p.y);
                            curr = next_p;
                            k = static_cast<uint16_t>(k + 2);
                        } else {
                            ContourPoint mid{0.5f * (p.x + next_p.x), 0.5f * (p.y + next_p.y), true};
                            add_quad(curr.x, curr.y, p.x, p.y, mid.x, mid.y);
                            curr = mid;
                            ++k;
                        }
                    }
                }
                add_line(curr.x, curr.y, start_pt.x, start_pt.y);
            }
            start_idx = static_cast<uint16_t>(end_idx + 1);
        }
        return true;
    }

    size_t pos = goff + 10;
    constexpr uint16_t ARG_1_AND_2_ARE_WORDS = 0x0001u;
    constexpr uint16_t ARGS_ARE_XY_VALUES = 0x0002u;
    constexpr uint16_t WE_HAVE_A_SCALE = 0x0008u;
    constexpr uint16_t MORE_COMPONENTS = 0x0020u;
    constexpr uint16_t WE_HAVE_AN_X_AND_Y_SCALE = 0x0040u;
    constexpr uint16_t WE_HAVE_A_TWO_BY_TWO = 0x0080u;

    uint16_t comp_flags = MORE_COMPONENTS;
    while (comp_flags & MORE_COMPONENTS) {
        if (pos + 4 > buf_.size()) break;
        comp_flags = u16(pos);
        uint16_t sub_gid = u16(pos + 2);
        pos += 4;

        float dx = 0.0f, dy = 0.0f;
        if (comp_flags & ARG_1_AND_2_ARE_WORDS) {
            if (comp_flags & ARGS_ARE_XY_VALUES) {
                dx = static_cast<float>(s16(pos));
                dy = static_cast<float>(s16(pos + 2));
            }
            pos += 4;
        } else {
            if (comp_flags & ARGS_ARE_XY_VALUES) {
                dx = static_cast<float>(static_cast<int8_t>(buf_[pos]));
                dy = static_cast<float>(static_cast<int8_t>(buf_[pos + 1]));
            }
            pos += 2;
        }

        float la = 1.0f, lb = 0.0f, lc = 0.0f, ld = 1.0f;
        if (comp_flags & WE_HAVE_A_SCALE) {
            la = ld = static_cast<float>(s16(pos)) / 16384.0f;
            pos += 2;
        } else if (comp_flags & WE_HAVE_AN_X_AND_Y_SCALE) {
            la = static_cast<float>(s16(pos)) / 16384.0f;
            ld = static_cast<float>(s16(pos + 2)) / 16384.0f;
            pos += 4;
        } else if (comp_flags & WE_HAVE_A_TWO_BY_TWO) {
            la = static_cast<float>(s16(pos)) / 16384.0f;
            lb = static_cast<float>(s16(pos + 2)) / 16384.0f;
            lc = static_cast<float>(s16(pos + 4)) / 16384.0f;
            ld = static_cast<float>(s16(pos + 6)) / 16384.0f;
            pos += 8;
        }

        float na = a * la + c * lb;
        float nb = b * la + d * lb;
        float nc = a * lc + c * ld;
        float nd = b * lc + d * ld;
        float ntx = a * dx + c * dy + tx;
        float nty = b * dx + d * dy + ty;

        collect_glyph_segments(sub_gid, na, nb, nc, nd, ntx, nty,
            depth + 1, segs, min_x, min_y, max_x, max_y);
    }
    return true;
}

bool TrueTypeFont::render_glyph(uint32_t cp, int pixel_height, GlyphBitmap& out) const {
    out = GlyphBitmap{};
    if (!loaded_ || pixel_height <= 0) return false;

    uint32_t gid = map_codepoint(cp);
    if (gid == 0) return false;

    uint16_t adv_fu = 0;
    int16_t lsb_fu = 0;
    glyph_hmetrics(gid, adv_fu, lsb_fu);

    float scale = static_cast<float>(pixel_height) / static_cast<float>(units_per_em_);
    out.advance = std::max(1, static_cast<int>(std::lround(adv_fu * scale)));

    std::vector<Segment> segs;
    float min_x = 1e9f, min_y = 1e9f, max_x = -1e9f, max_y = -1e9f;
    if (!collect_glyph_segments(gid, scale, 0.0f, 0.0f, scale, 0.0f, 0.0f,
        0, segs, min_x, min_y, max_x, max_y)) {
        return false;
    }

    if (segs.empty() || min_x > max_x || min_y > max_y) {
        return true;
    }

    int x0 = static_cast<int>(std::floor(min_x));
    int y0 = static_cast<int>(std::floor(min_y));
    int x1 = static_cast<int>(std::ceil(max_x));
    int y1 = static_cast<int>(std::ceil(max_y));

    int w = std::clamp(x1 - x0, 1, 256);
    int h = std::clamp(y1 - y0, 1, 256);

    out.width = w;
    out.height = h;
    out.x_offset = x0;
    out.y_offset = y0;
    out.alpha.assign(static_cast<size_t>(w) * h, 0);

    struct EdgeCross {
        float x;
        int dir;
    };
    std::vector<EdgeCross> crossings;
    std::vector<float> row_cov(static_cast<size_t>(w), 0.0f);

    constexpr int kSubY = 4;
    for (int py = 0; py < h; ++py) {
        std::fill(row_cov.begin(), row_cov.end(), 0.0f);
        for (int sy_i = 0; sy_i < kSubY; ++sy_i) {
            float sy = static_cast<float>(y0 + py) + (static_cast<float>(sy_i) + 0.5f) / kSubY;
            crossings.clear();
            for (const auto& seg : segs) {
                if ((seg.y0 <= sy && sy < seg.y1) || (seg.y1 <= sy && sy < seg.y0)) {
                    float t = (sy - seg.y0) / (seg.y1 - seg.y0);
                    float ix = seg.x0 + t * (seg.x1 - seg.x0);
                    int dir = (seg.y1 > seg.y0) ? 1 : -1;
                    crossings.push_back({ix, dir});
                }
            }
            if (crossings.size() < 2) continue;
            std::sort(crossings.begin(), crossings.end(),
                [](const EdgeCross& lhs, const EdgeCross& rhs) { return lhs.x < rhs.x; });

            int winding = 0;
            float span_start = 0.0f;
            for (const auto& cr : crossings) {
                int prev = winding;
                winding += cr.dir;
                if (prev == 0 && winding != 0) {
                    span_start = cr.x;
                } else if (prev != 0 && winding == 0) {
                    float xa = span_start - static_cast<float>(x0);
                    float xb = cr.x - static_cast<float>(x0);
                    if (xb > xa) {
                        int p_start = std::max(0, static_cast<int>(std::floor(xa)));
                        int p_end = std::min(w - 1, static_cast<int>(std::floor(xb)));
                        for (int px = p_start; px <= p_end; ++px) {
                            float left = std::max(xa, static_cast<float>(px));
                            float right = std::min(xb, static_cast<float>(px + 1));
                            if (right > left) {
                                row_cov[static_cast<size_t>(px)] += (right - left);
                            }
                        }
                    }
                }
            }
        }
        uint8_t* dst_row = out.alpha.data() + static_cast<size_t>(py) * w;
        for (int px = 0; px < w; ++px) {
            float cov = std::clamp(row_cov[static_cast<size_t>(px)] / static_cast<float>(kSubY), 0.0f, 1.0f);
            float boosted = std::pow(cov, 0.82f);
            dst_row[px] = static_cast<uint8_t>(std::lround(boosted * 255.0f));
        }
    }
    return true;
}

FontEngine& FontEngine::instance() {
    static FontEngine eng;
    return eng;
}

void FontEngine::init(const std::string& sandbox_root, const std::string& custom_font_path) {
    if (initialized_ && custom_font_path.empty()) return;
    initialized_ = true;
    fonts_.clear();
    marlett_ = TrueTypeFont{};
    cache_.clear();

    if (!sandbox_root.empty()) {
        for (const char* name : {"/Windows/Fonts/marlett.ttf", "/Windows/Fonts/Marlett.ttf"}) {
            std::error_code ec;
            std::string mp = sandbox_root + name;
            if (std::filesystem::exists(mp, ec) && marlett_.load_file(mp)) break;
        }
    }

    std::vector<std::string> candidates;
    if (!custom_font_path.empty()) {
        candidates.push_back(custom_font_path);
    }
    if (!sandbox_root.empty()) {
        candidates.push_back(sandbox_root + "/Windows/Fonts/segoeui.ttf");
        candidates.push_back(sandbox_root + "/Windows/Fonts/msyh.ttc");
        candidates.push_back(sandbox_root + "/Windows/Fonts/simhei.ttf");
        candidates.push_back(sandbox_root + "/Windows/Fonts/SegoeIcons.ttf");
        candidates.push_back(sandbox_root + "/Windows/Fonts/segmdl2.ttf");
    }
    candidates.push_back("/usr/share/fonts/truetype/crosextra/Carlito-Regular.ttf");
    candidates.push_back("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf");
    candidates.push_back("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf");
    candidates.push_back("/system/fonts/Roboto-Regular.ttf");
    candidates.push_back("/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf");
    candidates.push_back("/usr/share/fonts/truetype/droid/DroidSansFallback.ttf");
    candidates.push_back("/system/fonts/DroidSansFallback.ttf");

    for (const auto& p : candidates) {
        std::error_code ec;
        if (!std::filesystem::exists(p, ec)) continue;
        TrueTypeFont ttf;
        if (ttf.load_file(p)) {
            fonts_.push_back(std::move(ttf));
        }
    }
}

std::vector<uint32_t> FontEngine::utf8_to_codepoints(const std::string& s) {
    std::vector<uint32_t> out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0;
        if (c < 0x80u) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((c & 0x0Fu) << 12) |
                ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                    (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((c & 0x07u) << 18) |
                ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                    ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = '?';
            i += 1;
        }
        out.push_back(cp);
    }
    return out;
}

GlyphBitmap FontEngine::make_fallback_ascii(uint32_t cp, int pixel_height) const {
    GlyphBitmap g{};
    if (cp < 0x20u || cp > 0x7Eu) cp = '?';
    const uint8_t* rows = kAscii8x8[cp - 0x20u];
    int scale_y = std::max(1, pixel_height / 8);
    g.width = 8;
    g.height = 8 * scale_y;
    g.x_offset = 0;
    g.y_offset = -7 * scale_y;
    g.advance = 8;
    g.alpha.assign(static_cast<size_t>(g.width) * g.height, 0);
    for (int r = 0; r < 8; ++r) {
        for (int sy = 0; sy < scale_y; ++sy) {
            for (int col = 0; col < 8; ++col) {
                if (rows[r] & (0x80u >> col)) {
                    g.alpha[static_cast<size_t>(r * scale_y + sy) * g.width + col] = 255;
                }
            }
        }
    }
    return g;
}

const GlyphBitmap& FontEngine::get_glyph(uint32_t codepoint, int pixel_height, bool symbol) {
    if (!initialized_) init("");
    pixel_height = std::clamp(pixel_height, 8, 96);
    const bool use_marlett = symbol && marlett_.is_loaded();
    uint64_t key = (static_cast<uint64_t>(use_marlett ? 1 : 0) << 63) |
        (static_cast<uint64_t>(pixel_height) << 32) | codepoint;
    auto it = cache_.find(key);
    if (it != cache_.end()) return it->second;

    GlyphBitmap bmp{};
    bool rendered = false;
    if (use_marlett && marlett_.has_codepoint(codepoint) &&
        marlett_.render_glyph(codepoint, pixel_height, bmp)) {
        rendered = true;
    }
    if (!rendered) {
        for (const auto& f : fonts_) {
            if (f.has_codepoint(codepoint) && f.render_glyph(codepoint, pixel_height, bmp)) {
                rendered = true;
                break;
            }
        }
    }
    if (!rendered) {
        bmp = make_fallback_ascii(codepoint, pixel_height);
    }
    auto [ins, _] = cache_.emplace(key, std::move(bmp));
    return ins->second;
}

int FontEngine::measure_text_width(const std::string& utf8, int pixel_height, bool symbol) {
    int w = 0;
    for (uint32_t cp : utf8_to_codepoints(utf8)) {
        w += measure_codepoint_advance(cp, pixel_height, symbol);
    }
    return w;
}

int FontEngine::measure_codepoint_advance(uint32_t codepoint, int pixel_height, bool symbol) {
    const int render_height = std::clamp(pixel_height, 8, 96);
    if (is_invisible_control(codepoint) || codepoint == '\r' || codepoint == '\n') return 0;
    if (codepoint == '\t') return get_glyph(' ', render_height).advance * 4;
    return get_glyph(codepoint, render_height, symbol).advance;
}

int FontEngine::draw_text_line(uint32_t* dst, int dst_w, int dst_h,
    int x, int y_top,
    const std::string& utf8,
    int pixel_height,
    uint32_t argb_color,
    bool bold,
    bool underline,
    const GdiClip* clip,
    bool symbol) {
    if (!dst || utf8.empty()) return 0;
    if (!initialized_) init("");

    const int render_height = std::clamp(pixel_height, 8, 96);
    int baseline_y = y_top + static_cast<int>(std::lround(render_height * 0.82f));
    int pen_x = x;

    for (uint32_t cp : utf8_to_codepoints(utf8)) {
        if (cp == '\r' || cp == '\n') continue;
        if (is_invisible_control(cp)) continue;
        if (cp == '\t') {
            pen_x += get_glyph(' ', render_height).advance * 4;
            continue;
        }
        const auto& g = get_glyph(cp, render_height, symbol);
        for (int gy = 0; gy < g.height; ++gy) {
            const uint8_t* src_row = g.alpha.data() + static_cast<size_t>(gy) * g.width;
            for (int gx = 0; gx < g.width; ++gx) {
                uint8_t cov = src_row[gx];
                if (!cov) continue;
                int px = pen_x + g.x_offset + gx;
                int py = baseline_y + g.y_offset + gy;
                if (!clip || clip->contains(px, py))
                    blend_pixel_argb(dst, dst_w, dst_h, px, py, argb_color, cov);
                if (bold && (!clip || clip->contains(px + 1, py)))
                    blend_pixel_argb(dst, dst_w, dst_h, px + 1, py, argb_color, cov * 3 / 4);
            }
        }
        pen_x += g.advance + (bold ? 1 : 0);
    }

    int drawn_w = pen_x - x;
    if (underline && drawn_w > 0) {
        int uy = baseline_y + 2;
        for (int ux = x; ux < x + drawn_w; ++ux) {
            if (!clip || clip->contains(ux, uy))
                blend_pixel_argb(dst, dst_w, dst_h, ux, uy, argb_color, 230);
        }
    }
    return drawn_w;
}

void FontEngine::draw_text_wrapped(uint32_t* dst, int dst_w, int dst_h,
    int bx, int by, int bw, int bh,
    const std::string& utf8,
    int pixel_height,
    uint32_t text_color,
    bool parse_syslink,
    uint32_t link_color) {
    if (!dst || utf8.empty() || bw <= 4 || bh <= 4) return;
    if (!initialized_) init("");

    struct StyledChar {
        uint32_t cp;
        bool is_link;
    };

    std::vector<StyledChar> chars;
    if (!parse_syslink) {
        for (uint32_t cp : utf8_to_codepoints(utf8)) {
            if (!is_invisible_control(cp)) chars.push_back({cp, false});
        }
    } else {
        bool in_link = false;
        size_t i = 0;
        while (i < utf8.size()) {
            if (utf8[i] == '<') {
                if (i + 2 < utf8.size() && (utf8[i + 1] == 'A' || utf8[i + 1] == 'a') &&
                    (utf8[i + 2] == '>' || utf8[i + 2] == ' ')) {
                    auto close = utf8.find('>', i + 2);
                    if (close != std::string::npos) {
                        in_link = true;
                        i = close + 1;
                        continue;
                    }
                } else if (i + 3 < utf8.size() && utf8[i + 1] == '/' &&
                    (utf8[i + 2] == 'A' || utf8[i + 2] == 'a') && utf8[i + 3] == '>') {
                    in_link = false;
                    i += 4;
                    continue;
                }
            }
            uint8_t c = static_cast<uint8_t>(utf8[i]);
            size_t step = 1;
            if ((c & 0xE0u) == 0xC0u && i + 1 < utf8.size()) step = 2;
            else if ((c & 0xF0u) == 0xE0u && i + 2 < utf8.size()) step = 3;
            else if ((c & 0xF8u) == 0xF0u && i + 3 < utf8.size()) step = 4;
            auto cps = utf8_to_codepoints(utf8.substr(i, step));
            for (uint32_t cp : cps) {
                if (!is_invisible_control(cp)) chars.push_back({cp, in_link});
            }
            i += step;
        }
    }

    auto is_cjk_breakable = [](uint32_t cp) {
        return (cp >= 0x2E80u && cp <= 0x9FFFu) ||
            (cp >= 0xF900u && cp <= 0xFAFFu) ||
                (cp >= 0x3000u && cp <= 0x303Fu) ||
            (cp >= 0xFF00u && cp <= 0xFFEFu);
    };

    const int render_height = std::clamp(pixel_height, 8, 96);
    int line_step = std::max(render_height + 4, static_cast<int>(std::lround(render_height * 1.32f)));
    int cur_y = by;

    size_t idx = 0;
    while (idx < chars.size() && cur_y + render_height <= by + bh + 4) {
        if (chars[idx].cp == '\r') { ++idx; continue; }
        if (chars[idx].cp == '\n') { cur_y += line_step; ++idx; continue; }

        size_t line_end = idx;
        size_t last_break = idx;
        int cur_w = 0;

        while (line_end < chars.size()) {
            uint32_t cp = chars[line_end].cp;
            if (cp == '\r' || cp == '\n') break;
            int adv = measure_codepoint_advance(cp, render_height);
            if (cur_w + adv > bw && line_end > idx) {
                if (last_break > idx) {
                    line_end = last_break;
                }
                break;
            }
            cur_w += adv;
            ++line_end;
            if (cp == ' ' || cp == '/' || cp == '-' || is_cjk_breakable(cp)) {
                last_break = line_end;
            } else if (line_end < chars.size() && is_cjk_breakable(chars[line_end].cp)) {
                last_break = line_end;
            }
        }

        int baseline_y = cur_y + static_cast<int>(std::lround(render_height * 0.82f));
        int pen_x = bx;
        for (size_t k = idx; k < line_end; ++k) {
            uint32_t cp = chars[k].cp;
            if (cp == '\r') continue;
            int adv = measure_codepoint_advance(cp, render_height);
            if (cp == '\t') {
                pen_x += adv;
                continue;
            }
            const auto& g = get_glyph(cp, render_height);
            uint32_t col = chars[k].is_link ? link_color : text_color;
            for (int gy = 0; gy < g.height; ++gy) {
                const uint8_t* src_row = g.alpha.data() + static_cast<size_t>(gy) * g.width;
                for (int gx = 0; gx < g.width; ++gx) {
                    uint8_t cov = src_row[gx];
                    if (cov) {
                        int px = pen_x + g.x_offset + gx;
                        int py = baseline_y + g.y_offset + gy;
                        if (px >= bx && px < bx + bw && py >= by && py < by + bh)
                            blend_pixel_argb(dst, dst_w, dst_h, px, py, col, cov);
                    }
                }
            }
            if (chars[k].is_link && adv > 0) {
                int uy = baseline_y + 2;
                for (int ux = pen_x; ux < pen_x + adv; ++ux) {
                    if (ux >= bx && ux < bx + bw && uy >= by && uy < by + bh)
                        blend_pixel_argb(dst, dst_w, dst_h, ux, uy, link_color, 230);
                }
            }
            pen_x += adv;
        }

        idx = line_end;
        while (idx < chars.size() && chars[idx].cp == ' ') ++idx;
        cur_y += line_step;
    }
}
}
