#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
struct GdiClip;
struct GlyphBitmap {
    int width = 0;
    int height = 0;
    int x_offset = 0;
    int y_offset = 0;
    int advance = 0;
    std::vector<uint8_t> alpha;
};

class TrueTypeFont {
public:
    bool load_file(const std::string& path);
    bool is_loaded() const { return loaded_; }

    bool has_codepoint(uint32_t cp) const { return map_codepoint(cp) != 0; }

    bool render_glyph(uint32_t cp, int pixel_height, GlyphBitmap& out) const;

    int ascent_px(int pixel_height) const;
    int descent_px(int pixel_height) const;

private:
    struct ContourPoint {
        float x = 0.0f;
        float y = 0.0f;
        bool on_curve = true;
    };

    struct Segment {
        float x0, y0, x1, y1;
    };

    uint16_t u16(size_t off) const;
    int16_t s16(size_t off) const;
    uint32_t u32(size_t off) const;

    uint32_t map_format4(uint32_t sub, uint32_t cp) const;
    uint32_t map_codepoint(uint32_t cp) const;
    uint32_t glyph_offset(uint32_t glyph_id, uint32_t& out_len) const;
    void glyph_hmetrics(uint32_t glyph_id, uint16_t& advance, int16_t& lsb) const;

    bool collect_glyph_segments(uint32_t glyph_id,
        float a, float b, float c, float d,
        float tx, float ty,
        int depth,
        std::vector<Segment>& segs,
        float& min_x, float& min_y,
        float& max_x, float& max_y) const;

    std::vector<uint8_t> buf_;
    bool loaded_ = false;
    uint16_t units_per_em_ = 1000;
    int16_t ascent_ = 800;
    int16_t descent_ = -200;
    int16_t index_to_loc_fmt_ = 0;
    uint16_t num_glyphs_ = 0;
    uint16_t num_hmetrics_ = 0;

    uint32_t off_cmap_ = 0, len_cmap_ = 0;
    uint32_t off_loca_ = 0, len_loca_ = 0;
    uint32_t off_glyf_ = 0, len_glyf_ = 0;
    uint32_t off_hmtx_ = 0, len_hmtx_ = 0;
    uint32_t cmap_sub4_ = 0;
    uint32_t cmap_sub12_ = 0;
    uint32_t cmap_sym4_ = 0;
};

class FontEngine {
public:
    static FontEngine& instance();

    void init(const std::string& sandbox_root, const std::string& custom_font_path = "");

    const GlyphBitmap& get_glyph(uint32_t codepoint, int pixel_height, bool symbol = false);

    int measure_text_width(const std::string& utf8, int pixel_height, bool symbol = false);

    int measure_codepoint_advance(uint32_t codepoint, int pixel_height, bool symbol = false);

    int draw_text_line(uint32_t* dst, int dst_w, int dst_h,
        int x, int y_top,
        const std::string& utf8,
        int pixel_height,
        uint32_t argb_color,
        bool bold = false,
        bool underline = false,
        const GdiClip* clip = nullptr,
        bool symbol = false);

    void draw_text_wrapped(uint32_t* dst, int dst_w, int dst_h,
        int bx, int by, int bw, int bh,
        const std::string& utf8,
        int pixel_height,
        uint32_t text_color,
        bool parse_syslink = false,
        uint32_t link_color = 0xFF0067C0u);

    static std::vector<uint32_t> utf8_to_codepoints(const std::string& s);

private:
    FontEngine() = default;

    GlyphBitmap make_fallback_ascii(uint32_t cp, int pixel_height) const;

    bool initialized_ = false;
    TrueTypeFont marlett_;
    std::vector<TrueTypeFont> fonts_;
    std::unordered_map<uint64_t, GlyphBitmap> cache_;
};
}
