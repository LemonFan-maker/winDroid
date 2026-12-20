#include "ntkernel/ttf_font.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string encode_utf8(uint32_t cp) {
    std::string out;
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
    return out;
}

size_t count_ink(const std::vector<uint32_t>& pixels) {
    size_t count = 0;
    for (uint32_t pixel : pixels) {
        if (pixel != 0)
            ++count;
    }
    return count;
}

size_t count_box_ink(
    const std::vector<uint32_t>& pixels, int width, int left, int top, int right, int bottom) {
    size_t count = 0;
    for (int y = top; y < bottom; ++y) {
        for (int x = left; x < right; ++x) {
            if (pixels[static_cast<size_t>(y) * width + x] != 0)
                ++count;
        }
    }
    return count;
}

bool report(const char* name, bool ok, int actual, int expected) {
    std::cout << name << ": actual=" << actual << " expected=" << expected
              << (ok ? " PASS\n" : " FAIL\n");
    return ok;
}

bool same_glyph(const ntkernel::GlyphBitmap& lhs, const ntkernel::GlyphBitmap& rhs) {
    return lhs.width == rhs.width && lhs.height == rhs.height && lhs.x_offset == rhs.x_offset &&
           lhs.y_offset == rhs.y_offset && lhs.advance == rhs.advance && lhs.alpha == rhs.alpha;
}
} // namespace
int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: font_metrics_test ROOTFS\n";
        return 2;
    }

    auto& engine = ntkernel::FontEngine::instance();
    engine.init(argv[1]);

    constexpr int height = 16;
    const uint32_t cjk_cp = 0x4E2Du;
    const auto cjk_text = encode_utf8(cjk_cp);
    const auto& latin = engine.get_glyph('A', height);
    const auto& cjk = engine.get_glyph(cjk_cp, height);
    bool ok = true;

    ntkernel::TrueTypeFont segoe_donor;
    ntkernel::TrueTypeFont cjk_donor;
    ntkernel::GlyphBitmap segoe_direct{};
    ntkernel::GlyphBitmap cjk_direct{};
    const std::string font_dir = std::string(argv[1]) + "/Windows/Fonts/";
    const bool segoe_direct_ok = segoe_donor.load_file(font_dir + "segoeui.ttf") &&
                                 segoe_donor.has_codepoint('A') &&
                                 segoe_donor.render_glyph('A', height, segoe_direct);
    const bool cjk_direct_ok = cjk_donor.load_file(font_dir + "msyh.ttc") &&
                               cjk_donor.has_codepoint(cjk_cp) &&
                               cjk_donor.render_glyph(cjk_cp, height, cjk_direct);
    const bool segoe_matches_donor = segoe_direct_ok && same_glyph(latin, segoe_direct);
    const bool cjk_matches_donor = cjk_direct_ok && same_glyph(cjk, cjk_direct);
    ok &= report("SegoeUI source", segoe_matches_donor, latin.advance, segoe_direct.advance);
    ok &= report("CJK source", cjk_matches_donor, cjk.advance, cjk_direct.advance);

    const int space_advance = engine.measure_codepoint_advance(' ', height);
    const int tab_advance = engine.measure_codepoint_advance('\t', height);
    ok &= report("space advance", space_advance > 0, space_advance, 1);
    ok &= report("tab advance", tab_advance == space_advance * 4, tab_advance, space_advance * 4);

    std::string mixed = "A ";
    mixed += cjk_text;
    mixed.push_back('\t');
    mixed += "&,! ";
    mixed += encode_utf8(0x200Bu);
    mixed += "Z";

    int sum = 0;
    for (uint32_t cp : ntkernel::FontEngine::utf8_to_codepoints(mixed)) {
        sum += engine.measure_codepoint_advance(cp, height);
    }
    const int whole = engine.measure_text_width(mixed, height);
    std::vector<uint32_t> line_pixels(1024 * 64, 0);
    const int drawn =
        engine.draw_text_line(line_pixels.data(), 1024, 64, 8, 8, mixed, height, 0xFFFFFFFFu);
    ok &= report("singlecp sum vs whole", sum == whole, sum, whole);
    ok &= report("whole vs default draw", whole == drawn, drawn, whole);

    std::vector<uint32_t> bold_pixels(256 * 64, 0);
    const int regular_ab = engine.measure_text_width("AB", height);
    const int bold_drawn =
        engine.draw_text_line(bold_pixels.data(), 256, 64, 8, 8, "AB", height, 0xFFFFFFFFu, true);
    ok &= report("bold advance", bold_drawn == regular_ab + 2, bold_drawn, regular_ab + 2);
    ok &=
        report("bold ink", count_ink(bold_pixels) > 0, static_cast<int>(count_ink(bold_pixels)), 1);

    std::vector<uint32_t> low_input(64 * 64, 0);
    std::vector<uint32_t> low_base(64 * 64, 0);
    engine.draw_text_line(low_input.data(), 64, 64, 4, 4, "A", 1, 0xFFFFFFFFu);
    engine.draw_text_line(low_base.data(), 64, 64, 4, 4, "A", 8, 0xFFFFFFFFu);
    ok &= report(
        "effective height low boundary", low_input == low_base, low_input == low_base ? 1 : 0, 1);

    ok &= report("effective advance low",
        engine.measure_codepoint_advance('A', 1) == engine.measure_codepoint_advance('A', 8),
        engine.measure_codepoint_advance('A', 1), engine.measure_codepoint_advance('A', 8));
    ok &= report("effective width low",
        engine.measure_text_width("A", 1) == engine.measure_text_width("A", 8),
        engine.measure_text_width("A", 1), engine.measure_text_width("A", 8));

    std::vector<uint32_t> high_input(128 * 128, 0);
    std::vector<uint32_t> high_base(128 * 128, 0);
    engine.draw_text_line(high_input.data(), 128, 128, 4, 4, "A", 128, 0xFFFFFFFFu);
    engine.draw_text_line(high_base.data(), 128, 128, 4, 4, "A", 96, 0xFFFFFFFFu);
    ok &= report("effective height high boundary", high_input == high_base,
        high_input == high_base ? 1 : 0, 1);

    ok &= report("effective advance high",
        engine.measure_codepoint_advance('A', 128) == engine.measure_codepoint_advance('A', 96),
        engine.measure_codepoint_advance('A', 128), engine.measure_codepoint_advance('A', 96));
    ok &= report("effective width high",
        engine.measure_text_width("A", 128) == engine.measure_text_width("A", 96),
        engine.measure_text_width("A", 128), engine.measure_text_width("A", 96));

    std::vector<uint32_t> amp_pixels(64 * 64, 0);
    const int amp_metric = engine.measure_text_width("&", height);
    const int amp_drawn =
        engine.draw_text_line(amp_pixels.data(), 64, 64, 4, 8, "&", height, 0xFFFFFFFFu);
    const int amp_ink = static_cast<int>(count_ink(amp_pixels));
    ok &= report(
        "ampersand advance/draw", amp_drawn == amp_metric && amp_ink > 0, amp_drawn, amp_metric);

    std::vector<uint32_t> blank_pixels(64 * 64, 0);
    const int blank_drawn =
        engine.draw_text_line(blank_pixels.data(), 64, 64, 4, 8, " \t", height, 0xFFFFFFFFu);
    ok &= report("whitespace ink guard", count_ink(blank_pixels) == 0,
        static_cast<int>(count_ink(blank_pixels)), 0);
    ok &= report("whitespace advance", blank_drawn == space_advance + tab_advance, blank_drawn,
        space_advance + tab_advance);

    std::vector<uint32_t> bold_blank_pixels(64 * 64, 0);
    const int bold_blank_drawn = engine.draw_text_line(
        bold_blank_pixels.data(), 64, 64, 4, 8, " \t", height, 0xFFFFFFFFu, true);
    ok &= report("bold whitespace advance", bold_blank_drawn == blank_drawn + 1, bold_blank_drawn,
        blank_drawn + 1);

    std::vector<uint32_t> control_pixels(64 * 64, 0);
    const std::string controls = encode_utf8(0x200Bu) + encode_utf8(0x2066u);
    const int control_drawn =
        engine.draw_text_line(control_pixels.data(), 64, 64, 4, 8, controls, height, 0xFFFFFFFFu);
    ok &= report("zero-width controls", control_drawn == 0 && count_ink(control_pixels) == 0,
        control_drawn, 0);
    const int bold_control_drawn = engine.draw_text_line(
        control_pixels.data(), 64, 64, 4, 8, controls, height, 0xFFFFFFFFu, true);
    ok &= report("bold zero-width controls", bold_control_drawn == 0, bold_control_drawn, 0);

    uint32_t distinct_cp = 0;
    uint32_t side_bearing_cp = 0;
    for (uint32_t cp = '!'; cp <= '~'; ++cp) {
        const auto& glyph = engine.get_glyph(cp, height);
        if (glyph.width <= 0)
            continue;
        const int ink_right = glyph.x_offset + glyph.width;
        if (glyph.x_offset != 0 || ink_right != glyph.advance)
            distinct_cp = cp;
        if (glyph.x_offset != 0 && glyph.width != glyph.advance)
            side_bearing_cp = cp;
    }
    ok &= report("ink bounds differ from advance", distinct_cp != 0, distinct_cp != 0 ? 1 : 0, 1);
    ok &= report("real side bearing", side_bearing_cp != 0, side_bearing_cp != 0 ? 1 : 0, 1);

    const uint32_t bounds_cp = side_bearing_cp;
    if (bounds_cp != 0) {
        const auto& bounds_glyph = engine.get_glyph(bounds_cp, height);
        const int bounds_x = 16;
        const int bounds_y = 8;
        std::vector<uint32_t> bounds_pixels(128 * 64, 0);
        const int bounds_drawn = engine.draw_text_line(bounds_pixels.data(), 128, 64, bounds_x,
            bounds_y, encode_utf8(bounds_cp), height, 0xFFFFFFFFu);
        int actual_min_x = 128;
        int actual_max_x = -1;
        for (int y = 0; y < 64; ++y) {
            for (int x = 0; x < 128; ++x) {
                if (bounds_pixels[static_cast<size_t>(y) * 128 + x] == 0)
                    continue;
                actual_min_x = std::min(actual_min_x, x);
                actual_max_x = std::max(actual_max_x, x);
            }
        }
        int alpha_min_x = bounds_glyph.width;
        int alpha_max_x = -1;
        for (int gy = 0; gy < bounds_glyph.height; ++gy) {
            for (int gx = 0; gx < bounds_glyph.width; ++gx) {
                if (bounds_glyph.alpha[static_cast<size_t>(gy) * bounds_glyph.width + gx] == 0)
                    continue;
                alpha_min_x = std::min(alpha_min_x, gx);
                alpha_max_x = std::max(alpha_max_x, gx);
            }
        }
        const int expected_min_x = bounds_x + bounds_glyph.x_offset + alpha_min_x;
        const int expected_max_x = bounds_x + bounds_glyph.x_offset + alpha_max_x;
        const int actual_ink_width =
            actual_max_x >= actual_min_x ? actual_max_x - actual_min_x + 1 : 0;
        const bool ink_bounds_match = alpha_max_x >= alpha_min_x && actual_ink_width > 0 &&
                                      actual_min_x == expected_min_x &&
                                      actual_max_x == expected_max_x;
        ok &= report("side glyph draw advance", bounds_drawn == bounds_glyph.advance, bounds_drawn,
            bounds_glyph.advance);
        ok &= report("side glyph ink bounds", ink_bounds_match, actual_min_x, expected_min_x);
        ok &= report("side glyph ink differs from advance",
            actual_ink_width > 0 && actual_ink_width != bounds_glyph.advance, actual_ink_width,
            bounds_glyph.advance);
    } else {
        ok &= report("side glyph draw advance", false, 0, 1);
        ok &= report("side glyph ink bounds", false, 0, 1);
        ok &= report("side glyph ink differs from advance", false, 0, 1);
    }

    const int box_left = 12;
    const int box_top = 12;
    const int box_width = std::max(5, std::min(cjk.advance - 1, cjk.advance / 2));
    const int box_height = 24;
    std::vector<uint32_t> clipped_pixels(64 * 64, 0);
    engine.draw_text_wrapped(clipped_pixels.data(), 64, 64, box_left, box_top, box_width,
        box_height, cjk_text, height, 0xFFFFFFFFu);
    const size_t inside = count_box_ink(
        clipped_pixels, 64, box_left, box_top, box_left + box_width, box_top + box_height);
    size_t outside = 0;
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            if (x >= box_left && x < box_left + box_width && y >= box_top &&
                y < box_top + box_height)
                continue;
            if (clipped_pixels[static_cast<size_t>(y) * 64 + x] != 0)
                ++outside;
        }
    }
    ok &= report("oversized first glyph ink", inside > 0, static_cast<int>(inside), 1);
    ok &= report("wrapped exact clip", outside == 0, static_cast<int>(outside), 0);

    const int link_left = box_left;
    const int link_top = box_top;
    std::vector<uint32_t> link_pixels(64 * 64, 0);
    const std::string link_text = "<A>" + cjk_text + "</A>";
    engine.draw_text_wrapped(link_pixels.data(), 64, 64, link_left, link_top, box_width, box_height,
        link_text, height, 0xFF000000u, true, 0xFF0000EEu);
    const int link_underline_y = link_top + static_cast<int>(std::lround(height * 0.82f)) + 2;
    size_t link_underline_inside = 0;
    for (int x = link_left; x < link_left + box_width; ++x) {
        if (link_pixels[static_cast<size_t>(link_underline_y) * 64 + x] != 0)
            ++link_underline_inside;
    }
    size_t link_glyph_inside = 0;
    for (int y = link_top; y < link_top + box_height; ++y) {
        if (y == link_underline_y)
            continue;
        for (int x = link_left; x < link_left + box_width; ++x) {
            if (link_pixels[static_cast<size_t>(y) * 64 + x] != 0)
                ++link_glyph_inside;
        }
    }
    size_t link_outside = 0;
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            if (x >= link_left && x < link_left + box_width && y >= link_top &&
                y < link_top + box_height)
                continue;
            if (link_pixels[static_cast<size_t>(y) * 64 + x] != 0)
                ++link_outside;
        }
    }
    ok &=
        report("syslink glyph ink", link_glyph_inside > 0, static_cast<int>(link_glyph_inside), 1);
    ok &= report("syslink underline ink", link_underline_inside > 0,
        static_cast<int>(link_underline_inside), 1);
    ok &= report("syslink exact clip", link_outside == 0, static_cast<int>(link_outside), 0);

    std::error_code ec;
    if (std::filesystem::exists(font_dir + "marlett.ttf", ec)) {
        ntkernel::TrueTypeFont marlett_donor;
        ntkernel::GlyphBitmap marlett_direct{};
        const bool m_ok = marlett_donor.load_file(font_dir + "marlett.ttf") &&
            marlett_donor.has_codepoint('6') &&
            marlett_donor.render_glyph('6', height, marlett_direct);
        const auto& sym6 = engine.get_glyph('6', height, true);
        const auto& ui6 = engine.get_glyph('6', height, false);
        ok &= report("marlett symbol 6", m_ok && same_glyph(sym6, marlett_direct),
            sym6.advance, marlett_direct.advance);
        ok &= report("marlett isolated from UI 6", !same_glyph(sym6, ui6),
            sym6.width, ui6.width);
    }

    std::cout << "amp_ink=" << amp_ink << " clipped_inside=" << inside
              << " clipped_outside=" << outside << '\n';
    return ok ? 0 : 1;
}
