#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>

namespace ntkernel {
namespace {
struct SurfaceTarget {
    uint32_t* pixels = nullptr;
    int width = 0;
    int height = 0;
    GdiObject* bmp = nullptr;
};

bool resolve_dc_surface(GdiObject* dc, SurfaceTarget& out) {
    out = SurfaceTarget{};
    if (!dc || dc->type != 1) return false;
    if (dc->sel_bmp != 0) {
        auto* bmp = Win32kState::instance().get_gdi_object(dc->sel_bmp);
        if (bmp && bmp->type == 5 && bmp->width > 0 && bmp->height > 0) {
            bmp->sync_from_dib();
            size_t total = static_cast<size_t>(bmp->width) * bmp->height;
            if (bmp->pixels.size() != total) {
                bmp->pixels.assign(total, 0xFF000000u);
            }
            out.pixels = bmp->pixels.data();
            out.width = bmp->width;
            out.height = bmp->height;
            out.bmp = bmp;
            return true;
        }
    }
    if (dc->hwnd != 0) {
        auto* win = Win32kState::instance().get_window(dc->hwnd);
        if (win && win->w > 0 && win->h > 0) {
            win->ensure_canvas();
            out.pixels = win->client_canvas.data();
            out.width = win->w;
            out.height = win->h;
            return true;
        }
    }
    return false;
}

uint32_t resolve_dc_brush_argb(GdiObject* dc) {
    if (!dc) return 0xFFFFFFFFu;
    if (dc->sel_brush == Win32kState::instance().get_stock_object(18)) {
        return dc->dc_brush_color;
    }
    if (dc->sel_brush != 0) {
        if (auto* br = Win32kState::instance().get_gdi_object(dc->sel_brush)) {
            return br->color;
        }
    }
    return 0xFFFFFFFFu;
}

void bind_gdi_shared_table_to_peb(TrapFrame& tf) {
    Win32kState::instance().ensure_initialized();
    auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
    if (teb && teb->ProcessEnvironmentBlock) {
        auto* peb_bytes = reinterpret_cast<uint8_t*>(teb->ProcessEnvironmentBlock);
        uint64_t gdi_tbl = Win32kState::instance().gdi_shared_table_addr();
        std::memcpy(peb_bytes + 0xF8, &gdi_tbl, sizeof(gdi_tbl));
    }
}

NTSTATUS sys_NtGdiInit(TrapFrame& tf) {
    bind_gdi_shared_table_to_peb(tf);
    return 1;
}

NTSTATUS sys_NtGdiInit2(TrapFrame& tf) {
    bind_gdi_shared_table_to_peb(tf);
    return 1;
}

NTSTATUS sys_NtGdiGetStockObject(TrapFrame& tf) {
    int idx = static_cast<int>(arg_at(tf, 0));
    tf.x[0] = Win32kState::instance().get_stock_object(idx);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateCompatibleDC(TrapFrame& tf) {
    GdiObject dc{};
    dc.type = 1;
    dc.width = static_cast<int32_t>(Win32kState::instance().width());
    dc.height = static_cast<int32_t>(Win32kState::instance().height());
    dc.sel_brush = Win32kState::instance().get_stock_object(0);
    dc.sel_pen = Win32kState::instance().get_stock_object(7);
    dc.sel_font = Win32kState::instance().get_stock_object(17);
    tf.x[0] = Win32kState::instance().create_gdi_object(dc);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDeleteObjectApp(TrapFrame& /*tf*/) {
    return 1;
}

NTSTATUS sys_NtGdiCreateSolidBrush(TrapFrame& tf) {
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 0));
    GdiObject br{};
    br.type = 0x10;
    br.color = colorref_to_argb(cr);
    tf.x[0] = Win32kState::instance().create_gdi_object(br);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreatePen(TrapFrame& tf) {
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 2));
    GdiObject pen{};
    pen.type = 0x30;
    pen.color = colorref_to_argb(cr);
    tf.x[0] = Win32kState::instance().create_gdi_object(pen);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateCompatibleBitmap(TrapFrame& tf) {
    int32_t cx = std::clamp(static_cast<int32_t>(arg_at(tf, 1)), 1, 4096);
    int32_t cy = std::clamp(static_cast<int32_t>(arg_at(tf, 2)), 1, 4096);
    GdiObject bmp{};
    bmp.type = 5;
    bmp.width = cx;
    bmp.height = cy;
    bmp.pixels.assign(static_cast<size_t>(cx) * cy, 0xFF000000u);
    tf.x[0] = Win32kState::instance().create_gdi_object(bmp);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateBitmap(TrapFrame& tf) {
    int32_t cx = std::clamp(static_cast<int32_t>(arg_at(tf, 0)), 1, 4096);
    int32_t cy = std::clamp(static_cast<int32_t>(arg_at(tf, 1)), 1, 4096);
    uint32_t bpp = static_cast<uint32_t>(arg_at(tf, 3));
    const auto* init = reinterpret_cast<const uint8_t*>(arg_at(tf, 4));

    GdiObject bmp{};
    bmp.type = 5;
    bmp.width = cx;
    bmp.height = cy;
    bmp.pixels.assign(static_cast<size_t>(cx) * cy, 0xFF000000u);

    if (init && bpp == 32) {
        const auto* src = reinterpret_cast<const uint32_t*>(init);
        for (size_t i = 0; i < static_cast<size_t>(cx) * cy; ++i) {
            uint32_t v = src[i];
            bmp.pixels[i] = ((v >> 24) != 0) ? v : (0xFF000000u | (v & 0x00FFFFFFu));
        }
    }
    tf.x[0] = Win32kState::instance().create_gdi_object(bmp);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateDIBSection(TrapFrame& tf) {
    const auto* pbmi = reinterpret_cast<const uint8_t*>(arg_at(tf, 3));
    auto* ppv_bits = reinterpret_cast<uint64_t*>(arg_at(tf, 8));
    if (!pbmi) return 0;

    int32_t w = 0, h = 0;
    uint16_t bpp = 32;
    std::memcpy(&w, pbmi + 4, 4);
    std::memcpy(&h, pbmi + 8, 4);
    std::memcpy(&bpp, pbmi + 14, 2);

    bool top_down = (h < 0);
    int32_t abs_w = std::clamp(w, 1, 4096);
    int32_t abs_h = std::clamp(top_down ? -h : h, 1, 4096);
    if (bpp != 24 && bpp != 32) bpp = 32;

    size_t stride = ((static_cast<size_t>(abs_w) * (bpp / 8) + 3) & ~3ULL);
    size_t alloc_sz = (stride * static_cast<size_t>(abs_h) + 0xFFFULL) & ~0xFFFULL;
    void* mem = mmap_win_va(std::max<size_t>(alloc_sz, 4096), PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (mem == MAP_FAILED) return 0;
    std::memset(mem, 0, alloc_sz);

    uint64_t bits_va = reinterpret_cast<uint64_t>(mem);
    if (ppv_bits) *ppv_bits = bits_va;

    GdiObject bmp{};
    bmp.type = 5;
    bmp.width = abs_w;
    bmp.height = abs_h;
    bmp.dib_bits_va = bits_va;
    bmp.dib_bpp = bpp;
    bmp.dib_top_down = top_down;
    bmp.pixels.assign(static_cast<size_t>(abs_w) * abs_h, 0xFF000000u);

    tf.x[0] = Win32kState::instance().create_gdi_object(bmp);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectBitmap(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hbmp = arg_at(tf, 1);
    if (!dc) return 0;
    uint64_t prev = dc->sel_bmp ? dc->sel_bmp : hbmp;
    dc->sel_bmp = hbmp;
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectBrush(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hbr = arg_at(tf, 1);
    if (!dc) return 0;
    uint64_t prev = dc->sel_brush ? dc->sel_brush : Win32kState::instance().get_stock_object(0);
    dc->sel_brush = hbr;
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectPen(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hpen = arg_at(tf, 1);
    if (!dc) return 0;
    uint64_t prev = dc->sel_pen ? dc->sel_pen : Win32kState::instance().get_stock_object(7);
    dc->sel_pen = hpen;
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectFont(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hf = arg_at(tf, 1);
    if (!dc) return 0;
    uint64_t prev = dc->sel_font ? dc->sel_font : Win32kState::instance().get_stock_object(17);
    dc->sel_font = hf;
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSetTextColor(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 1));
    if (!dc) return 0;
    uint32_t prev_argb = dc->text_color;
    dc->text_color = colorref_to_argb(cr);
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkColor(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 1));
    if (!dc) return 0;
    uint32_t prev_argb = dc->bk_color;
    dc->bk_color = colorref_to_argb(cr);
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkMode(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int32_t mode = static_cast<int32_t>(arg_at(tf, 1));
    if (!dc) return 0;
    int32_t prev = dc->bk_mode;
    dc->bk_mode = mode;
    return prev;
}

NTSTATUS sys_NtGdiPatBlt(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int32_t rx = static_cast<int32_t>(arg_at(tf, 1));
    int32_t ry = static_cast<int32_t>(arg_at(tf, 2));
    int32_t rcx = static_cast<int32_t>(arg_at(tf, 3));
    int32_t rcy = static_cast<int32_t>(arg_at(tf, 4));
    uint32_t rop = static_cast<uint32_t>(arg_at(tf, 5));

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst)) return 1;

    uint32_t col = resolve_dc_brush_argb(dc);
    if (rop == 0x00000042u) col = 0xFF000000u;
    else if (rop == 0x00FF0062u) col = 0xFFFFFFFFu;

    if ((col >> 24) == 0) return 1;

    int x0 = std::max(0, rx);
    int y0 = std::max(0, ry);
    int x1 = std::min(dst.width, rx + rcx);
    int y1 = std::min(dst.height, ry + rcy);
    for (int y = y0; y < y1; ++y) {
        uint32_t* row = dst.pixels + static_cast<size_t>(y) * dst.width;
        for (int x = x0; x < x1; ++x) row[x] = col;
    }
    return 1;
}

void execute_blit(SurfaceTarget& dst, int dx, int dy, int dw, int dh,
    const SurfaceTarget& src, int sx, int sy, int sw, int sh,
    bool use_colorkey, uint32_t key_rgb, bool alpha_blend) {
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return;
    for (int py = 0; py < dh; ++py) {
        int ty = dy + py;
        if (ty < 0 || ty >= dst.height) continue;
        int src_y = sy + (py * sh) / dh;
        if (src_y < 0 || src_y >= src.height) continue;
        const uint32_t* srow = src.pixels + static_cast<size_t>(src_y) * src.width;
        uint32_t* drow = dst.pixels + static_cast<size_t>(ty) * dst.width;

        for (int px = 0; px < dw; ++px) {
            int tx = dx + px;
            if (tx < 0 || tx >= dst.width) continue;
            int src_x = sx + (px * sw) / dw;
            if (src_x < 0 || src_x >= src.width) continue;

            uint32_t spx = srow[src_x];
            if (use_colorkey && ((spx & 0x00FFFFFFu) == key_rgb)) {
                continue;
            }
            if (alpha_blend) {
                uint32_t a = (spx >> 24) & 0xFFu;
                if (a == 0) continue;
                if (a == 255u || (drow[tx] >> 24) == 0) {
                    drow[tx] = spx;
                } else {
                    uint32_t inv = 255u - a;
                    uint32_t r = (((spx >> 16) & 0xFFu) * a + ((drow[tx] >> 16) & 0xFFu) * inv) / 255u;
                    uint32_t g = (((spx >> 8) & 0xFFu) * a + ((drow[tx] >> 8) & 0xFFu) * inv) / 255u;
                    uint32_t b = ((spx & 0xFFu) * a + (drow[tx] & 0xFFu) * inv) / 255u;
                    drow[tx] = 0xFF000000u | (r << 16) | (g << 8) | b;
                }
            } else {
                drow[tx] = 0xFF000000u | (spx & 0x00FFFFFFu);
            }
        }
    }
}

NTSTATUS sys_NtGdiBitBlt(TrapFrame& tf) {
    auto* dc_dst = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int dx = static_cast<int>(arg_at(tf, 1));
    int dy = static_cast<int>(arg_at(tf, 2));
    int cx = static_cast<int>(arg_at(tf, 3));
    int cy = static_cast<int>(arg_at(tf, 4));
    auto* dc_src = Win32kState::instance().get_gdi_object(arg_at(tf, 5));
    int sx = static_cast<int>(arg_at(tf, 6));
    int sy = static_cast<int>(arg_at(tf, 7));

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst)) return 1;
    if (!resolve_dc_surface(dc_src, src)) return 1;
    execute_blit(dst, dx, dy, cx, cy, src, sx, sy, cx, cy, false, 0, false);
    return 1;
}

NTSTATUS sys_NtGdiStretchBlt(TrapFrame& tf) {
    auto* dc_dst = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int dx = static_cast<int>(arg_at(tf, 1));
    int dy = static_cast<int>(arg_at(tf, 2));
    int dw = static_cast<int>(arg_at(tf, 3));
    int dh = static_cast<int>(arg_at(tf, 4));
    auto* dc_src = Win32kState::instance().get_gdi_object(arg_at(tf, 5));
    int sx = static_cast<int>(arg_at(tf, 6));
    int sy = static_cast<int>(arg_at(tf, 7));
    int sw = static_cast<int>(arg_at(tf, 8));
    int sh = static_cast<int>(arg_at(tf, 9));

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst) || !resolve_dc_surface(dc_src, src)) return 1;
    execute_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, false, 0, false);
    return 1;
}

NTSTATUS sys_NtGdiTransparentBlt(TrapFrame& tf) {
    auto* dc_dst = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int dx = static_cast<int>(arg_at(tf, 1));
    int dy = static_cast<int>(arg_at(tf, 2));
    int dw = static_cast<int>(arg_at(tf, 3));
    int dh = static_cast<int>(arg_at(tf, 4));
    auto* dc_src = Win32kState::instance().get_gdi_object(arg_at(tf, 5));
    int sx = static_cast<int>(arg_at(tf, 6));
    int sy = static_cast<int>(arg_at(tf, 7));
    int sw = static_cast<int>(arg_at(tf, 8));
    int sh = static_cast<int>(arg_at(tf, 9));
    uint32_t cr_key = static_cast<uint32_t>(arg_at(tf, 10));

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst) || !resolve_dc_surface(dc_src, src)) return 1;
    uint32_t key_rgb = colorref_to_argb(cr_key) & 0x00FFFFFFu;
    execute_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, true, key_rgb, true);
    return 1;
}

NTSTATUS sys_NtGdiAlphaBlend(TrapFrame& tf) {
    auto* dc_dst = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int dx = static_cast<int>(arg_at(tf, 1));
    int dy = static_cast<int>(arg_at(tf, 2));
    int dw = static_cast<int>(arg_at(tf, 3));
    int dh = static_cast<int>(arg_at(tf, 4));
    auto* dc_src = Win32kState::instance().get_gdi_object(arg_at(tf, 5));
    int sx = static_cast<int>(arg_at(tf, 6));
    int sy = static_cast<int>(arg_at(tf, 7));
    int sw = static_cast<int>(arg_at(tf, 8));
    int sh = static_cast<int>(arg_at(tf, 9));

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst) || !resolve_dc_surface(dc_src, src)) return 1;
    execute_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, false, 0, true);
    return 1;
}

NTSTATUS sys_NtGdiExtTextOutW(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int x = static_cast<int>(arg_at(tf, 1));
    int y = static_cast<int>(arg_at(tf, 2));
    uint32_t opts = static_cast<uint32_t>(arg_at(tf, 3));
    const auto* rc = reinterpret_cast<const int32_t*>(arg_at(tf, 4));
    uint64_t pwsz = arg_at(tf, 5);
    int cwc = static_cast<int>(arg_at(tf, 6));

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst)) return 1;

    if ((opts & 0x0002u) && rc) {
        int x0 = std::max(0, rc[0]);
        int y0 = std::max(0, rc[1]);
        int x1 = std::min(dst.width, rc[2]);
        int y1 = std::min(dst.height, rc[3]);
        for (int py = y0; py < y1; ++py) {
            uint32_t* row = dst.pixels + static_cast<size_t>(py) * dst.width;
            for (int px = x0; px < x1; ++px) row[px] = dc->bk_color;
        }
    }

    if (pwsz > 0x10000ULL && cwc > 0 && cwc <= 4096) {
        UNICODE_STRING us{};
        us.Length = static_cast<USHORT>(cwc * 2);
        us.MaximumLength = us.Length;
        us.Buffer = pwsz;
        std::string txt = NtVfs::utf16_to_utf8(us);

        int fh = 14;
        bool bold = false;
        if (dc->sel_font) {
            if (auto* fobj = Win32kState::instance().get_gdi_object(dc->sel_font)) {
                fh = std::clamp(fobj->font_height, 10, 72);
                bold = (fobj->font_weight >= 600);
            }
        }
        if (dc->bk_mode == 2 && !(opts & 0x0002u)) {
            int tw = FontEngine::instance().measure_text_width(txt, fh);
            int x0 = std::max(0, x);
            int y0 = std::max(0, y);
            int x1 = std::min(dst.width, x + tw);
            int y1 = std::min(dst.height, y + fh + 2);
            for (int py = y0; py < y1; ++py) {
                uint32_t* row = dst.pixels + static_cast<size_t>(py) * dst.width;
                for (int px = x0; px < x1; ++px) row[px] = dc->bk_color;
            }
        }
        FontEngine::instance().draw_text_line(
            dst.pixels, dst.width, dst.height, x, y, txt, fh, dc->text_color, bold, false);
    }
    return 1;
}

NTSTATUS sys_NtGdiHfontCreate(TrapFrame& tf) {
    const auto* lf = reinterpret_cast<const uint8_t*>(arg_at(tf, 0));
    GdiObject font{};
    font.type = 0x0A;
    font.font_height = 14;
    if (lf) {
        int32_t h = 0, weight = 400;
        std::memcpy(&h, lf + 0, 4);
        std::memcpy(&weight, lf + 16, 4);
        if (h != 0) font.font_height = std::clamp((h < 0) ? -h : h, 10, 72);
        if (weight > 0) font.font_weight = weight;
        UNICODE_STRING us{};
        us.Length = 64;
        us.MaximumLength = 64;
        us.Buffer = reinterpret_cast<uint64_t>(lf + 28);
        std::string fn = NtVfs::utf16_to_utf8(us);
        auto nul = fn.find('\0');
        if (nul != std::string::npos) fn.resize(nul);
        font.font_name = fn;
    }
    tf.x[0] = Win32kState::instance().create_gdi_object(font);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiGetEntry(TrapFrame& tf) {
    uint64_t h = arg_at(tf, 0);
    auto* entry = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (entry) {
        std::memset(entry, 0, 24);
        uint16_t upper = static_cast<uint16_t>((h >> 16) & 0xFFFFu);
        uint8_t type = static_cast<uint8_t>((h >> 16) & 0x7Fu);
        if (type == 0) type = 0x0A;
        std::memcpy(entry + 0x0C, &upper, 2);
        entry[0x0E] = type;
    }
    return 1;
}

NTSTATUS sys_NtGdiGetTextMetricsW(TrapFrame& tf) {
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG cj = static_cast<ULONG>(arg_at(tf, 2));
    if (!buf || cj < 60) return 0;
    std::memset(buf, 0, cj);
    int32_t tmHeight = 15;
    int32_t tmAscent = 12;
    int32_t tmDescent = 3;
    int32_t tmInternalLead = 2;
    int32_t tmExternalLead = 0;
    int32_t tmAveCharWidth = 7;
    int32_t tmMaxCharWidth = 14;
    int32_t tmWeight = 400;
    int32_t tmDigitizedX = 96;
    int32_t tmDigitizedY = 96;
    std::memcpy(buf + 0, &tmHeight, 4);
    std::memcpy(buf + 4, &tmAscent, 4);
    std::memcpy(buf + 8, &tmDescent, 4);
    std::memcpy(buf + 12, &tmInternalLead, 4);
    std::memcpy(buf + 16, &tmExternalLead, 4);
    std::memcpy(buf + 20, &tmAveCharWidth, 4);
    std::memcpy(buf + 24, &tmMaxCharWidth, 4);
    std::memcpy(buf + 28, &tmWeight, 4);
    std::memcpy(buf + 36, &tmDigitizedX, 4);
    std::memcpy(buf + 40, &tmDigitizedY, 4);
    return 1;
}

NTSTATUS sys_NtGdiGetTextExtent(TrapFrame& tf) {
    uint64_t pwsz = arg_at(tf, 1);
    int32_t cwc = static_cast<int32_t>(arg_at(tf, 2));
    auto* psize = reinterpret_cast<int32_t*>(arg_at(tf, 3));
    if (!psize) return 0;
    if (pwsz > 0x10000ULL && cwc > 0 && cwc <= 2048) {
        UNICODE_STRING us{static_cast<USHORT>(cwc * 2), static_cast<USHORT>(cwc * 2), 0, pwsz};
        psize[0] = FontEngine::instance().measure_text_width(NtVfs::utf16_to_utf8(us), 14);
    } else {
        psize[0] = (cwc > 0 ? cwc : 1) * 7;
    }
    psize[1] = 15;
    return 1;
}

NTSTATUS sys_NtGdiGetTextExtentExW(TrapFrame& tf) {
    uint64_t pwsz = arg_at(tf, 1);
    ULONG cwc = static_cast<ULONG>(arg_at(tf, 2));
    auto* psize = reinterpret_cast<int32_t*>(arg_at(tf, 6));
    if (psize) {
        if (pwsz > 0x10000ULL && cwc > 0 && cwc <= 2048) {
            UNICODE_STRING us{static_cast<USHORT>(cwc * 2), static_cast<USHORT>(cwc * 2), 0, pwsz};
            psize[0] = FontEngine::instance().measure_text_width(NtVfs::utf16_to_utf8(us), 14);
        } else {
            psize[0] = static_cast<int32_t>(cwc > 0 ? cwc : 1) * 7;
        }
        psize[1] = 15;
    }
    return 1;
}

NTSTATUS sys_NtGdiGetDeviceCaps(TrapFrame& tf) {
    int index = static_cast<int>(arg_at(tf, 1));
    switch (index) {
        case 8: return static_cast<NTSTATUS>(Win32kState::instance().width());
        case 10: return static_cast<NTSTATUS>(Win32kState::instance().height());
        case 12: return 32;
        case 14: return 1;
        case 88: return 96;
        case 90: return 96;
        case 117: return static_cast<NTSTATUS>(Win32kState::instance().height());
        case 118: return static_cast<NTSTATUS>(Win32kState::instance().width());
        default: return 0;
    }
}

uint32_t resolve_brush_handle_argb(GdiObject* dc, uint64_t hbr) {
    if (hbr == 0) return resolve_dc_brush_argb(dc);
    if (hbr == Win32kState::instance().get_stock_object(18) && dc) {
        return dc->dc_brush_color;
    }
    if (auto* br = Win32kState::instance().get_gdi_object(hbr)) {
        return br->color;
    }
    if (hbr <= 32) {
        switch (hbr - 1) {
            case 4: case 15: return 0xFFF0F0F0u;
            case 5: return 0xFFFFFFFFu;
            case 13: case 26: return 0xFF0078D4u;
            default: return 0xFFFFFFFFu;
        }
    }
    return resolve_dc_brush_argb(dc);
}

NTSTATUS sys_NtGdiPolyPatBlt(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t rop = static_cast<uint32_t>(arg_at(tf, 1));
    const auto* poly = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 3));
    if (!poly || count == 0 || count > 4096) return 1;

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst)) return 1;

    for (uint32_t i = 0; i < count; ++i) {
        int32_t rx = 0, ry = 0, rcx = 0, rcy = 0;
        uint64_t hbr = 0;
        const uint8_t* p = poly + static_cast<size_t>(i) * 24;
        std::memcpy(&rx, p + 0, 4);
        std::memcpy(&ry, p + 4, 4);
        std::memcpy(&rcx, p + 8, 4);
        std::memcpy(&rcy, p + 12, 4);
        std::memcpy(&hbr, p + 16, 8);

        uint32_t col = resolve_brush_handle_argb(dc, hbr);
        if (rop == 0x00000042u) col = 0xFF000000u;
        else if (rop == 0x00FF0062u) col = 0xFFFFFFFFu;
        if ((col >> 24) == 0) continue;

        int x0 = std::max(0, rx);
        int y0 = std::max(0, ry);
        int x1 = std::min(dst.width, rx + rcx);
        int y1 = std::min(dst.height, ry + rcy);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = dst.pixels + static_cast<size_t>(y) * dst.width;
            for (int x = x0; x < x1; ++x) row[x] = col;
        }
    }
    return 1;
}

NTSTATUS sys_NtGdiGetRealizationInfo(TrapFrame& tf) {
    uint64_t out_va = arg_at(tf, 1);
    if (out_va > 0x10000ULL) {
        auto* out = reinterpret_cast<uint32_t*>(out_va);
        out[0] = 1;
        out[1] = 1;
        out[2] = 0;
    }
    return 1;
}

REGISTER_NT_SYSCALL(NtGdiInit, 0x1200, sys_NtGdiInit);
REGISTER_NT_SYSCALL(NtGdiInit2, 0x1201, sys_NtGdiInit2);
REGISTER_NT_SYSCALL(NtGdiGetDeviceCaps, 0x1202, sys_NtGdiGetDeviceCaps);
REGISTER_NT_SYSCALL(NtGdiCreateCompatibleDC, 0x1203, sys_NtGdiCreateCompatibleDC);
REGISTER_NT_SYSCALL(NtGdiDeleteObjectApp, 0x1204, sys_NtGdiDeleteObjectApp);
REGISTER_NT_SYSCALL(NtGdiHfontCreate, 0x1205, sys_NtGdiHfontCreate);
REGISTER_NT_SYSCALL(NtGdiGetEntry, 0x1206, sys_NtGdiGetEntry);
REGISTER_NT_SYSCALL(NtGdiGetTextMetricsW, 0x1207, sys_NtGdiGetTextMetricsW);
REGISTER_NT_SYSCALL(NtGdiGetTextExtent, 0x1208, sys_NtGdiGetTextExtent);
REGISTER_NT_SYSCALL(NtGdiGetTextExtentExW, 0x1209, sys_NtGdiGetTextExtentExW);
REGISTER_NT_SYSCALL(NtGdiGetStockObject, 0x120A, sys_NtGdiGetStockObject);
REGISTER_NT_SYSCALL(NtGdiCreateSolidBrush, 0x120B, sys_NtGdiCreateSolidBrush);
REGISTER_NT_SYSCALL(NtGdiCreatePen, 0x120C, sys_NtGdiCreatePen);
REGISTER_NT_SYSCALL(NtGdiCreateCompatibleBitmap, 0x120D, sys_NtGdiCreateCompatibleBitmap);
REGISTER_NT_SYSCALL(NtGdiCreateBitmap, 0x120E, sys_NtGdiCreateBitmap);
REGISTER_NT_SYSCALL(NtGdiCreateDIBSection, 0x120F, sys_NtGdiCreateDIBSection);
REGISTER_NT_SYSCALL(NtGdiSelectBitmap, 0x1210, sys_NtGdiSelectBitmap);
REGISTER_NT_SYSCALL(NtGdiSelectBrush, 0x1211, sys_NtGdiSelectBrush);
REGISTER_NT_SYSCALL(NtGdiSelectPen, 0x1212, sys_NtGdiSelectPen);
REGISTER_NT_SYSCALL(NtGdiSelectFont, 0x1213, sys_NtGdiSelectFont);
REGISTER_NT_SYSCALL(NtGdiSetTextColor, 0x1214, sys_NtGdiSetTextColor);
REGISTER_NT_SYSCALL(NtGdiSetBkColor, 0x1215, sys_NtGdiSetBkColor);
REGISTER_NT_SYSCALL(NtGdiSetBkMode, 0x1216, sys_NtGdiSetBkMode);
REGISTER_NT_SYSCALL(NtGdiPatBlt, 0x1217, sys_NtGdiPatBlt);
REGISTER_NT_SYSCALL(NtGdiBitBlt, 0x1218, sys_NtGdiBitBlt);
REGISTER_NT_SYSCALL(NtGdiStretchBlt, 0x1219, sys_NtGdiStretchBlt);
REGISTER_NT_SYSCALL(NtGdiTransparentBlt, 0x121A, sys_NtGdiTransparentBlt);
REGISTER_NT_SYSCALL(NtGdiAlphaBlend, 0x121B, sys_NtGdiAlphaBlend);
REGISTER_NT_SYSCALL(NtGdiExtTextOutW, 0x121C, sys_NtGdiExtTextOutW);
REGISTER_NT_SYSCALL(NtGdiPolyPatBlt, 0x121D, sys_NtGdiPolyPatBlt);
REGISTER_NT_SYSCALL(NtGdiGetRealizationInfo, 0x12D7, sys_NtGdiGetRealizationInfo);
}

void link_syscalls_win32k_gdi() {}
}
