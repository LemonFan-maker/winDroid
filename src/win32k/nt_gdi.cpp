#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unistd.h>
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
    dc->sync_from_dc_attr();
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
    return 0x40; // gCookie; low 6 bits == 0 keeps DC_ATTR decode to pure xor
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
    dc.sel_bmp = Win32kState::instance().get_stock_object(21);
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
    bmp.pixels.assign(static_cast<size_t>(abs_w) * abs_h, 0x00000000u);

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
    dc->sync_from_dc_attr();
    uint64_t prev = dc->sel_brush ? dc->sel_brush : Win32kState::instance().get_stock_object(0);
    dc->sel_brush = hbr;
    dc->sync_to_dc_attr();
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
    dc->sync_from_dc_attr();
    uint32_t prev_argb = dc->text_color;
    dc->text_color = colorref_to_argb(cr);
    dc->sync_to_dc_attr();
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkColor(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 1));
    if (!dc) return 0;
    dc->sync_from_dc_attr();
    uint32_t prev_argb = dc->bk_color;
    dc->bk_color = colorref_to_argb(cr);
    dc->sync_to_dc_attr();
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkMode(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int32_t mode = static_cast<int32_t>(arg_at(tf, 1));
    if (!dc) return 0;
    dc->sync_from_dc_attr();
    int32_t prev = dc->bk_mode;
    dc->bk_mode = mode;
    dc->sync_to_dc_attr();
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
    rx += dc->vp_org_x - dc->win_org_x;
    ry += dc->vp_org_y - dc->win_org_y;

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
    if (dst.bmp) dst.bmp->sync_to_dib();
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
    dx += dc_dst->vp_org_x - dc_dst->win_org_x;
    dy += dc_dst->vp_org_y - dc_dst->win_org_y;
    sx += dc_src->vp_org_x - dc_src->win_org_x;
    sy += dc_src->vp_org_y - dc_src->win_org_y;
    uint32_t rop = static_cast<uint32_t>(arg_at(tf, 8));
    if (rop == 0x008800C6u) return 1; // SRCAND icon mask pass; 32bpp alpha handles transparency
    bool alpha = ((rop == 0x00CC0020u || rop == 0x00EE0086u) && src.bmp && src.bmp->dib_bpp == 32);
    execute_blit(dst, dx, dy, cx, cy, src, sx, sy, cx, cy, false, 0, alpha);
    if (dst.bmp) dst.bmp->sync_to_dib();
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
    dx += dc_dst->vp_org_x - dc_dst->win_org_x;
    dy += dc_dst->vp_org_y - dc_dst->win_org_y;
    sx += dc_src->vp_org_x - dc_src->win_org_x;
    sy += dc_src->vp_org_y - dc_src->win_org_y;
    execute_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, false, 0, false);
    if (dst.bmp) dst.bmp->sync_to_dib();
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
    dx += dc_dst->vp_org_x - dc_dst->win_org_x;
    dy += dc_dst->vp_org_y - dc_dst->win_org_y;
    sx += dc_src->vp_org_x - dc_src->win_org_x;
    sy += dc_src->vp_org_y - dc_src->win_org_y;
    uint32_t key_rgb = colorref_to_argb(cr_key) & 0x00FFFFFFu;
    execute_blit(dst, dx, dy, dw, dh, src, sx, sy, sw, sh, true, key_rgb, true);
    if (dst.bmp) dst.bmp->sync_to_dib();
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
    uint32_t bf = static_cast<uint32_t>(arg_at(tf, 10));

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst) || !resolve_dc_surface(dc_src, src)) return 1;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return 1;
    dx += dc_dst->vp_org_x - dc_dst->win_org_x;
    dy += dc_dst->vp_org_y - dc_dst->win_org_y;
    sx += dc_src->vp_org_x - dc_src->win_org_x;
    sy += dc_src->vp_org_y - dc_src->win_org_y;

    uint32_t sca = (bf >> 16) & 0xFFu;
    bool src_alpha = ((bf >> 24) & 0x01u) != 0;
    if (sca == 0) return 1;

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
            if (src_alpha) {
                uint32_t sa = (spx >> 24) & 0xFFu;
                uint32_t a = (sa * sca + 127u) / 255u;
                if (a == 0) continue;
                uint32_t sr = (((spx >> 16) & 0xFFu) * sca + 127u) / 255u;
                uint32_t sg = (((spx >> 8) & 0xFFu) * sca + 127u) / 255u;
                uint32_t sb = ((spx & 0xFFu) * sca + 127u) / 255u;
                if (a == 255u || (drow[tx] >> 24) == 0) {
                    drow[tx] = (a << 24) | (std::min(sr, 255u) << 16) |
                        (std::min(sg, 255u) << 8) | std::min(sb, 255u);
                } else {
                    uint32_t inv = 255u - a;
                    uint32_t r = std::min(255u, sr + (((drow[tx] >> 16) & 0xFFu) * inv) / 255u);
                    uint32_t g = std::min(255u, sg + (((drow[tx] >> 8) & 0xFFu) * inv) / 255u);
                    uint32_t b = std::min(255u, sb + ((drow[tx] & 0xFFu) * inv) / 255u);
                    drow[tx] = 0xFF000000u | (r << 16) | (g << 8) | b;
                }
            } else if (sca == 255u || (drow[tx] >> 24) == 0) {
                drow[tx] = 0xFF000000u | (spx & 0x00FFFFFFu);
            } else {
                uint32_t inv = 255u - sca;
                uint32_t r = (((spx >> 16) & 0xFFu) * sca + ((drow[tx] >> 16) & 0xFFu) * inv) / 255u;
                uint32_t g = (((spx >> 8) & 0xFFu) * sca + ((drow[tx] >> 8) & 0xFFu) * inv) / 255u;
                uint32_t b = ((spx & 0xFFu) * sca + (drow[tx] & 0xFFu) * inv) / 255u;
                drow[tx] = 0xFF000000u | (r << 16) | (g << 8) | b;
            }
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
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
    int ox = dc->vp_org_x - dc->win_org_x;
    int oy = dc->vp_org_y - dc->win_org_y;
    x += ox;
    y += oy;

    if ((opts & 0x0002u) && rc) {
        int x0 = std::max(0, rc[0] + ox);
        int y0 = std::max(0, rc[1] + oy);
        int x1 = std::min(dst.width, rc[2] + ox);
        int y1 = std::min(dst.height, rc[3] + oy);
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
        int tw = FontEngine::instance().measure_text_width(txt, fh);
        uint32_t halign = dc->text_align & 6u;
        if (halign == 6u) x -= tw / 2;
        else if (halign == 2u) x -= tw;
        if (dc->bk_mode == 2 && !(opts & 0x0002u)) {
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
    if (dst.bmp) dst.bmp->sync_to_dib();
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
        uint64_t tbl = Win32kState::instance().gdi_shared_table_addr();
        uint32_t slot = static_cast<uint32_t>(h & 0xFFFFu);
        if (tbl != 0 && slot < 65536) {
            std::memcpy(entry, reinterpret_cast<const uint8_t*>(tbl + static_cast<uint64_t>(slot) * 24ULL), 24);
        } else {
            std::memset(entry, 0, 24);
            uint32_t owner_pid = static_cast<uint32_t>(getpid()) & ~3u;
            uint16_t upper = static_cast<uint16_t>((h >> 16) & 0xFFFFu);
            uint8_t type = static_cast<uint8_t>((h >> 16) & 0x7Fu);
            if (type == 0) type = 0x0A;
            std::memcpy(entry + 0x08, &owner_pid, 4);
            std::memcpy(entry + 0x0C, &upper, 2);
            entry[0x0E] = type;
        }
    }
    return 1;
}

NTSTATUS sys_NtGdiGetTextMetricsW(TrapFrame& tf) {
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG cj = static_cast<ULONG>(arg_at(tf, 2));
    if (!buf || cj < 60) return 0;
    std::memset(buf, 0, cj);
    int32_t tmHeight = 16;
    int32_t tmAscent = 13;
    int32_t tmDescent = 3;
    int32_t tmInternalLead = 2;
    int32_t tmExternalLead = 0;
    int32_t tmAveCharWidth = 8;
    int32_t tmMaxCharWidth = 16;
    int32_t tmWeight = 400;
    int32_t tmDigitizedX = 96;
    int32_t tmDigitizedY = 96;
    uint16_t tmFirst = 0x0020;
    uint16_t tmLast = 0xFFFF;
    uint16_t tmDefault = 0x003F;
    uint16_t tmBreak = 0x0020;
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
    std::memcpy(buf + 44, &tmFirst, 2);
    std::memcpy(buf + 46, &tmLast, 2);
    std::memcpy(buf + 48, &tmDefault, 2);
    std::memcpy(buf + 50, &tmBreak, 2);
    buf[55] = 0x25; // TMPF_TRUETYPE | TMPF_FIXED_PITCH | FF_SWISS
    buf[56] = 0x86; // GB2312_CHARSET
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

        int ox = dc->vp_org_x - dc->win_org_x;
        int oy = dc->vp_org_y - dc->win_org_y;
        rx += ox;
        ry += oy;

        int x0 = std::max(0, rx);
        int y0 = std::max(0, ry);
        int x1 = std::min(dst.width, rx + rcx);
        int y1 = std::min(dst.height, ry + rcy);
        for (int y = y0; y < y1; ++y) {
            uint32_t* row = dst.pixels + static_cast<size_t>(y) * dst.width;
            for (int x = x0; x < x1; ++x) row[x] = col;
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return 1;
}

NTSTATUS sys_NtGdiGetRealizationInfo(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t out_va = arg_at(tf, 1);
    if (out_va > 0x10000ULL) {
        auto* out = reinterpret_cast<uint32_t*>(out_va);
        uint32_t sz = out[0];
        if (sz >= 16) {
            out[1] = 3; // RI_TECH_SCALABLE | RI_TECH_BITMAP
            out[2] = 1;
            out[3] = (dc && dc->sel_font) ? static_cast<uint32_t>(dc->sel_font & 0xFFFFu) : 1u;
            if (sz >= 24) {
                out[4] = 1;
                out[5] = 0;
            }
        } else {
            out[0] = 1;
            out[1] = 1;
            out[2] = 0;
        }
    }
    return 1;
}

NTSTATUS sys_NtGdiGetDCforBitmap(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtGdiGetDCDpiScaleValue(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiIntersectClipRect(TrapFrame& /*tf*/) { return 2; }

NTSTATUS sys_NtGdiGetTextCharsetInfo(TrapFrame& tf) {
    uint64_t sig_va = arg_at(tf, 1);
    if (sig_va > 0x10000ULL) std::memset(reinterpret_cast<void*>(sig_va), 0, 24);
    return 134;
}

NTSTATUS sys_NtGdiGetDCObject(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t obj_type = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t out = 0;
    if (dc) {
        if (obj_type == 0x000A0000u || obj_type == 6) out = dc->sel_font;
        else if (obj_type == 0x00100000u || obj_type == 2) out = dc->sel_brush;
        else if (obj_type == 0x00300000u || obj_type == 1) out = dc->sel_pen;
        else if (obj_type == 0x00050000u || obj_type == 7) out = dc->sel_bmp;
    }
    tf.x[0] = out;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiExtGetObjectW(TrapFrame& tf) {
    uint64_t hobj = arg_at(tf, 0);
    ULONG cb = static_cast<ULONG>(arg_at(tf, 1));
    auto* pv = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    auto* obj = Win32kState::instance().get_gdi_object(hobj);
    uint8_t type = obj ? obj->type : static_cast<uint8_t>((hobj >> 16) & 0x7Fu);

    if (type == 0x0A) {
        if (!pv) return 92;
        if (cb < 92) return 0;
        std::memset(pv, 0, cb);
        int32_t h = obj ? -std::max(10, obj->font_height) : -12;
        int32_t w = obj ? obj->font_weight : 400;
        std::memcpy(pv + 0, &h, 4);
        std::memcpy(pv + 16, &w, 4);
        pv[23] = 1;
        std::string name = (obj && !obj->font_name.empty()) ? obj->font_name : "Segoe UI";
        for (size_t i = 0; i < name.size() && i < 31; ++i) {
            uint16_t ch = static_cast<uint8_t>(name[i]);
            std::memcpy(pv + 28 + i * 2, &ch, 2);
        }
        return 92;
    }
    if (type == 0x05) {
        if (!pv) return 32;
        if (cb < 32) return 0;
        std::memset(pv, 0, cb);
        int32_t bw = obj ? obj->width : 16;
        int32_t bh = obj ? obj->height : 16;
        int32_t wb = bw * 4;
        uint16_t planes = 1, bpp = 32;
        std::memcpy(pv + 4, &bw, 4);
        std::memcpy(pv + 8, &bh, 4);
        std::memcpy(pv + 12, &wb, 4);
        std::memcpy(pv + 16, &planes, 2);
        std::memcpy(pv + 18, &bpp, 2);
        if (obj && obj->dib_bits_va) std::memcpy(pv + 24, &obj->dib_bits_va, 8);
        return 32;
    }
    if (type == 0x10) {
        if (!pv) return 16;
        if (cb < 16) return 0;
        std::memset(pv, 0, cb);
        if (obj) {
            uint32_t cr = ((obj->color & 0xFFu) << 16) | (obj->color & 0xFF00u) | ((obj->color >> 16) & 0xFFu);
            std::memcpy(pv + 4, &cr, 4);
        }
        return 16;
    }
    return 0;
}

NTSTATUS sys_NtGdiGetTextFaceW(TrapFrame& tf) {
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t buf_va = arg_at(tf, 2);
    const char16_t face[] = u"Segoe UI";
    uint32_t need = 9;
    if (buf_va > 0x10000ULL && count > 0) {
        uint32_t n = std::min(count - 1, need - 1);
        std::memcpy(reinterpret_cast<void*>(buf_va), face, n * 2);
        uint16_t nul = 0;
        std::memcpy(reinterpret_cast<uint8_t*>(buf_va) + n * 2, &nul, 2);
        return static_cast<NTSTATUS>(n + 1);
    }
    return static_cast<NTSTATUS>(need);
}

NTSTATUS sys_NtGdiGetOutlineTextMetricsInternalW(TrapFrame& tf) {
    ULONG cb = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    constexpr uint32_t kOtmBase = 232;
    const char16_t fam[] = u"Segoe UI";
    const char16_t face[] = u"Segoe UI";
    const char16_t style[] = u"Regular";
    const char16_t full[] = u"Segoe UI";
    uint64_t off_fam = kOtmBase;
    uint64_t off_face = off_fam + sizeof(fam);
    uint64_t off_style = off_face + sizeof(face);
    uint64_t off_full = off_style + sizeof(style);
    uint32_t total = static_cast<uint32_t>(off_full + sizeof(full));
    if (!buf || cb == 0) return total;

    std::vector<uint8_t> tmp(total, 0);
    std::memcpy(tmp.data() + 0, &total, 4);
    int32_t tmHeight = 16, tmAscent = 13, tmDescent = 3, tmIntLead = 2;
    int32_t tmAve = 8, tmMax = 16, tmWeight = 400, dpi = 96;
    uint16_t fch = 0x20, lch = 0xFFFF, dch = 0x3F, bch = 0x20;
    std::memcpy(tmp.data() + 4 + 0, &tmHeight, 4);
    std::memcpy(tmp.data() + 4 + 4, &tmAscent, 4);
    std::memcpy(tmp.data() + 4 + 8, &tmDescent, 4);
    std::memcpy(tmp.data() + 4 + 12, &tmIntLead, 4);
    std::memcpy(tmp.data() + 4 + 20, &tmAve, 4);
    std::memcpy(tmp.data() + 4 + 24, &tmMax, 4);
    std::memcpy(tmp.data() + 4 + 28, &tmWeight, 4);
    std::memcpy(tmp.data() + 4 + 36, &dpi, 4);
    std::memcpy(tmp.data() + 4 + 40, &dpi, 4);
    std::memcpy(tmp.data() + 4 + 44, &fch, 2);
    std::memcpy(tmp.data() + 4 + 46, &lch, 2);
    std::memcpy(tmp.data() + 4 + 48, &dch, 2);
    std::memcpy(tmp.data() + 4 + 50, &bch, 2);
    tmp[4 + 55] = 0x25;
    tmp[4 + 56] = 0x86;
    uint32_t em_sq = 2048;
    int32_t ascent = 13, descent = -3, cap_h = 11, x_h = 8;
    int32_t box[4] = {0, -3, 16, 13};
    int32_t under_sz = 1, under_pos = -2, strike_sz = 1, strike_pos = 5;
    std::memcpy(tmp.data() + 0x60, &em_sq, 4);
    std::memcpy(tmp.data() + 0x64, &ascent, 4);
    std::memcpy(tmp.data() + 0x68, &descent, 4);
    std::memcpy(tmp.data() + 0x70, &cap_h, 4);
    std::memcpy(tmp.data() + 0x74, &x_h, 4);
    std::memcpy(tmp.data() + 0x78, box, 16);
    std::memcpy(tmp.data() + 0x88, &ascent, 4);
    std::memcpy(tmp.data() + 0x8C, &descent, 4);
    std::memcpy(tmp.data() + 0xB8, &strike_sz, 4);
    std::memcpy(tmp.data() + 0xBC, &strike_pos, 4);
    std::memcpy(tmp.data() + 0xC0, &under_sz, 4);
    std::memcpy(tmp.data() + 0xC4, &under_pos, 4);
    std::memcpy(tmp.data() + 0xC8, &off_fam, 8);
    std::memcpy(tmp.data() + 0xD0, &off_face, 8);
    std::memcpy(tmp.data() + 0xD8, &off_style, 8);
    std::memcpy(tmp.data() + 0xE0, &off_full, 8);
    std::memcpy(tmp.data() + off_fam, fam, sizeof(fam));
    std::memcpy(tmp.data() + off_face, face, sizeof(face));
    std::memcpy(tmp.data() + off_style, style, sizeof(style));
    std::memcpy(tmp.data() + off_full, full, sizeof(full));
    uint32_t copy_len = std::min<uint32_t>(cb, total);
    std::memcpy(buf, tmp.data(), copy_len);
    return copy_len;
}
NTSTATUS sys_NtGdiGetCharWidthInfo(TrapFrame& tf) {
    auto* info = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!info) return 0;
    info[0] = 0;
    info[1] = 0;
    info[2] = 0;
    return 1;
}

NTSTATUS sys_NtGdiGetCharABCWidthsW(TrapFrame& tf) {
    uint32_t first = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 2));
    const auto* chars = reinterpret_cast<const uint16_t*>(arg_at(tf, 3));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 4));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 5));
    if (!buf || count == 0 || count > 65536) return 0;
    bool is_int = (flags & 1u) != 0;
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int px_h = 14;
    if (dc && dc->sel_font) {
        if (auto* f = Win32kState::instance().get_gdi_object(dc->sel_font)) {
            if (f->font_height > 0) px_h = f->font_height;
        }
    }
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t cp = chars ? chars[i] : (first + i);
        int adv = (cp >= 0x1100u) ? px_h : std::max(4, px_h * 55 / 100);
        if (is_int) {
            int32_t abc[3] = {0, adv, 0};
            std::memcpy(buf + i * 12, abc, 12);
        } else {
            float abcf[3] = {0.0f, static_cast<float>(adv), 0.0f};
            std::memcpy(buf + i * 12, abcf, 12);
        }
    }
    return 1;
}
NTSTATUS sys_NtGdiGetFontData(TrapFrame& /*tf*/) { return static_cast<NTSTATUS>(0xFFFFFFFFu); }
NTSTATUS sys_NtGdiFontIsLinked(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtGdiQueryFontAssocInfo(TrapFrame& /*tf*/) { return 0; }

NTSTATUS sys_NtGdiCreatePatternBrushInternal(TrapFrame& tf) {
    GdiObject br{};
    br.type = 0x10;
    br.color = 0xFFE0E0E0u;
    tf.x[0] = Win32kState::instance().create_gdi_object(br);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateRectRgn(TrapFrame& tf) {
    GdiObject rgn{};
    rgn.type = 0x04;
    rgn.width = static_cast<int32_t>(arg_at(tf, 2) - arg_at(tf, 0));
    rgn.height = static_cast<int32_t>(arg_at(tf, 3) - arg_at(tf, 1));
    tf.x[0] = Win32kState::instance().create_gdi_object(rgn);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiGetDCDword(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t attr = static_cast<uint32_t>(arg_at(tf, 1));
    auto* out = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    if (out) {
        if (attr == 1 && dc) *out = static_cast<uint32_t>(dc->bk_mode);
        else *out = 0;
    }
    return 1;
}

NTSTATUS sys_NtGdiOpenDCW(TrapFrame& tf) {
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

NTSTATUS sys_NtGdiCombineRgn(TrapFrame& /*tf*/) { return 2; }
NTSTATUS sys_NtGdiExtSelectClipRgn(TrapFrame& /*tf*/) { return 2; }

NTSTATUS sys_NtGdiGetRandomRgn(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    auto* rgn = Win32kState::instance().get_gdi_object(arg_at(tf, 1));
    int code = static_cast<int>(arg_at(tf, 2));
    if (code == 4 && rgn) {
        int w = dc ? dc->width : 640;
        int h = dc ? dc->height : 480;
        if (dc && dc->hwnd) {
            if (auto* win = Win32kState::instance().get_window(dc->hwnd)) {
                w = win->w;
                h = win->h;
            }
        }
        rgn->width = w;
        rgn->height = h;
        return 1;
    }
    return 0;
}

NTSTATUS sys_NtGdiGetClipBox(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (rc) {
        int w = dc ? dc->width : 640;
        int h = dc ? dc->height : 480;
        if (dc && dc->hwnd) {
            if (auto* win = Win32kState::instance().get_window(dc->hwnd)) {
                w = win->w;
                h = win->h;
            }
        }
        rc[0] = 0; rc[1] = 0; rc[2] = w; rc[3] = h;
    }
    return 2;
}

NTSTATUS sys_NtGdiSetBrushOrg(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiFlush(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiGetCharSet(TrapFrame& /*tf*/) { return 134; }
NTSTATUS sys_NtGdiComputeXformCoefficients(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiEnumFonts(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiRectVisible(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiGetNearestColor(TrapFrame& tf) {
    tf.x[0] = arg_at(tf, 1) & 0x00FFFFFFULL;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSetDIBitsToDeviceInternal(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int x_dst = static_cast<int>(arg_at(tf, 1));
    int y_dst = static_cast<int>(arg_at(tf, 2));
    int cx = static_cast<int>(arg_at(tf, 3));
    int cy = static_cast<int>(arg_at(tf, 4));
    int x_src = static_cast<int>(arg_at(tf, 5));
    int y_src = static_cast<int>(arg_at(tf, 6));
    uint32_t num_scans = static_cast<uint32_t>(arg_at(tf, 8));
    uint64_t bits_va = arg_at(tf, 9);
    uint64_t bmi_va = arg_at(tf, 10);

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst) || bits_va <= 0x10000ULL || bmi_va <= 0x10000ULL) {
        return static_cast<NTSTATUS>(num_scans ? num_scans : static_cast<uint32_t>(std::max(0, cy)));
    }
    const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
    const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
    int32_t bw = 0, bh_raw = 0;
    uint16_t bpp = 0;
    std::memcpy(&bw, bmi + 4, 4);
    std::memcpy(&bh_raw, bmi + 8, 4);
    std::memcpy(&bpp, bmi + 14, 2);
    bool top_down = (bh_raw < 0);
    int bh = top_down ? -bh_raw : bh_raw;
    if (bw <= 0 || bh <= 0 || bw > 4096 || bh > 4096) return 0;

    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    for (int py = 0; py < cy; ++py) {
        int ty = y_dst + py;
        int sy = y_src + py;
        if (ty < 0 || ty >= dst.height || sy < 0 || sy >= bh) continue;
        int src_row_idx = top_down ? sy : (bh - 1 - sy);
        const uint8_t* srow = bits + static_cast<size_t>(src_row_idx) * stride;
        uint32_t* drow = dst.pixels + static_cast<size_t>(ty) * dst.width;
        for (int px = 0; px < cx; ++px) {
            int tx = x_dst + px;
            int sx = x_src + px;
            if (tx < 0 || tx >= dst.width || sx < 0 || sx >= bw) continue;
            if (bpp == 32) {
                uint32_t bgra = 0;
                std::memcpy(&bgra, srow + sx * 4, 4);
                drow[tx] = bgra;
            } else if (bpp == 24) {
                drow[tx] = 0xFF000000u | (static_cast<uint32_t>(srow[sx * 3 + 2]) << 16) |
                    (static_cast<uint32_t>(srow[sx * 3 + 1]) << 8) | srow[sx * 3 + 0];
            } else if (bpp == 1) {
                bool bit = ((srow[sx >> 3] >> (7 - (sx & 7))) & 1u) != 0;
                drow[tx] = bit ? 0xFFFFFFFFu : 0xFF000000u;
            }
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return static_cast<NTSTATUS>(cy);
}

NTSTATUS sys_NtGdiCreateDIBitmapInternal(TrapFrame& tf) {
    int32_t w = std::clamp(static_cast<int32_t>(arg_at(tf, 1)), 1, 4096);
    int32_t h = std::clamp(static_cast<int32_t>(arg_at(tf, 2)), 1, 4096);
    uint32_t finit = static_cast<uint32_t>(arg_at(tf, 3));
    uint64_t bits_va = arg_at(tf, 4);
    uint64_t bmi_va = arg_at(tf, 5);

    GdiObject bmp{};
    bmp.type = 0x05;
    bmp.width = w;
    bmp.height = h;
    bmp.pixels.assign(static_cast<size_t>(w) * h, 0x00000000u);

    if ((finit & 4u) && bits_va > 0x10000ULL && bmi_va > 0x10000ULL) {
        const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
        const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
        int32_t bw = 0, bh_raw = 0;
        uint16_t bpp = 0;
        std::memcpy(&bw, bmi + 4, 4);
        std::memcpy(&bh_raw, bmi + 8, 4);
        std::memcpy(&bpp, bmi + 14, 2);
        bool top_down = (bh_raw < 0);
        int bh = top_down ? -bh_raw : bh_raw;
        if (bw > 0 && bh > 0 && bw <= 4096 && bh <= 4096) {
            size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
            int cw = std::min(w, bw), ch = std::min(h, bh);
            for (int y = 0; y < ch; ++y) {
                int sy = top_down ? y : (bh - 1 - y);
                const uint8_t* srow = bits + static_cast<size_t>(sy) * stride;
                uint32_t* drow = bmp.pixels.data() + static_cast<size_t>(y) * w;
                for (int x = 0; x < cw; ++x) {
                    if (bpp == 32) {
                        std::memcpy(&drow[x], srow + x * 4, 4);
                    } else if (bpp == 24) {
                        drow[x] = 0xFF000000u | (static_cast<uint32_t>(srow[x * 3 + 2]) << 16) |
                            (static_cast<uint32_t>(srow[x * 3 + 1]) << 8) | srow[x * 3 + 0];
                    }
                }
            }
            bmp.dib_bpp = bpp;
        }
    }
    tf.x[0] = Win32kState::instance().create_gdi_object(bmp);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSetBoundsRect(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    const auto* rc = reinterpret_cast<const int32_t*>(arg_at(tf, 1));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    if (!dc || ((flags & 4u) && (flags & 8u))) return 0;

    bool empty = (dc->bounds[0] >= dc->bounds[2] || dc->bounds[1] >= dc->bounds[3]);
    uint32_t prev = (dc->bounds_enabled ? 4u : 8u) | (empty ? 1u : 3u);
    if (flags & 1u) {
        dc->bounds[0] = dc->bounds[1] = dc->bounds[2] = dc->bounds[3] = 0;
    }
    if ((flags & 2u) && rc && rc[0] < rc[2] && rc[1] < rc[3]) {
        if (dc->bounds[0] >= dc->bounds[2] || dc->bounds[1] >= dc->bounds[3]) {
            std::memcpy(dc->bounds, rc, 16);
        } else {
            dc->bounds[0] = std::min(dc->bounds[0], rc[0]);
            dc->bounds[1] = std::min(dc->bounds[1], rc[1]);
            dc->bounds[2] = std::max(dc->bounds[2], rc[2]);
            dc->bounds[3] = std::max(dc->bounds[3], rc[3]);
        }
    }
    if (flags & 4u) dc->bounds_enabled = true;
    if (flags & 8u) dc->bounds_enabled = false;
    return static_cast<NTSTATUS>(prev);
}

NTSTATUS sys_NtGdiGetBoundsRect(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    auto* rc = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    if (!dc || !rc) return 0;

    bool empty = (dc->bounds[0] >= dc->bounds[2] || dc->bounds[1] >= dc->bounds[3]);
    uint32_t ret = empty ? 1u : 3u;
    if (empty) {
        rc[0] = rc[1] = rc[2] = rc[3] = 0;
    } else {
        std::memcpy(rc, dc->bounds, 16);
    }
    if (flags & 1u) {
        dc->bounds[0] = dc->bounds[1] = dc->bounds[2] = dc->bounds[3] = 0;
    }
    return static_cast<NTSTATUS>(ret);
}

NTSTATUS sys_NtGdiGetDIBitsInternal(TrapFrame& tf) {
    auto* bmp = Win32kState::instance().get_gdi_object(arg_at(tf, 1));
    uint32_t start_scan = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t num_lines = static_cast<uint32_t>(arg_at(tf, 3));
    uint64_t bits_va = arg_at(tf, 4);
    uint64_t bmi_va = arg_at(tf, 5);
    if (!bmp || bmp->type != 5 || bmi_va <= 0x10000ULL) return 0;

    auto* bmi = reinterpret_cast<uint8_t*>(bmi_va);
    uint32_t hdr_sz = 0;
    std::memcpy(&hdr_sz, bmi, 4);
    if (hdr_sz < 40) return 0;

    int32_t bw = bmp->width;
    int32_t bh = bmp->height;
    if (bw <= 0 || bh <= 0) return 0;

    uint16_t req_bpp = 0;
    std::memcpy(&req_bpp, bmi + 14, 2);
    if (bits_va <= 0x10000ULL && req_bpp == 0) {
        uint16_t planes = 1;
        uint16_t bpp = bmp->dib_bpp ? bmp->dib_bpp : 32;
        uint32_t comp = 0;
        size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
        uint32_t img_sz = static_cast<uint32_t>(stride * static_cast<size_t>(bh));
        std::memcpy(bmi + 4, &bw, 4);
        std::memcpy(bmi + 8, &bh, 4);
        std::memcpy(bmi + 12, &planes, 2);
        std::memcpy(bmi + 14, &bpp, 2);
        std::memcpy(bmi + 16, &comp, 4);
        std::memcpy(bmi + 20, &img_sz, 4);
        return 1;
    }

    int32_t req_h = 0;
    std::memcpy(&req_h, bmi + 8, 4);
    bool top_down = (req_h < 0);
    uint16_t bpp = req_bpp ? req_bpp : (bmp->dib_bpp ? bmp->dib_bpp : 32);
    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    uint32_t img_sz = static_cast<uint32_t>(stride * static_cast<size_t>(bh));
    std::memcpy(bmi + 20, &img_sz, 4);
    if (bits_va <= 0x10000ULL) return 1;

    bmp->sync_from_dib();
    if (start_scan >= static_cast<uint32_t>(bh)) return 0;
    uint32_t avail = static_cast<uint32_t>(bh) - start_scan;
    uint32_t count = std::min(num_lines, avail);
    auto* out = reinterpret_cast<uint8_t*>(bits_va);
    for (uint32_t i = 0; i < count; ++i) {
        int sy = top_down ? static_cast<int>(start_scan + i) : (bh - 1 - static_cast<int>(start_scan + i));
        uint8_t* drow = out + static_cast<size_t>(i) * stride;
        std::memset(drow, 0, stride);
        const uint32_t* srow = bmp->pixels.data() + static_cast<size_t>(sy) * bw;
        for (int x = 0; x < bw; ++x) {
            uint32_t px = srow[x];
            if (bpp == 32) {
                std::memcpy(drow + x * 4, &px, 4);
            } else if (bpp == 24) {
                drow[x * 3 + 0] = static_cast<uint8_t>(px & 0xFFu);
                drow[x * 3 + 1] = static_cast<uint8_t>((px >> 8) & 0xFFu);
                drow[x * 3 + 2] = static_cast<uint8_t>((px >> 16) & 0xFFu);
            } else if (bpp == 1) {
                if ((px & 0x00FFFFFFu) != 0) drow[x >> 3] |= static_cast<uint8_t>(1u << (7 - (x & 7)));
            }
        }
    }
    return static_cast<NTSTATUS>(count);
}

NTSTATUS sys_NtGdiStretchDIBitsInternal(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int x_dst = static_cast<int>(arg_at(tf, 1));
    int y_dst = static_cast<int>(arg_at(tf, 2));
    int w_dst = static_cast<int>(arg_at(tf, 3));
    int h_dst = static_cast<int>(arg_at(tf, 4));
    int x_src = static_cast<int>(arg_at(tf, 5));
    int y_src = static_cast<int>(arg_at(tf, 6));
    int w_src = static_cast<int>(arg_at(tf, 7));
    int h_src = static_cast<int>(arg_at(tf, 8));
    uint64_t bits_va = arg_at(tf, 9);
    uint64_t bmi_va = arg_at(tf, 10);

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst) || bits_va <= 0x10000ULL || bmi_va <= 0x10000ULL) return 0;
    if (w_dst == 0 || h_dst == 0 || w_src == 0 || h_src == 0) return 0;

    const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
    const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
    int32_t bw = 0, bh_raw = 0;
    uint16_t bpp = 0;
    std::memcpy(&bw, bmi + 4, 4);
    std::memcpy(&bh_raw, bmi + 8, 4);
    std::memcpy(&bpp, bmi + 14, 2);
    bool top_down = (bh_raw < 0);
    int bh = top_down ? -bh_raw : bh_raw;
    if (bw <= 0 || bh <= 0 || bw > 4096 || bh > 4096) return 0;

    int aw_dst = std::abs(w_dst), ah_dst = std::abs(h_dst);
    int aw_src = std::abs(w_src), ah_src = std::abs(h_src);
    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    for (int py = 0; py < ah_dst; ++py) {
        int ty = y_dst + py;
        int sy = y_src + (py * ah_src) / ah_dst;
        if (ty < 0 || ty >= dst.height || sy < 0 || sy >= bh) continue;
        int src_row_idx = top_down ? sy : (bh - 1 - sy);
        const uint8_t* srow = bits + static_cast<size_t>(src_row_idx) * stride;
        uint32_t* drow = dst.pixels + static_cast<size_t>(ty) * dst.width;
        for (int px = 0; px < aw_dst; ++px) {
            int tx = x_dst + px;
            int sx = x_src + (px * aw_src) / aw_dst;
            if (tx < 0 || tx >= dst.width || sx < 0 || sx >= bw) continue;
            if (bpp == 32) {
                uint32_t bgra = 0;
                std::memcpy(&bgra, srow + sx * 4, 4);
                drow[tx] = bgra;
            } else if (bpp == 24) {
                drow[tx] = 0xFF000000u | (static_cast<uint32_t>(srow[sx * 3 + 2]) << 16) |
                    (static_cast<uint32_t>(srow[sx * 3 + 1]) << 8) | srow[sx * 3 + 0];
            } else if (bpp == 1) {
                bool bit = ((srow[sx >> 3] >> (7 - (sx & 7))) & 1u) != 0;
                drow[tx] = bit ? 0xFFFFFFFFu : 0xFF000000u;
            }
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return static_cast<NTSTATUS>(ah_src);
}

NTSTATUS sys_NtGdiGetGlyphOutline(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t ch = static_cast<uint32_t>(arg_at(tf, 1)) & 0xFFFFu;
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 2));
    auto* gm = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    uint32_t cb = static_cast<uint32_t>(arg_at(tf, 4));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 5));

    int fh = 16;
    if (dc && dc->sel_font) {
        if (auto* fobj = Win32kState::instance().get_gdi_object(dc->sel_font)) {
            fh = std::clamp(fobj->font_height, 8, 96);
        }
    }
    const auto& g = FontEngine::instance().get_glyph(ch, fh);
    uint32_t bbx = static_cast<uint32_t>(std::max(1, g.width));
    uint32_t bby = static_cast<uint32_t>(std::max(1, g.height));
    int32_t ox = g.x_offset;
    int32_t oy = -g.y_offset;
    int16_t inc_x = static_cast<int16_t>(g.advance > 0 ? g.advance : bbx);
    int16_t inc_y = 0;
    if (gm) {
        std::memcpy(gm + 0, &bbx, 4);
        std::memcpy(gm + 4, &bby, 4);
        std::memcpy(gm + 8, &ox, 4);
        std::memcpy(gm + 12, &oy, 4);
        std::memcpy(gm + 16, &inc_x, 2);
        std::memcpy(gm + 18, &inc_y, 2);
    }
    uint32_t base_fmt = fmt & 0x0Fu;
    if (base_fmt == 0) return 0; // GGO_METRICS
    uint32_t stride = (base_fmt == 1) ? (((bbx + 31u) / 32u) * 4u) : ((bbx + 3u) & ~3u);
    uint32_t need = stride * bby;
    if (!buf || cb == 0) return static_cast<NTSTATUS>(need);
    if (cb < need) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    std::memset(buf, 0, need);
    for (uint32_t y = 0; y < bby && static_cast<int>(y) < g.height; ++y) {
        for (uint32_t x = 0; x < bbx && static_cast<int>(x) < g.width; ++x) {
            uint8_t a = g.alpha[static_cast<size_t>(y) * g.width + x];
            if (base_fmt == 1) {
                if (a >= 128) buf[y * stride + (x >> 3)] |= static_cast<uint8_t>(1u << (7 - (x & 7)));
            } else {
                uint32_t max_lvl = (base_fmt == 4) ? 4u : ((base_fmt == 5) ? 16u : 64u);
                buf[y * stride + x] = static_cast<uint8_t>((static_cast<uint32_t>(a) * max_lvl + 127u) / 255u);
            }
        }
    }
    return static_cast<NTSTATUS>(need);
}

REGISTER_NT_SYSCALL(NtGdiGetCharSet, 0x1007, sys_NtGdiGetCharSet);
REGISTER_NT_SYSCALL(NtGdiFlush, 0x1010, sys_NtGdiFlush);
REGISTER_NT_SYSCALL(NtGdiCombineRgn, 0x1013, sys_NtGdiCombineRgn);
REGISTER_NT_SYSCALL(NtGdiIntersectClipRect, 0x101E, sys_NtGdiIntersectClipRect);
REGISTER_NT_SYSCALL(NtGdiSetDIBitsToDeviceInternal, 0x1025, sys_NtGdiSetDIBitsToDeviceInternal);
REGISTER_NT_SYSCALL(NtGdiExtSelectClipRgn, 0x1027, sys_NtGdiExtSelectClipRgn);
REGISTER_NT_SYSCALL(NtGdiGetDCObject, 0x1030, sys_NtGdiGetDCObject);
REGISTER_NT_SYSCALL(NtGdiRectVisible, 0x102E, sys_NtGdiRectVisible);
REGISTER_NT_SYSCALL(NtGdiGetNearestColor, 0x106A, sys_NtGdiGetNearestColor);
REGISTER_NT_SYSCALL(NtGdiGetClipBox, 0x1039, sys_NtGdiGetClipBox);
REGISTER_NT_SYSCALL(NtGdiGetAppClipBox, 0x103E, sys_NtGdiGetClipBox);
REGISTER_NT_SYSCALL(NtGdiGetRandomRgn, 0x1026, sys_NtGdiGetRandomRgn);
REGISTER_NT_SYSCALL(NtGdiGetDCDword, 0x103A, sys_NtGdiGetDCDword);
REGISTER_NT_SYSCALL(NtGdiGetTextCharsetInfo, 0x1048, sys_NtGdiGetTextCharsetInfo);
REGISTER_NT_SYSCALL(NtGdiExtGetObjectW, 0x104D, sys_NtGdiExtGetObjectW);
REGISTER_NT_SYSCALL(NtGdiGetTextFaceW, 0x1078, sys_NtGdiGetTextFaceW);
REGISTER_NT_SYSCALL(NtGdiStretchDIBitsInternal, 0x1079, sys_NtGdiStretchDIBitsInternal);
REGISTER_NT_SYSCALL(NtGdiCreateRectRgn, 0x107C, sys_NtGdiCreateRectRgn);
REGISTER_NT_SYSCALL(NtGdiGetDIBitsInternal, 0x107D, sys_NtGdiGetDIBitsInternal);
REGISTER_NT_SYSCALL(NtGdiComputeXformCoefficients, 0x1083, sys_NtGdiComputeXformCoefficients);
REGISTER_NT_SYSCALL(NtGdiGetDCforBitmap, 0x1093, sys_NtGdiGetDCforBitmap);
REGISTER_NT_SYSCALL(NtGdiSetBrushOrg, 0x109F, sys_NtGdiSetBrushOrg);
REGISTER_NT_SYSCALL(NtGdiCreatePatternBrushInternal, 0x10A3, sys_NtGdiCreatePatternBrushInternal);
REGISTER_NT_SYSCALL(NtGdiGetOutlineTextMetricsInternalW, 0x10A5, sys_NtGdiGetOutlineTextMetricsInternalW);
REGISTER_NT_SYSCALL(NtGdiGetCharWidthInfo, 0x10BA, sys_NtGdiGetCharWidthInfo);
REGISTER_NT_SYSCALL(NtGdiGetFontData, 0x10C4, sys_NtGdiGetFontData);
REGISTER_NT_SYSCALL(NtGdiOpenDCW, 0x10C7, sys_NtGdiOpenDCW);
REGISTER_NT_SYSCALL(NtGdiQueryFontAssocInfo, 0x10E2, sys_NtGdiQueryFontAssocInfo);
REGISTER_NT_SYSCALL(NtGdiSetBoundsRect, 0x10E8, sys_NtGdiSetBoundsRect);
REGISTER_NT_SYSCALL(NtGdiEnumFonts, 0x129A, sys_NtGdiEnumFonts);
REGISTER_NT_SYSCALL(NtGdiFontIsLinked, 0x12A7, sys_NtGdiFontIsLinked);
REGISTER_NT_SYSCALL(NtGdiGetBoundsRect, 0x12AC, sys_NtGdiGetBoundsRect);
REGISTER_NT_SYSCALL(NtGdiGetCharABCWidthsW, 0x12B2, sys_NtGdiGetCharABCWidthsW);
REGISTER_NT_SYSCALL(NtGdiGetDCDpiScaleValue, 0x12B7, sys_NtGdiGetDCDpiScaleValue);
REGISTER_NT_SYSCALL(NtGdiGetGlyphOutline, 0x12C7, sys_NtGdiGetGlyphOutline);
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
REGISTER_NT_SYSCALL(NtGdiCreateDIBitmapInternal, 0x1096, sys_NtGdiCreateDIBitmapInternal);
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
