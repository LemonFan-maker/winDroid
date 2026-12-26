#include "ntkernel/gdi_clip.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/ttf_font.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <thread>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unordered_map>
#include <vector>

namespace ntkernel {
namespace {
bool flush_batch(TrapFrame& tf, uint64_t only_dc, uint64_t source = 0);

struct SurfaceTarget {
    uint32_t* pixels = nullptr;
    int width = 0;
    int height = 0;
    std::shared_ptr<GdiObject> bmp;
    std::shared_ptr<const GdiClip> clip;

    bool visible(int x, int y) const {
        return !clip || clip->contains(x, y);
    }
};

bool resolve_dc_surface(GdiObject* dc, SurfaceTarget& out, bool preserve_alpha = false) {
    out = SurfaceTarget{};
    if (!dc || dc->type != 1) return false;
    dc->sync_from_dc_attr();
    out.clip = dc->clip();
    if (dc->sel_bmp != 0) {
        auto bmp = Win32kState::instance().get_bitmap(dc->sel_bmp);
        if (bmp && bmp->type == 5 && bmp->width > 0 && bmp->height > 0) {
            bmp->sync_from_dib(preserve_alpha);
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

NTSTATUS sys_NtGdiDeleteObjectApp(TrapFrame& tf) {
    auto h = arg_at(tf, 0);
    uint8_t type = static_cast<uint8_t>((h >> 16) & 0x7Fu);
    if (type == 1) {
        flush_dc_batch(tf, h);
        return Win32kState::instance().delete_dc(h);
    }
    if (type == 4) return Win32kState::instance().retire_region(h);
    if (type == 5) return Win32kState::instance().delete_bitmap(h);
    if (type == 0x0A || type == 0x10 || type == 0x30)
        return Win32kState::instance().delete_gdi_object(h);
    if (h) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiDeleteObjectApp invalid handle 0x%llx\n",
            static_cast<unsigned long long>(h));
    }
    return 0;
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
    int32_t style = static_cast<int32_t>(arg_at(tf, 0));
    int32_t width = static_cast<int32_t>(arg_at(tf, 1));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 2));
    GdiObject pen{};
    pen.type = 0x30;
    pen.width = (width > 0) ? width : 0;
    pen.color = (style == 5) ? 0x00000000u : colorref_to_argb(cr); // PS_NULL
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

bool dib_readable(uint64_t at, size_t size);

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

    if (bpp == 1 && static_cast<uint32_t>(arg_at(tf, 2)) == 1) {
        bmp.dib_bpp = 1;
        if (init) {
            size_t stride = ((cx + 15) / 16) * 2;
            if (!dib_readable(arg_at(tf, 4), stride * cy)) return 0;
            for (int y = 0; y < cy; ++y) {
                const auto* row = init + y * stride;
                for (int x = 0; x < cx; ++x) {
                    if (row[x / 8] & (0x80u >> (x & 7))) {
                        bmp.pixels[static_cast<size_t>(y) * cx + x] = 0xffffffffu;
                    }
                }
            }
        }
    }
    if (bpp == 32) {
        bmp.dib_bpp = 32;
        if (init) {
            size_t count = static_cast<size_t>(cx) * cy;
            if (!dib_readable(arg_at(tf, 4), count * 4)) return 0;
            const auto* src = reinterpret_cast<const uint32_t*>(init);
            bool has_alpha = false;
            for (size_t i = 0; i < count; ++i) {
                if ((src[i] >> 24) != 0) { has_alpha = true; break; }
            }
            for (size_t i = 0; i < count; ++i) {
                uint32_t v = src[i];
                bmp.pixels[i] = has_alpha ? v : (0xFF000000u | (v & 0x00FFFFFFu));
            }
        }
    }
    tf.x[0] = Win32kState::instance().create_gdi_object(bmp);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

uint64_t map_dib_section(GdiObject& bmp, HANDLE handle, uint32_t offset, size_t bytes) {
    if (offset % 4) return 0;
    ULONG access = 0;
    auto section = ObjectManager::instance().get(handle, &access);
    if (!section || section->type != NtObjectType::Section || section->section_is_image
        || section->fd < 0) return 0;
    constexpr ULONG map_read = 4;
    constexpr ULONG map_write = 2;
    const bool copy = section->section_protect == PAGE_WRITECOPY;
    if (!(access & map_read) || (!copy && (!(access & map_write)
        || section->section_protect != PAGE_READWRITE))) return 0;

    struct stat st{};
    if (fstat(section->fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) return 0;
    const auto limit = std::min(section->section_size, static_cast<uint64_t>(st.st_size));
    if (offset > limit || bytes > limit - offset) return 0;
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 0;
    const size_t delta = offset % page;
    void* base = mmap_win_va(delta + bytes, PROT_READ | PROT_WRITE,
        copy ? MAP_PRIVATE : MAP_SHARED, section->fd, offset - delta, 65536);
    if (base == MAP_FAILED) return 0;
    bmp.dib_mapping = std::shared_ptr<void>(base, [length = delta + bytes](void* p) {
        host_munmap(p, length);
    });
    return reinterpret_cast<uint64_t>(base) + delta;
}

struct DibHeader {
    uint32_t size;
    int32_t width, height;
    uint16_t planes, bpp;
    uint32_t compression, image_size;
    int32_t x_ppm, y_ppm;
    uint32_t colors, important;
};

static_assert(sizeof(DibHeader) == 40);

NTSTATUS create_dib_section(TrapFrame& tf, bool session) {
    const HANDLE section = arg_at(tf, 1);
    if (session) {
        if (!section || arg_at(tf, 6) || arg_at(tf, 7)) return 0;
        if (arg_at(tf, 0)) {
            auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
            if (!dc || dc->type != 1) return 0;
        }
    }
    const auto* pbmi = reinterpret_cast<const uint8_t*>(arg_at(tf, 3));
    auto* ppv_bits = session ? nullptr : reinterpret_cast<uint64_t*>(arg_at(tf, 8));
    if (ppv_bits && !writable_user_buffer(ppv_bits, sizeof(*ppv_bits))) return 0;
    const uint32_t cb = static_cast<uint32_t>(arg_at(tf, 5));
    const bool full = cb >= sizeof(DibHeader);
    if (section && (!full || arg_at(tf, 4)
        || (!session && !writable_user_buffer(ppv_bits, sizeof(*ppv_bits))))) return 0;

    DibHeader info{};
    const size_t count = full ? sizeof(info) : 16;
    if (!readable_user_buffer(pbmi, count)) return 0;
    std::memcpy(&info, pbmi, count);
    const int32_t w = info.width, h = info.height;
    uint16_t bpp = info.bpp;
    if (h == INT32_MIN) return 0;
    const bool valid = w > 0 && w <= 4096 && h && h >= -4096 && h <= 4096
        && info.planes == 1 && (bpp == 24 || bpp == 32);
    if (section) {
        if (!valid || info.size > cb || (info.size != 40 && info.size != 108 && info.size != 124))
            return 0;
        if (info.compression) {
            constexpr uint32_t masks[] = {0xff0000, 0xff00, 0xff};
            if (info.compression != 3 || bpp != 32 || cb < 52
                || !readable_user_buffer(pbmi + 40, sizeof(masks))
                || std::memcmp(pbmi + 40, masks, sizeof(masks))) return 0;
        }
    }

    bool top_down = (h < 0);
    int32_t abs_w = std::clamp(w, 1, 4096);
    int32_t abs_h = std::clamp(top_down ? -h : h, 1, 4096);
    if (bpp != 24 && bpp != 32) bpp = 32;

    const size_t stride = (static_cast<size_t>(abs_w) * (bpp / 8) + 3) & ~3ULL;
    const size_t bytes = stride * abs_h;
    GdiObject bmp{};
    uint64_t bits_va;
    if (section) {
        bits_va = map_dib_section(bmp, section, static_cast<uint32_t>(arg_at(tf, 2)), bytes);
        if (!bits_va) return 0;
    } else {
        void* mem = mmap_win_va(bytes, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
        if (mem == MAP_FAILED) return 0;
        bits_va = reinterpret_cast<uint64_t>(mem);
    }
    if (ppv_bits) *ppv_bits = bits_va;

    bmp.type = 5;
    bmp.width = abs_w;
    bmp.height = abs_h;
    bmp.dib_bits_va = bits_va;
    bmp.dib_bpp = bpp;
    bmp.dib_top_down = top_down;
    bmp.session_dib = session;
    bmp.rgb_dib = !section && full && valid && !arg_at(tf, 4) && info.size == 40
        && !info.compression;
    if (bmp.rgb_dib) {
        bmp.dib_x_ppm = info.x_ppm;
        bmp.dib_y_ppm = info.y_ppm;
        bmp.dib_colors = info.colors;
        bmp.dib_important = info.important;
    }
    if (!session) bmp.pixels.assign(static_cast<size_t>(abs_w) * abs_h, 0x00000000u);

    uint64_t out_h = Win32kState::instance().create_gdi_object(bmp);
    if (session && out_h && SessionClient::instance().is_connected()) {
        auto sec = ObjectManager::instance().get(section);
        if (sec && sec->fd >= 0) {
            SessionBitmapMeta meta{};
            meta.handle = out_h;
            meta.width = abs_w;
            meta.height = abs_h;
            meta.bpp = bpp;
            meta.top_down = top_down ? 1u : 0u;
            meta.offset = static_cast<uint32_t>(arg_at(tf, 2));
            meta.bytes = static_cast<uint32_t>(bytes);
            SessionClient::instance().register_session_bitmap(meta, sec->fd);
        }
    }
    tf.x[0] = out_h;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiCreateDIBSection(TrapFrame& tf) {
    return create_dib_section(tf, false);
}

NTSTATUS sys_NtGdiCreateSessionMappedDIBSection(TrapFrame& tf) {
    return create_dib_section(tf, true);
}

NTSTATUS sys_NtGdiSetBitmapAttributes(TrapFrame& tf) {
    tf.x[0] = Win32kState::instance().bitmap_attributes(arg_at(tf, 0), arg_at(tf, 1), true);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiClearBitmapAttributes(TrapFrame& tf) {
    tf.x[0] = Win32kState::instance().bitmap_attributes(arg_at(tf, 0), arg_at(tf, 1), false);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectBitmap(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hbmp = arg_at(tf, 1);
    if (!dc || dc->type != 1) return 0;
    auto bmp = Win32kState::instance().get_bitmap(hbmp);
    if (!bmp || bmp->type != 5) return 0;
    flush_batch(tf, dc->handle);
    uint64_t prev = Win32kState::instance().select_bitmap(dc->handle, hbmp);
    if (!prev) return 0;
    if (dc->dc_attr_va) {
        auto* flags = reinterpret_cast<uint32_t*>(dc->dc_attr_va);
        *flags = (*flags & ~1u) | uint32_t(bmp->dib_bits_va != 0);
    }
    dc->sync_visible_bounds();
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectBrush(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hbr = arg_at(tf, 1);
    if (!dc || dc->type != 1) return 0;
    auto* obj = Win32kState::instance().get_gdi_object(hbr);
    if (!obj || obj->type != 0x10) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiSelectBrush invalid handle 0x%llx\n",
            static_cast<unsigned long long>(hbr));
        return 0;
    }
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
    if (!dc || dc->type != 1) return 0;
    auto* obj = Win32kState::instance().get_gdi_object(hpen);
    if (!obj || obj->type != 0x30) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiSelectPen invalid handle 0x%llx\n",
            static_cast<unsigned long long>(hpen));
        return 0;
    }
    dc->sync_from_dc_attr();
    uint64_t prev = dc->sel_pen ? dc->sel_pen : Win32kState::instance().get_stock_object(7);
    dc->sel_pen = hpen;
    dc->sync_to_dc_attr();
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSelectFont(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t hf = arg_at(tf, 1);
    if (!dc || dc->type != 1) return 0;
    auto* obj = Win32kState::instance().get_gdi_object(hf);
    if (!obj || obj->type != 0x0A) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiSelectFont invalid handle 0x%llx\n",
            static_cast<unsigned long long>(hf));
        return 0;
    }
    dc->sync_from_dc_attr();
    uint64_t prev = dc->sel_font ? dc->sel_font : Win32kState::instance().get_stock_object(17);
    dc->sel_font = hf;
    dc->sync_to_dc_attr();
    tf.x[0] = prev;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiSetTextColor(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 1));
    if (!dc || dc->type != 1) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    dc->sync_from_dc_attr();
    uint32_t prev_argb = dc->text_color;
    dc->text_color = colorref_to_argb(cr);
    dc->sync_to_dc_attr();
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkColor(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t cr = static_cast<uint32_t>(arg_at(tf, 1));
    if (!dc || dc->type != 1) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    dc->sync_from_dc_attr();
    uint32_t prev_argb = dc->bk_color;
    dc->bk_color = colorref_to_argb(cr);
    dc->sync_to_dc_attr();
    return static_cast<NTSTATUS>(((prev_argb >> 16) & 0xFFu) | (prev_argb & 0xFF00u) | ((prev_argb & 0xFFu) << 16));
}

NTSTATUS sys_NtGdiSetBkMode(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int32_t mode = static_cast<int32_t>(arg_at(tf, 1));
    if (!dc || dc->type != 1) return 0;
    if (mode != 1 && mode != 2) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiSetBkMode invalid mode %d\n", mode);
        return 0;
    }
    dc->sync_from_dc_attr();
    int32_t prev = dc->bk_mode;
    dc->bk_mode = mode;
    dc->sync_to_dc_attr();
    return prev;
}

bool pat_blt(GdiObject* dc, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rop,
    uint64_t brush, uint32_t color) {
    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst)) return false;
    uint32_t col;
    if (rop == 0x00000042u) {
        col = dst.bmp && dst.bmp->dib_bits_va && dst.bmp->dib_bpp == 32 ? 0 : 0xff000000u;
    } else if (rop == 0x00ff0062u) {
        col = 0xffffffffu;
    } else {
        if (!brush) col = resolve_dc_brush_argb(dc);
        else if (brush == Win32kState::instance().get_stock_object(18)) col = colorref_to_argb(color);
        else {
            auto* object = Win32kState::instance().get_gdi_object(brush);
            if (!object || object->type != 0x10) return false;
            col = object->color;
        }
        if (!(col >> 24)) return true;
    }
    int64_t rx = int64_t(x) + dc->vp_org_x - dc->win_org_x;
    int64_t ry = int64_t(y) + dc->vp_org_y - dc->win_org_y;
    int left = std::clamp<int64_t>(rx, 0, dst.width);
    int top = std::clamp<int64_t>(ry, 0, dst.height);
    int right = std::clamp<int64_t>(rx + w, 0, dst.width);
    int bottom = std::clamp<int64_t>(ry + h, 0, dst.height);
    for (int py = top; py < bottom; ++py) {
        uint32_t* row = dst.pixels + static_cast<size_t>(py) * dst.width;
        for (int px = left; px < right; ++px) if (dst.visible(px, py)) row[px] = col;
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return true;
}

NTSTATUS sys_NtGdiPatBlt(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) return 0;
    flush_batch(tf, dc->handle);
    return pat_blt(dc, int32_t(arg_at(tf, 1)), int32_t(arg_at(tf, 2)),
        int32_t(arg_at(tf, 3)), int32_t(arg_at(tf, 4)), uint32_t(arg_at(tf, 5)), 0, 0);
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
            if (tx < 0 || tx >= dst.width || !dst.visible(tx, ty)) continue;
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

uint32_t raster_op(uint8_t code, uint32_t src, uint32_t dst, uint32_t brush) {
    if (code == 0xcc) return src;
    if (code == 0xaa) return dst;
    uint32_t result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (code & (1u << i)) {
            result |= (i & 4 ? brush : ~brush) & (i & 2 ? src : ~src) & (i & 1 ? dst : ~dst);
        }
    }
    return result;
}

enum class RasterKind { Mask, Stretch, Bit };

NTSTATUS raster_blt(TrapFrame& tf, RasterKind kind) {
    const bool stretch = kind == RasterKind::Stretch;
    auto& state = Win32kState::instance();
    uint32_t rop = static_cast<uint32_t>(arg_at(tf, kind == RasterKind::Bit ? 8 : stretch ? 10 : 11));
    uint8_t foreground = (rop >> 16) & 255;
    uint8_t background = rop >> 24;
    auto uses_src = [](uint8_t op) { return ((op >> 2) & 0x33u) != (op & 0x33u); };
    const bool need_src = uses_src(foreground) || (kind == RasterKind::Mask && uses_src(background));

    auto* dc = state.get_gdi_object(arg_at(tf, 0));
    auto* source = need_src ? state.get_gdi_object(arg_at(tf, 5)) : nullptr;
    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc, dst) || (need_src && !resolve_dc_surface(source, src))) return 0;
    auto coord = [&](int i) { return int64_t(static_cast<int32_t>(arg_at(tf, i))); };
    int64_t dx = coord(1) + dc->vp_org_x - dc->win_org_x;
    int64_t dy = coord(2) + dc->vp_org_y - dc->win_org_y;
    int64_t w = coord(3), h = coord(4);
    int64_t sx = need_src ? (coord(6) + source->vp_org_x - source->win_org_x) : 0;
    int64_t sy = need_src ? (coord(7) + source->vp_org_y - source->win_org_y) : 0;
    int64_t sw = stretch ? coord(8) : w;
    int64_t sh = stretch ? coord(9) : h;
    if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0) return 0;
    if (kind == RasterKind::Mask && need_src
        && (sx < 0 || sy < 0 || sx + sw > src.width || sy + sh > src.height)) return 0;
    uint64_t handle = kind == RasterKind::Mask ? arg_at(tf, 8) : 0;
    int64_t mx = handle ? coord(9) : 0;
    int64_t my = handle ? coord(10) : 0;
    auto mask = handle ? state.get_bitmap(handle) : nullptr;
    if (handle) {
        if (!mask || mask->type != 5 || mask->dib_bpp != 1 || mx < 0 || my < 0
            || mx + w > mask->width || my + h > mask->height
            || mask->pixels.size() != static_cast<size_t>(mask->width) * mask->height) return 0;
    }

    bool src_mono = need_src && src.bmp && src.bmp->dib_bpp == 1;
    bool dst_mono = dst.bmp && dst.bmp->dib_bpp == 1;
    uint32_t brush = resolve_dc_brush_argb(dc);
    std::vector<uint32_t> saved;
    if ((need_src && src.pixels == dst.pixels) || (mask && mask == dst.bmp)) {
        saved.assign(dst.pixels, dst.pixels + static_cast<size_t>(dst.width) * dst.height);
    }
    const auto* input = need_src ? (src.pixels == dst.pixels ? saved.data() : src.pixels) : nullptr;
    const auto* stencil = mask ? (mask == dst.bmp ? saved.data() : mask->pixels.data()) : nullptr;
    int64_t right = std::min<int64_t>(w, dst.width - dx);
    int64_t bottom = std::min<int64_t>(h, dst.height - dy);
    for (int64_t y = std::max<int64_t>(0, -dy); y < bottom; ++y) {
        auto* out = dst.pixels + (dy + y) * dst.width;
        const uint32_t* row = nullptr;
        if (need_src) {
            int64_t src_y = sy + y * sh / h;
            if (src_y < 0 || src_y >= src.height) continue;
            row = input + src_y * src.width;
        }
        const auto* bits = stencil ? stencil + (my + y) * mask->width + mx : nullptr;
        for (int64_t x = std::max<int64_t>(0, -dx); x < right; ++x) {
            if (!dst.visible(dx + x, dy + y)) continue;
            uint8_t op = !bits || (bits[x] & 0xffffffu) ? foreground : background;
            if (op == 0xaa) continue;
            uint32_t value = 0;
            if (need_src) {
                int64_t src_x = sx + x * sw / w;
                if (src_x < 0 || src_x >= src.width) continue;
                value = row[src_x];
                if (src_mono && !dst_mono) {
                    value = (value & 0xffffffu) ? dc->bk_color : dc->text_color;
                    if (dst.bmp && dst.bmp->dib_bits_va) value &= 0xffffffu;
                } else if (!src_mono && dst_mono) {
                    value = ((value ^ source->bk_color) & 0xffffffu) ? 0xff000000u : 0xffffffffu;
                }
            }
            uint32_t result = raster_op(op, value, out[dx + x], brush);
            out[dx + x] = dst.bmp ? result : (result | 0xff000000u);
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return 1;
}

NTSTATUS sys_NtGdiMaskBlt(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0), arg_at(tf, 5));
    return raster_blt(tf, RasterKind::Mask);
}

NTSTATUS sys_NtGdiBitBlt(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0), arg_at(tf, 5));
    return raster_blt(tf, RasterKind::Bit);
}

NTSTATUS sys_NtGdiStretchBlt(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0), arg_at(tf, 5));
    return raster_blt(tf, RasterKind::Stretch);
}

NTSTATUS sys_NtGdiTransparentBlt(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0), arg_at(tf, 5));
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

struct DrawStream {
    uint32_t signature;
    uint32_t clip_op;
    uint32_t dc;
    GdiRect clip;
    uint32_t source_op;
    uint32_t bitmap;
    uint32_t draw_op;
    GdiRect dest;
    GdiRect src;
    uint32_t flags;
    uint32_t margins[4];
    uint32_t color_key;
};

static_assert(sizeof(DrawStream) == 96);

uint32_t draw_stream_over(uint32_t src, uint32_t dst) {
    const uint32_t alpha = src >> 24;
    if (!alpha) return dst;
    if (alpha == 255 || !(dst >> 24)) return src;
    const uint32_t inv = 255 - alpha;
    uint32_t out = (alpha + (dst >> 24) * inv / 255) << 24;
    for (unsigned shift = 0; shift < 24; shift += 8) {
        uint32_t rgb = ((src >> shift) & 255u) + ((dst >> shift) & 255u) * inv / 255;
        out |= std::min(rgb, 255u) << shift;
    }
    return out;
}

int map_draw_stream_coord(int rel, int dst_len, int src_len, int m0, int m1, bool tile) {
    if (src_len <= 1 || dst_len <= 0) return 0;
    if (dst_len < m0 + m1) return std::clamp(int(int64_t(rel) * src_len / dst_len), 0, src_len - 1);
    if (rel < m0) return std::clamp(rel, 0, src_len - 1);
    if (rel >= dst_len - m1) return std::clamp(src_len - (dst_len - rel), 0, src_len - 1);
    int mid_src = src_len - m0 - m1;
    int mid_dst = dst_len - m0 - m1;
    if (mid_src <= 0) return std::clamp(m0, 0, src_len - 1);
    int inner = rel - m0;
    if (tile) return m0 + (inner % mid_src);
    return m0 + std::clamp(int(int64_t(inner) * mid_src / mid_dst), 0, mid_src - 1);
}

NTSTATUS sys_NtGdiDrawStream(TrapFrame& tf) {
    DrawStream stream{};
    auto* data = reinterpret_cast<const void*>(arg_at(tf, 2));
    if (arg_at(tf, 1) != sizeof(stream) || !readable_user_buffer(data, sizeof(stream))) return 0;
    std::memcpy(&stream, data, sizeof(stream));
    const uint64_t hdc = arg_at(tf, 0);
    const bool exact_24 = (stream.flags == 0x24);
    const bool stretch = (stream.flags == 0x01 || stream.flags == 0x05);
    const bool tile = (stream.flags == 0x06);
    const bool use_alpha = (stream.flags == 0x05 || stream.flags == 0x06 || stream.flags == 0x24);
    const bool has_margins = stream.margins[0] || stream.margins[1] || stream.margins[2] || stream.margins[3];
    if (stream.signature != 0x44727753 || stream.clip_op != 0 || stream.source_op != 1 ||
        stream.draw_op != 9 || (!exact_24 && !stretch && !tile) || stream.dc != hdc ||
        (exact_24 && has_margins)) {
        static const bool trace = std::getenv("WINDROID_TRACE_GDI") != nullptr;
        if (trace) {
            std::fprintf(stderr, "[GDI] DrawStream reject sig=0x%x clip_op=%u src_op=%u draw_op=%u flags=0x%x dc=0x%llx/0x%x m=%u,%u,%u,%u dst=(%d,%d,%d,%d) src=(%d,%d,%d,%d)\n",
                stream.signature, stream.clip_op, stream.source_op, stream.draw_op, stream.flags,
                static_cast<unsigned long long>(hdc), stream.dc,
                stream.margins[0], stream.margins[1], stream.margins[2], stream.margins[3],
                stream.dest.left, stream.dest.top, stream.dest.right, stream.dest.bottom,
                stream.src.left, stream.src.top, stream.src.right, stream.src.bottom);
        }
        return 0;
    }

    const GdiRect from = stream.src;
    const GdiRect to = stream.dest;
    const int64_t src_w = int64_t(from.right) - from.left;
    const int64_t src_h = int64_t(from.bottom) - from.top;
    const int64_t dst_w = int64_t(to.right) - to.left;
    const int64_t dst_h = int64_t(to.bottom) - to.top;
    // margins order is {left, right, top, bottom}
    const int64_t ml = stream.margins[0], mr = stream.margins[1];
    const int64_t mt = stream.margins[2], mb = stream.margins[3];
    if (from.empty() || to.empty() || from.left < 0 || from.top < 0 ||
        (exact_24 && (src_w != dst_w || src_h != dst_h)) ||
        ml + mr > src_w || mt + mb > src_h) {
        static const bool trace = std::getenv("WINDROID_TRACE_GDI") != nullptr;
        if (trace) {
            std::fprintf(stderr, "[GDI] DrawStream reject rect dst=(%d,%d,%d,%d) src=(%d,%d,%d,%d) m=%u,%u,%u,%u\n",
                to.left, to.top, to.right, to.bottom, from.left, from.top, from.right, from.bottom,
                stream.margins[0], stream.margins[1], stream.margins[2], stream.margins[3]);
        }
        return 0;
    }

    auto& state = Win32kState::instance();
    auto* dc = state.get_gdi_object(hdc);
    auto source = state.get_bitmap(stream.bitmap);
    if (!dc || dc->type != 1 || !source || source->dib_bpp != 32 ||
        from.right > source->width || from.bottom > source->height ||
        dc->sel_bmp == source->handle) return 0;
    flush_batch(tf, hdc);
    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst, use_alpha) || (dst.bmp && dst.bmp->dib_bits_va && dst.bmp->dib_bpp != 32)) {
        static const bool trace = std::getenv("WINDROID_TRACE_GDI") != nullptr;
        if (trace) {
            std::fprintf(stderr, "[GDI] DrawStream reject dst bmp=%p bpp=%u bits=0x%llx vp=(%d,%d) win=(%d,%d)\n",
                static_cast<void*>(dst.bmp.get()), dst.bmp ? dst.bmp->dib_bpp : 0u,
                static_cast<unsigned long long>(dst.bmp ? dst.bmp->dib_bits_va : 0),
                dc->vp_org_x, dc->vp_org_y, dc->win_org_x, dc->win_org_y);
        }
        return 0;
    }

    const int ox = dc->vp_org_x - dc->win_org_x;
    const int oy = dc->vp_org_y - dc->win_org_y;
    const int dst_left = to.left + ox;
    const int dst_top = to.top + oy;
    const int dst_right = to.right + ox;
    const int dst_bottom = to.bottom + oy;
    const int left = std::max({0, dst_left, stream.clip.left + ox});
    const int top = std::max({0, dst_top, stream.clip.top + oy});
    const int right = std::min({dst.width, dst_right, stream.clip.right + ox});
    const int bottom = std::min({dst.height, dst_bottom, stream.clip.bottom + oy});
    if (left >= right || top >= bottom) return 1;
    source->sync_from_dib(use_alpha);
    if (source->pixels.size() != static_cast<size_t>(source->width) * source->height) return 0;
    for (int y = top; y < bottom; ++y) {
        int rel_y = y - dst_top;
        int sy = from.top + (exact_24 ? rel_y : map_draw_stream_coord(rel_y, int(dst_h), int(src_h), int(mt), int(mb), tile));
        const auto* row = source->pixels.data() + static_cast<size_t>(sy) * source->width;
        auto* out = dst.pixels + static_cast<size_t>(y) * dst.width;
        for (int x = left; x < right; ++x) {
            if (!dst.visible(x, y)) continue;
            int rel_x = x - dst_left;
            int sx = from.left + (exact_24 ? rel_x : map_draw_stream_coord(rel_x, int(dst_w), int(src_w), int(ml), int(mr), tile));
            uint32_t px = use_alpha ? draw_stream_over(row[sx], out[x]) : row[sx];
            out[x] = dst.bmp ? px : (px | 0xFF000000u);
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return 1;
}

NTSTATUS sys_NtGdiAlphaBlend(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0), arg_at(tf, 5));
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
    uint32_t sca = (bf >> 16) & 0xFFu;
    bool src_alpha = ((bf >> 24) & 0x01u) != 0;

    SurfaceTarget dst{}, src{};
    if (!resolve_dc_surface(dc_dst, dst) || !resolve_dc_surface(dc_src, src, src_alpha)) return 1;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return 1;
    dx += dc_dst->vp_org_x - dc_dst->win_org_x;
    dy += dc_dst->vp_org_y - dc_dst->win_org_y;
    sx += dc_src->vp_org_x - dc_src->win_org_x;
    sy += dc_src->vp_org_y - dc_src->win_org_y;

    if (sca == 0) return 1;
    const bool dib_alpha = dst.bmp && dst.bmp->dib_bits_va && dst.bmp->dib_bpp == 32;

    for (int py = 0; py < dh; ++py) {
        int ty = dy + py;
        if (ty < 0 || ty >= dst.height) continue;
        int src_y = sy + (py * sh) / dh;
        if (src_y < 0 || src_y >= src.height) continue;
        const uint32_t* srow = src.pixels + static_cast<size_t>(src_y) * src.width;
        uint32_t* drow = dst.pixels + static_cast<size_t>(ty) * dst.width;
        for (int px = 0; px < dw; ++px) {
            int tx = dx + px;
            if (tx < 0 || tx >= dst.width || !dst.visible(tx, ty)) continue;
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
                    uint32_t alpha = dib_alpha ? a + (drow[tx] >> 24) * inv / 255u : 255u;
                    drow[tx] = (alpha << 24) | (r << 16) | (g << 8) | b;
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

bool is_zero_width_control(uint32_t cp) {
    return (cp >= 0x200Bu && cp <= 0x200Fu) || (cp >= 0x202Au && cp <= 0x202Eu) ||
        (cp >= 0x2066u && cp <= 0x2069u) || cp == 0xFEFFu;
}

bool is_marlett_name(const std::string& name) {
    return name.size() == 7 && !strcasecmp(name.c_str(), "marlett");
}

void resolve_dc_font(GdiObject* dc, int& fh, int& weight, bool* symbol = nullptr) {
    fh = 14;
    weight = 400;
    if (symbol) *symbol = false;
    if (!dc) return;
    dc->sync_from_dc_attr();
    if (!dc->sel_font) return;
    if (auto* fobj = Win32kState::instance().get_gdi_object(dc->sel_font)) {
        fh = std::clamp(fobj->font_height, 10, 72);
        if (fobj->font_weight > 0) weight = fobj->font_weight;
        if (symbol) *symbol = is_marlett_name(fobj->font_name);
    }
}

int codepoint_advance(uint32_t cp, int fh, bool bold, bool symbol = false) {
    if (cp == '\r' || cp == '\n' || is_zero_width_control(cp)) return 0;
    if (cp == '\t') return FontEngine::instance().get_glyph(' ', fh).advance * 4;
    if (!symbol && ((cp >= 0x2E80u && cp <= 0x9FFFu) || (cp >= 0xF900u && cp <= 0xFAFFu) ||
        (cp >= 0xFF01u && cp <= 0xFF60u))) {
        return fh + (bold ? 1 : 0);
    }
    return FontEngine::instance().get_glyph(cp, fh, symbol).advance + (bold ? 1 : 0);
}

std::string utf16_to_visible_utf8(const uint16_t* w, size_t cwc) {
    std::string out;
    out.reserve(cwc * 2);
    for (size_t i = 0; i < cwc; ++i) {
        uint32_t cp = w[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < cwc &&
            w[i + 1] >= 0xDC00u && w[i + 1] <= 0xDFFFu) {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (w[++i] - 0xDC00u);
        }
        if (is_zero_width_control(cp)) continue;
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

int measure_utf16_extents(const uint16_t* w, size_t cwc, int fh, bool bold,
    uint32_t dx_max, uint32_t* pc_ch, uint32_t* pdx_out, bool symbol = false) {
    int cum = 0;
    uint32_t fit = 0;
    bool exceeded = false;
    for (size_t i = 0; i < cwc; ) {
        size_t step = 1;
        uint32_t cp = w[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < cwc &&
            w[i + 1] >= 0xDC00u && w[i + 1] <= 0xDFFFu) {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (w[i + 1] - 0xDC00u);
            step = 2;
        }
        cum += codepoint_advance(cp, fh, bold, symbol);
        if (pdx_out) {
            pdx_out[i] = static_cast<uint32_t>(cum);
            if (step == 2) pdx_out[i + 1] = static_cast<uint32_t>(cum);
        }
        if (pc_ch && !exceeded) {
            if (static_cast<uint32_t>(cum) <= dx_max) fit = static_cast<uint32_t>(i + step);
            else exceeded = true;
        }
        i += step;
    }
    if (pc_ch) *pc_ch = fit;
    return cum;
}

struct GdiTextState {
    uint32_t fg;
    uint32_t bg;
    uint32_t align;
    int32_t mode;
    uint64_t font;
};

bool text_out(GdiObject* dc, int pos_x, int pos_y, uint32_t opts, const int32_t* rc,
    uint64_t pwsz, int cwc, const GdiTextState* saved) {
    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst)) return false;
    GdiTextState state = saved ? *saved : GdiTextState{dc->text_color, dc->bk_color,
        dc->text_align, dc->bk_mode, dc->sel_font};
    int64_t ox = int64_t(dc->vp_org_x) - dc->win_org_x;
    int64_t oy = int64_t(dc->vp_org_y) - dc->win_org_y;
    int x = std::clamp<int64_t>(ox + pos_x, -0x4000000, 0x3ffffff);
    int y = std::clamp<int64_t>(oy + pos_y, -0x4000000, 0x3ffffff);

    GdiRect bound{};
    if ((opts & 6u) && rc) {
        bound.left = std::clamp<int64_t>(rc[0] + ox, 0, dst.width);
        bound.top = std::clamp<int64_t>(rc[1] + oy, 0, dst.height);
        bound.right = std::clamp<int64_t>(rc[2] + ox, 0, dst.width);
        bound.bottom = std::clamp<int64_t>(rc[3] + oy, 0, dst.height);
    }
    if ((opts & 2u) && rc) {
        for (int py = bound.top; py < bound.bottom; ++py) {
            uint32_t* row = dst.pixels + static_cast<size_t>(py) * dst.width;
            for (int px = bound.left; px < bound.right; ++px)
                if (dst.visible(px, py)) row[px] = state.bg;
        }
    }

    if (pwsz > 0x10000ULL && cwc > 0 && cwc <= 4096) {
        const auto* w = reinterpret_cast<const uint16_t*>(pwsz);
        std::string txt = utf16_to_visible_utf8(w, static_cast<size_t>(cwc));

        GdiClip clipped;
        const GdiClip* clip = dst.clip.get();
        if ((opts & 4u) && rc) {
            if (clip) {
                for (auto part : clip->parts) clipped.add(part.intersect(bound));
            } else {
                clipped.add(bound);
            }
            clip = &clipped;
        }
        int fh = 14;
        bool bold = false;
        bool symbol = false;
        if (state.font) {
            if (auto* fobj = Win32kState::instance().get_gdi_object(state.font)) {
                fh = std::clamp(fobj->font_height, 10, 72);
                bold = (fobj->font_weight >= 600);
                symbol = is_marlett_name(fobj->font_name);
            }
        }
        int tw = measure_utf16_extents(w, static_cast<size_t>(cwc), fh, bold, 0, nullptr, nullptr, symbol);
        uint32_t halign = state.align & 6u;
        if (halign == 6u) x -= tw / 2;
        else if (halign == 2u) x -= tw;
        if (state.mode == 2 && !(opts & 0x0002u)) {
            int x0 = std::max(0, x);
            int y0 = std::max(0, y);
            int x1 = std::min(dst.width, x + tw);
            int y1 = std::min(dst.height, y + fh + 2);
            for (int py = y0; py < y1; ++py) {
                uint32_t* row = dst.pixels + static_cast<size_t>(py) * dst.width;
                for (int px = x0; px < x1; ++px) if (!clip || clip->contains(px, py)) row[px] = state.bg;
            }
        }
        FontEngine::instance().draw_text_line(
            dst.pixels, dst.width, dst.height, x, y, txt, fh, state.fg, bold, false, clip, symbol);
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return true;
}

NTSTATUS sys_NtGdiExtTextOutW(TrapFrame& tf) {
    int x = static_cast<int>(arg_at(tf, 1));
    int y = static_cast<int>(arg_at(tf, 2));
    uint32_t opts = static_cast<uint32_t>(arg_at(tf, 3));
    const auto* rc = reinterpret_cast<const int32_t*>(arg_at(tf, 4));
    uint64_t pwsz = arg_at(tf, 5);
    int cwc = static_cast<int>(arg_at(tf, 6));
    if ((opts & 6u) && rc && !readable_user_buffer(rc, 16)) return 0;
    if (pwsz > 0x10000ULL && cwc > 0 && cwc <= 4096 &&
        !readable_user_buffer(reinterpret_cast<const void*>(pwsz),
            static_cast<size_t>(cwc) * 2)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    return text_out(dc, x, y, opts, rc, pwsz, cwc, nullptr);
}

NTSTATUS sys_NtGdiHfontCreate(TrapFrame& tf) {
    const auto* lf = reinterpret_cast<const uint8_t*>(arg_at(tf, 0));
    if (lf && !readable_user_buffer(lf, 92)) return 0;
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
    if (entry && !writable_user_buffer(entry, 24)) return 0;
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
    if (!buf || cj < 60 || !writable_user_buffer(buf, cj)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTextMetricsW invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    std::memset(buf, 0, cj);
    int fh = 14, weight = 400;
    resolve_dc_font(dc, fh, weight);
    int32_t tmHeight = fh + 2;
    int32_t tmDescent = std::max(2, (tmHeight * 20 + 50) / 100);
    int32_t tmAscent = tmHeight - tmDescent;
    int32_t tmInternalLead = std::max(1, tmHeight / 8);
    int32_t tmExternalLead = 0;
    int32_t tmAveCharWidth = std::max(4, FontEngine::instance().get_glyph('x', fh).advance);
    int32_t tmMaxCharWidth = std::max(tmAveCharWidth, FontEngine::instance().get_glyph(0x4E2Du, fh).advance);
    int32_t tmWeight = weight;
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
    if (!psize || !writable_user_buffer(psize, 8)) return 0;
    const bool read_text = pwsz > 0x10000ULL && cwc > 0 && cwc <= 4096;
    if (read_text && !readable_user_buffer(reinterpret_cast<const void*>(pwsz),
        static_cast<size_t>(cwc) * 2)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int fh = 14, weight = 400;
    bool symbol = false;
    resolve_dc_font(dc, fh, weight, &symbol);
    if (cwc <= 0) {
        psize[0] = 0;
    } else if (read_text) {
        psize[0] = measure_utf16_extents(reinterpret_cast<const uint16_t*>(pwsz),
            static_cast<size_t>(cwc), fh, weight >= 600, 0, nullptr, nullptr, symbol);
    } else {
        psize[0] = cwc * std::max(4, fh / 2);
    }
    psize[1] = fh + 2;
    return 1;
}

NTSTATUS sys_NtGdiGetTextExtentExW(TrapFrame& tf) {
    uint64_t pwsz = arg_at(tf, 1);
    ULONG cwc = static_cast<ULONG>(arg_at(tf, 2));
    ULONG dx_max = static_cast<ULONG>(arg_at(tf, 3));
    auto* pc_ch = reinterpret_cast<uint32_t*>(arg_at(tf, 4));
    auto* pdx_out = reinterpret_cast<uint32_t*>(arg_at(tf, 5));
    auto* psize = reinterpret_cast<int32_t*>(arg_at(tf, 6));
    const bool measure = pwsz > 0x10000ULL && cwc > 0 && cwc <= 4096;
    if (pc_ch && !writable_user_buffer(pc_ch, 4)) return 0;
    if (psize && !writable_user_buffer(psize, 8)) return 0;
    if (pdx_out && cwc > 0 && cwc <= 4096 &&
        !writable_user_buffer(pdx_out, static_cast<size_t>(cwc) * 4)) return 0;
    if (measure && !readable_user_buffer(reinterpret_cast<const void*>(pwsz),
        static_cast<size_t>(cwc) * 2)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int fh = 14, weight = 400;
    bool symbol = false;
    resolve_dc_font(dc, fh, weight, &symbol);
    int total_w = 0;
    if (cwc == 0) {
        if (pc_ch) *pc_ch = 0;
    } else if (measure) {
        total_w = measure_utf16_extents(reinterpret_cast<const uint16_t*>(pwsz),
            static_cast<size_t>(cwc), fh, weight >= 600, dx_max, pc_ch, pdx_out, symbol);
    } else {
        int adv = std::max(4, fh / 2);
        total_w = static_cast<int>(cwc) * adv;
        if (pc_ch) *pc_ch = std::min<uint32_t>(cwc, dx_max / static_cast<uint32_t>(adv));
        if (pdx_out && cwc <= 4096) {
            for (ULONG i = 0; i < cwc; ++i) pdx_out[i] = static_cast<uint32_t>((i + 1) * adv);
        }
    }
    if (psize) {
        psize[0] = total_w;
        psize[1] = fh + 2;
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
    uint32_t rop = static_cast<uint32_t>(arg_at(tf, 1));
    const auto* poly = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 3));
    if (!poly || count == 0 || count > 4096 ||
        !readable_user_buffer(poly, static_cast<size_t>(count) * 24)) return 1;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));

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
        // real GDI brush fills zero alpha on 32bpp DIB sections
        if (dst.bmp && dst.bmp->dib_bits_va && dst.bmp->dib_bpp == 32) {
            col &= 0x00FFFFFFu;
        }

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
            for (int x = x0; x < x1; ++x) if (dst.visible(x, y)) row[x] = col;
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return 1;
}

uint32_t resolve_dc_pen_argb(GdiObject* dc) {
    if (!dc) return 0xFF000000u;
    if (dc->sel_pen == Win32kState::instance().get_stock_object(19)) {
        return dc->dc_pen_color;
    }
    if (dc->sel_pen != 0) {
        if (auto* pen = Win32kState::instance().get_gdi_object(dc->sel_pen)) {
            return pen->color;
        }
    }
    return 0xFF000000u;
}

bool clip_line_to_rect(int64_t& x0, int64_t& y0, int64_t& x1, int64_t& y1, int w, int h) {
    if (w <= 0 || h <= 0) return false;
    double dx = static_cast<double>(x1 - x0);
    double dy = static_cast<double>(y1 - y0);
    double t0 = 0.0;
    double t1 = 1.0;
    auto clip = [&](double p, double q) -> bool {
        if (p == 0.0) return q >= 0.0;
        double r = q / p;
        if (p < 0.0) {
            if (r > t1) return false;
            if (r > t0) t0 = r;
        } else {
            if (r < t0) return false;
            if (r < t1) t1 = r;
        }
        return true;
    };
    if (!clip(-dx, static_cast<double>(x0)) ||
        !clip(dx, static_cast<double>((w - 1) - x0)) ||
        !clip(-dy, static_cast<double>(y0)) ||
        !clip(dy, static_cast<double>((h - 1) - y0))) {
        return false;
    }
    int64_t nx0 = x0 + static_cast<int64_t>(t0 * dx);
    int64_t ny0 = y0 + static_cast<int64_t>(t0 * dy);
    int64_t nx1 = x0 + static_cast<int64_t>(t1 * dx);
    int64_t ny1 = y0 + static_cast<int64_t>(t1 * dy);
    x0 = std::clamp<int64_t>(nx0, 0, w - 1);
    y0 = std::clamp<int64_t>(ny0, 0, h - 1);
    x1 = std::clamp<int64_t>(nx1, 0, w - 1);
    y1 = std::clamp<int64_t>(ny1, 0, h - 1);
    return true;
}

void draw_line_clipped(const SurfaceTarget& dst, int64_t x0, int64_t y0, int64_t x1, int64_t y1,
    uint32_t col, bool skip_last = false) {
    const int64_t end_x = x1;
    const int64_t end_y = y1;
    if (!clip_line_to_rect(x0, y0, x1, y1, dst.width, dst.height)) return;
    int64_t dx = x1 >= x0 ? (x1 - x0) : (x0 - x1);
    int64_t dy = y1 >= y0 ? (y1 - y0) : (y0 - y1);
    int64_t sx = (x0 < x1) ? 1 : -1;
    int64_t sy = (y0 < y1) ? 1 : -1;
    int64_t err = dx - dy;
    for (;;) {
        if (skip_last && x0 == end_x && y0 == end_y) break;
        int px = static_cast<int>(x0);
        int py = static_cast<int>(y0);
        if (px >= 0 && px < dst.width && py >= 0 && py < dst.height && dst.visible(px, py)) {
            dst.pixels[static_cast<size_t>(py) * dst.width + px] = col;
        }
        if (x0 == x1 && y0 == y1) break;
        int64_t e2 = err * 2;
        if (e2 > -dy) { err -= dy; x0 += sx; }
        if (e2 < dx) { err += dx; y0 += sy; }
    }
}

NTSTATUS sys_NtGdiPolyPolyDraw(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t ppt_va = arg_at(tf, 1);
    uint64_t pcpt_va = arg_at(tf, 2);
    uint32_t ccpt = static_cast<uint32_t>(arg_at(tf, 3));
    int32_t func = static_cast<int32_t>(arg_at(tf, 4));
    if (func != 1 && func != 2) {
        std::fprintf(stderr, "[GDI] unsupported PolyPolyDraw iFunc=%d\n", func);
        return 0;
    }
    if (!dc || ccpt == 0 || ccpt > 4096 || !dib_readable(pcpt_va, static_cast<size_t>(ccpt) * 4)) {
        return 0;
    }

    std::vector<uint32_t> counts(ccpt);
    std::memcpy(counts.data(), reinterpret_cast<const void*>(pcpt_va), static_cast<size_t>(ccpt) * 4);
    size_t total = 0;
    for (uint32_t c : counts) {
        if (c < 2 || c > 65536 - total) return 0;
        total += c;
    }
    if (!dib_readable(ppt_va, total * 8)) return 0;

    std::vector<int32_t> pts(total * 2);
    std::memcpy(pts.data(), reinterpret_cast<const void*>(ppt_va), total * 8);

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst, true)) return 1;

    bool is_dib32 = dst.bmp && dst.bmp->dib_bits_va && dst.bmp->dib_bpp == 32;
    uint32_t pen_col = resolve_dc_pen_argb(dc);
    bool draw_pen = (pen_col >> 24) != 0;
    if (is_dib32) pen_col &= 0x00FFFFFFu;

    uint32_t brush_col = resolve_dc_brush_argb(dc);
    bool draw_brush = (func == 1) && ((brush_col >> 24) != 0);
    if (is_dib32) brush_col &= 0x00FFFFFFu;

    int64_t ox = static_cast<int64_t>(dc->vp_org_x) - dc->win_org_x;
    int64_t oy = static_cast<int64_t>(dc->vp_org_y) - dc->win_org_y;

    if (draw_brush) {
        int64_t min_y = dst.height;
        int64_t max_y = -1;
        for (size_t i = 0; i < total; ++i) {
            int64_t py = static_cast<int64_t>(pts[i * 2 + 1]) + oy;
            min_y = std::min(min_y, py);
            max_y = std::max(max_y, py);
        }
        int y0 = static_cast<int>(std::max<int64_t>(0, min_y));
        int y1 = static_cast<int>(std::min<int64_t>(dst.height - 1, max_y));
        std::vector<int32_t> xs;
        for (int y = y0; y <= y1; ++y) {
            xs.clear();
            size_t base = 0;
            for (uint32_t c : counts) {
                for (uint32_t j = 0; j < c; ++j) {
                    size_t a = base + j;
                    size_t b = base + ((j + 1) % c);
                    double ax = static_cast<double>(pts[a * 2] + ox);
                    double ay = static_cast<double>(pts[a * 2 + 1] + oy);
                    double bx = static_cast<double>(pts[b * 2] + ox);
                    double by = static_cast<double>(pts[b * 2 + 1] + oy);
                    if ((ay <= y && by > y) || (by <= y && ay > y)) {
                        double t = (static_cast<double>(y) - ay) / (by - ay);
                        xs.push_back(static_cast<int32_t>(ax + t * (bx - ax)));
                    }
                }
                base += c;
            }
            std::sort(xs.begin(), xs.end());
            uint32_t* row = dst.pixels + static_cast<size_t>(y) * dst.width;
            for (size_t k = 0; k + 1 < xs.size(); k += 2) {
                int sx = std::max(0, xs[k]);
                int ex = std::min(dst.width, xs[k + 1]);
                for (int x = sx; x < ex; ++x) if (dst.visible(x, y)) row[x] = brush_col;
            }
        }
    }

    if (draw_pen) {
        size_t base = 0;
        for (uint32_t c : counts) {
            for (uint32_t j = 0; j + 1 < c; ++j) {
                size_t a = base + j;
                size_t b = base + j + 1;
                draw_line_clipped(dst,
                    static_cast<int64_t>(pts[a * 2]) + ox,
                    static_cast<int64_t>(pts[a * 2 + 1]) + oy,
                    static_cast<int64_t>(pts[b * 2]) + ox,
                    static_cast<int64_t>(pts[b * 2 + 1]) + oy,
                    pen_col, func == 2 && j + 2 == c);
            }
            if (func == 1 && c >= 2) {
                size_t a = base + c - 1;
                size_t b = base;
                draw_line_clipped(dst,
                    static_cast<int64_t>(pts[a * 2]) + ox,
                    static_cast<int64_t>(pts[a * 2 + 1]) + oy,
                    static_cast<int64_t>(pts[b * 2]) + ox,
                    static_cast<int64_t>(pts[b * 2 + 1]) + oy, pen_col);
            }
            base += c;
        }
    }

    if (dst.bmp) dst.bmp->sync_to_dib();
    return 1;
}

NTSTATUS sys_NtGdiGetRealizationInfo(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t out_va = arg_at(tf, 1);
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetRealizationInfo invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    if (out_va <= 0x10000ULL) {
        if (out_va) {
            std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetRealizationInfo invalid pointer 0x%llx\n",
                static_cast<unsigned long long>(out_va));
        }
        return 0;
    }
    auto* out = reinterpret_cast<uint32_t*>(out_va);
    if (!readable_user_buffer(out, 4)) return 0;
    uint32_t sz = out[0];
    const size_t write_span = sz >= 24 ? 24 : (sz >= 16 ? 16 : 12);
    if (!writable_user_buffer(out, write_span)) return 0;
    if (sz >= 16) {
        out[1] = 3; // RI_TECH_SCALABLE | RI_TECH_BITMAP
        out[2] = 1;
        out[3] = dc->sel_font ? static_cast<uint32_t>(dc->sel_font & 0xFFFFu) : 1u;
        if (sz >= 24) {
            out[4] = 1;
            out[5] = 0;
        }
    } else {
        out[0] = 1;
        out[1] = 1;
        out[2] = 0;
    }
    return 1;
}

NTSTATUS sys_NtGdiGetDCforBitmap(TrapFrame& /*tf*/) { return 0; }
NTSTATUS sys_NtGdiGetDCDpiScaleValue(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtGdiGetTextCharsetInfo(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTextCharsetInfo invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 1;
    }
    uint64_t sig_va = arg_at(tf, 1);
    if (sig_va) {
        if (sig_va <= 0x10000ULL) {
            std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTextCharsetInfo invalid pointer 0x%llx\n",
                static_cast<unsigned long long>(sig_va));
            return 1;
        }
        if (!writable_user_buffer(reinterpret_cast<void*>(sig_va), 24)) return 1;
        std::memset(reinterpret_cast<void*>(sig_va), 0, 24);
    }
    return 134;
}

NTSTATUS sys_NtGdiGetDCObject(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t obj_type = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t out = 0;
    if (dc) {
        dc->sync_from_dc_attr();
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
        if (!obj || obj->type != 0x0A) return 0;
        if (!pv) return 92;
        if (cb < 92 || !writable_user_buffer(pv, 92)) return 0;
        std::memset(pv, 0, 92);
        int32_t h = -std::max(10, obj->font_height);
        int32_t w = obj->font_weight;
        std::memcpy(pv + 0, &h, 4);
        std::memcpy(pv + 16, &w, 4);
        pv[23] = 1;
        std::string name = !obj->font_name.empty() ? obj->font_name : "Segoe UI";
        for (size_t i = 0; i < name.size() && i < 31; ++i) {
            uint16_t ch = static_cast<uint8_t>(name[i]);
            std::memcpy(pv + 28 + i * 2, &ch, 2);
        }
        return 92;
    }
    if (type == 0x05) {
        auto bmp = Win32kState::instance().get_bitmap(hobj);
        if (!bmp) return 0;
        if (!pv) return 32;
        const ULONG size = cb >= 104 && bmp->rgb_dib ? 104 : 32;
        if (cb < size || !writable_user_buffer(pv, size)) return 0;
        std::memset(pv, 0, size);
        int32_t bw = bmp->width;
        int32_t bh = bmp->height;
        uint16_t planes = 1, bpp = static_cast<uint16_t>(bmp->dib_bpp);
        int32_t wb = bpp == 1 ? ((bw + 15) / 16) * 2 : ((bw * bpp + 31) / 32) * 4;
        std::memcpy(pv + 4, &bw, 4);
        std::memcpy(pv + 8, &bh, 4);
        std::memcpy(pv + 12, &wb, 4);
        std::memcpy(pv + 16, &planes, 2);
        std::memcpy(pv + 18, &bpp, 2);
        std::memcpy(pv + 24, &bmp->dib_bits_va, 8);
        if (size == 104) {
            const DibHeader info{40, bw, bmp->dib_top_down ? -bh : bh, planes, bpp,
                0, static_cast<uint32_t>(wb * bh), bmp->dib_x_ppm, bmp->dib_y_ppm,
                bmp->dib_colors, bmp->dib_important};
            std::memcpy(pv + 32, &info, sizeof(info));
        }
        return size;
    }
    if (type == 0x10) {
        if (!obj || obj->type != 0x10) return 0;
        if (!pv) return 16;
        if (cb < 16 || !writable_user_buffer(pv, 16)) return 0;
        std::memset(pv, 0, 16);
        uint32_t cr = ((obj->color & 0xFFu) << 16) | (obj->color & 0xFF00u) | ((obj->color >> 16) & 0xFFu);
        std::memcpy(pv + 4, &cr, 4);
        return 16;
    }
    if (type == 0x30) {
        if (!obj || obj->type != 0x30) return 0;
        if (!pv) return 16;
        if (cb < 16 || !writable_user_buffer(pv, 16)) return 0;
        std::memset(pv, 0, 16);
        uint32_t style = ((obj->color >> 24) == 0) ? 5u : 0u;
        uint32_t width = obj->width > 0 ? static_cast<uint32_t>(obj->width) : 1u;
        uint32_t cr = ((obj->color & 0xFFu) << 16) | (obj->color & 0xFF00u) | ((obj->color >> 16) & 0xFFu);
        std::memcpy(pv + 0, &style, 4);
        std::memcpy(pv + 4, &width, 4);
        std::memcpy(pv + 12, &cr, 4);
        return 16;
    }
    return 0;
}

NTSTATUS sys_NtGdiGetTextFaceW(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTextFaceW invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 1));
    uint64_t buf_va = arg_at(tf, 2);
    const char16_t face[] = u"Segoe UI";
    uint32_t need = 9;
    if (buf_va && buf_va <= 0x10000ULL) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTextFaceW invalid pointer 0x%llx\n",
            static_cast<unsigned long long>(buf_va));
        return 0;
    }
    if (buf_va > 0x10000ULL && count > 0) {
        uint32_t n = std::min(count - 1, need - 1);
        if (!writable_user_buffer(reinterpret_cast<void*>(buf_va),
            (static_cast<size_t>(n) + 1) * 2)) return 0;
        std::memcpy(reinterpret_cast<void*>(buf_va), face, n * 2);
        uint16_t nul = 0;
        std::memcpy(reinterpret_cast<uint8_t*>(buf_va) + n * 2, &nul, 2);
        return static_cast<NTSTATUS>(n + 1);
    }
    return static_cast<NTSTATUS>(need);
}

NTSTATUS sys_NtGdiGetOutlineTextMetricsInternalW(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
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
    uint32_t copy_len = std::min<uint32_t>(cb, total);
    if (!writable_user_buffer(buf, copy_len)) return 0;

    int fh = 14, weight = 400;
    resolve_dc_font(dc, fh, weight);
    std::vector<uint8_t> tmp(total, 0);
    std::memcpy(tmp.data() + 0, &total, 4);
    int32_t tmHeight = fh + 2;
    int32_t tmDescent = std::max(2, (tmHeight * 20 + 50) / 100);
    int32_t tmAscent = tmHeight - tmDescent;
    int32_t tmIntLead = std::max(1, tmHeight / 8);
    int32_t tmAve = std::max(4, FontEngine::instance().get_glyph('x', fh).advance);
    int32_t tmMax = std::max(tmAve, FontEngine::instance().get_glyph(0x4E2Du, fh).advance);
    int32_t tmWeight = weight, dpi = 96;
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
    int32_t ascent = tmAscent, descent = -tmDescent;
    int32_t cap_h = std::max(1, tmAscent * 85 / 100);
    int32_t x_h = std::max(1, tmAscent * 60 / 100);
    int32_t box[4] = {0, -tmDescent, tmMax, tmAscent};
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
    std::memcpy(buf, tmp.data(), copy_len);
    return copy_len;
}
NTSTATUS sys_NtGdiGetCharWidthInfo(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetCharWidthInfo invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    auto* info = reinterpret_cast<int32_t*>(arg_at(tf, 1));
    if (!info || !writable_user_buffer(info, 12)) return 0;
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
    if (chars && !readable_user_buffer(chars, static_cast<size_t>(count) * 2)) return 0;
    if (!writable_user_buffer(buf, static_cast<size_t>(count) * 12)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    bool is_int = (flags & 1u) != 0;
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int px_h = 14, weight = 400;
    resolve_dc_font(dc, px_h, weight);
    const bool bold = weight >= 600;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t cp = chars ? chars[i] : (first + i);
        int adv = 0;
        if (is_zero_width_control(cp) || cp == '\r' || cp == '\n') {
            adv = 0;
        } else if (cp >= 0x20u && cp < 0x7Fu) {
            adv = FontEngine::instance().get_glyph(cp, px_h).advance + (bold ? 1 : 0);
        } else {
            adv = ((cp >= 0x1100u) ? px_h : std::max(4, px_h * 55 / 100)) + (bold ? 1 : 0);
        }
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

struct RegionHeader {
    uint32_t size;
    uint32_t type;
    uint32_t count;
    uint32_t bytes;
    GdiRect box;
};
static_assert(sizeof(RegionHeader) == 32);

constexpr size_t max_region_rects = 4096;

bool region_bands(GdiClip& clip) {
    auto& rects = clip.parts;
    if (rects.size() > max_region_rects) return false;
    std::vector<int32_t> edges;
    for (auto rc : rects) {
        if (rc.empty() || !valid_region_box(rc)) return false;
        edges.push_back(rc.top);
        edges.push_back(rc.bottom);
    }
    std::sort(edges.begin(), edges.end());
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
    std::sort(rects.begin(), rects.end(), [](auto a, auto b) {
        return a.left < b.left;
    });
    std::vector<GdiRect> bands;
    std::vector<GdiRect> row;
    size_t last = 0;
    for (size_t i = 1; i < edges.size(); ++i) {
        auto top = edges[i - 1];
        auto bottom = edges[i];
        row.clear();
        for (auto rc : rects) {
            if (rc.top > top || rc.bottom < bottom) continue;
            if (!row.empty() && row.back().right > rc.left) return false;
            if (!row.empty() && row.back().right == rc.left)
                row.back().right = rc.right;
            else
                row.push_back({rc.left, top, rc.right, bottom});
        }
        if (row.empty()) continue;
        if (std::equal(bands.begin() + last, bands.end(), row.begin(), row.end(),
            [](auto a, auto b) {
                return a.bottom == b.top && a.left == b.left && a.right == b.right;
            })) {
            for (size_t j = last; j < bands.size(); ++j) bands[j].bottom = bottom;
        } else {
            if (bands.size() + row.size() > max_region_rects) return false;
            last = bands.size();
            bands.insert(bands.end(), row.begin(), row.end());
        }
    }
    rects = std::move(bands);
    return true;
}

NTSTATUS region_error(TrapFrame& tf, ULONG error = 87) {
    if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = error;
    return 0;
}

NTSTATUS sys_NtGdiExtCreateRegion(TrapFrame& tf) {
    uint32_t len = arg_at(tf, 1);
    auto* data = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    RegionHeader header{};
    if (arg_at(tf, 0) || len < sizeof(header)
        || len > sizeof(header) + max_region_rects * sizeof(GdiRect)
        || !readable_user_buffer(data, len))
        return region_error(tf);
    std::memcpy(&header, data, sizeof(header));
    size_t bytes = size_t(header.count) * sizeof(GdiRect);
    if (header.size != sizeof(header) || header.type != 1 || header.count > max_region_rects
        || (header.bytes && header.bytes != bytes) || bytes > len - sizeof(header))
        return region_error(tf);
    auto clip = std::make_shared<GdiClip>();
    clip->parts.resize(header.count);
    if (bytes) std::memcpy(clip->parts.data(), data + sizeof(header), bytes);
    if (!region_bands(*clip)) return region_error(tf);
    GdiRect box{};
    clip->complexity(box);
    if (std::memcmp(&box, &header.box, sizeof(box))) return region_error(tf);
    GdiObject rgn{};
    rgn.type = 4;
    rgn.set_region(std::move(clip));
    tf.x[0] = Win32kState::instance().create_gdi_object(rgn);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiGetRegionData(TrapFrame& tf) {
    auto* rgn = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!rgn || rgn->type != 4) return region_error(tf, 6);
    auto current = rgn->region();
    if (!current) return region_error(tf);
    GdiClip clip = *current;
    if (!region_bands(clip)) return region_error(tf);
    uint32_t count = clip.parts.size();
    uint32_t bytes = count * sizeof(GdiRect);
    uint32_t needed = sizeof(RegionHeader) + bytes;
    auto* data = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    if (!data) return needed;
    if (uint32_t(arg_at(tf, 1)) < needed || !writable_user_buffer(data, needed))
        return region_error(tf);
    RegionHeader header{sizeof(RegionHeader), 1, count, bytes, {}};
    clip.complexity(header.box);
    std::memcpy(data, &header, sizeof(header));
    if (bytes) std::memcpy(data + sizeof(header), clip.parts.data(), bytes);
    return needed;
}

NTSTATUS sys_NtGdiCreateRectRgn(TrapFrame& tf) {
    GdiObject rgn{};
    rgn.type = 0x04;
    if (!rgn.set_region_rect(int32_t(arg_at(tf, 0)), int32_t(arg_at(tf, 1)),
        int32_t(arg_at(tf, 2)), int32_t(arg_at(tf, 3)))) return 0;
    tf.x[0] = Win32kState::instance().create_gdi_object(rgn);
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiGetDCDword(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDCDword invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    uint32_t attr = static_cast<uint32_t>(arg_at(tf, 1));
    auto* out = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    if (!out || !writable_user_buffer(out, 4)) return 0;
    dc->sync_from_dc_attr();
    if (attr == 1) {
        *out = static_cast<uint32_t>(dc->bk_mode);
    } else {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDCDword unsupported attr %u\n", attr);
        *out = 0;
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

bool combine_clips(const GdiClip& a, const GdiClip& b, uint32_t mode, GdiClip& out) {
    out.parts.clear();
    if (mode == 5) {
        out = b;
        return region_bands(out);
    }
    auto diff = [](const GdiClip& base, const GdiClip& cut, GdiClip& dst) {
        dst = base;
        for (auto cr : cut.parts) {
            GdiClip next;
            for (auto pr : dst.parts) next.append_difference(pr, cr);
            dst = std::move(next);
            if (dst.parts.size() > max_region_rects) return false;
        }
        return true;
    };
    if (mode == 1) {
        for (auto ar : a.parts) {
            for (auto br : b.parts) {
                out.add(ar.intersect(br));
                if (out.parts.size() > max_region_rects) return false;
            }
        }
        return region_bands(out);
    }
    if (mode == 2) {
        GdiClip extra;
        if (!diff(b, a, extra)) return false;
        out = a;
        out.parts.insert(out.parts.end(), extra.parts.begin(), extra.parts.end());
        return region_bands(out);
    }
    if (mode == 3) {
        GdiClip ab, ba;
        if (!diff(a, b, ab) || !diff(b, a, ba)) return false;
        out = std::move(ab);
        out.parts.insert(out.parts.end(), ba.parts.begin(), ba.parts.end());
        return region_bands(out);
    }
    if (mode == 4) {
        if (!diff(a, b, out)) return false;
        return region_bands(out);
    }
    return false;
}

NTSTATUS sys_NtGdiCombineRgn(TrapFrame& tf) {
    auto& state = Win32kState::instance();
    auto* dst = state.get_gdi_object(arg_at(tf, 0));
    auto* src1 = state.get_gdi_object(arg_at(tf, 1));
    uint32_t mode = static_cast<uint32_t>(arg_at(tf, 3));
    if (!dst || dst->type != 4 || !src1 || src1->type != 4) return 0;
    auto c1 = src1->region();
    if (!c1) return 0;
    GdiClip out;
    if (mode == 5) {
        if (!combine_clips(*c1, *c1, 5, out)) return 0;
    } else {
        auto* src2 = state.get_gdi_object(arg_at(tf, 2));
        if (!src2 || src2->type != 4) return 0;
        auto c2 = src2->region();
        if (!c2 || !combine_clips(*c1, *c2, mode, out)) return 0;
    }
    GdiRect box{};
    int kind = out.complexity(box);
    dst->set_region(std::make_shared<GdiClip>(std::move(out)));
    return kind;
}

GdiClip dc_clip(GdiObject* dc) {
    GdiClip visible;
    auto bounds = dc->surface_bounds();
    if (auto clip = dc->clip()) {
        for (auto part : clip->parts) visible.add(bounds.intersect(part));
    } else {
        visible.add(bounds);
    }
    return visible;
}

int set_dc_clip(GdiObject* dc, GdiClip clip) {
    if (clip.parts.size() > 256) return 0;
    GdiRect box{};
    int result = clip.complexity(box);
    dc->set_clip(std::make_shared<const GdiClip>(std::move(clip)));
    return result;
}

GdiRect offset_clip(GdiRect rc, int64_t dx, int64_t dy) {
    auto offset = [](int64_t v) {
        return static_cast<int32_t>(std::clamp<int64_t>(v, INT32_MIN, INT32_MAX));
    };
    return {offset(rc.left + dx), offset(rc.top + dy), offset(rc.right + dx), offset(rc.bottom + dy)};
}

int clip_rect(TrapFrame& tf, bool exclude) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) return 0;
    dc->sync_from_dc_attr();
    GdiRect rc{int32_t(arg_at(tf, 1)), int32_t(arg_at(tf, 2)),
        int32_t(arg_at(tf, 3)), int32_t(arg_at(tf, 4))};
    rc = offset_clip(rc, int64_t(dc->vp_org_x) - dc->win_org_x,
        int64_t(dc->vp_org_y) - dc->win_org_y);
    GdiClip next;
    auto current = dc_clip(dc);
    for (auto part : current.parts) {
        if (exclude) next.append_difference(part, rc);
        else next.add(part.intersect(rc));
    }
    return set_dc_clip(dc, std::move(next));
}

NTSTATUS sys_NtGdiIntersectClipRect(TrapFrame& tf) {
    return clip_rect(tf, false);
}

NTSTATUS sys_NtGdiExcludeClipRect(TrapFrame& tf) {
    return clip_rect(tf, true);
}

NTSTATUS sys_NtGdiExtSelectClipRgn(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto& state = Win32kState::instance();
    auto* dc = state.get_gdi_object(arg_at(tf, 0));
    uint32_t mode = static_cast<uint32_t>(arg_at(tf, 2));
    if (!dc || dc->type != 1 || mode < 1 || mode > 5) return 0;
    auto handle = arg_at(tf, 1);
    if (!handle) {
        if (mode != 5) return 0;
        dc->set_clip(nullptr);
        return dc->surface_bounds().empty() ? 1 : 2;
    }
    auto* rgn = state.get_gdi_object(handle);
    if (!rgn || rgn->type != 4) return 0;
    auto bounds = dc->surface_bounds();
    auto clip = rgn->region();
    if (!clip) return 0;
    GdiClip src;
    for (auto part : clip->parts) src.add(part.intersect(bounds));
    GdiClip next;
    if (mode == 5) {
        next = std::move(src);
    } else {
        auto cur = dc_clip(dc);
        if (!combine_clips(cur, src, mode, next)) return 0;
    }
    return set_dc_clip(dc, std::move(next));
}

NTSTATUS sys_NtGdiGetRandomRgn(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto& state = Win32kState::instance();
    auto* dc = state.get_gdi_object(arg_at(tf, 0));
    auto* rgn = state.get_gdi_object(arg_at(tf, 1));
    if (!dc || dc->type != 1 || !rgn || rgn->type != 4) return -1;
    auto code = uint32_t(arg_at(tf, 2));
    if (code == 1) {
        auto clip = dc->clip();
        if (!clip) return 0;
        rgn->set_region(std::move(clip));
    } else if (code == 4) {
        GdiRect box{};
        if (dc->hwnd) {
            int result = state.system_region(dc->hwnd, box);
            if (result != 1) return result;
        } else {
            box = dc->surface_bounds();
            if (box.empty()) return 0;
        }
        if (!rgn->set_region_rect(box.left, box.top, box.right, box.bottom)) return -1;
    } else {
        return 0;
    }
    return 1;
}

bool writable_rect(uint64_t out) {
    if (out < 0x10000 || out > 0x00007FFFFFFF0000ULL - sizeof(GdiRect)) return false;
    auto& vm = VirtualMemoryManager::instance();
    VmRegion region{};
    if (vm.query(out, region) != STATUS_SUCCESS || !(region.state & MEM_COMMIT) ||
        region.protect & 0x100 || !(vm.nt_protect_to_posix(region.protect) & PROT_WRITE) ||
        out < region.base || out - region.base >= region.size ||
        region.size - (out - region.base) < sizeof(GdiRect)) return false;
    return true;
}

NTSTATUS sys_NtGdiGetRgnBox(TrapFrame& tf) {
    auto* rgn = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t out = arg_at(tf, 1);
    if (!rgn || rgn->type != 4 || !writable_rect(out)) return 0;
    auto clip = rgn->region();
    if (!clip) return 0;
    GdiRect box{};
    int result = clip->complexity(box);
    std::memcpy(reinterpret_cast<void*>(out), &box, sizeof(box));
    return result;
}

NTSTATUS sys_NtGdiSetRectRgn(TrapFrame& tf) {
    auto* rgn = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!rgn || rgn->type != 4) return 0;
    return rgn->set_region_rect(int32_t(arg_at(tf, 1)), int32_t(arg_at(tf, 2)),
        int32_t(arg_at(tf, 3)), int32_t(arg_at(tf, 4)));
}

NTSTATUS sys_NtGdiEqualRgn(TrapFrame& tf) {
    const uint64_t h1 = arg_at(tf, 0);
    const uint64_t h2 = arg_at(tf, 1);
    auto* r1 = Win32kState::instance().get_gdi_object(h1);
    auto* r2 = Win32kState::instance().get_gdi_object(h2);
    if (!r1 || !r2 || r1->type != 4 || r2->type != 4) return 0;
    if (h1 == h2) return 1;
    auto c1 = r1->region();
    auto c2 = r2->region();
    if (!c1 || !c2) return (!c1 && !c2) ? 1 : 0;
    GdiRect b1{}, b2{};
    int k1 = c1->complexity(b1);
    int k2 = c2->complexity(b2);
    if (k1 != k2) return 0;
    if (k1 == 1) return 1;
    if (b1.left != b2.left || b1.top != b2.top || b1.right != b2.right || b1.bottom != b2.bottom)
        return 0;
    if (c1->parts.size() != c2->parts.size()) return 0;
    for (size_t i = 0; i < c1->parts.size(); ++i) {
        const auto& a = c1->parts[i];
        const auto& b = c2->parts[i];
        if (a.left != b.left || a.top != b.top || a.right != b.right || a.bottom != b.bottom)
            return 0;
    }
    return 1;
}

NTSTATUS sys_NtGdiGetClipBox(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint64_t out = arg_at(tf, 1);
    if (!dc || dc->type != 1 || !writable_rect(out)) return 0;
    dc->sync_from_dc_attr();
    GdiRect box{};
    int result = dc_clip(dc).complexity(box);
    if (result != 1) box = offset_clip(box, int64_t(dc->win_org_x) - dc->vp_org_x,
        int64_t(dc->win_org_y) - dc->vp_org_y);
    std::memcpy(reinterpret_cast<void*>(out), &box, sizeof(box));
    return result;
}

NTSTATUS sys_NtGdiSetBrushOrg(TrapFrame& /*tf*/) { return 1; }

struct GdiBatch {
    uint32_t flags;
    uint32_t reserved;
    uint64_t dc;
    uint8_t data[0x4d8];
};

template<class T>
T batch_field(const uint8_t* record, size_t offset) {
    T result;
    std::memcpy(&result, record + offset, sizeof(T));
    return result;
}

bool execute_batch_record(GdiObject* dc, uint16_t type, uint16_t size, const uint8_t* record) {
    auto& state = Win32kState::instance();
    if (type == 8 && size == 16) return state.retire_region(batch_field<uint64_t>(record, 8));
    if (!dc || dc->type != 1) return false;
    if (type == 6 && size == 16) {
        auto h = batch_field<uint64_t>(record, 8);
        auto* font = state.get_gdi_object(h);
        if (!font || font->type != 0x0a) return false;
        dc->sync_from_dc_attr();
        dc->sel_font = h;
        dc->sync_to_dc_attr();
        return true;
    }
    if (type == 5 && size == 24) {
        auto mode = batch_field<uint32_t>(record, 4);
        if (mode == 0x08000005) {
            dc->set_clip(nullptr);
            return true;
        }
        if (mode != 5) return false;
        auto box = batch_field<GdiRect>(record, 8);
        GdiClip clip;
        clip.add(box.intersect(dc->surface_bounds()));
        return set_dc_clip(dc, std::move(clip)) != 0;
    }
    if (type == 3 && size == 40) {
        auto flags = batch_field<uint32_t>(record, 8);
        if (!(flags & 2)) return false;
        int32_t rc[4];
        std::memcpy(rc, record + 12, sizeof(rc));
        GdiTextState state{0, colorref_to_argb(batch_field<uint32_t>(record, 4)), 0, 2, 0};
        return text_out(dc, 0, 0, flags, rc, 0, 0, &state);
    }
    if (type == 2 && size >= 96) {
        auto flags = batch_field<uint32_t>(record, 32);
        auto count = batch_field<uint32_t>(record, 56);
        auto dx = batch_field<uint32_t>(record, 60);
        unsigned available = size - 84;
        if (!count || count > available / 2 || flags & 0x10 || dx) return false;
        int32_t rc[4];
        std::memcpy(rc, record + 36, sizeof(rc));
        auto font = batch_field<uint64_t>(record, 64);
        GdiTextState state{colorref_to_argb(batch_field<uint32_t>(record, 4)),
            colorref_to_argb(batch_field<uint32_t>(record, 8)), batch_field<uint32_t>(record, 72),
            batch_field<int32_t>(record, 12), font ? font : dc->sel_font};
        return text_out(dc, batch_field<int32_t>(record, 24), batch_field<int32_t>(record, 28),
            flags, flags & 0x80000000 ? nullptr : rc, reinterpret_cast<uint64_t>(record + 84),
            count, &state);
    }
    if (type == 1 && size >= 80) {
        auto rop = batch_field<uint32_t>(record, 4);
        if (rop != 0xf00021 && rop != 0xff0062 && rop != 0x42) return false;
        auto count = batch_field<uint32_t>(record, 12);
        if (!count || count > (size - 48u) / 24 || batch_field<uint32_t>(record, 8)) return false;
        auto color = batch_field<uint32_t>(record, 24);
        bool ok = true;
        for (unsigned i = 0; i < count; ++i) {
            auto* span = record + 48 + i * 24;
            if (!pat_blt(dc, batch_field<int32_t>(span, 0), batch_field<int32_t>(span, 4),
                batch_field<int32_t>(span, 8), batch_field<int32_t>(span, 12), rop,
                batch_field<uint64_t>(span, 16), color)) ok = false;
        }
        return ok;
    }
    if (type == 0 && size == 72) {
        auto rop = batch_field<uint32_t>(record, 32);
        if (rop != 0xf00021 && rop != 0xff0062 && rop != 0x42) return false;
        return pat_blt(dc, batch_field<int32_t>(record, 4), batch_field<int32_t>(record, 8),
            batch_field<int32_t>(record, 12), batch_field<int32_t>(record, 16), rop,
            batch_field<uint64_t>(record, 24), batch_field<uint32_t>(record, 44));
    }
    return false;
}

bool empty_batch(uint64_t teb) {
    if (teb < 0x10000 || teb > 0x00007fffffff0000ULL - sizeof(TEB)) return false;
    int fd[2];
    if (::pipe2(fd, O_CLOEXEC | O_NONBLOCK) != 0) return false;
    // Fault-safe empty check
    iovec fields[] = {
        {reinterpret_cast<void*>(teb + 0x2f0), 4},
        {reinterpret_cast<void*>(teb + 0x1740), 4}
    };
    uint64_t pair;
    bool empty = ::writev(fd[1], fields, 2) == 8 && ::read(fd[0], &pair, 8) == 8 && !pair;
    ::close(fd[0]);
    ::close(fd[1]);
    return empty;
}

bool flush_batch(TrapFrame& tf, uint64_t only_dc, uint64_t source) {
    if (only_dc && empty_batch(tf.x[18])) return true;
    auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
    if (!writable_user_buffer(teb, sizeof(TEB)) ||
        teb->NtTib.Self != tf.x[18] || teb->ClientId.UniqueThread != uint64_t(gettid())) return false;
    auto* p = reinterpret_cast<uint8_t*>(teb);
    const auto count = batch_field<uint32_t>(p, 0x1740);
    if (!count) return !(batch_field<uint32_t>(p, 0x2f0) & 0x3fffffff);
    GdiBatch batch;
    std::memcpy(&batch, p + 0x2f0, sizeof(batch));
    if (only_dc && only_dc != batch.dc && (!source || source != batch.dc)) return true;
    auto bytes = batch.flags & 0x3fffffff;
    if (bytes > sizeof(batch.data) || count > bytes / 8) return false;
    unsigned pos = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (pos + 4 > bytes) return false;
        auto size = batch_field<uint16_t>(batch.data + pos, 0);
        unsigned aligned = (size + 7u) & ~7u;
        if (size < 4 || aligned > bytes - pos) return false;
        pos += aligned;
    }
    if (pos != bytes) return false;
    auto* dc = Win32kState::instance().get_gdi_object(batch.dc);
    bool ok = true;
    for (pos = 0; pos < bytes;) {
        auto* record = batch.data + pos;
        auto size = batch_field<uint16_t>(record, 0);
        auto type = batch_field<uint16_t>(record, 2);
        if (!execute_batch_record(dc, type, size, record)) ok = false;
        pos += (size + 7u) & ~7u;
    }
    std::memset(p + 0x2f0, 0, 16);
    std::memset(p + 0x1740, 0, 4);
    return ok;
}

NTSTATUS sys_NtGdiFlush(TrapFrame& tf) {
    return flush_batch(tf, 0);
}
NTSTATUS sys_NtGdiGetCharSet(TrapFrame& /*tf*/) { return 134; }
NTSTATUS sys_NtGdiComputeXformCoefficients(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiEnumFonts(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiRectVisible(TrapFrame& /*tf*/) { return 1; }
NTSTATUS sys_NtGdiGetNearestColor(TrapFrame& tf) {
    tf.x[0] = arg_at(tf, 1) & 0x00FFFFFFULL;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

bool dib_readable(uint64_t at, size_t size) {
    constexpr uint64_t top = 0x00007fffffff0000ULL;
    if (at < 0x10000 || at >= top || size > top - at) return false;
    auto& vm = VirtualMemoryManager::instance();
    while (size) {
        VmRegion region{};
        if (vm.query(at, region) != STATUS_SUCCESS || !(region.state & MEM_COMMIT)
            || at < region.base || at - region.base >= region.size
            || region.protect & 0x100 || !(vm.nt_protect_to_posix(region.protect) & PROT_READ)) return false;
        size_t n = std::min(size, region.size - (at - region.base));
        at += n;
        size -= n;
    }
    return true;
}

bool decode_rle8(const uint8_t* bits, size_t size, int bw, int bh, std::vector<uint8_t>& out) {
    if (!bits || !size || bw < 1 || bh < 1 || bw > 4096 || bh > 4096) return false;
    out.assign(static_cast<size_t>(bw) * bh, 0);
    int x = 0, y = 0;
    size_t pos = 0;
    while (pos + 2 <= size) {
        uint8_t count = bits[pos++];
        uint8_t value = bits[pos++];
        if (count > 0) {
            if (y < bh && x < bw) {
                int n = std::min<int>(count, bw - x);
                std::memset(out.data() + static_cast<size_t>(y) * bw + x, value, n);
            }
            x += count;
            continue;
        }
        if (value == 0) {
            x = 0;
            ++y;
        } else if (value == 1) {
            return true;
        } else if (value == 2) {
            if (pos + 2 > size) return false;
            x += bits[pos++];
            y += bits[pos++];
        } else {
            size_t n = value;
            size_t pad = (n + 1u) & ~size_t{1};
            if (pos + pad > size) return false;
            if (y < bh && x < bw) {
                int c = std::min<int>(n, bw - x);
                std::memcpy(out.data() + static_cast<size_t>(y) * bw + x, bits + pos, c);
            }
            x += static_cast<int>(n);
            pos += pad;
        }
    }
    return y > 0 || x > 0;
}

NTSTATUS blit_indexed(const TrapFrame& tf, const SurfaceTarget& dst, int bw, int height,
    uint16_t bpp, bool stretch) {
    uint64_t bits_va = arg_at(tf, 9);
    uint64_t bmi_va = arg_at(tf, 10);
    uint32_t bmi_bytes = arg_at(tf, 13);
    uint32_t bits_bytes = arg_at(tf, stretch ? 14 : 12);
    if (bw < 1 || bw > 4096 || !height || height < -4096 || height > 4096
        || bmi_bytes < 40 || !dib_readable(bmi_va, 40)
        || static_cast<uint32_t>(arg_at(tf, 11)) != 0) return 0;
    const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
    uint32_t header, compression, size_image, colors;
    uint16_t planes;
    std::memcpy(&header, bmi, 4);
    std::memcpy(&planes, bmi + 12, 2);
    std::memcpy(&compression, bmi + 16, 4);
    std::memcpy(&size_image, bmi + 20, 4);
    std::memcpy(&colors, bmi + 32, 4);
    const bool rle8 = (compression == 1 && bpp == 8 && height > 0);
    if ((header != 40 && header != 108 && header != 124) || (compression && !rle8) || planes != 1)
        return 0;
    int bh = std::abs(height);
    size_t stride = rle8 ? static_cast<size_t>(bw) : ((bw * bpp + 31) / 32) * 4;
    if (rle8) {
        size_t need = (size_image > 0 && size_image <= bits_bytes) ? size_image : bits_bytes;
        if (!need || !dib_readable(bits_va, need)) return 0;
    } else if (bits_bytes < stride * bh || !dib_readable(bits_va, stride * bh)) {
        return 0;
    }
    if (!colors) colors = 1u << bpp;
    if (colors > (1u << bpp) || bmi_bytes < header + 4 * colors
        || !dib_readable(bmi_va + header, 4 * colors)) return 0;
    uint32_t palette[256]{};
    std::memcpy(palette, bmi + header, 4 * colors);

    int dx = arg_at(tf, 1);
    int dy = arg_at(tf, 2);
    int dw = arg_at(tf, 3);
    int dh = arg_at(tf, 4);
    int sx = arg_at(tf, 5);
    int sy = arg_at(tf, 6);
    int sw = stretch ? static_cast<int>(arg_at(tf, 7)) : dw;
    int sh = stretch ? static_cast<int>(arg_at(tf, 8)) : dh;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 || sx < 0 || sy < 0
        || sx > bw - sw || sy > bh - sh) return 0;
    if (stretch) {
        if (static_cast<uint32_t>(arg_at(tf, 12)) != 0x00cc0020) return 0;
    } else if (static_cast<uint32_t>(arg_at(tf, 7)) != 0
        || static_cast<int>(arg_at(tf, 8)) != bh) return 0;

    int right = std::min<int64_t>(dst.width, int64_t(dx) + dw);
    int bottom = std::min<int64_t>(dst.height, int64_t(dy) + dh);
    if (std::max(0, dx) >= right || std::max(0, dy) >= bottom) return 0;
    const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
    std::vector<uint8_t> decoded;
    if (rle8) {
        size_t n = (size_image > 0 && size_image <= bits_bytes) ? size_image : bits_bytes;
        if (!decode_rle8(bits, n, bw, bh, decoded)) return 0;
        bits = decoded.data();
    }
    auto index = [=](int x, int y) {
        const auto* row = bits + y * stride;
        return bpp == 8 ? row[x] : (row[x / 2] >> ((x & 1) ? 0 : 4)) & 15;
    };
    if (colors < (1u << bpp)) {
        for (int y = sy; y < sy + sh; ++y) {
            for (int x = sx; x < sx + sw; ++x) {
                if (static_cast<uint32_t>(index(x, y)) >= colors) return 0;
            }
        }
    }
    for (int y = std::max(0, dy); y < bottom; ++y) {
        int row = (int64_t(y) - dy) * sh / dh;
        int src_y = sy + (height < 0 ? row : sh - 1 - row);
        auto* out = dst.pixels + static_cast<size_t>(y) * dst.width;
        for (int x = std::max(0, dx); x < right; ++x) {
            if (!dst.visible(x, y)) continue;
            int src_x = sx + (int64_t(x) - dx) * sw / dw;
            out[x] = 0xff000000u | palette[index(src_x, src_y)];
        }
    }
    if (dst.bmp) dst.bmp->sync_to_dib();
    return sh;
}

NTSTATUS sys_NtGdiSetDIBitsToDeviceInternal(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int x_dst = static_cast<int>(arg_at(tf, 1));
    int y_dst = static_cast<int>(arg_at(tf, 2));
    int cx = static_cast<int>(arg_at(tf, 3));
    int cy = static_cast<int>(arg_at(tf, 4));
    int x_src = static_cast<int>(arg_at(tf, 5));
    int y_src = static_cast<int>(arg_at(tf, 6));
    uint64_t bits_va = arg_at(tf, 9);
    uint64_t bmi_va = arg_at(tf, 10);

    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst) || bits_va <= 0x10000ULL || !dib_readable(bmi_va, 16)) {
        return 0;
    }
    const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
    const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
    int32_t bw = 0, bh_raw = 0;
    uint16_t bpp = 0;
    std::memcpy(&bw, bmi + 4, 4);
    std::memcpy(&bh_raw, bmi + 8, 4);
    std::memcpy(&bpp, bmi + 14, 2);
    if (bpp == 4 || bpp == 8) return blit_indexed(tf, dst, bw, bh_raw, bpp, false);
    bool top_down = (bh_raw < 0);
    int bh = top_down ? -bh_raw : bh_raw;
    if (bw <= 0 || bh <= 0 || bw > 4096 || bh > 4096) return 0;

    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    if (!dib_readable(bits_va, stride * static_cast<size_t>(bh))) return 0;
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
            if (tx < 0 || tx >= dst.width || sx < 0 || sx >= bw || !dst.visible(tx, ty)) continue;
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
        if (!dib_readable(bmi_va, 40)) return 0;
        const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
        const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
        uint32_t hdr_sz = 0, compression = 0, size_image = 0, colors = 0;
        int32_t bw = 0, bh_raw = 0;
        uint16_t bpp = 0;
        std::memcpy(&hdr_sz, bmi, 4);
        std::memcpy(&bw, bmi + 4, 4);
        std::memcpy(&bh_raw, bmi + 8, 4);
        std::memcpy(&bpp, bmi + 14, 2);
        std::memcpy(&compression, bmi + 16, 4);
        std::memcpy(&size_image, bmi + 20, 4);
        std::memcpy(&colors, bmi + 32, 4);
        bool top_down = (bh_raw < 0);
        int bh = top_down ? -bh_raw : bh_raw;
        if (bw > 0 && bh > 0 && bw <= 4096 && bh <= 4096) {
            uint32_t palette[256]{};
            if (bpp == 1 || bpp == 4 || bpp == 8) {
                uint32_t max_c = 1u << bpp;
                uint32_t n = (colors > 0 && colors <= max_c) ? colors : max_c;
                if (hdr_sz >= 40 && dib_readable(bmi_va + hdr_sz, n * 4)) {
                    std::memcpy(palette, bmi + hdr_sz, n * 4);
                } else if (bpp == 1) {
                    palette[0] = 0x00000000u;
                    palette[1] = 0x00FFFFFFu;
                }
            }
            const bool rle8 = (bpp == 8 && compression == 1 && !top_down);
            std::vector<uint8_t> decoded;
            const uint8_t* src_bits = bits;
            size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
            bool ok = true;
            if (rle8) {
                ok = size_image > 0 && dib_readable(bits_va, size_image) &&
                    decode_rle8(bits, size_image, bw, bh, decoded);
                src_bits = decoded.data();
                stride = static_cast<size_t>(bw);
            } else if (!dib_readable(bits_va, stride * static_cast<size_t>(bh))) {
                return 0;
            }
            int cw = std::min(w, bw), ch = std::min(h, bh);
            bool has_alpha = false;
            if (ok && bpp == 32) {
                for (int y = 0; y < ch && !has_alpha; ++y) {
                    int sy = top_down ? y : (bh - 1 - y);
                    const uint8_t* srow = src_bits + static_cast<size_t>(sy) * stride;
                    for (int x = 0; x < cw; ++x) {
                        uint32_t v = 0;
                        std::memcpy(&v, srow + x * 4, 4);
                        if ((v >> 24) != 0) { has_alpha = true; break; }
                    }
                }
            }
            if (ok) {
                for (int y = 0; y < ch; ++y) {
                    int sy = top_down ? y : (bh - 1 - y);
                    const uint8_t* srow = src_bits + static_cast<size_t>(sy) * stride;
                    uint32_t* drow = bmp.pixels.data() + static_cast<size_t>(y) * w;
                    for (int x = 0; x < cw; ++x) {
                        if (bpp == 32) {
                            uint32_t v = 0;
                            std::memcpy(&v, srow + x * 4, 4);
                            drow[x] = has_alpha ? v : (0xFF000000u | (v & 0x00FFFFFFu));
                        } else if (bpp == 24) {
                            drow[x] = 0xFF000000u | (static_cast<uint32_t>(srow[x * 3 + 2]) << 16) |
                                (static_cast<uint32_t>(srow[x * 3 + 1]) << 8) | srow[x * 3 + 0];
                        } else if (bpp == 8) {
                            drow[x] = 0xFF000000u | (palette[srow[x]] & 0x00FFFFFFu);
                        } else if (bpp == 4) {
                            uint8_t idx = (srow[x >> 1] >> ((x & 1) ? 0 : 4)) & 0x0Fu;
                            drow[x] = 0xFF000000u | (palette[idx] & 0x00FFFFFFu);
                        } else if (bpp == 1) {
                            uint8_t idx = (srow[x >> 3] >> (7 - (x & 7))) & 1u;
                            drow[x] = 0xFF000000u | (palette[idx] & 0x00FFFFFFu);
                        }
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
    if ((flags & 2u) && rc && !readable_user_buffer(rc, 16)) return 0;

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
    if (!dc || !rc || !writable_user_buffer(rc, 16)) return 0;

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
    auto bmp = Win32kState::instance().get_bitmap(arg_at(tf, 1));
    uint32_t start_scan = static_cast<uint32_t>(arg_at(tf, 2));
    uint32_t num_lines = static_cast<uint32_t>(arg_at(tf, 3));
    uint64_t bits_va = arg_at(tf, 4);
    uint64_t bmi_va = arg_at(tf, 5);
    if (!bmp || bmp->type != 5 || bmi_va == 0 || bmi_va <= 0x10000ULL) return 0;
    if (bits_va != 0 && bits_va <= 0x10000ULL) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDIBitsInternal invalid bits pointer 0x%llx\n",
            static_cast<unsigned long long>(bits_va));
        return 0;
    }

    auto* bmi = reinterpret_cast<uint8_t*>(bmi_va);
    if (!readable_user_buffer(bmi, 4)) return 0;
    uint32_t hdr_sz = 0;
    std::memcpy(&hdr_sz, bmi, 4);
    if (hdr_sz < 40) return 0;
    if (!readable_user_buffer(bmi, 40)) return 0;

    int32_t bw = bmp->width;
    int32_t bh = bmp->height;
    if (bw <= 0 || bh <= 0) return 0;

    uint16_t req_bpp = 0;
    std::memcpy(&req_bpp, bmi + 14, 2);
    if (bits_va == 0 && req_bpp == 0) {
        if (!writable_user_buffer(bmi, 24)) return 0;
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
    if (req_bpp != 0 && req_bpp != 1 && req_bpp != 24 && req_bpp != 32) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDIBitsInternal unsupported bpp %u\n", req_bpp);
        return 0;
    }

    int32_t req_h = 0;
    std::memcpy(&req_h, bmi + 8, 4);
    bool top_down = (req_h < 0);
    uint16_t bpp = req_bpp ? req_bpp : (bmp->dib_bpp ? bmp->dib_bpp : 32);
    if (bpp != 1 && bpp != 24 && bpp != 32) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDIBitsInternal unsupported bitmap bpp %u\n", bpp);
        return 0;
    }
    if (bits_va != 0 && start_scan >= static_cast<uint32_t>(bh)) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetDIBitsInternal invalid start scan %u\n", start_scan);
        return 0;
    }
    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    uint32_t img_sz = static_cast<uint32_t>(stride * static_cast<size_t>(bh));
    uint32_t count = 0;
    if (bits_va != 0) {
        uint32_t avail = static_cast<uint32_t>(bh) - start_scan;
        count = std::min(num_lines, avail);
    }
    if (!writable_user_buffer(bmi, 24)) return 0;
    if (count && !writable_user_buffer(reinterpret_cast<void*>(bits_va),
        static_cast<size_t>(count) * stride)) return 0;
    std::memcpy(bmi + 20, &img_sz, 4);
    if (bits_va == 0) return 1;

    bmp->sync_from_dib();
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
    flush_batch(tf, arg_at(tf, 0));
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
    if (!resolve_dc_surface(dc, dst) || bits_va <= 0x10000ULL || !dib_readable(bmi_va, 16)) return 0;
    if (w_dst == 0 || h_dst == 0 || w_src == 0 || h_src == 0) return 0;

    const auto* bmi = reinterpret_cast<const uint8_t*>(bmi_va);
    const auto* bits = reinterpret_cast<const uint8_t*>(bits_va);
    int32_t bw = 0, bh_raw = 0;
    uint16_t bpp = 0;
    std::memcpy(&bw, bmi + 4, 4);
    std::memcpy(&bh_raw, bmi + 8, 4);
    std::memcpy(&bpp, bmi + 14, 2);
    if (bpp == 4 || bpp == 8) return blit_indexed(tf, dst, bw, bh_raw, bpp, true);
    bool top_down = (bh_raw < 0);
    int bh = top_down ? -bh_raw : bh_raw;
    if (bw <= 0 || bh <= 0 || bw > 4096 || bh > 4096) return 0;

    int aw_dst = std::abs(w_dst), ah_dst = std::abs(h_dst);
    int aw_src = std::abs(w_src), ah_src = std::abs(h_src);
    x_dst += dc->vp_org_x - dc->win_org_x;
    y_dst += dc->vp_org_y - dc->win_org_y;
    size_t stride = ((static_cast<size_t>(bw) * bpp + 31u) / 32u) * 4u;
    if (!dib_readable(bits_va, stride * static_cast<size_t>(bh))) return 0;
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
            if (tx < 0 || tx >= dst.width || sx < 0 || sx >= bw || !dst.visible(tx, ty)) continue;
            if (bpp == 32) {
                uint32_t bgra = 0;
                std::memcpy(&bgra, srow + sx * 4, 4);
                drow[tx] = dst.bmp ? bgra : (0xFF000000u | (bgra & 0x00FFFFFFu));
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
    uint32_t ch = static_cast<uint32_t>(arg_at(tf, 1)) & 0xFFFFu;
    uint32_t fmt = static_cast<uint32_t>(arg_at(tf, 2));
    auto* gm = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    uint32_t cb = static_cast<uint32_t>(arg_at(tf, 4));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 5));
    uint32_t base_fmt = fmt & 0x0Fu;
    if ((fmt & ~(0x0Fu | 0x100u)) != 0 || base_fmt == 2 || base_fmt == 3 || base_fmt > 6) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetGlyphOutline unsupported format 0x%x\n", fmt);
        return static_cast<NTSTATUS>(0xFFFFFFFFu);
    }
    if (gm && !writable_user_buffer(gm, 20)) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetGlyphOutline invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return static_cast<NTSTATUS>(0xFFFFFFFFu);
    }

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
    uint32_t stride = (base_fmt == 1) ? (((bbx + 31u) / 32u) * 4u) : ((bbx + 3u) & ~3u);
    uint32_t need = stride * bby;
    if (base_fmt != 0 && buf && cb > 0 && cb >= need &&
        !writable_user_buffer(buf, need)) return static_cast<NTSTATUS>(0xFFFFFFFFu);
    if (gm) {
        std::memcpy(gm + 0, &bbx, 4);
        std::memcpy(gm + 4, &bby, 4);
        std::memcpy(gm + 8, &ox, 4);
        std::memcpy(gm + 12, &oy, 4);
        std::memcpy(gm + 16, &inc_x, 2);
        std::memcpy(gm + 18, &inc_y, 2);
    }
    if (base_fmt == 0) return 0; // GGO_METRICS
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

NTSTATUS sys_NtGdiGetCurrentDpiInfo(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!out || !writable_user_buffer(out, 0x60)) return 0;
    std::memset(out, 0, 0x60);
    uint32_t scale = 100;
    uint32_t dpi = 96;
    std::memcpy(out + 0x00, &scale, 4);
    std::memcpy(out + 0x08, &scale, 4);
    std::memcpy(out + 0x0C, &scale, 4);
    std::memcpy(out + 0x10, &dpi, 4);
    std::memcpy(out + 0x14, &dpi, 4);
    std::memcpy(out + 0x18, &dpi, 4);
    std::memcpy(out + 0x1C, &dpi, 4);
    return 1;
}

NTSTATUS sys_NtGdiDoPalette(TrapFrame& tf) {
    uint64_t handle = arg_at(tf, 0);
    uint32_t start = static_cast<uint32_t>(arg_at(tf, 1)) & 0xFFFFu;
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 2)) & 0xFFFFu;
    auto* entries = reinterpret_cast<uint32_t*>(arg_at(tf, 3));
    uint32_t func = static_cast<uint32_t>(arg_at(tf, 4));
    if (!entries || count == 0) return 0;
    if (func == 2 || func == 3 || func == 4) {
        if (!writable_user_buffer(entries, static_cast<size_t>(count) * 4)) return 0;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t idx = (start + i) & 0xFFu;
            uint32_t r = ((idx >> 5) & 7u) * 36u;
            uint32_t g = ((idx >> 2) & 7u) * 36u;
            uint32_t b = (idx & 3u) * 85u;
            if (func == 4) entries[i] = (r << 16) | (g << 8) | b;
            else entries[i] = (b << 16) | (g << 8) | r;
        }
        return static_cast<NTSTATUS>(count);
    }
    if (func == 0 || func == 1 || func == 5) {
        (void)handle;
        return static_cast<NTSTATUS>(count);
    }
    return 0;
}

NTSTATUS sys_NtGdiGetPixel(TrapFrame& tf) {
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int32_t x = static_cast<int32_t>(arg_at(tf, 1));
    int32_t y = static_cast<int32_t>(arg_at(tf, 2));
    SurfaceTarget dst{};
    if (!resolve_dc_surface(dc, dst) || !dst.pixels) return 0xFFFFFFFFu;
    int32_t sx = x + dc->vp_org_x - dc->win_org_x;
    int32_t sy = y + dc->vp_org_y - dc->win_org_y;
    if (sx < 0 || sy < 0 || sx >= dst.width || sy >= dst.height) return 0xFFFFFFFFu;
    uint32_t argb = dst.pixels[static_cast<size_t>(sy) * dst.width + sx];
    uint32_t r = (argb >> 16) & 0xFFu;
    uint32_t g = (argb >> 8) & 0xFFu;
    uint32_t b = argb & 0xFFu;
    return static_cast<NTSTATUS>(r | (g << 8) | (b << 16));
}

NTSTATUS sys_NtGdiGetCharWidthW(TrapFrame& tf) {
    uint32_t wc_first = static_cast<uint32_t>(arg_at(tf, 1)) & 0xFFFFu;
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 2));
    const auto* pwc = reinterpret_cast<const uint16_t*>(arg_at(tf, 3));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 4));
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 5));
    if (!out || count == 0 || count > 65536) return 0;
    if (pwc && !readable_user_buffer(pwc, static_cast<size_t>(count) * 2)) return 0;
    if (!writable_user_buffer(out, static_cast<size_t>(count) * 4)) return 0;
    flush_batch(tf, arg_at(tf, 0));
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    int fh = 14, weight = 400;
    resolve_dc_font(dc, fh, weight);
    const bool bold = weight >= 600;
    const bool is_float = (flags & 0x04u) != 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t cp = pwc ? pwc[i] : ((wc_first + i) & 0xFFFFu);
        int32_t adv = 0;
        if (is_zero_width_control(cp) || cp == '\r' || cp == '\n') {
            adv = 0;
        } else if (cp >= 0x20u && cp < 0x7Fu) {
            adv = FontEngine::instance().get_glyph(cp, fh).advance + (bold ? 1 : 0);
        } else {
            adv = (cp >= 0x1100u ? fh : std::max(4, fh * 55 / 100)) + (bold ? 1 : 0);
        }
        if (is_float) {
            float fv = static_cast<float>(adv);
            std::memcpy(out + i * 4, &fv, 4);
        } else {
            std::memcpy(out + i * 4, &adv, 4);
        }
    }
    return 1;
}

NTSTATUS sys_NtGdiGetTransform(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    if (!dc || dc->type != 1) {
        std::fprintf(stderr, "[ntkernel][GDI] NtGdiGetTransform invalid dc 0x%llx\n",
            static_cast<unsigned long long>(arg_at(tf, 0)));
        return 0;
    }
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    if (!out || !writable_user_buffer(out, 24)) return 0;
    const float id[6] = {1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
    std::memcpy(out, id, sizeof(id));
    return 1;
}

NTSTATUS sys_NtGdiTransformPoints(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    auto* in_pts = reinterpret_cast<const int32_t*>(arg_at(tf, 1));
    auto* out_pts = reinterpret_cast<int32_t*>(arg_at(tf, 2));
    int32_t count = static_cast<int32_t>(arg_at(tf, 3));
    int32_t mode = static_cast<int32_t>(arg_at(tf, 4));
    if (!dc || dc->type != 1 || count <= 0 || count > 4096 || (mode != 0 && mode != 1)) return 0;
    const size_t bytes = static_cast<size_t>(count) * 8;
    if (!readable_user_buffer(in_pts, bytes) || !writable_user_buffer(out_pts, bytes)) return 0;
    dc->sync_from_dc_attr();
    const int64_t ox = int64_t(dc->vp_org_x) - dc->win_org_x;
    const int64_t oy = int64_t(dc->vp_org_y) - dc->win_org_y;
    const int64_t sign = (mode == 1) ? 1 : -1;
    for (int32_t i = 0; i < count; ++i) {
        int32_t px = 0, py = 0;
        std::memcpy(&px, in_pts + i * 2, 4);
        std::memcpy(&py, in_pts + i * 2 + 1, 4);
        px = static_cast<int32_t>(int64_t(px) + sign * ox);
        py = static_cast<int32_t>(int64_t(py) + sign * oy);
        std::memcpy(out_pts + i * 2, &px, 4);
        std::memcpy(out_pts + i * 2 + 1, &py, 4);
    }
    return 1;
}

NTSTATUS sys_NtGdiModifyWorldTransform(TrapFrame& /*tf*/) { return 1; }

NTSTATUS sys_NtGdiSetBitmapBits(TrapFrame& tf) {
    auto bmp = Win32kState::instance().get_bitmap(arg_at(tf, 0));
    uint32_t count = static_cast<uint32_t>(arg_at(tf, 1));
    const auto* src = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    if (!bmp || bmp->type != 5 || !src || count == 0 || bmp->width <= 0 || bmp->height <= 0) return 0;
    if (!readable_user_buffer(src, count)) return 0;
    bmp->sync_from_dib(true);
    const size_t n_px = static_cast<size_t>(bmp->width) * static_cast<size_t>(bmp->height);
    if (bmp->pixels.size() != n_px) bmp->pixels.assign(n_px, 0xFF000000u);
    if (bmp->dib_bpp == 1) {
        const size_t stride = ((static_cast<size_t>(bmp->width) + 15u) / 16u) * 2u;
        for (int y = 0; y < bmp->height; ++y) {
            if (static_cast<size_t>(y) * stride >= count) break;
            for (int x = 0; x < bmp->width; ++x) {
                size_t bi = static_cast<size_t>(y) * stride + static_cast<size_t>(x >> 3);
                if (bi >= count) break;
                bool bit = (src[bi] & (0x80u >> (x & 7))) != 0;
                bmp->pixels[static_cast<size_t>(y) * bmp->width + x] = bit ? 0xFFFFFFFFu : 0xFF000000u;
            }
        }
    } else {
        const size_t max_px = std::min(n_px, static_cast<size_t>(count) / 4u);
        for (size_t i = 0; i < max_px; ++i) {
            uint32_t b = src[i * 4 + 0];
            uint32_t g = src[i * 4 + 1];
            uint32_t r = src[i * 4 + 2];
            uint32_t a = src[i * 4 + 3];
            bmp->pixels[i] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }
    bmp->sync_to_dib();
    return static_cast<NTSTATUS>(count);
}

NTSTATUS sys_NtGdiGetAndSetDCDword(TrapFrame& tf) {
    auto* dc = Win32kState::instance().get_gdi_object(arg_at(tf, 0));
    uint32_t idx = static_cast<uint32_t>(arg_at(tf, 1));
    uint32_t val = static_cast<uint32_t>(arg_at(tf, 2));
    auto* out = reinterpret_cast<uint32_t*>(arg_at(tf, 3));
    if (!dc || dc->type != 1 || !out) return 0;
    if (!writable_user_buffer(out, 4)) return 0;
    uint32_t prev = 0;
    if (idx == 4) { // GASDDW_BKMODE
        dc->sync_from_dc_attr();
        prev = static_cast<uint32_t>(dc->bk_mode);
        dc->bk_mode = static_cast<int32_t>(val);
        dc->sync_to_dc_attr();
    } else if (idx == 1 || idx == 2) {
        prev = 1;
    }
    *out = prev;
    return 1;
}

// Public CSharedSection resource marshaler IDs are build-dependent:
// pre-24H2 public writeups use 0x9b and 24H2 (26100) uses 0x9c.
constexpr uint32_t kDCompSharedSectionTypePre24H2 = 0x9b;
constexpr uint32_t kDCompSharedSectionType24H2 = 0x9c;
// Observed 26100 Explorer shared-resource handle type. Public Win11 analysis
// documents the general DirectComposition resource type range as 1..0xBF.
constexpr uint32_t kDCompSharedResourceTypeObserved = 0xb5;
constexpr uint32_t kDCompMaxResourceType = 0xbf;
constexpr size_t kDCompMaxSectionSize = 64u * 1024u * 1024u;

bool is_dcomp_shared_section_type(uint32_t type) {
    return type == kDCompSharedSectionTypePre24H2 ||
        type == kDCompSharedSectionType24H2;
}

// Public Win11 26100 composition tables identify type 0xb5 as CVisualMarshaler
// and list these float property IDs for it. CResourceMarshaler::SetFloatProperty
// accepts any 32-bit float for a valid float property (no numeric range check).
bool is_dcomp_visual_float_property(uint32_t property) {
    switch (property) {
    case 0x01:
    case 0x02:
    case 0x03:
    case 0x18:
    case 0x19:
    case 0x1a:
    case 0x20:
    case 0x21:
    case 0x22:
    case 0x23:
    case 0x24:
    case 0x2c:
        return true;
    default:
        return false;
    }
}

struct DCompSharedResource final : NtObject {
    uint32_t resource_type = 0;
    uint64_t hwnd = 0;
    bool topmost = false;
    bool is_hwnd_target = false;
};

struct DCompResource {
    uint32_t type = 0;
    std::shared_ptr<NtObject> section;
    std::shared_ptr<DCompSharedResource> shared;
    uint32_t open_mode = 0;
    std::unordered_map<uint32_t, uint32_t> float_properties;
    std::unordered_map<uint32_t, uint32_t> ref_properties;
};

struct DCompChannel final : NtObject {
    uint64_t mapped_va = 0;
    size_t mapped_size = 0;
    std::unordered_map<uint32_t, DCompResource> resources;
    std::vector<uint32_t> bound_order;
    bool has_bound = false;
    uint32_t bound_resource = 0;
    std::shared_ptr<NtObject> commit_completion_event;

    void on_last_handle() override {
        if (mapped_va && mapped_size) {
            VirtualMemoryManager::instance().free(mapped_va, mapped_size, MEM_RELEASE);
            mapped_va = 0;
            mapped_size = 0;
        }
    }
};

struct DCompInputSink final : NtObject {
    uint64_t luid = 0;
    uint32_t params_size = 0;
};

struct DCompSurface final : NtObject {
    uint32_t access = 0;
    uint32_t bind_kind = 0;
    uint32_t bind_flags = 0;
    uint32_t bind_param2 = 0;
    uint32_t bind_param4 = 0;
    uint32_t section_kind = 0;
    uint32_t section_flags = 0;
    bool bound = false;
};

// DXGI flip-model swapchains pass 8-byte bind and section descriptors with
// kind 2 and kind 0 respectively, both with zero flags.
struct DcompSurfaceBindDesc {
    uint32_t kind;
    uint32_t flags;
};
struct DcompSurfaceSectionDesc {
    uint32_t kind;
    uint32_t flags;
};
static_assert(sizeof(DcompSurfaceBindDesc) == 8);
static_assert(sizeof(DcompSurfaceSectionDesc) == 8);

std::shared_ptr<DCompChannel> get_dcomp_channel(HANDLE h) {
    auto obj = ObjectManager::instance().get(h);
    if (!obj) return nullptr;
    return std::dynamic_pointer_cast<DCompChannel>(obj);
}

std::atomic<uint64_t> g_compositor_frame_id{0};
std::atomic<uint64_t> g_next_input_sink_luid{0x20000};

NTSTATUS sys_NtCreateCompositionInputSink(TrapFrame& tf) {
    const auto* params = reinterpret_cast<const uint8_t*>(arg_at(tf, 0));
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 1));
    if (!params || !out) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(params, sizeof(uint32_t) * 4) ||
        !writable_user_buffer(out, sizeof(HANDLE)))
        return STATUS_ACCESS_VIOLATION;
    uint32_t hdr[4] = {};
    std::memcpy(hdr, params, sizeof(hdr));
    if (hdr[0] < 16 || hdr[0] > 4096) {
        std::fprintf(stderr,
            "[DCOMP] CreateCompositionInputSink unexpected params hdr=[0x%x 0x%x 0x%x 0x%x] out=0x%llx\n",
            hdr[0], hdr[1], hdr[2], hdr[3],
            static_cast<unsigned long long>(*out));
        return STATUS_INVALID_PARAMETER;
    }
    auto obj = std::make_shared<DCompInputSink>();
    obj->type = NtObjectType::CompositionInputSink;
    obj->name = "\\DCompInputSink";
    obj->params_size = hdr[0];
    obj->luid = g_next_input_sink_luid.fetch_add(1, std::memory_order_relaxed);
    HANDLE h = ObjectManager::instance().insert(std::move(obj));
    *out = h;
    std::fprintf(stderr,
        "[DCOMP] CreateCompositionInputSink cb=%u hdr=[0x%x 0x%x 0x%x] -> handle=0x%llx\n",
        hdr[0], hdr[1], hdr[2], hdr[3], static_cast<unsigned long long>(h));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCloseCompositionInputSink(TrapFrame& tf) {
    const HANDLE h = static_cast<HANDLE>(arg_at(tf, 0));
    auto obj = std::dynamic_pointer_cast<DCompInputSink>(
        ObjectManager::instance().get(h));
    if (!obj || obj->type != NtObjectType::CompositionInputSink)
        return STATUS_INVALID_HANDLE;
    return ObjectManager::instance().close(h) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

NTSTATUS sys_NtUserDelegateInput(TrapFrame& tf) {
    const uint64_t hwnd = arg_at(tf, 3);
    if (!Win32kState::instance().get_window(hwnd)) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 1400;
        return 0;
    }
    return 1;
}

NTSTATUS sys_NtUserUndelegateInput(TrapFrame& tf) {
    const uint64_t hwnd = arg_at(tf, 0);
    if (!Win32kState::instance().get_window(hwnd)) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 1400;
        return 0;
    }
    return 1;
}

NTSTATUS sys_NtQueryCompositionInputSinkLuid(TrapFrame& tf) {
    const HANDLE h = static_cast<HANDLE>(arg_at(tf, 0));
    auto* out_luid = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto obj = std::dynamic_pointer_cast<DCompInputSink>(
        ObjectManager::instance().get(h));
    if (!obj || obj->type != NtObjectType::CompositionInputSink)
        return STATUS_INVALID_HANDLE;
    if (!out_luid) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_luid, sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    *out_luid = obj->luid;
    return STATUS_SUCCESS;
}

void advance_compositor_frame_id() {
    g_compositor_frame_id.fetch_add(1, std::memory_order_acq_rel);
}

bool pread_all(int fd, uint8_t* out, size_t len) {
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(fd, out + done, len - done,
            static_cast<off_t>(done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

NTSTATUS present_dcomp_shared_surface(const std::shared_ptr<NtObject>& sec) {
    auto& state = Win32kState::instance();
    const size_t width = state.width();
    const size_t height = state.height();
    if (!sec || sec->fd < 0 || width == 0 || height == 0)
        return STATUS_INVALID_HANDLE;
    const size_t need = width * height * sizeof(uint32_t);
    if (sec->section_size < need) {
        std::fprintf(stderr,
            "[DCOMP] CommitChannel shared section size=0x%llx smaller than framebuffer need=0x%zx\n",
            static_cast<unsigned long long>(sec->section_size), need);
        return STATUS_NOT_IMPLEMENTED;
    }
    std::vector<uint32_t> pixels(need / sizeof(uint32_t));
    if (!pread_all(sec->fd, reinterpret_cast<uint8_t*>(pixels.data()), need)) {
        std::fprintf(stderr,
            "[DCOMP] CommitChannel shared section read failed fd=%d need=0x%zx\n",
            sec->fd, need);
        return STATUS_UNSUCCESSFUL;
    }
    state.present_dxgk_bgra(pixels.data(), static_cast<uint32_t>(height),
        static_cast<uint32_t>(width), 0, 0, static_cast<int32_t>(width),
        static_cast<int32_t>(height), 0, 0, static_cast<uint32_t>(width),
        static_cast<uint32_t>(height));
    state.present_frame(true);
    return STATUS_SUCCESS;
}

struct DcompositionFrameStatistics {
    int64_t last_frame_time;
    uint32_t current_composition_rate_num;
    uint32_t current_composition_rate_den;
    int64_t current_time;
    int64_t time_frequency;
    int64_t next_estimated_frame_time;
};
static_assert(sizeof(DcompositionFrameStatistics) == 40);
static_assert(alignof(DcompositionFrameStatistics) == 8);
static_assert(offsetof(DcompositionFrameStatistics, last_frame_time) == 0);
static_assert(offsetof(DcompositionFrameStatistics, current_composition_rate_num) == 8);
static_assert(offsetof(DcompositionFrameStatistics, current_composition_rate_den) == 12);
static_assert(offsetof(DcompositionFrameStatistics, current_time) == 16);
static_assert(offsetof(DcompositionFrameStatistics, time_frequency) == 24);
static_assert(offsetof(DcompositionFrameStatistics, next_estimated_frame_time) == 32);

NTSTATUS sys_NtDCompositionCreateChannel(TrapFrame& tf) {
    auto* out_handle = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* inout_size = reinterpret_cast<SIZE_T*>(arg_at(tf, 1));
    auto* out_mapped = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    if (!out_handle || !inout_size || !out_mapped) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_handle, sizeof(HANDLE)) ||
        !writable_user_buffer(inout_size, sizeof(SIZE_T)) ||
        !writable_user_buffer(out_mapped, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;

    size_t req_size = *inout_size;
    if (req_size > kDCompMaxSectionSize ||
        req_size > std::numeric_limits<size_t>::max() - 0xFFFu)
        return STATUS_INVALID_PARAMETER;
    if (req_size < 0x10000) req_size = 0x10000;
    req_size = (req_size + 0xFFFu) & ~size_t{0xFFFu};
    uint64_t base = 0;
    NTSTATUS st = VirtualMemoryManager::instance().allocate(base, req_size,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (st != STATUS_SUCCESS) return st;

    auto obj = std::make_shared<DCompChannel>();
    obj->type = NtObjectType::Section;
    obj->name = "\\DCompChannel";
    obj->mapped_va = base;
    obj->mapped_size = req_size;
    HANDLE h = ObjectManager::instance().insert(std::move(obj));
    *out_handle = h;
    *inout_size = req_size;
    *out_mapped = base;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionDestroyChannel(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    if (!get_dcomp_channel(h)) return STATUS_INVALID_HANDLE;
    return ObjectManager::instance().close(h) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

NTSTATUS sys_NtCreateCompositionSurfaceHandle(TrapFrame& tf) {
    const uint32_t desired_access = static_cast<uint32_t>(arg_at(tf, 1));
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 2));
    if (!out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out, sizeof(HANDLE))) return STATUS_ACCESS_VIOLATION;
    if (desired_access & ~3u) {
        std::fprintf(stderr,
            "[DCOMP] CreateCompositionSurfaceHandle invalid access=0x%x\n",
            desired_access);
        return STATUS_INVALID_PARAMETER;
    }
    auto obj = std::make_shared<DCompSurface>();
    obj->type = NtObjectType::CompositionSurface;
    obj->name = "\\DCompSurface";
    obj->access = desired_access;
    HANDLE h = ObjectManager::instance().insert(obj, desired_access);
    *out = h;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtBindCompositionSurface(TrapFrame& tf) {
    const HANDLE surface = static_cast<HANDLE>(arg_at(tf, 0));
    const int32_t param2 = static_cast<int32_t>(arg_at(tf, 1));
    const uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    const int32_t param4 = static_cast<int32_t>(arg_at(tf, 3));
    const auto* bind_info = reinterpret_cast<const DcompSurfaceBindDesc*>(
        arg_at(tf, 4));
    const auto* section_info = reinterpret_cast<const DcompSurfaceSectionDesc*>(
        arg_at(tf, 5));
    auto obj = std::dynamic_pointer_cast<DCompSurface>(
        ObjectManager::instance().get(surface));
    if (!obj || obj->type != NtObjectType::CompositionSurface)
        return STATUS_INVALID_HANDLE;
    if (!bind_info || !section_info) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(bind_info, sizeof(*bind_info)) ||
        !readable_user_buffer(section_info, sizeof(*section_info)))
        return STATUS_ACCESS_VIOLATION;
    DcompSurfaceBindDesc bind{};
    DcompSurfaceSectionDesc section{};
    std::memcpy(&bind, bind_info, sizeof(bind));
    std::memcpy(&section, section_info, sizeof(section));
    if (param2 != 1 || flags != 0 || param4 != 0 ||
        bind.kind != 2 || bind.flags != 0 ||
        section.kind != 0 || section.flags != 0) {
        std::fprintf(stderr,
            "[DCOMP] BindCompositionSurface unsupported p2=%d flags=0x%x p4=%d bind=0x%x/0x%x sec=0x%x/0x%x\n",
            param2, flags, param4, bind.kind, bind.flags, section.kind,
            section.flags);
        return STATUS_NOT_IMPLEMENTED;
    }
    if (obj->bound) {
        std::fprintf(stderr,
            "[DCOMP] BindCompositionSurface already bound surf=0x%llx\n",
            static_cast<unsigned long long>(surface));
        return STATUS_INVALID_PARAMETER;
    }
    obj->bound = true;
    obj->bind_kind = bind.kind;
    obj->bind_flags = bind.flags;
    obj->bind_param2 = static_cast<uint32_t>(param2);
    obj->bind_param4 = static_cast<uint32_t>(param4);
    obj->section_kind = section.kind;
    obj->section_flags = section.flags;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUnBindCompositionSurface(TrapFrame& tf) {
    const HANDLE surface = static_cast<HANDLE>(arg_at(tf, 0));
    const uint32_t flags = static_cast<uint32_t>(arg_at(tf, 1));
    auto obj = std::dynamic_pointer_cast<DCompSurface>(
        ObjectManager::instance().get(surface));
    if (!obj || obj->type != NtObjectType::CompositionSurface)
        return STATUS_INVALID_HANDLE;
    if (flags != 1) {
        std::fprintf(stderr,
            "[DCOMP] UnBindCompositionSurface unsupported flags=0x%x\n", flags);
        return STATUS_NOT_IMPLEMENTED;
    }
    if (!obj->bound) {
        std::fprintf(stderr,
            "[DCOMP] UnBindCompositionSurface not bound surf=0x%llx\n",
            static_cast<unsigned long long>(surface));
        return STATUS_INVALID_PARAMETER;
    }
    obj->bound = false;
    obj->bind_kind = 0;
    obj->bind_flags = 0;
    obj->bind_param2 = 0;
    obj->bind_param4 = 0;
    obj->section_kind = 0;
    obj->section_flags = 0;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtNotifyPresentToCompositionSurface(TrapFrame& tf) {
    const HANDLE surface = static_cast<HANDLE>(arg_at(tf, 0));
    const auto* present_info = reinterpret_cast<const uint64_t*>(arg_at(tf, 1));
    auto obj = std::dynamic_pointer_cast<DCompSurface>(
        ObjectManager::instance().get(surface));
    if (!obj || obj->type != NtObjectType::CompositionSurface)
        return STATUS_INVALID_HANDLE;
    if (!present_info) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(present_info, sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUserCreateDCompositionHwndTarget(TrapFrame& tf) {
    const uint64_t hwnd = arg_at(tf, 0);
    const bool topmost = arg_at(tf, 1) != 0;
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 2));
    if (!Win32kState::instance().get_window(hwnd)) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 1400;
        return 0;
    }
    if (!out) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 87;
        return 0;
    }
    if (!writable_user_buffer(out, sizeof(HANDLE))) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 998;
        return 0;
    }
    auto obj = std::make_shared<DCompSharedResource>();
    obj->type = NtObjectType::CompositionResource;
    obj->name = "\\DCompHwndTarget";
    obj->hwnd = hwnd;
    obj->topmost = topmost;
    obj->is_hwnd_target = true;
    HANDLE h = ObjectManager::instance().insert(std::move(obj));
    *out = h;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[DCOMP] CreateHwndTarget hwnd=0x%llx topmost=%d -> handle=0x%llx\n",
            static_cast<unsigned long long>(hwnd), topmost ? 1 : 0,
            static_cast<unsigned long long>(h));
    }
    return 1;
}

NTSTATUS sys_NtUserDestroyDCompositionHwndTarget(TrapFrame& tf) {
    const uint64_t hwnd = arg_at(tf, 0);
    if (!Win32kState::instance().get_window(hwnd)) {
        if (auto* teb = reinterpret_cast<TEB*>(tf.x[18])) teb->LastErrorValue = 1400;
        return 0;
    }
    return 1;
}

NTSTATUS sys_NtDCompositionCreateSharedResourceHandle(TrapFrame& tf) {
    const uint32_t resource_type = static_cast<uint32_t>(arg_at(tf, 0));
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 1));
    if (!out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out, sizeof(HANDLE)))
        return STATUS_ACCESS_VIOLATION;
    if (resource_type != kDCompSharedResourceTypeObserved) {
        std::fprintf(stderr,
            "[DCOMP] CreateSharedResourceHandle unsupported resource_type=0x%x\n",
            resource_type);
        return STATUS_INVALID_PARAMETER;
    }
    auto obj = std::make_shared<DCompSharedResource>();
    obj->type = NtObjectType::CompositionResource;
    obj->name = "\\DCompSharedResource";
    obj->resource_type = resource_type;
    HANDLE h = ObjectManager::instance().insert(obj);
    *out = h;
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DCOMP] CreateSharedResourceHandle type=0x%x -> handle=0x%llx\n",
            resource_type, static_cast<unsigned long long>(h));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionCommitChannel(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto ch = get_dcomp_channel(h);
    if (!ch) return STATUS_INVALID_HANDLE;
    auto* out_sync = reinterpret_cast<uint32_t*>(arg_at(tf, 1));
    auto* out_needs = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    const uint64_t in1 = arg_at(tf, 3);
    const HANDLE in2 = static_cast<HANDLE>(arg_at(tf, 4));
    if (in1 != 0 || in2 != 0) {
        std::fprintf(stderr,
            "[DCOMP] CommitChannel unsupported in1=0x%llx in2=0x%llx channel=0x%llx\n",
            static_cast<unsigned long long>(in1),
            static_cast<unsigned long long>(in2),
            static_cast<unsigned long long>(h));
        return STATUS_NOT_IMPLEMENTED;
    }
    if (out_sync && !writable_user_buffer(out_sync, 4))
        return STATUS_ACCESS_VIOLATION;
    if (out_needs && !writable_user_buffer(out_needs, 4))
        return STATUS_ACCESS_VIOLATION;
    if (ch->has_bound) {
        auto it = ch->resources.find(ch->bound_resource);
        if (it == ch->resources.end() || !it->second.section) {
            std::fprintf(stderr,
                "[DCOMP] CommitChannel missing bound resource=%u channel=0x%llx\n",
                ch->bound_resource, static_cast<unsigned long long>(h));
            return STATUS_INVALID_HANDLE;
        }
        NTSTATUS st = present_dcomp_shared_surface(it->second.section);
        if (st != STATUS_SUCCESS) return st;
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr,
                "[DCOMP] CommitChannel presented shared section channel=0x%llx resource=%u\n",
                static_cast<unsigned long long>(h), ch->bound_resource);
    }
    if (out_sync) {
        uint32_t z = 0;
        std::memcpy(out_sync, &z, 4);
    }
    if (out_needs) {
        uint32_t z = 0;
        std::memcpy(out_needs, &z, 4);
    }
    advance_compositor_frame_id();
    if (ch->commit_completion_event) {
        const NTSTATUS ev_status = signal_sync_event(ch->commit_completion_event,
            tf.x[18]);
        if (ev_status != STATUS_SUCCESS) {
            std::fprintf(stderr,
                "[DCOMP] CommitChannel completion event signal failed status=0x%x channel=0x%llx\n",
                static_cast<uint32_t>(ev_status),
                static_cast<unsigned long long>(h));
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionProcessChannelBatchBuffer(TrapFrame& tf) {
    HANDLE channel = static_cast<HANDLE>(arg_at(tf, 0));
    const uint32_t arg_start = static_cast<uint32_t>(arg_at(tf, 1));
    auto* out1 = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    auto* out2 = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    auto ch = get_dcomp_channel(channel);
    if (!ch) return STATUS_INVALID_HANDLE;
    if (out1 && !writable_user_buffer(out1, sizeof(uint32_t)))
        return STATUS_ACCESS_VIOLATION;
    if (out2 && !writable_user_buffer(out2, sizeof(uint8_t)))
        return STATUS_ACCESS_VIOLATION;
    if (arg_start == 0) {
        std::fprintf(stderr,
            "[DCOMP] ProcessChannelBatchBuffer empty batch channel=0x%llx\n",
            static_cast<unsigned long long>(channel));
        return STATUS_NOT_IMPLEMENTED;
    }
    if (arg_start > ch->mapped_size) {
        std::fprintf(stderr,
            "[DCOMP] ProcessChannelBatchBuffer invalid length=0x%x mapped=0x%zx channel=0x%llx\n",
            arg_start, ch->mapped_size, static_cast<unsigned long long>(channel));
        return STATUS_INVALID_PARAMETER;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(
        static_cast<uintptr_t>(ch->mapped_va));
    struct BatchOp {
        enum class Kind { Create, OpenShared, Release, SetFloat, SetRef };
        Kind kind = Kind::Create;
        uint32_t id = 0;
        uint32_t type = 0;
        std::shared_ptr<DCompSharedResource> shared;
        uint32_t open_mode = 0;
        uint32_t property = 0;
        uint32_t value = 0;
    };
    std::vector<BatchOp> ops;
    std::unordered_map<uint32_t, uint32_t> staged;
    for (const auto& entry : ch->resources)
        staged.emplace(entry.first, entry.second.type);
    size_t pos = 0;
    while (pos < arg_start) {
        if (arg_start - pos < sizeof(uint32_t)) {
            std::fprintf(stderr,
                "[DCOMP] ProcessChannelBatchBuffer truncated command header pos=0x%zx len=0x%x\n",
                pos, arg_start);
            return STATUS_INVALID_PARAMETER;
        }
        uint32_t cmd = 0;
        std::memcpy(&cmd, bytes + pos, sizeof(cmd));
        pos += sizeof(cmd);
        // Public command IDs differ by build: older public PoCs use 1/3,
        // 24H2 uses 2/4 for CreateResource/ReleaseResource (same layouts).
        if (cmd == 1 || cmd == 2) {
            if (arg_start - pos < 3 * sizeof(uint32_t)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer truncated CreateResource cmd=0x%x\n", cmd);
                return STATUS_INVALID_PARAMETER;
            }
            uint32_t fields[3] = {};
            std::memcpy(fields, bytes + pos, sizeof(fields));
            pos += sizeof(fields);
            const uint32_t id = fields[0];
            const uint32_t type = fields[1];
            const uint32_t is_shared = fields[2];
            if (!is_dcomp_shared_section_type(type)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer unsupported resource type=0x%x id=%u\n",
                    type, id);
                return STATUS_NOT_IMPLEMENTED;
            }
            // CREATE_RESOURCE::IsSharedResource is public 0 (private) or 1 (shared).
            if (is_shared > 1) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer unsupported CreateResource is_shared=%u id=%u\n",
                    is_shared, id);
                return STATUS_NOT_IMPLEMENTED;
            }
            if (staged.count(id)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer duplicate resource id=%u\n", id);
                return STATUS_INVALID_PARAMETER;
            }
            staged.emplace(id, type);
            ops.push_back(BatchOp{BatchOp::Kind::Create, id, type, nullptr, 0});
        } else if (cmd == 0x0c) {
            // Win11 26100 SetResourceFloatProperty (16 bytes):
            // cmd, resource id, float property id, 32-bit float value.
            if (arg_start - pos < 3 * sizeof(uint32_t)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer truncated SetFloatProperty cmd=0xc remaining=0x%zx\n",
                    arg_start - pos);
                return STATUS_INVALID_PARAMETER;
            }
            uint32_t fields[3] = {};
            std::memcpy(fields, bytes + pos, sizeof(fields));
            pos += sizeof(fields);
            const uint32_t id = fields[0];
            const uint32_t property = fields[1];
            const uint32_t float_bits = fields[2];
            auto sit = staged.find(id);
            if (sit == staged.end()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetFloatProperty unknown resource id=%u property=0x%x\n",
                    id, property);
                return STATUS_ACCESS_DENIED;
            }
            const uint32_t type = sit->second;
            if (type != kDCompSharedResourceTypeObserved) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetFloatProperty unsupported resource id=%u type=0x%x property=0x%x\n",
                    id, type, property);
                return STATUS_INVALID_PARAMETER;
            }
            if (!is_dcomp_visual_float_property(property)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetFloatProperty invalid property=0x%x id=%u type=0x%x\n",
                    property, id, type);
                return STATUS_INVALID_PARAMETER;
            }
            ops.push_back(BatchOp{BatchOp::Kind::SetFloat, id, type, nullptr, 0,
                property, float_bits});
        } else if (cmd == 0x10) {
            // Win11 24H2/26100 SetResourceReferenceProperty (16 bytes):
            // cmd, resource id, property id, target resource id (0 to clear).
            if (arg_start - pos < 3 * sizeof(uint32_t)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer truncated SetRefProperty cmd=0x10 remaining=0x%zx\n",
                    arg_start - pos);
                return STATUS_INVALID_PARAMETER;
            }
            uint32_t fields[3] = {};
            std::memcpy(fields, bytes + pos, sizeof(fields));
            pos += sizeof(fields);
            const uint32_t id = fields[0];
            const uint32_t property = fields[1];
            const uint32_t ref_id = fields[2];
            auto sit = staged.find(id);
            if (sit == staged.end()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetRefProperty unknown resource id=%u property=0x%x\n",
                    id, property);
                return STATUS_ACCESS_DENIED;
            }
            if (ref_id != 0 && !staged.count(ref_id)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetRefProperty unknown ref=%u id=%u property=0x%x\n",
                    ref_id, id, property);
                return STATUS_INVALID_PARAMETER;
            }
            ops.push_back(BatchOp{BatchOp::Kind::SetRef, id, sit->second,
                nullptr, 0, property, ref_id});
        } else if (cmd == 3 && arg_start - pos >= 20) {
            // Win11 24H2/26100 OpenSharedResource (24 bytes total):
            // cmd, resource id, 64-bit shared handle, resource type, open mode.
            uint32_t id = 0;
            uint64_t raw_handle = 0;
            uint32_t type = 0;
            uint32_t open_mode = 0;
            std::memcpy(&id, bytes + pos, 4);
            std::memcpy(&raw_handle, bytes + pos + 4, 8);
            std::memcpy(&type, bytes + pos + 12, 4);
            std::memcpy(&open_mode, bytes + pos + 16, 4);
            pos += 20;
            if (type == 0 || type > kDCompMaxResourceType) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer invalid OpenSharedResource type=0x%x id=%u\n",
                    type, id);
                return STATUS_INVALID_PARAMETER;
            }
            // Public OpenSharedResource modes are 1 (write) and 2 (read);
            // legacy 0 is accepted for existing callers.
            if (open_mode > 2) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer invalid OpenSharedResource mode=%u id=%u\n",
                    open_mode, id);
                return STATUS_INVALID_PARAMETER;
            }
            auto shared_obj = ObjectManager::instance().get(
                static_cast<HANDLE>(raw_handle));
            auto shared = std::dynamic_pointer_cast<DCompSharedResource>(shared_obj);
            if (!shared) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer OpenSharedResource invalid handle=0x%llx id=%u\n",
                    static_cast<unsigned long long>(raw_handle), id);
                return STATUS_INVALID_HANDLE;
            }
            if (shared->is_hwnd_target && shared->resource_type == 0) {
                shared->resource_type = type;
                std::fprintf(stderr,
                    "[DCOMP] OpenSharedResource HwndTarget hwnd=0x%llx type=0x%x id=%u\n",
                    static_cast<unsigned long long>(shared->hwnd), type, id);
            } else if (shared->resource_type != type) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer OpenSharedResource type mismatch handle_type=0x%x type=0x%x id=%u\n",
                    shared->resource_type, type, id);
                return STATUS_INVALID_PARAMETER;
            }
            if (id == 0 || staged.count(id)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer duplicate resource id=%u\n", id);
                return STATUS_INVALID_PARAMETER;
            }
            staged.emplace(id, type);
            ops.push_back(BatchOp{BatchOp::Kind::OpenShared, id, type,
                shared, open_mode});
        } else if (cmd == 3 || cmd == 4) {
            const size_t remaining = arg_start - pos;
            if (cmd == 3 && remaining != sizeof(uint32_t)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer truncated OpenSharedResource cmd=0x3 remaining=0x%zx\n",
                    remaining);
                return STATUS_INVALID_PARAMETER;
            }
            if (remaining < sizeof(uint32_t)) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer truncated ReleaseResource cmd=0x%x\n", cmd);
                return STATUS_INVALID_PARAMETER;
            }
            uint32_t id = 0;
            std::memcpy(&id, bytes + pos, sizeof(id));
            pos += sizeof(id);
            auto it = staged.find(id);
            if (it == staged.end()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer release unknown resource id=%u\n", id);
                return STATUS_INVALID_HANDLE;
            }
            staged.erase(it);
            ops.push_back(BatchOp{BatchOp::Kind::Release, id, 0, nullptr, 0});
        } else {
            uint32_t w[6] = {};
            const size_t rem = arg_start - pos;
            const size_t ncopy = std::min(rem, sizeof(w));
            if (ncopy) std::memcpy(w, bytes + pos, ncopy);
            std::fprintf(stderr,
                "[DCOMP] ProcessChannelBatchBuffer unsupported cmd=0x%x pos=0x%zx len=0x%x channel=0x%llx words=[0x%x 0x%x 0x%x 0x%x 0x%x 0x%x]\n",
                cmd, pos - sizeof(uint32_t), arg_start,
                static_cast<unsigned long long>(channel),
                w[0], w[1], w[2], w[3], w[4], w[5]);
            return STATUS_NOT_IMPLEMENTED;
        }
    }
    for (const auto& op : ops) {
        if (op.kind == BatchOp::Kind::SetFloat) {
            auto it = ch->resources.find(op.id);
            if (it == ch->resources.end()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetFloatProperty missing resource id=%u\n",
                    op.id);
                return STATUS_INVALID_HANDLE;
            }
            it->second.float_properties[op.property] = op.value;
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetFloatProperty id=%u property=0x%x value=0x%08x channel=0x%llx\n",
                    op.id, op.property, op.value,
                    static_cast<unsigned long long>(channel));
        } else if (op.kind == BatchOp::Kind::SetRef) {
            auto it = ch->resources.find(op.id);
            if (it == ch->resources.end()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetRefProperty missing resource id=%u\n",
                    op.id);
                return STATUS_INVALID_HANDLE;
            }
            it->second.ref_properties[op.property] = op.value;
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer SetRefProperty id=%u property=0x%x ref=%u channel=0x%llx\n",
                    op.id, op.property, op.value,
                    static_cast<unsigned long long>(channel));
        } else if (op.kind != BatchOp::Kind::Release) {
            ch->resources[op.id] = DCompResource{op.type, nullptr,
                op.shared, op.open_mode, {}, {}};
            if (op.kind == BatchOp::Kind::OpenShared &&
                SyscallTable::instance().trace_enabled()) {
                std::fprintf(stderr,
                    "[DCOMP] ProcessChannelBatchBuffer OpenSharedResource id=%u type=0x%x mode=%u channel=0x%llx\n",
                    op.id, op.type, op.open_mode,
                    static_cast<unsigned long long>(channel));
            }
        } else {
            auto it = ch->resources.find(op.id);
            if (it != ch->resources.end()) {
                const bool was_bound = static_cast<bool>(it->second.section);
                ch->resources.erase(it);
                if (was_bound) {
                    ch->bound_order.erase(std::remove(ch->bound_order.begin(),
                        ch->bound_order.end(), op.id), ch->bound_order.end());
                    if (ch->has_bound && ch->bound_resource == op.id) {
                        ch->has_bound = false;
                        ch->bound_resource = 0;
                        for (auto rit = ch->bound_order.rbegin();
                            rit != ch->bound_order.rend(); ++rit) {
                            auto bit = ch->resources.find(*rit);
                            if (bit != ch->resources.end() && bit->second.section) {
                                ch->has_bound = true;
                                ch->bound_resource = *rit;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    // Public win32k contract: CommandCount receives the number of top-level
    // commands processed and State (BOOLEAN) is written FALSE. Callers in
    // dcomp.dll depend on these outputs even though the syscall succeeds.
    const uint32_t processed = static_cast<uint32_t>(ops.size());
    if (out1) std::memcpy(out1, &processed, sizeof(processed));
    if (out2) {
        const uint8_t state = 0;
        std::memcpy(out2, &state, sizeof(state));
    }
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DCOMP] ProcessChannelBatchBuffer applied commands=%u bytes=0x%x channel=0x%llx\n",
            processed, arg_start, static_cast<unsigned long long>(channel));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionCreateAndBindSharedSection(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    const uint32_t resource_id = static_cast<uint32_t>(arg_at(tf, 1));
    const size_t requested = static_cast<size_t>(arg_at(tf, 2));
    auto* out_handle = reinterpret_cast<HANDLE*>(arg_at(tf, 3));
    auto ch = get_dcomp_channel(h);
    if (!ch) return STATUS_INVALID_HANDLE;
    if (!out_handle) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_handle, sizeof(HANDLE)))
        return STATUS_ACCESS_VIOLATION;
    auto it = ch->resources.find(resource_id);
    if (it == ch->resources.end()) {
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection unknown resource=%u channel=0x%llx\n",
            resource_id, static_cast<unsigned long long>(h));
        return STATUS_INVALID_HANDLE;
    }
    if (!is_dcomp_shared_section_type(it->second.type)) {
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection unsupported resource=%u type=0x%x\n",
            resource_id, it->second.type);
        return STATUS_INVALID_PARAMETER;
    }
    if (it->second.section) {
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection channel=0x%llx resource=%u already bound\n",
            static_cast<unsigned long long>(h), resource_id);
        return STATUS_INVALID_PARAMETER;
    }
    if (requested == 0) {
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection resource=%u zero size\n", resource_id);
        return STATUS_INVALID_PARAMETER;
    }
    const size_t ps = static_cast<size_t>(::sysconf(_SC_PAGESIZE));
    if (requested > kDCompMaxSectionSize ||
        requested > std::numeric_limits<size_t>::max() - (ps - 1)) {
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection resource=%u invalid size=0x%zx\n",
            resource_id, requested);
        return STATUS_INVALID_PARAMETER;
    }
    const size_t size = (requested + ps - 1) & ~(ps - 1);
    int mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_dcomp_section", 0));
    if (mfd < 0 || ::ftruncate(mfd, static_cast<off_t>(size)) != 0) {
        if (mfd >= 0) ::close(mfd);
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection memfd failed size=0x%zx\n", size);
        return STATUS_NO_MEMORY;
    }
    auto sec = std::make_shared<NtObject>();
    sec->type = NtObjectType::Section;
    sec->fd = mfd;
    sec->name = "\\DCompSharedSection";
    sec->section_protect = PAGE_READWRITE;
    sec->section_size = size;
    HANDLE section_handle = ObjectManager::instance().insert(sec);
    it->second.section = sec;
    ch->bound_order.erase(std::remove(ch->bound_order.begin(),
        ch->bound_order.end(), resource_id), ch->bound_order.end());
    ch->bound_order.push_back(resource_id);
    ch->has_bound = true;
    ch->bound_resource = resource_id;
    *out_handle = section_handle;
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DCOMP] CreateAndBindSharedSection channel=0x%llx resource=%u size=0x%zx -> handle=0x%llx\n",
            static_cast<unsigned long long>(h), resource_id, size,
            static_cast<unsigned long long>(section_handle));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionSetChannelConnectionId(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    if (!get_dcomp_channel(h)) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionGetBatchId(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    if (!get_dcomp_channel(h)) return STATUS_INVALID_HANDLE;
    auto* out_id = reinterpret_cast<void*>(arg_at(tf, 2));
    if (out_id && !writable_user_buffer(out_id, sizeof(uint32_t)))
        return STATUS_ACCESS_VIOLATION;
    if (out_id) {
        // Public ABI: PULONG batch id, 4 bytes.
        uint32_t id = 1;
        std::memcpy(out_id, &id, sizeof(id));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionReleaseAllResources(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto ch = get_dcomp_channel(h);
    if (!ch) return STATUS_INVALID_HANDLE;
    auto* out_sync = reinterpret_cast<void*>(arg_at(tf, 1));
    if (out_sync && !writable_user_buffer(out_sync, 4))
        return STATUS_ACCESS_VIOLATION;
    ch->resources.clear();
    ch->bound_order.clear();
    ch->has_bound = false;
    ch->bound_resource = 0;
    if (out_sync) {
        uint32_t z = 0;
        std::memcpy(out_sync, &z, 4);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionSetChannelCommitCompletionEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto ch = get_dcomp_channel(h);
    if (!ch) return STATUS_INVALID_HANDLE;
    HANDLE event = arg_at(tf, 1);
    if (event) {
        auto obj = ObjectManager::instance().get(event);
        if (!obj || obj->type != NtObjectType::Event)
            return STATUS_INVALID_HANDLE;
        ch->commit_completion_event = std::move(obj);
    } else {
        ch->commit_completion_event.reset();
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionWaitForChannel(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    if (!get_dcomp_channel(h)) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

constexpr auto kCompositorFramePeriod = std::chrono::milliseconds(16);
constexpr int64_t kCompositorFramePeriodNs =
    std::chrono::duration_cast<std::chrono::nanoseconds>(kCompositorFramePeriod).count();
constexpr int64_t kCompositorTimeFrequency = 1000000000;
static_assert(kCompositorFramePeriodNs * 125 == kCompositorTimeFrequency * 2);

std::chrono::steady_clock::time_point compositor_epoch() {
    static const auto epoch = std::chrono::steady_clock::now() - kCompositorFramePeriod;
    return epoch;
}

std::chrono::steady_clock::time_point next_compositor_tick() {
    const auto epoch = compositor_epoch();
    const auto now = std::chrono::steady_clock::now();
    const auto ticks = (now - epoch) / kCompositorFramePeriod + 1;
    return epoch + ticks * kCompositorFramePeriod;
}

bool compositor_clock_waitable(NtObjectType type) {
    switch (type) {
    case NtObjectType::Event:
    case NtObjectType::Mutant:
    case NtObjectType::Semaphore:
    case NtObjectType::Process:
    case NtObjectType::Thread:
    case NtObjectType::Timer:
    case NtObjectType::IoCompletion:
    case NtObjectType::Pipe:
    case NtObjectType::AlpcPort:
        return true;
    default:
        return false;
    }
}

NTSTATUS sys_NtDCompositionWaitForCompositorClock(TrapFrame& tf) {
    const ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    const auto* user_handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    if (count > 32) return STATUS_INVALID_PARAMETER;
    std::shared_ptr<NtObject> pinned[32];
    if (count > 0) {
        if (!user_handles || !readable_user_buffer(user_handles, count * sizeof(HANDLE)))
            return STATUS_ACCESS_VIOLATION;
        for (ULONG i = 0; i < count; ++i) {
            HANDLE h = 0;
            std::memcpy(&h, user_handles + i, sizeof(h));
            auto obj = ObjectManager::instance().get(h);
            if (!obj || !compositor_clock_waitable(obj->type))
                return STATUS_INVALID_HANDLE;
            pinned[i] = std::move(obj);
        }
    }
    const NTSTATUS tick_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + count);
    const auto tick_at = next_compositor_tick();
    if (count == 0) {
        std::this_thread::sleep_until(tick_at);
        advance_compositor_frame_id();
        return tick_status;
    }
    const auto start = std::chrono::steady_clock::now();
    const auto remaining = tick_at > start
        ? tick_at - start : std::chrono::steady_clock::duration::zero();
    const auto slice_ms =
        std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
    const uint32_t slice = slice_ms < 1 ? 1u : static_cast<uint32_t>(slice_ms);
    const NTSTATUS st = wait_for_objects_timeout_ms(count, pinned, false, slice);
    if (st == STATUS_TIMEOUT) {
        advance_compositor_frame_id();
        return tick_status;
    }
    return st;
}

NTSTATUS sys_NtGdiDdDDISetProcessDeviceRemovalSupport(TrapFrame& /*tf*/) { return STATUS_SUCCESS; }

struct D3dkmtIsFeatureEnabled {
    uint32_t adapter;
    uint32_t feature_id;
    uint16_t version;
    uint16_t result_value;
};
static_assert(sizeof(D3dkmtIsFeatureEnabled) == 12);
static_assert(alignof(D3dkmtIsFeatureEnabled) == 4);
static_assert(offsetof(D3dkmtIsFeatureEnabled, adapter) == 0);
static_assert(offsetof(D3dkmtIsFeatureEnabled, feature_id) == 4);
static_assert(offsetof(D3dkmtIsFeatureEnabled, version) == 8);
static_assert(offsetof(D3dkmtIsFeatureEnabled, result_value) == 10);

NTSTATUS sys_NtDxgkIsFeatureEnabled(TrapFrame& tf) {
    auto* request =
        reinterpret_cast<D3dkmtIsFeatureEnabled*>(arg_at(tf, 0));
    if (!request ||
        !readable_user_buffer(request, sizeof(*request)) ||
        !writable_user_buffer(request, sizeof(*request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtIsFeatureEnabled parameters{};
    std::memcpy(&parameters, request, sizeof(parameters));
    if (parameters.adapter != 0 && parameters.adapter != 0x1001u) {
        std::fprintf(stderr,
            "[DXGK] IsFeatureEnabled adapter=0x%x invalid\n",
            parameters.adapter);
        return STATUS_INVALID_PARAMETER;
    }
    const uint16_t zero = 0;
    std::memcpy(reinterpret_cast<uint8_t*>(request) +
        offsetof(D3dkmtIsFeatureEnabled, version), &zero, sizeof(zero));
    std::memcpy(reinterpret_cast<uint8_t*>(request) +
        offsetof(D3dkmtIsFeatureEnabled, result_value), &zero, sizeof(zero));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionGetFrameId(TrapFrame& tf) {
    const uint32_t type = static_cast<uint32_t>(arg_at(tf, 0));
    auto* out = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    if (type > 2) {
        std::fprintf(stderr, "[DCOMP] GetFrameId invalid type=%u\n", type);
        return STATUS_INVALID_PARAMETER;
    }
    if (!out || !writable_user_buffer(out, sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    const uint64_t id = g_compositor_frame_id.load(std::memory_order_acquire);
    std::memcpy(out, &id, sizeof(id));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDCompositionGetFrameStatistics(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    auto* additional = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!out || !writable_user_buffer(out, sizeof(DcompositionFrameStatistics))) {
        std::fprintf(stderr,
            "[DCOMP] GetFrameStatistics invalid out=%p\n", reinterpret_cast<void*>(out));
        return STATUS_ACCESS_VIOLATION;
    }
    if (additional && !writable_user_buffer(additional, 20)) {
        std::fprintf(stderr,
            "[DCOMP] GetFrameStatistics invalid additional=%p\n",
            reinterpret_cast<void*>(additional));
        return STATUS_ACCESS_VIOLATION;
    }
    const auto epoch = compositor_epoch();
    const auto now = std::chrono::steady_clock::now();
    const int64_t now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        now - epoch).count();
    const int64_t last_frame_ns = now_ns - (now_ns % kCompositorFramePeriodNs);
    DcompositionFrameStatistics stats{};
    // 16ms compositor tick = 62.5 Hz; times are 1ns steady_clock ticks.
    stats.last_frame_time = last_frame_ns;
    stats.current_composition_rate_num = 125;
    stats.current_composition_rate_den = 2;
    stats.current_time = now_ns;
    stats.time_frequency = kCompositorTimeFrequency;
    stats.next_estimated_frame_time = last_frame_ns + kCompositorFramePeriodNs;
    std::memcpy(out, &stats, sizeof(stats));
    if (additional) {
        uint8_t zero[20] = {};
        std::memcpy(additional, zero, sizeof(zero));
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiGetCharSet, 0x1007, sys_NtGdiGetCharSet);
REGISTER_NT_SYSCALL(NtGdiFlush, 0x1010, sys_NtGdiFlush);
REGISTER_NT_SYSCALL(NtGdiCombineRgn, 0x1013, sys_NtGdiCombineRgn);
REGISTER_NT_SYSCALL(NtGdiIntersectClipRect, 0x101E, sys_NtGdiIntersectClipRect);
REGISTER_NT_SYSCALL(NtGdiExcludeClipRect, 0x1091, sys_NtGdiExcludeClipRect);
REGISTER_NT_SYSCALL(NtGdiSetDIBitsToDeviceInternal, 0x1025, sys_NtGdiSetDIBitsToDeviceInternal);
REGISTER_NT_SYSCALL(NtGdiExtSelectClipRgn, 0x1027, sys_NtGdiExtSelectClipRgn);
REGISTER_NT_SYSCALL(NtGdiGetDCObject, 0x1030, sys_NtGdiGetDCObject);
REGISTER_NT_SYSCALL(NtGdiRectVisible, 0x102E, sys_NtGdiRectVisible);
REGISTER_NT_SYSCALL(NtGdiGetNearestColor, 0x106A, sys_NtGdiGetNearestColor);
REGISTER_NT_SYSCALL(NtGdiGetRgnBox, 0x1060, sys_NtGdiGetRgnBox);
REGISTER_NT_SYSCALL(NtGdiEqualRgn, 0xFFFF, sys_NtGdiEqualRgn);
REGISTER_NT_SYSCALL(NtGdiGetPixel, 0xFFFF, sys_NtGdiGetPixel);
REGISTER_NT_SYSCALL(NtGdiGetCharWidthW, 0xFFFF, sys_NtGdiGetCharWidthW);
REGISTER_NT_SYSCALL(NtGdiGetTransform, 0xFFFF, sys_NtGdiGetTransform);
REGISTER_NT_SYSCALL(NtGdiTransformPoints, 0xFFFF, sys_NtGdiTransformPoints);
REGISTER_NT_SYSCALL(NtGdiModifyWorldTransform, 0xFFFF, sys_NtGdiModifyWorldTransform);
REGISTER_NT_SYSCALL(NtGdiSetBitmapBits, 0xFFFF, sys_NtGdiSetBitmapBits);
REGISTER_NT_SYSCALL(NtGdiGetAndSetDCDword, 0xFFFF, sys_NtGdiGetAndSetDCDword);
REGISTER_NT_SYSCALL(NtGdiSetRectRgn, 0x1319, sys_NtGdiSetRectRgn);
REGISTER_NT_SYSCALL(NtGdiGetClipBox, 0xFFFF, sys_NtGdiGetClipBox);
REGISTER_NT_SYSCALL(NtGdiGetAppClipBox, 0x103E, sys_NtGdiGetClipBox);
REGISTER_NT_SYSCALL(NtGdiDoPalette, 0x1042, sys_NtGdiDoPalette);
REGISTER_NT_SYSCALL(NtGdiGetRandomRgn, 0x1026, sys_NtGdiGetRandomRgn);
REGISTER_NT_SYSCALL(NtGdiGetDCDword, 0x103A, sys_NtGdiGetDCDword);
REGISTER_NT_SYSCALL(NtGdiGetRegionData, 0x103B, sys_NtGdiGetRegionData);
REGISTER_NT_SYSCALL(NtGdiGetTextCharsetInfo, 0x1048, sys_NtGdiGetTextCharsetInfo);
REGISTER_NT_SYSCALL(NtGdiExtGetObjectW, 0x104D, sys_NtGdiExtGetObjectW);
REGISTER_NT_SYSCALL(NtGdiGetTextFaceW, 0x1078, sys_NtGdiGetTextFaceW);
REGISTER_NT_SYSCALL(NtGdiStretchDIBitsInternal, 0x1079, sys_NtGdiStretchDIBitsInternal);
REGISTER_NT_SYSCALL(NtGdiCreateRectRgn, 0x107C, sys_NtGdiCreateRectRgn);
REGISTER_NT_SYSCALL(NtGdiGetDIBitsInternal, 0x107D, sys_NtGdiGetDIBitsInternal);
REGISTER_NT_SYSCALL(NtGdiExtCreateRegion, 0x1082, sys_NtGdiExtCreateRegion);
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
REGISTER_NT_SYSCALL(NtGdiGetCurrentDpiInfo, 0x12B6, sys_NtGdiGetCurrentDpiInfo);
REGISTER_NT_SYSCALL(NtGdiGetDCDpiScaleValue, 0x12B7, sys_NtGdiGetDCDpiScaleValue);
REGISTER_NT_SYSCALL(NtGdiGetGlyphOutline, 0x12C7, sys_NtGdiGetGlyphOutline);
REGISTER_NT_SYSCALL(NtGdiDdDDISetProcessDeviceRemovalSupport, 0x1249, sys_NtGdiDdDDISetProcessDeviceRemovalSupport);
REGISTER_NT_SYSCALL(NtDCompositionGetFrameStatistics, 0x112D, sys_NtDCompositionGetFrameStatistics);
REGISTER_NT_SYSCALL(NtCreateCompositionSurfaceHandle, 0xFFFF, sys_NtCreateCompositionSurfaceHandle);
REGISTER_NT_SYSCALL(NtCreateCompositionInputSink, 0xFFFF, sys_NtCreateCompositionInputSink);
REGISTER_NT_SYSCALL(NtCloseCompositionInputSink, 0xFFFF, sys_NtCloseCompositionInputSink);
REGISTER_NT_SYSCALL(NtQueryCompositionInputSinkLuid, 0xFFFF, sys_NtQueryCompositionInputSinkLuid);
REGISTER_NT_SYSCALL(NtUserDelegateInput, 0xFFFF, sys_NtUserDelegateInput);
REGISTER_NT_SYSCALL(NtUserUndelegateInput, 0xFFFF, sys_NtUserUndelegateInput);
REGISTER_NT_SYSCALL(NtBindCompositionSurface, 0xFFFF, sys_NtBindCompositionSurface);
REGISTER_NT_SYSCALL(NtUnBindCompositionSurface, 0xFFFF, sys_NtUnBindCompositionSurface);
REGISTER_NT_SYSCALL(NtNotifyPresentToCompositionSurface, 0xFFFF,
    sys_NtNotifyPresentToCompositionSurface);
REGISTER_NT_SYSCALL(NtDCompositionGetFrameId, 0xFFFF, sys_NtDCompositionGetFrameId);
REGISTER_NT_SYSCALL(NtDCompositionCreateChannel, 0xFFFF, sys_NtDCompositionCreateChannel);
REGISTER_NT_SYSCALL(NtUserCreateDCompositionHwndTarget, 0xFFFF,
    sys_NtUserCreateDCompositionHwndTarget);
REGISTER_NT_SYSCALL(NtUserDestroyDCompositionHwndTarget, 0xFFFF,
    sys_NtUserDestroyDCompositionHwndTarget);
REGISTER_NT_SYSCALL(NtDCompositionCreateSharedResourceHandle, 0xFFFF, sys_NtDCompositionCreateSharedResourceHandle);
REGISTER_NT_SYSCALL(NtDCompositionCreateAndBindSharedSection, 0xFFFF, sys_NtDCompositionCreateAndBindSharedSection);
REGISTER_NT_SYSCALL(NtDCompositionDestroyChannel, 0xFFFF, sys_NtDCompositionDestroyChannel);
REGISTER_NT_SYSCALL(NtDCompositionCommitChannel, 0xFFFF, sys_NtDCompositionCommitChannel);
REGISTER_NT_SYSCALL(NtDCompositionProcessChannelBatchBuffer, 0xFFFF, sys_NtDCompositionProcessChannelBatchBuffer);
REGISTER_NT_SYSCALL(NtDCompositionSetChannelConnectionId, 0xFFFF, sys_NtDCompositionSetChannelConnectionId);
REGISTER_NT_SYSCALL(NtDCompositionGetBatchId, 0xFFFF, sys_NtDCompositionGetBatchId);
REGISTER_NT_SYSCALL(NtDCompositionReleaseAllResources, 0xFFFF, sys_NtDCompositionReleaseAllResources);
REGISTER_NT_SYSCALL(NtDCompositionSetChannelCommitCompletionEvent, 0xFFFF, sys_NtDCompositionSetChannelCommitCompletionEvent);
REGISTER_NT_SYSCALL(NtDCompositionWaitForChannel, 0xFFFF, sys_NtDCompositionWaitForChannel);
REGISTER_NT_SYSCALL(NtDCompositionWaitForCompositorClock, 0xFFFF, sys_NtDCompositionWaitForCompositorClock);
REGISTER_NT_SYSCALL(NtDxgkIsFeatureEnabled, 0x115A, sys_NtDxgkIsFeatureEnabled);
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
REGISTER_NT_SYSCALL(NtGdiCreateSessionMappedDIBSection, 0x11A4, sys_NtGdiCreateSessionMappedDIBSection);
REGISTER_NT_SYSCALL(NtGdiSetBitmapAttributes, 0x130E, sys_NtGdiSetBitmapAttributes);
REGISTER_NT_SYSCALL(NtGdiClearBitmapAttributes, 0x1195, sys_NtGdiClearBitmapAttributes);
REGISTER_NT_SYSCALL(NtGdiSelectBitmap, 0x1210, sys_NtGdiSelectBitmap);
REGISTER_NT_SYSCALL(NtGdiSelectBrush, 0x1211, sys_NtGdiSelectBrush);
REGISTER_NT_SYSCALL(NtGdiSelectPen, 0x1212, sys_NtGdiSelectPen);
REGISTER_NT_SYSCALL(NtGdiSelectFont, 0x1213, sys_NtGdiSelectFont);
REGISTER_NT_SYSCALL(NtGdiSetTextColor, 0x1214, sys_NtGdiSetTextColor);
REGISTER_NT_SYSCALL(NtGdiSetBkColor, 0x1215, sys_NtGdiSetBkColor);
REGISTER_NT_SYSCALL(NtGdiSetBkMode, 0x1216, sys_NtGdiSetBkMode);
REGISTER_NT_SYSCALL(NtGdiPatBlt, 0x1217, sys_NtGdiPatBlt);
REGISTER_NT_SYSCALL(NtGdiMaskBlt, 0x1062, sys_NtGdiMaskBlt);
REGISTER_NT_SYSCALL(NtGdiBitBlt, 0x1218, sys_NtGdiBitBlt);
REGISTER_NT_SYSCALL(NtGdiStretchBlt, 0x1219, sys_NtGdiStretchBlt);
REGISTER_NT_SYSCALL(NtGdiTransparentBlt, 0x121A, sys_NtGdiTransparentBlt);
REGISTER_NT_SYSCALL(NtGdiDrawStream, 0x105C, sys_NtGdiDrawStream);
REGISTER_NT_SYSCALL(NtGdiAlphaBlend, 0x121B, sys_NtGdiAlphaBlend);
REGISTER_NT_SYSCALL(NtGdiExtTextOutW, 0x121C, sys_NtGdiExtTextOutW);
REGISTER_NT_SYSCALL(NtGdiPolyPatBlt, 0x121D, sys_NtGdiPolyPatBlt);
REGISTER_NT_SYSCALL(NtGdiPolyPolyDraw, 0xFFFF, sys_NtGdiPolyPolyDraw);
REGISTER_NT_SYSCALL(NtGdiGetRealizationInfo, 0x12D7, sys_NtGdiGetRealizationInfo);
}

void flush_dc_batch(TrapFrame& tf, uint64_t hdc) {
    if (hdc) flush_batch(tf, hdc);
}

void link_syscalls_win32k_gdi() {}
}
