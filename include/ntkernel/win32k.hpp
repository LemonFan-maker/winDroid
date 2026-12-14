#pragma once

#include "ntkernel/nt_types.hpp"
#include "ntkernel/png_loader.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
struct Win32Window {
    uint64_t hwnd = 0;
    uint64_t parent = 0;
    uint64_t menu_or_id = 0;
    uint64_t hinstance = 0;
    uint64_t wnd_struct = 0;
    uint32_t style = 0;
    uint32_t ex_style = 0;
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 0;
    int32_t h = 0;
    bool visible = false;
    uint64_t font_handle = 0;
    std::string class_name;
    std::string title;

    std::vector<uint32_t> client_canvas;

    void ensure_canvas();
};

struct GdiObject {
    uint64_t handle = 0;
    uint32_t type = 0;
    uint32_t color = 0xFFFFFFFFu;
    int32_t width = 0;
    int32_t height = 0;
    uint64_t hwnd = 0;
    uint64_t sel_font = 0;
    uint64_t sel_brush = 0;
    uint64_t sel_pen = 0;
    uint64_t sel_bmp = 0;
    uint32_t text_color = 0xFF000000u;
    uint32_t bk_color = 0xFFFFFFFFu;
    uint32_t dc_brush_color = 0xFFFFFFFFu;
    uint32_t dc_pen_color = 0xFF000000u;
    int32_t bk_mode = 2;
    std::string font_name;
    int32_t font_height = 14;
    int32_t font_weight = 400;

    std::vector<uint32_t> pixels;
    uint64_t dib_bits_va = 0;
    int32_t dib_bpp = 32;
    bool dib_top_down = false;

    void sync_from_dib();
};

inline uint32_t colorref_to_argb(uint32_t cr) {
    uint32_t r = cr & 0xFFu;
    uint32_t g = (cr >> 8) & 0xFFu;
    uint32_t b = (cr >> 16) & 0xFFu;
    return 0xFF000000u | (r << 16) | (g << 8) | b;
}

class Win32kState {
public:
    static Win32kState& instance();

    void ensure_initialized();
    void fill_user_connect_info(void* user_connect_buf, size_t len);
    void fill_shared_info(void* shared_info_buf, size_t len);

    uint64_t create_window(const Win32Window& spec, uint64_t pti);
    Win32Window* get_window(uint64_t hwnd);
    const std::vector<uint64_t>& window_order() const { return window_order_; }
    bool has_visible_windows() const;

    uint64_t create_gdi_object(const GdiObject& spec);
    GdiObject* get_gdi_object(uint64_t h);
    uint64_t get_stock_object(int index);

    std::string expand_branding_tokens(const std::string& text);

    uint32_t width() const { return fb_width_; }
    uint32_t height() const { return fb_height_; }
    uint32_t* framebuffer() { return fb_.data(); }

    void set_dump_ppm_path(const std::string& p) { dump_ppm_path_ = p; }
    void set_dump_bmp_path(const std::string& p) { dump_bmp_path_ = p; }
    void set_fbdev_path(const std::string& p) { fbdev_path_ = p; }
    void set_custom_font(const std::string& p) { custom_font_ = p; }
    void set_headless_frames(int n) { headless_frames_ = n; }
    int headless_frames() const { return headless_frames_; }

    void composite_desktop();

    bool dump_ppm(const std::string& path);
    bool dump_bmp(const std::string& path);
    bool present_fbdev(const std::string& dev_path);

    void present_frame();

    void present_outputs();

    uint64_t server_info_addr() const { return server_info_addr_; }
    uint64_t handle_table_addr() const { return handle_table_addr_; }
    uint64_t disp_info_addr() const { return disp_info_addr_; }
    uint64_t gdi_shared_table_addr() const { return gdi_shared_table_addr_; }

private:
    Win32kState() = default;

    void load_branding_assets();
    void flush_configured_outputs();

    bool initialized_ = false;
    bool branding_loaded_ = false;
    bool visible_frame_flushed_ = false;
    bool outputs_presented_ = false;
    uint64_t server_info_addr_ = 0;
    uint64_t handle_table_addr_ = 0;
    uint64_t disp_info_addr_ = 0;
    uint64_t desktop_heap_addr_ = 0;
    uint64_t gdi_shared_table_addr_ = 0;

    uint32_t next_hwnd_slot_ = 1;
    uint32_t next_gdi_slot_ = 0x100;
    std::unordered_map<uint64_t, Win32Window> windows_;
    std::vector<uint64_t> window_order_;
    std::unordered_map<uint64_t, GdiObject> gdi_objects_;
    uint64_t stock_objects_[32] = {0};

    RgbaImage banner_logo_;
    std::unordered_map<std::string, std::string> branding_tokens_;

    std::string dump_ppm_path_;
    std::string dump_bmp_path_;
    std::string fbdev_path_;
    std::string custom_font_;
    int headless_frames_ = 3;

    uint32_t fb_width_ = 1280;
    uint32_t fb_height_ = 720;
    std::vector<uint32_t> fb_;
};

void link_syscalls_win32k_user();
void link_syscalls_win32k_gdi();
}
