#pragma once

#include "ntkernel/nt_types.hpp"
#include "ntkernel/png_loader.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
struct TrapFrame;
enum class WindowAction : int32_t;
struct Win32WindowClass {
    uint16_t atom = 0;
    uint32_t style = 0;
    uint64_t wnd_proc = 0;
    int32_t cb_cls_extra = 0;
    int32_t cb_wnd_extra = 0;
    uint64_t hinstance = 0;
    uint64_t hicon = 0;
    uint64_t hcursor = 0;
    uint64_t hbr_background = 0;
    uint64_t hicon_sm = 0;
    bool is_ansi = false;
    uint16_t menu_res_id = 0;
    std::string class_name;
    std::string menu_name;
};

struct Win32MenuItem {
    uint32_t f_type = 0;
    uint32_t f_state = 0;
    uint32_t w_id = 0;
    uint64_t h_sub_menu = 0;
    uint64_t item_data = 0;
    std::string text;
};

struct Win32Menu {
    uint64_t hmenu = 0;
    uint64_t menu_struct = 0;
    bool is_popup = false;
    std::vector<Win32MenuItem> items;
};

struct Win32MenuPopupState {
    uint64_t owner_hwnd = 0;
    uint64_t sub_hmenu = 0;
    int32_t top_index = -1;
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t hover_index = 0;
};

struct Win32CaretState {
    uint64_t hwnd = 0;
    uint64_t hbitmap = 0;
    int32_t width = 2;
    int32_t height = 16;
    int32_t x = 8;
    int32_t y = 8;
    bool created = false;
    bool visible = false;
};

struct Win32ScrollInfo {
    int32_t min_pos = 0;
    int32_t max_pos = 100;
    uint32_t page = 10;
    int32_t pos = 0;
    int32_t track_pos = 0;
    bool visible = false;
    bool enabled = true;
};

struct Win32ListViewColumn {
    std::string text;
    int32_t width = 140;
};

struct Win32Timer {
    uint64_t hwnd = 0;
    uint64_t id = 0;
    uint32_t elapse_ms = 50;
    uint64_t proc = 0;
    uint64_t next_fire_ms = 0;
    uint32_t owner_tid = 0;
};

struct Win32Msg {
    uint64_t hwnd = 0;
    uint32_t message = 0;
    uint64_t wparam = 0;
    uint64_t lparam = 0;
    uint32_t target_tid = 0;
};

struct Win32Window {
    uint64_t hwnd = 0;
    uint32_t owner_tid = 0;
    uint64_t parent = 0;
    uint64_t menu_or_id = 0;
    uint64_t hmenu = 0;
    uint64_t hinstance = 0;
    uint64_t wnd_struct = 0;
    uint64_t wnd_proc = 0;
    uint64_t user_data = 0;
    uint64_t hbr_background = 0;
    uint16_t class_atom = 0;
    uint32_t class_style = 0;
    uint32_t style = 0;
    uint32_t ex_style = 0;
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 0;
    int32_t h = 0;
    int32_t restore_x = 0;
    int32_t restore_y = 0;
    int32_t restore_w = 0;
    int32_t restore_h = 0;
    bool visible = false;
    bool minimized = false;
    bool maximized = false;
    bool is_ansi = false;
    bool initial_paint_queued = false;
    uint64_t font_handle = 0;
    std::string class_name;
    std::string title;
    int32_t sel_start = 0;
    int32_t sel_end = 0;
    bool modified = false;
    bool read_only = false;
    std::vector<std::string> items;
    std::vector<uint64_t> item_data;
    int32_t selected_index = -1;
    std::vector<Win32ListViewColumn> lv_columns;
    std::vector<std::vector<std::string>> lv_rows;
    Win32ScrollInfo hscroll{};
    Win32ScrollInfo vscroll{};
    std::unordered_map<std::string, uint64_t> props;
    std::vector<uint32_t> client_canvas;

    void ensure_canvas();
    void resize_client(int32_t width, int32_t height);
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
    uint32_t text_align = 0;
    int32_t win_org_x = 0;
    int32_t win_org_y = 0;
    int32_t vp_org_x = 0;
    int32_t vp_org_y = 0;
    uint64_t dc_attr_va = 0;
    bool bounds_enabled = false;
    int32_t bounds[4] = {0, 0, 0, 0};
    std::string font_name;
    int32_t font_height = 14;
    int32_t font_weight = 400;

    std::vector<uint32_t> pixels;
    uint64_t dib_bits_va = 0;
    int32_t dib_bpp = 32;
    bool dib_top_down = false;

    void sync_from_dib();
    void sync_to_dib() const;
    void sync_from_dc_attr();
    void sync_to_dc_attr() const;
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

    uint16_t register_window_class(const Win32WindowClass& cls);
    bool unregister_window_class(const std::string& name_or_atom);
    const Win32WindowClass* find_window_class(const std::string& name_or_atom) const;
    const Win32WindowClass* find_window_class_by_atom(uint16_t atom) const;

    uint64_t create_window(const Win32Window& spec, uint64_t pti);
    bool destroy_window(uint64_t hwnd);
    Win32Window* get_window(uint64_t hwnd);
    void sync_window_rects(uint64_t hwnd);
    std::vector<uint64_t> window_order() const {
        std::lock_guard<std::recursive_mutex> lk(state_mu_);
        return window_order_;
    }
    bool has_visible_windows() const;

    uint64_t create_menu(bool is_popup, uint64_t pti);
    bool destroy_menu(uint64_t hmenu);
    Win32Menu* get_menu(uint64_t hmenu);
    const Win32Menu* get_menu(uint64_t hmenu) const;

    uint64_t default_cursor_handle() { ensure_initialized(); return default_cursor_handle_; }
    uint64_t current_cursor() const { return current_cursor_; }
    uint64_t set_cursor(uint64_t hcur);

    Win32CaretState& caret() { return caret_; }
    const Win32CaretState& caret() const { return caret_; }

    void set_progman_hwnd(uint64_t hwnd) { progman_hwnd_ = hwnd; }
    void set_shell_hwnd(uint64_t hwnd) { shell_hwnd_ = hwnd; }
    uint64_t progman_hwnd() const { return progman_hwnd_; }
    uint64_t shell_hwnd() const { return shell_hwnd_; }

    uint64_t focused_hwnd() const { return focused_hwnd_; }
    void set_focus(uint64_t hwnd) { focused_hwnd_ = hwnd; }
    uint64_t capture_hwnd() const { return capture_hwnd_; }
    uint64_t set_capture(uint64_t hwnd) { uint64_t prev = capture_hwnd_; capture_hwnd_ = hwnd; return prev; }

    void set_cursor_pos(int32_t x, int32_t y) { cursor_x_ = x; cursor_y_ = y; }
    int32_t cursor_x() const { return cursor_x_; }
    int32_t cursor_y() const { return cursor_y_; }

    void set_key_down(int vk, bool down) {
        if (vk >= 0 && vk < 256) key_state_[vk] = down ? 0x80u : 0x00u;
    }
    bool is_key_down(int vk) const {
        return (vk >= 0 && vk < 256) ? ((key_state_[vk] & 0x80u) != 0) : false;
    }

    uint64_t hit_test_child(uint64_t top_hwnd, int client_x, int client_y, int& out_rx, int& out_ry);
    void post_click_to_window(uint64_t top_hwnd, int client_x, int client_y, bool dblclick,
        bool first_click_sent = false);
    void post_wheel_to_window(uint64_t top_hwnd, int client_x, int client_y, int screen_x, int screen_y, int dy);
    void post_utf8_chars(uint64_t target_hwnd, const std::string& utf8);
    uint64_t find_key_target(uint64_t fallback_top);
    void raise_window(uint64_t hwnd);
    uint64_t reparent_window(uint64_t hwnd, uint64_t new_parent);
    void apply_window_action(TrapFrame& tf, uint64_t hwnd, WindowAction action, int w = 0, int h = 0);

    Win32MenuPopupState& menu_popup() { return menu_popup_; }
    const Win32MenuPopupState& menu_popup() const { return menu_popup_; }
    void close_menu_popup() { menu_popup_ = Win32MenuPopupState{}; }

    bool open_clipboard(uint64_t hwnd);
    bool close_clipboard();
    bool empty_clipboard();
    uint64_t set_clipboard_data(uint32_t format, uint64_t data_handle);
    uint64_t get_clipboard_data(uint32_t format) const;
    bool is_clipboard_format_available(uint32_t format) const;
    uint64_t convert_clipboard_mem(const uint8_t* data, size_t len);
    const std::vector<uint8_t>* find_clipboard_mem(uint64_t handle) const;

    uint64_t set_timer(uint64_t hwnd, uint64_t id, uint32_t elapse_ms, uint64_t proc, uint32_t caller_tid = 0);
    bool kill_timer(uint64_t hwnd, uint64_t id);
    bool pop_due_timer(Win32Msg& out_msg, bool remove = true, uint32_t filter_tid = 0,
        uint64_t hwnd_filter = 0, uint32_t msg_min = 0, uint32_t msg_max = 0);

    void post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam,
        uint32_t target_tid = 0);
    void post_quit(uint64_t exit_code, uint32_t target_tid = 0);
    bool pop_message(Win32Msg& out_msg, bool remove, uint32_t filter_tid = 0,
        uint64_t hwnd_filter = 0, uint32_t msg_min = 0, uint32_t msg_max = 0);
    bool peek_next_is_char(uint64_t hwnd) const;
    bool has_queued_messages(uint32_t filter_tid = 0, uint32_t wake_mask = 0xFFFFu) const;
    bool quit_posted() const { return quit_posted_; }
    uint64_t quit_code() const { return quit_code_; }

    uint64_t create_gdi_object(const GdiObject& spec);
    GdiObject* get_gdi_object(uint64_t h);
    uint64_t get_stock_object(int index);
    uint64_t get_sys_color_brush(int index);

    uint32_t width() const { return fb_width_; }
    uint32_t height() const { return fb_height_; }
    uint32_t* framebuffer() { return fb_.data(); }

    void set_dump_ppm_path(const std::string& p) { dump_ppm_path_ = p; }
    void set_dump_bmp_path(const std::string& p) { dump_bmp_path_ = p; }
    void set_fbdev_path(const std::string& p) { fbdev_path_ = p; }
    void set_custom_font(const std::string& p) { custom_font_ = p; }
    void set_headless_frames(int n) { headless_frames_ = n; }
    int headless_frames() const { return headless_frames_; }
    void set_window_offset(int dx, int dy) { win_off_x_ = dx; win_off_y_ = dy; }

    void composite_desktop();
    void sync_session_surfaces();

    bool dump_ppm(const std::string& path);
    bool dump_bmp(const std::string& path);
    bool present_fbdev(const std::string& dev_path);

    void present_frame();
    void present_outputs();

    uint64_t server_info_addr() const { return server_info_addr_; }
    uint64_t handle_table_addr() const { return handle_table_addr_; }
    uint64_t disp_info_addr() const { return disp_info_addr_; }
    uint64_t callback_scratch_addr() const { return callback_scratch_addr_; }
    uint64_t gdi_shared_table_addr() const { return gdi_shared_table_addr_; }

private:
    Win32kState() = default;

    void flush_configured_outputs();
    void compute_top_window_rect(const Win32Window& win, int& out_x, int& out_y, int& out_w, int& out_h) const;
    void composite_top_window(uint32_t* fb, int fw, int fh, const Win32Window& win, int outer_x, int outer_y);
    static std::string lower_ascii(const std::string& s);

    bool initialized_ = false;
    bool visible_frame_flushed_ = false;
    bool outputs_presented_ = false;
    uint64_t server_info_addr_ = 0;
    uint64_t handle_table_addr_ = 0;
    uint64_t disp_info_addr_ = 0;
    uint64_t callback_scratch_addr_ = 0;
    uint64_t desktop_heap_addr_ = 0;
    uint64_t gdi_shared_table_addr_ = 0;

    uint32_t next_hwnd_slot_ = 2;
    uint32_t next_gdi_slot_ = 0x100;
    uint16_t next_class_atom_ = 0xC200;
    uint64_t next_clip_mem_handle_ = 0xC1B00001ULL;
    uint64_t default_cursor_handle_ = 0;
    uint64_t current_cursor_ = 0;

    std::unordered_map<uint16_t, Win32WindowClass> classes_by_atom_;
    std::unordered_map<std::string, uint16_t> class_atoms_by_name_;
    std::unordered_map<uint64_t, Win32Window> windows_;
    std::vector<uint64_t> window_order_;
    std::unordered_map<uint64_t, Win32Menu> menus_;
    std::unordered_map<uint64_t, GdiObject> gdi_objects_;
    uint64_t stock_objects_[32] = {0};
    uint64_t sys_color_brushes_[31] = {0};

    uint64_t focused_hwnd_ = 0;
    uint64_t capture_hwnd_ = 0;
    uint64_t progman_hwnd_ = 0;
    uint64_t shell_hwnd_ = 0;
    int32_t cursor_x_ = 640;
    int32_t cursor_y_ = 360;
    uint8_t key_state_[256] = {0};
    Win32MenuPopupState menu_popup_{};
    Win32CaretState caret_{};
    bool clipboard_open_ = false;
    uint64_t clipboard_owner_ = 0;
    std::unordered_map<uint32_t, uint64_t> clipboard_data_;
    std::unordered_map<uint64_t, std::vector<uint8_t>> clipboard_blobs_;

    mutable std::recursive_mutex state_mu_;
    mutable std::mutex msg_mu_;
    std::deque<Win32Msg> msg_queue_;
    std::vector<Win32Timer> timers_;
    uint64_t next_timer_id_ = 1000;
    bool quit_posted_ = false;
    uint64_t quit_code_ = 0;

    std::string dump_ppm_path_;
    std::string dump_bmp_path_;
    std::string fbdev_path_;
    std::string custom_font_;
    int headless_frames_ = 4;
    int win_off_x_ = 0;
    int win_off_y_ = 0;

    uint32_t fb_width_ = 1280;
    uint32_t fb_height_ = 720;
    std::vector<uint32_t> fb_;
};

void link_syscalls_win32k_user();
void link_syscalls_win32k_gdi();
}
