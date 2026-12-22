#pragma once

#include "ntkernel/nt_types.hpp"
#include "ntkernel/png_loader.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ntkernel {
struct GdiClip;
struct GdiRect;
struct TrapFrame;
enum class WindowAction : int32_t;
struct DesktopFolderView {
    uint64_t proc = 0;
    uint64_t parent = 0;
    uint64_t desktop = 0;

    bool operator==(const DesktopFolderView&) const = default;
};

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
    uint64_t items_va = 0;
    size_t items_cap = 0;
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

struct Win32MessageData {
    uint32_t time = 0;
    int32_t x = 0;
    int32_t y = 0;
};
static_assert(sizeof(Win32MessageData) == 12);

struct Win32Timer {
    uint64_t hwnd = 0;
    uint64_t id = 0;
    uint32_t elapse_ms = 50;
    uint64_t proc = 0;
    uint64_t next_fire_ms = 0;
    uint32_t owner_tid = 0;
    uint64_t sequence = 0;
    Win32MessageData data{};
};

struct Win32Msg {
    uint64_t hwnd = 0;
    uint32_t message = 0;
    uint64_t wparam = 0;
    uint64_t lparam = 0;
    uint32_t target_tid = 0;
    uint64_t sequence = 0;
    Win32MessageData data{};
    bool input = false;
};

struct Win32Callback {
    enum class Phase { Pending, Running, Reply };
    Win32Msg msg;
    uint32_t sender_tid = 0;
    uint64_t proc = 0;
    uint64_t data = 0;
    uint64_t result = 0;
    Phase phase = Phase::Pending;
};

struct WindowInsets {
    int32_t left = 0;
    int32_t top = 0;
    int32_t right = 0;
    int32_t bottom = 0;

    bool operator==(const WindowInsets&) const = default;
};

struct Win32Window {
    uint64_t hwnd = 0;
    uint32_t owner_tid = 0;
    uint64_t parent = 0;
    uint64_t owner_hwnd = 0;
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
    std::optional<WindowInsets> nonclient_insets;
    int32_t restore_x = 0;
    int32_t restore_y = 0;
    int32_t restore_w = 0;
    int32_t restore_h = 0;
    bool visible = false;
    bool minimized = false;
    bool maximized = false;
    bool is_ansi = false;
    bool initial_paint_queued = false;
    bool erase_pending = false;
    bool destroyed = false;
    bool folder_view_at_creation = false;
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
    uint64_t rgn_attr_va = 0;
    bool retired = false;
    uint32_t paint_tid = 0;
    bool internal_paint = false;
    bool bounds_enabled = false;
    int32_t bounds[4] = {0, 0, 0, 0};
    std::string font_name;
    int32_t font_height = 14;
    int32_t font_weight = 400;

    std::vector<uint32_t> pixels;
    uint64_t dib_bits_va = 0;
    std::shared_ptr<void> dib_mapping;
    int32_t dib_bpp = 32;
    bool dib_top_down = false;
    bool session_dib = false;
    bool rgb_dib = false;
    int32_t dib_x_ppm = 0;
    int32_t dib_y_ppm = 0;
    uint32_t dib_colors = 0;
    uint32_t dib_important = 0;

    void sync_from_dib(bool preserve_alpha = false);
    void sync_to_dib() const;
    void sync_from_dc_attr();
    void sync_to_dc_attr() const;
    GdiRect surface_bounds() const;
    void sync_visible_bounds() const;
    std::shared_ptr<const GdiClip> region() const;
    void set_region(std::shared_ptr<const GdiClip> next);
    bool set_region_rect(int32_t l, int32_t t, int32_t r, int32_t b);

    std::shared_ptr<const GdiClip> clip() const {
        std::lock_guard lock(clip_mutex_);
        return clip_;
    }

    void set_clip(std::shared_ptr<const GdiClip> next) {
        std::lock_guard lock(clip_mutex_);
        clip_ = std::move(next);
    }

private:
    inline static std::mutex clip_mutex_;
    std::shared_ptr<const GdiClip> clip_;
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
    uint64_t set_class_long_ptr(uint64_t hwnd, int32_t index, uint64_t new_val, bool ansi);

    uint64_t create_window(const Win32Window& spec, uint64_t pti);
    bool destroy_window(uint64_t hwnd);
    Win32Window* get_window(uint64_t hwnd);
    uint64_t set_window_proc(uint64_t hwnd, uint64_t proc, bool ansi);
    uint64_t folder_imagelist_proc(uint64_t hwnd, uint32_t tid) const;
    DesktopFolderView desktop_folder_view(uint64_t hwnd, uint32_t tid) const;
    bool is_parentless_progman(uint64_t hwnd) const;
    bool is_core_messaging_window(uint64_t hwnd, uint32_t owner_tid) const;
    WindowInsets default_window_insets(const Win32Window& win, int* caption = nullptr,
        int* menu = nullptr) const;
    WindowInsets window_insets(const Win32Window& win, int* caption = nullptr,
        int* menu = nullptr) const;
    void sync_window_rects(uint64_t hwnd);
    int system_region(uint64_t hwnd, GdiRect& box) const;
    std::vector<uint64_t> window_order() const {
        std::lock_guard<std::recursive_mutex> lk(state_mu_);
        return window_order_;
    }
    std::vector<uint64_t> visible_top_windows_by_band() const;
    void compute_top_window_rect(const Win32Window& win, int& out_x, int& out_y,
        int& out_w, int& out_h, int* out_title_h = nullptr, int* out_menu_h = nullptr) const;
    bool has_visible_windows() const;

    uint64_t create_menu(bool is_popup, uint64_t pti);
    bool destroy_menu(uint64_t hmenu);
    void sync_menu_struct(uint64_t hmenu);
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
    uint64_t capture_hwnd(uint32_t tid) const;
    uint64_t set_capture(uint64_t hwnd);

    void set_cursor_pos(int32_t x, int32_t y) {
        cursor_.store((uint64_t(uint32_t(y)) << 32) | uint32_t(x), std::memory_order_relaxed);
    }
    int32_t cursor_x() const { return static_cast<int32_t>(cursor_.load(std::memory_order_relaxed)); }
    int32_t cursor_y() const { return static_cast<int32_t>(cursor_.load(std::memory_order_relaxed) >> 32); }
    Win32MessageData message_data() const;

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
    uint64_t clipboard_owner() const;
    uint32_t clipboard_seq() const;
    int add_clipboard_listener(uint64_t hwnd);
    int remove_clipboard_listener(uint64_t hwnd);
    uint64_t set_clipboard_data(uint32_t format, uint64_t data_handle);
    uint64_t get_clipboard_data(uint32_t format) const;
    bool is_clipboard_format_available(uint32_t format) const;
    uint64_t convert_clipboard_mem(const uint8_t* data, size_t len);
    const std::vector<uint8_t>* find_clipboard_mem(uint64_t handle) const;

    uint64_t set_timer(uint64_t hwnd, uint64_t id, uint32_t elapse_ms, uint64_t proc, uint32_t caller_tid = 0);
    bool kill_timer(uint64_t hwnd, uint64_t id);
    bool pop_due_timer(Win32Msg& out_msg, bool remove = true, uint32_t filter_tid = 0,
        uint64_t hwnd_filter = 0, uint32_t msg_min = 0, uint32_t msg_max = 0,
        uint32_t qs_mask = 0xFFFFu);

    void post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam,
        uint32_t target_tid = 0, bool input = false);
    void post_input(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam) {
        post_message(hwnd, msg, wparam, lparam, 0, true);
    }
    uint32_t queue_callback(Win32Callback call);
    void reply_callback(Win32Callback call);
    void discard_callbacks(uint32_t tid);
    bool pop_callback(uint32_t tid, Win32Callback& call);
    void post_quit(uint64_t exit_code, uint32_t target_tid = 0);
    bool pop_message(Win32Msg& out_msg, bool remove, uint32_t filter_tid = 0,
        uint64_t hwnd_filter = 0, uint32_t msg_min = 0, uint32_t msg_max = 0,
        uint32_t qs_mask = 0xFFFFu);
    bool peek_next_is_char(uint64_t hwnd) const;
    bool has_queued_messages(uint32_t filter_tid = 0, uint32_t wake_mask = 0xFFFFu,
        bool include_seen = true) const;
    void wait_for_new_message(uint32_t tid);
    uint32_t query_queue_status(uint32_t filter_tid, uint32_t wake_mask) const;
    uint32_t take_queue_status(uint32_t filter_tid, uint32_t wake_mask);
    bool quit_posted() const { return quit_posted_; }
    uint64_t quit_code() const { return quit_code_; }

    uint64_t create_gdi_object(const GdiObject& spec);
    bool delete_dc(uint64_t hdc);
    bool release_paint_dc(uint64_t hwnd, uint64_t hdc, uint32_t tid, bool internal);
    void discard_paint_dcs(uint32_t tid, uint64_t hwnd = 0);
    uint64_t window_from_dc(uint64_t hdc);
    GdiObject* get_gdi_object(uint64_t h);
    std::shared_ptr<GdiObject> get_bitmap(uint64_t h);
    uint64_t clone_bitmap(uint64_t h);
    uint64_t select_bitmap(uint64_t dc, uint64_t h);
    uint64_t bitmap_attributes(uint64_t h, uint32_t flags, bool set);
    bool delete_bitmap(uint64_t h);
    bool delete_gdi_object(uint64_t h);
    bool retire_region(uint64_t h);
    uint64_t get_stock_object(int index);
    uint64_t get_sys_color_brush(int index);

    static constexpr uint32_t primary_monitor_slot = 2;
    static constexpr uint64_t primary_monitor = 0x10000ULL | primary_monitor_slot;
    static constexpr char16_t display_name[] = u"\\\\.\\DISPLAY1";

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
    void present_dxgk_fill(uint32_t argb, int32_t x, int32_t y, int32_t w, int32_t h);
    void present_dxgk_bgra(const uint32_t* pixels, uint32_t src_height,
        uint32_t src_pitch_px, int32_t src_x, int32_t src_y, int32_t src_w,
        int32_t src_h, int32_t dst_x, int32_t dst_y, uint32_t dst_w, uint32_t dst_h);
    bool window_exists(uint64_t hwnd) const;
    bool present_dxgk_window_fill(uint64_t hwnd, uint32_t argb);
    bool present_dxgk_window_bgra(uint64_t hwnd, const uint32_t* pixels,
        uint32_t src_height, uint32_t src_pitch_px, int32_t src_x, int32_t src_y,
        int32_t src_w, int32_t src_h);

    bool dump_ppm(const std::string& path);
    bool dump_bmp(const std::string& path);
    bool present_fbdev(const std::string& dev_path);

    void present_frame(bool force = false);
    void present_outputs();

    uint64_t server_info_addr() const { return server_info_addr_; }
    uint64_t handle_table_addr() const { return handle_table_addr_; }
    uint64_t disp_info_addr() const { return disp_info_addr_; }
    uint64_t callback_scratch_addr() const { return callback_scratch_addr_; }
    uint64_t gdi_shared_table_addr() const { return gdi_shared_table_addr_; }

private:
    Win32kState() = default;

    void enqueue_locked(Win32Msg msg);
    bool matches_window_filter(uint64_t hwnd, uint64_t filter);
    void flush_configured_outputs();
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

    uint32_t next_hwnd_slot_ = primary_monitor_slot + 1;
    uint32_t next_gdi_slot_ = 0x100;
    uint32_t next_dc_attr_slot_ = 0;
    std::vector<uint32_t> free_dc_attr_slots_;
    std::array<uint32_t, 128> paint_handles_{};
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
    std::unordered_map<uint64_t, std::shared_ptr<GdiObject>> bitmaps_;
    uint64_t stock_objects_[32] = {0};
    uint64_t sys_color_brushes_[31] = {0};

    uint64_t focused_hwnd_ = 0;
    uint64_t capture_hwnd_ = 0;
    uint64_t progman_hwnd_ = 0;
    uint64_t shell_hwnd_ = 0;
    std::atomic<uint64_t> cursor_{(360ULL << 32) | 640};
    uint8_t key_state_[256] = {0};
    Win32MenuPopupState menu_popup_{};
    Win32CaretState caret_{};
    bool clipboard_open_ = false;
    uint64_t clipboard_owner_ = 0;
    uint32_t clipboard_seq_ = 1;
    std::unordered_set<uint64_t> clipboard_listeners_;
    std::unordered_map<uint32_t, uint64_t> clipboard_data_;
    std::unordered_map<uint64_t, std::vector<uint8_t>> clipboard_blobs_;

    mutable std::recursive_mutex state_mu_;
    mutable std::mutex msg_mu_;
    std::condition_variable msg_cv_;
    std::deque<Win32Callback> callback_queue_;
    std::deque<Win32Msg> msg_queue_;
    uint64_t next_msg_sequence_ = 1;
    struct QueueSeen {
        std::array<uint64_t, 16> sequence{};
        uint64_t timer_ms = 0;
    };
    std::unordered_map<uint32_t, QueueSeen> queue_seen_;
    uint32_t query_queue_status_locked(uint32_t filter_tid, uint32_t wake_mask, uint64_t now) const;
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
    std::vector<uint32_t> dxgk_layer_;
    bool dxgk_layer_valid_ = false;
};

void flush_dc_batch(TrapFrame& tf, uint64_t hdc);
void link_syscalls_win32k_user();
void link_syscalls_win32k_gdi();
}
