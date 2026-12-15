#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
enum class SessionOp : uint32_t {
    Hello = 1,
    SurfaceAttach = 2,
    SurfaceCommit = 3,
    SurfaceDestroy = 4,
    RaiseFocus = 5,
    FindWindow = 6,
    PostMsg = 7,
    ClipboardSet = 8,
    ClipboardGet = 9,
    GetForeground = 10,
    SyncCreate = 11,
    SyncOpen = 12,
    SyncSignal = 13,
    SyncWait = 14,
    SectionCreate = 15,
    SectionOpen = 16,
    RegMutate = 17,
    RegPull = 18,
    Reply = 50,
    EvPostMsg = 100,
    EvInput = 101,
    EvQuit = 102,
    EvRegSync = 103,
};

enum class SessionInputKind : uint32_t {
    Click = 1,
    Drag = 2,
    Key = 3,
    Text = 4,
    Wheel = 5,
    Hover = 6,
    DblClick = 7,
    Command = 8,
};

struct SessionMsgHdr {
    uint32_t magic = 0x57445331u;
    uint32_t op = 0;
    uint32_t seq = 0;
    uint32_t payload_len = 0;
    uint64_t p0 = 0;
    uint64_t p1 = 0;
};

struct SurfaceMeta {
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 0;
    int32_t h = 0;
    uint32_t visible = 0;
    uint32_t style = 0;
    uint16_t cls_len = 0;
    uint16_t title_len = 0;
};

struct SessionInputEvent {
    uint64_t hwnd = 0;
    uint32_t kind = 0;
    int32_t a = 0;
    int32_t b = 0;
    int32_t c = 0;
    int32_t d = 0;
    std::string text;
};

class SessionClient {
public:
    static SessionClient& instance();

    bool connect(const std::string& sock_path);
    void disconnect();

    bool is_connected() const { return fd_ >= 0; }
    uint32_t client_id() const { return client_id_; }
    const std::string& sock_path() const { return sock_path_; }
    bool quit_requested() const { return quit_requested_; }

    void sync_surface(uint64_t hwnd, int x, int y, int w, int h,
        bool visible, uint32_t style,
        const std::string& cls_name, const std::string& title,
        const uint32_t* pixels);
    void destroy_surface(uint64_t hwnd);
    void raise_focus(uint64_t hwnd);
    uint64_t find_window(const std::string& cls_name, const std::string& title);
    bool post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam);
    bool set_clipboard(uint32_t fmt, const uint8_t* data, size_t len);
    bool get_clipboard(uint32_t fmt, std::vector<uint8_t>& out);
    uint64_t get_foreground();

    bool sync_create(uint32_t kind, const std::string& name, bool flag,
        int32_t init_val, int32_t max_val, bool open_if,
        uint64_t& out_id, uint32_t& out_status);
    bool sync_open(uint32_t kind, const std::string& name, uint64_t& out_id);
    bool sync_signal(uint64_t obj_id, uint32_t op, int32_t count, int32_t& out_prev);
    bool sync_try_acquire(uint64_t obj_id);

    bool section_create(const std::string& name, uint64_t size, int memfd, bool open_if,
        int& out_fd, uint64_t& out_size, uint32_t& out_status);
    bool section_open(const std::string& name, int& out_fd, uint64_t& out_size);

    void reg_mutate(uint32_t op, const std::string& path, const std::string& val_name,
        uint32_t val_type, const uint8_t* data, size_t data_len);

    void pump_once(int timeout_ms);

private:
    struct LocalSurface {
        int memfd = -1;
        uint32_t* mapped = nullptr;
        size_t map_bytes = 0;
        int w = 0;
        int h = 0;
        int last_x = 0;
        int last_y = 0;
        bool last_visible = false;
        std::string last_title;
        uint64_t last_hash = 0;
    };

    SessionClient() = default;
    ~SessionClient();

    bool rpc(SessionOp op, uint64_t p0, uint64_t p1,
        const void* payload, uint32_t payload_len, int send_fd,
        SessionMsgHdr& reply_hdr, std::vector<uint8_t>& reply_payload,
        int* out_recv_fd = nullptr);
    void reg_pull_initial();
    void handle_async_event(const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload);
    void dispatch_pending_events();

    int fd_ = -1;
    uint32_t client_id_ = 0;
    uint32_t next_seq_ = 1;
    bool quit_requested_ = false;
    std::string sock_path_;
    std::unordered_map<uint64_t, LocalSurface> surfaces_;
    std::deque<std::pair<SessionMsgHdr, std::vector<uint8_t>>> async_q_;
};

class SessionServer {
public:
    static SessionServer& instance();

    struct Config {
        std::string sock_path;
        std::string listen_spec;
        std::string dump_bmp_path;
        std::string dump_ppm_path;
        std::string fbdev_path;
        int wait_clients = 0;
        int timeout_sec = 0;
    };

    int run(const Config& cfg);
    bool is_active() const { return active_; }

    void composite_to(std::vector<uint32_t>& fb, uint32_t& out_w, uint32_t& out_h);
    void handle_http_input(SessionInputKind kind, int a, int b, int c, int d, const std::string& text);

private:
    struct ClientConn {
        int fd = -1;
        uint32_t client_id = 0;
        uint32_t pid = 0;
        bool has_committed = false;
    };

    struct RemoteSurface {
        uint64_t hwnd = 0;
        uint32_t client_id = 0;
        int fd = -1;
        const uint32_t* mapped = nullptr;
        size_t map_bytes = 0;
        int x = 0;
        int y = 0;
        int w = 0;
        int h = 0;
        bool visible = false;
        uint32_t style = 0;
        bool user_positioned = false;
        std::string cls_name;
        std::string title;
    };

    struct SharedSyncObj {
        uint64_t id = 0;
        uint32_t kind = 0;
        bool manual_reset = false;
        bool signaled = false;
        int32_t count = 0;
        int32_t max_count = 1;
        uint32_t owner_cid = 0;
    };

    struct SharedSectionObj {
        int fd = -1;
        uint64_t size = 0;
    };

    struct RegLogEntry {
        uint32_t op = 0;
        std::string path;
        std::string val_name;
        uint32_t val_type = 0;
        std::vector<uint8_t> data;
    };

    SessionServer() = default;

    void handle_client_msg(ClientConn& cli, const SessionMsgHdr& hdr,
        const std::vector<uint8_t>& payload, int recv_fd);
    void remove_client(uint32_t client_id);
    void raise_window(uint64_t hwnd);
    void broadcast_quit();
    bool write_bmp(const std::string& path);
    bool write_ppm(const std::string& path);

    bool active_ = false;
    uint32_t next_client_id_ = 1;
    uint64_t focused_hwnd_ = 0;
    uint32_t fb_w_ = 1280;
    uint32_t fb_h_ = 720;
    std::vector<uint32_t> fb_;
    std::unordered_map<uint32_t, ClientConn> clients_;
    std::unordered_map<uint64_t, RemoteSurface> surfaces_;
    std::vector<uint64_t> z_order_;
    std::unordered_map<uint32_t, std::vector<uint8_t>> clipboard_;
    uint64_t next_sync_id_ = 1;
    std::unordered_map<uint64_t, SharedSyncObj> sync_objs_;
    std::unordered_map<std::string, uint64_t> sync_by_name_;
    std::unordered_map<std::string, SharedSectionObj> sections_by_name_;
    std::vector<RegLogEntry> reg_log_;
};
}
