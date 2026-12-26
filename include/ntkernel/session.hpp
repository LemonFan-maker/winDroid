#pragma once

#include "ntkernel/alpc.hpp"
#include "ntkernel/nt_types.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <condition_variable>
#include <list>
#include <memory>
#include <thread>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ntkernel {
struct TrapFrame;
struct NtObject;
void dispatch_session_waits();
void alpc_detach_wait_packet(uint64_t endpoint, uint64_t association,
    const std::shared_ptr<NtObject>& wait_packet);
NTSTATUS alpc_deferred_send(HANDLE port, ULONG flags, const void* message);
enum class WindowAction : int32_t { Activate, Minimize, Maximize, Restore, Resize, Close, Normal };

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
    SendMsg = 19,
    SendMsgReply = 20,
    AlpcCreate = 21,
    AlpcConnect = 22,
    AlpcAccept = 23,
    AlpcExchange = 24,
    AlpcClose = 25,
    AlpcAssociate = 26,
    SyncEvent = 27,
    SyncWaitEvents = 28,
    SyncArmWait = 29,
    SyncCancelWait = 30,
    SyncCloseMutant = 31,
    VmOp = 32,
    VmReply = 33,
    UserApiHook = 34,
    SessionBitmap = 35,
    Reply = 50,
    EvPostMsg = 100,
    EvInput = 101,
    EvQuit = 102,
    EvRegSync = 103,
    EvSendMsg = 104,
    EvAlpcReady = 105,
    EvWaitReady = 106,
    EvVmOp = 107,
};

enum class EventOp : uint64_t { Query, Set, Reset, Wait, Close };

enum class SessionInputKind : uint32_t {
    Click = 1,
    Drag = 2,
    Key = 3,
    Text = 4,
    Wheel = 5,
    Hover = 6,
    DblClick = 7,
    Command = 8,
    WinAction = 9,
};

struct SessionMsgHdr {
    uint32_t magic = 0x57445331u;
    uint32_t op = 0;
    uint32_t seq = 0;
    uint32_t payload_len = 0;
    uint64_t p0 = 0;
    uint64_t p1 = 0;
};

enum class SurfaceBand : uint8_t { Desktop, Normal, Topmost };

struct SurfaceMeta {
    int32_t x = 0;
    int32_t y = 0;
    int32_t w = 0;
    int32_t h = 0;
    enum : uint32_t { Visible = 1, Minimized = 2, Maximized = 4, Desktop = 8, Topmost = 16 };
    uint32_t state = 0;
    uint32_t style = 0;
    int32_t dirty_x = 0;
    int32_t dirty_y = 0;
    int32_t dirty_w = 0;
    int32_t dirty_h = 0;
    uint16_t cls_len = 0;
    uint16_t title_len = 0;
};

static_assert(sizeof(SurfaceMeta) == 44);

// utf16 payload only, never guest ptrs
constexpr size_t kMaxMessageChars = 4096;
struct SessionMessage {
    uint64_t hwnd = 0;
    uint32_t msg = 0;
    uint64_t wparam = 0;
    uint64_t lparam = 0;
    std::vector<uint16_t> text_w;

    static bool supported(uint32_t msg) {
        return msg >= 0x0400 || msg == 0 || msg == 0x000c || msg == 0x000d ||
            msg == 0x000e || msg == 0x0010 || msg == 0x0111 || msg == 0x0112;
    }
};

uint64_t dispatch_session_message(TrapFrame& tf, SessionMessage& message);

struct SessionBitmapMeta {
    uint64_t handle = 0;
    int32_t width = 0;
    int32_t height = 0;
    uint32_t bpp = 32;
    uint32_t top_down = 0;
    uint32_t offset = 0;
    uint32_t bytes = 0;
};

struct SessionWindowInfo {
    uint64_t hwnd = 0;
    std::string title;
    bool visible = false;
    bool minimized = false;
    bool maximized = false;
    bool active = false;
    int x = 0, y = 0, w = 0, h = 0;
    uint32_t style = 0;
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
    uint64_t generation() const { return generation_; }
    uint32_t client_id() const { return client_id_; }
    const std::string& sock_path() const { return sock_path_; }
    bool quit_requested() const { return quit_requested_; }

    void sync_surface(uint64_t hwnd, int x, int y, int w, int h,
        bool visible, uint32_t style, SurfaceBand band,
        const std::string& cls_name, const std::string& title,
        const uint32_t* pixels, bool minimized = false, bool maximized = false);
    void destroy_surface(uint64_t hwnd);
    void raise_focus(uint64_t hwnd);
    uint64_t find_window(const std::string& cls_name, const std::string& title);
    bool post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam);
    bool send_message(TrapFrame& tf, SessionMessage& message, uint64_t& result);
    bool set_clipboard(uint32_t fmt, const uint8_t* data, size_t len);
    bool get_clipboard(uint32_t fmt, std::vector<uint8_t>& out);
    uint64_t get_foreground();

    bool sync_create(uint32_t kind, const std::string& name, bool flag,
        int32_t init_val, int32_t max_val, bool open_if,
        uint64_t& out_id, uint32_t& out_status, bool ignore_case = false, uint64_t generation = 0);
    bool sync_open(uint32_t kind, const std::string& name, uint64_t& out_id, bool ignore_case = false,
        uint64_t generation = 0);
    NTSTATUS event_request(uint64_t id, uint64_t generation, EventOp op, uint32_t* state);
    NTSTATUS arm_wait(uint64_t id, uint64_t generation, uint64_t token, bool& ready);
    bool cancel_wait(uint64_t id, uint64_t generation, uint64_t token);
    std::vector<std::pair<uint64_t, bool>> take_waits();
    NTSTATUS wait_events(const uint64_t* ids, ULONG count, bool all, uint64_t generation);
    bool sync_signal(uint64_t obj_id, uint32_t op, int32_t count, int32_t& out_prev,
        uint32_t* status = nullptr);
    bool sync_try_acquire(uint64_t obj_id);
    void close_mutant(uint64_t id, uint64_t generation);

    bool section_create(const std::string& name, uint64_t size, int memfd, bool open_if,
        int& out_fd, uint64_t& out_size, uint32_t& out_status);
    bool section_open(const std::string& name, int& out_fd, uint64_t& out_size);

    void reg_mutate(uint32_t op, const std::string& path, const std::string& val_name,
        uint32_t val_type, const uint8_t* data, size_t data_len);

    NTSTATUS alpc_request(SessionOp op, uint64_t endpoint, uint32_t flags,
        alpc::Request req, const std::string& name, const alpc::Bytes& body,
        uint64_t& info, alpc::Bytes& output, uint64_t generation);
    NTSTATUS alpc_associate(uint64_t endpoint, uint64_t generation,
        std::shared_ptr<NtObject> queue, uint64_t key);
    NTSTATUS alpc_associate_wait(uint64_t endpoint, uint64_t generation,
        std::shared_ptr<NtObject> queue, std::shared_ptr<NtObject> wait_packet,
        uint64_t wait_association, uint64_t key, uint64_t apc,
        NTSTATUS status, uint64_t info);
    void alpc_cancel_wait(uint64_t endpoint, uint64_t wait_association,
        const NtObject* wait_packet);
    void alpc_cancel_queue(const NtObject* queue);
    NTSTATUS remote_vm_alloc(uint32_t target_pid, uint64_t& base, size_t& size,
        ULONG alloc_type, ULONG protect);
    NTSTATUS remote_vm_free(uint32_t target_pid, uint64_t& base, size_t& size, ULONG free_type);
    NTSTATUS remote_vm_protect(uint32_t target_pid, uint64_t& base, size_t& size,
        ULONG new_prot, ULONG& old_prot);
    NTSTATUS remote_vm_read(uint32_t target_pid, uint64_t addr, void* buf, size_t len,
        size_t& out_read);
    NTSTATUS remote_vm_write(uint32_t target_pid, uint64_t addr, const void* buf, size_t len,
        size_t& out_written);
    NTSTATUS remote_dup_token(uint32_t target_pid, const std::vector<uint8_t>& blob,
        ULONG granted_access, HANDLE& out_handle);
    NTSTATUS remote_query_token(uint32_t target_pid, uint32_t target_tid,
        std::vector<uint8_t>& out_blob);
    NTSTATUS remote_query_process_string(uint32_t target_pid, uint32_t info_class,
        std::string& out_text);
    NTSTATUS remote_dup_from(uint32_t src_pid, HANDLE src_handle, ULONG desired_access,
        ULONG options, std::shared_ptr<NtObject>& out_obj, ULONG& out_access);
    NTSTATUS remote_dup_to(uint32_t dst_pid, const std::shared_ptr<NtObject>& obj,
        ULONG granted_access, HANDLE& out_handle);
    bool register_user_api_hook(const std::string& dll, const std::string& func);
    bool query_user_api_hook(std::string& dll, std::string& func);
    bool register_session_bitmap(const SessionBitmapMeta& meta, int section_fd);
    bool query_session_bitmap(uint64_t handle, SessionBitmapMeta& out_meta, int& out_fd);
    void pump_once(TrapFrame& tf, int timeout_ms);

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
        bool last_minimized = false;
        bool last_maximized = false;
        uint32_t last_style = 0;
        SurfaceBand last_band = SurfaceBand::Normal;
        std::string last_title;
    };

    SessionClient() = default;
    ~SessionClient();

    struct AsyncPacket {
        SessionMsgHdr hdr{};
        std::vector<uint8_t> bytes;
        int fd = -1;
    };

    enum class ReplyMode { Immediate, Deferred };
    bool rpc(SessionOp op, uint64_t p0, uint64_t p1,
        const void* payload, uint32_t payload_len, int send_fd,
        SessionMsgHdr& reply_hdr, std::vector<uint8_t>& reply_payload,
        int* out_recv_fd = nullptr, TrapFrame* waiting = nullptr,
        ReplyMode mode = ReplyMode::Immediate, uint64_t generation = 0);
    void enqueue_event(const SessionMsgHdr& hdr, std::vector<uint8_t> bytes, int in_fd = -1);
    NTSTATUS ensure_io_thread();
    void run_alpc_io(std::stop_token stop);
    void wake_alpc_io();
    void receive_once(int timeout_ms, int wake_fd = -1);
    void deliver_send(TrapFrame& tf, const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload);
    void reg_pull_initial();
    void handle_async_event(TrapFrame& tf, const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload);
    void dispatch_pending_events(TrapFrame& tf);

    std::recursive_mutex io_mutex_;
    struct AlpcBinding {
        std::shared_ptr<NtObject> queue;
        uint64_t key;
        uint64_t apc = 0;
        NTSTATUS status = 0;
        uint64_t info = 0;
        bool one_shot = false;
        std::shared_ptr<NtObject> wait_packet;
        uint64_t wait_association = 0;
    };
    struct AlpcEndpoint {
        std::vector<AlpcBinding> bindings;
        uint32_t last = 0;
    };
    std::unordered_map<uint64_t, AlpcEndpoint> alpc_bindings_;
    std::deque<uint64_t> alpc_ready_;
    std::unordered_set<uint64_t> wait_tokens_;
    std::vector<std::pair<uint64_t, bool>> wait_ready_;
    std::deque<AsyncPacket> vm_requests_;
    std::condition_variable_any alpc_cv_;
    std::jthread alpc_thread_;
    int alpc_wake_ = -1;
    uint64_t alpc_dispatching_ = 0;
    std::atomic<uint64_t> generation_{1};
    std::atomic<int> fd_{-1};
    std::atomic<uint32_t> client_id_{0};
    uint32_t next_seq_ = 1;
    std::unordered_set<uint32_t> waiting_seqs_;
    std::atomic<bool> quit_requested_{false};
    std::string sock_path_;
    std::unordered_map<uint64_t, LocalSurface> surfaces_;
    std::deque<AsyncPacket> async_q_;
};

bool alpc_port_endpoint(const NtObject& obj, uint64_t& endpoint, uint64_t& generation);

class SessionServer {
public:
    static SessionServer& instance();

    struct Config {
        std::string sock_path;
        std::string listen_spec;
        std::string dump_bmp_path;
        std::string dump_ppm_path;
        std::string fbdev_path;
        std::string root_dir;
        std::string trap_arg;
        std::string self_exe;
        bool native_display = false;
        int wait_clients = 0;
        int timeout_sec = 0;
    };

    int run(const Config& cfg);
    bool is_active() const { return active_; }

    const std::vector<uint32_t>& composite_frame(uint32_t& out_w, uint32_t& out_h);
    void get_last_damage(int& x, int& y, int& w, int& h) const;
    void handle_input(SessionInputKind kind, int a, int b, int c, int d, const std::string& text);
    bool handle_window_action(uint64_t hwnd, WindowAction action, int w = 0, int h = 0);
    std::vector<SessionWindowInfo> list_windows() const;
    bool can_launch() const;
    bool launch_app(const std::string& app_name);

private:
    struct ClientConn {
        int fd = -1;
        uint32_t client_id = 0;
        uint32_t pid = 0;
        bool has_committed = false;
        std::unordered_map<uint64_t, uint32_t> sync_refs;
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
        bool minimized = false;
        bool maximized = false;
        uint32_t style = 0;
        SurfaceBand band = SurfaceBand::Normal;
        bool drawable() const { return visible && !minimized && mapped; }
        bool user_positioned = false;
        int restore_x = 0;
        int restore_y = 0;
        std::string cls_name;
        std::string title;
    };

    struct PendingSend {
        uint32_t caller_cid = 0;
        uint32_t caller_seq = 0;
        uint32_t target_cid = 0;
        uint32_t max_reply_bytes = 0;
    };

    struct SharedSyncObj {
        uint64_t id = 0;
        uint32_t kind = 0;
        bool manual_reset = false;
        bool signaled = false;
        int32_t count = 0;
        int32_t max_count = 1;
        uint32_t owner_cid = 0;
        uint32_t owner_tid = 0;
        int32_t recursion = 0;
        std::string name;
        uint64_t refs = 0;
        std::list<std::pair<uint32_t, uint64_t>> waiters;
    };

    struct SharedSectionObj {
        int fd = -1;
        uint64_t size = 0;
    };

    struct SharedBitmapObj {
        SessionBitmapMeta meta{};
        uint64_t fd_key = 0;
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
    void release_sync(uint64_t id, uint32_t count);
    NTSTATUS wait_events(const ClientConn& cli, const std::vector<uint8_t>& payload, bool all);
    void handle_alpc(ClientConn& cli, const SessionMsgHdr& hdr,
        const std::vector<uint8_t>& payload, int recv_fd);
    void flush_alpc();
    void raise_window(uint64_t hwnd);
    void refocus();
    void mark_damage(int x, int y, int w, int h);
    void mark_full_damage();
    void broadcast_quit();
    bool write_bmp(const std::string& path);
    bool write_ppm(const std::string& path);

    bool active_ = false;
    Config cfg_{};
    std::unordered_map<std::string, int> launched_;
    uint32_t next_client_id_ = 1;
    uint32_t next_send_req_id_ = 1;
    uint32_t next_vm_req_id_ = 1;
    uint64_t focused_hwnd_ = 0;
    uint32_t fb_w_ = 1280;
    uint32_t fb_h_ = 720;
    std::vector<uint32_t> fb_;
    bool full_damage_ = true;
    int damage_x0_ = 0;
    int damage_y0_ = 0;
    int damage_x1_ = 0;
    int damage_y1_ = 0;
    int last_dmg_x_ = 0;
    int last_dmg_y_ = 0;
    int last_dmg_w_ = 1280;
    int last_dmg_h_ = 720;
    std::unordered_map<uint32_t, ClientConn> clients_;
    std::unordered_map<uint64_t, RemoteSurface> surfaces_;
    std::vector<uint64_t> z_order_;
    std::unordered_map<uint32_t, std::vector<uint8_t>> clipboard_;
    std::string user_api_hook_dll_;
    std::string user_api_hook_func_;
    std::unordered_map<uint64_t, SharedBitmapObj> session_bitmaps_;
    std::unordered_map<uint64_t, int> session_bitmap_fds_;
    std::unordered_map<uint32_t, PendingSend> pending_sends_;
    std::unordered_map<uint32_t, PendingSend> pending_vm_;
    alpc::Broker alpc_;
    uint64_t next_sync_id_ = 1;
    std::unordered_map<uint64_t, SharedSyncObj> sync_objs_;
    std::unordered_map<std::string, uint64_t> sync_by_name_;
    std::unordered_map<std::string, SharedSectionObj> sections_by_name_;
    std::vector<RegLogEntry> reg_log_;
};
}
