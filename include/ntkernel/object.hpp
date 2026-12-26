#pragma once

#include "ntkernel/nt_types.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ntkernel {
enum class NtObjectType {
    File,
    Console,
    Event,
    Mutant,
    Semaphore,
    Section,
    Directory,
    SymbolicLink,
    Key,
    Process,
    Thread,
    Token,
    IoCompletion,
    WaitCompletionPacket,
    WorkerFactory,
    Timer,
    WindowStation,
    Desktop,
    AlpcPort,
    ReserveObject,
    CmApi,
    Pipe,
    CompositionSurface,
    CompositionResource,
    CompositionInputSink,
    DxgkSharedObject,
};

struct NtObject;

struct DirectoryIo {
    ULONG options = 0;
    std::mutex mutex;
    std::shared_ptr<NtObject> queue;
    uint64_t key = 0;
    std::atomic<void (*)(NtObject*)> on_close{nullptr};
};

struct IoCompletionPacket {
    uint64_t key_context = 0;
    uint64_t apc_context = 0;
    NTSTATUS status = STATUS_SUCCESS;
    uint64_t information = 0;
    std::shared_ptr<NtObject> wait_packet{};
    uint64_t wait_association = 0;
};

struct FileLocation {
    std::string name;
    std::string host_path;
};

inline std::mutex file_namespace_mutex;

struct NtObject {
    NtObjectType type;
    int fd = -1;
    std::string name;
    std::string host_path;
    ULONG file_access = 0;
    ULONG file_comp_flags = 0;
    bool file_synchronous = false;
    std::shared_ptr<const FileLocation> renamed_file;
    FileLocation file_location() const {
        std::lock_guard lock(file_namespace_mutex);
        return renamed_file ? *renamed_file : FileLocation{name, host_path};
    }
    std::unique_ptr<DirectoryIo> directory_io;
    std::atomic<uint32_t> pending_io{0};
    std::string link_target;
    std::string key_path;
    bool manual_reset = false;
    bool signaled = false;
    int32_t sem_count = 0;
    int32_t sem_max = 1;
    uint64_t session_sync_id = 0;
    bool section_is_image = false;
    ULONG section_protect = 0;
    uint64_t section_size = 0;
    uint32_t key_hive_id = 0;
    uint32_t key_cell_offset = 0;
    uint32_t key_handle_tags = 0;
    std::vector<std::string> dir_entries;
    size_t dir_index = 0;
    bool dir_initialized = false;
    int child_pid = -1;
    uint64_t sender_pid = 0;
    uint32_t process_session_id = 1;
    bool has_process_session_id = false;
    NTSTATUS child_exit_status = STATUS_PENDING;
    bool child_exited = false;
    bool child_started = false;
    int child_resume_fd = -1;
    int child_state_fd = -1;
    int child_ctrl_fd = -1;
    std::mutex child_ctrl_mu;
    uint64_t child_peb_va = 0;
    uint64_t child_params_va = 0;
    uint64_t child_teb_va = 0;
    int child_main_tid = -1;
    std::string child_host_exe;
    std::string child_cmdline;
    std::string child_cwd;
    std::vector<uint8_t> child_env;
    std::vector<uint8_t> child_token_blob;
    std::shared_ptr<NtObject> owner_process;
    LONG process_base_priority = 8;
    bool process_break_on_termination = false;
    uint32_t process_handle_checking_mode = 0;
    uint64_t process_console_host = 0;
    uint32_t process_mitigation[20] = {};
    bool thread_is_local = false;
    bool thread_owns_mem = false;
    bool thread_suspended = false;
    bool thread_exited = false;
    bool thread_completion_observed = false;
    bool thread_skip_attach = false;
    uint32_t thread_suspend_count = 0;
    int thread_tid = -1;
    std::mutex thread_info_mu;
    LONG thread_base_priority = 0;
    bool thread_hidden_from_debugger = false;
    std::vector<uint16_t> thread_name;
    NTSTATUS thread_exit_status = STATUS_PENDING;
    uint64_t thread_teb_va = 0;
    uint64_t thread_stack_base = 0;
    uint64_t thread_stack_limit = 0;
    uint64_t thread_start_routine = 0;
    uint64_t thread_start_param = 0;
    std::deque<IoCompletionPacket> iocp_queue;
    std::weak_ptr<NtObject> iocp_worker_factory;
    std::atomic<uint32_t> iocp_alpc_sources{0};
    std::atomic<uint32_t> iocp_wait_sources{0};
    std::vector<std::weak_ptr<NtObject>> event_wait_packets;
    std::vector<std::weak_ptr<NtObject>> iocp_alpc_wait_packets;
    std::shared_ptr<NtObject> wf_iocp;
    HANDLE wf_process_handle = 0;
    uint64_t wf_start_routine = 0;
    uint64_t wf_start_parameter = 0;
    uint32_t wf_max_threads = 4;
    uint32_t wf_min_threads = 0;
    uint32_t wf_binding_count = 0;
    uint32_t wf_flags = 0;
    uint32_t wf_soft_max_threads = 0;
    uint32_t wf_callback_type = 0;
    uint64_t wf_idle_timeout = 0;
    uint64_t wf_stack_reserve = 0;
    uint64_t wf_stack_commit = 0;
    uint32_t wf_pending_releases = 0;
    uint32_t wf_live_workers = 0;
    uint32_t wf_waiting_workers = 0;
    bool wf_paused = false;
    bool wf_shutdown = false;
    bool timer_armed = false;
    bool timer2_compat = false;
    std::chrono::nanoseconds timer_period{};
    std::chrono::steady_clock::time_point timer_deadline{};
    bool close_fd_on_destroy = true;
    std::vector<uint8_t> security_descriptor;

    virtual void on_last_handle() {}
    virtual ~NtObject();
};

std::mutex& global_sync_mutex();
std::condition_variable& global_sync_cv();
std::mutex& child_lifecycle_mutex();
bool poll_child_process(NtObject& proc);
std::shared_ptr<NtObject> find_child_process_by_pid(uint64_t pid);
std::shared_ptr<NtObject> find_child_thread_by_ids(uint64_t pid, uint64_t tid);
void post_io_completion(const std::shared_ptr<NtObject>& queue, IoCompletionPacket packet,
    uint64_t teb);
bool signal_local_event(const std::shared_ptr<NtObject>& event, uint64_t teb,
    LONG* previous = nullptr);
NTSTATUS signal_sync_event(const std::shared_ptr<NtObject>& event, uint64_t teb);
void notify_all_sync_waiters();
std::shared_ptr<NtObject> current_guest_thread_object();
void complete_local_thread_waits(const std::shared_ptr<NtObject>& thread, uint64_t teb);
void on_guest_thread_started();
void on_guest_thread_exited();
uint32_t spawned_guest_thread_count();
uint32_t active_guest_thread_count();
uint64_t* current_thread_saved_host_sp_slot();
bool main_thread_exited();
void wait_for_remaining_guest_threads();
void alert_thread_by_tid(uint32_t tid);

class ObjectManager {
public:
    static ObjectManager& instance();

    void init_standard_handles();

    HANDLE insert(std::shared_ptr<NtObject> obj, ULONG access = 0);
    HANDLE insert_fixed(HANDLE fixed_handle, std::shared_ptr<NtObject> obj);
    std::shared_ptr<NtObject> get(HANDLE h, ULONG* access = nullptr);
    ULONG handle_count(const NtObject* obj);
    HANDLE duplicate(HANDLE h, ULONG mask = ~0u);
    bool close(HANDLE h);
    bool get_handle_flags(HANDLE h, bool& inherit, bool& protect_from_close);
    bool set_handle_flags(HANDLE h, bool inherit, bool protect_from_close);
    std::shared_ptr<NtObject> completion_consumer(const NtObject* queue);

    struct DirectoryEntry {
        std::string name;
        std::string type_name;
    };

    void register_named(const std::string& full_name, std::shared_ptr<NtObject> obj);
    std::shared_ptr<NtObject> find_named(const std::string& full_name, NtObjectType expected_type,
        bool ignore_case = false);
    std::vector<DirectoryEntry> list_directory(const std::string& dir_path);
    static bool equal_name_ci(std::string_view a, std::string_view b);
    static std::string normalize_obj_name(const std::string& raw);
    static const char* type_name(NtObjectType type);

private:
    ObjectManager() = default;

    std::mutex mu_;
    HANDLE next_handle_ = 0x100;
    struct HandleEntry {
        std::shared_ptr<NtObject> object;
        ULONG access;
        bool inherit = false;
        bool protect_from_close = false;
    };
    std::unordered_map<HANDLE, HandleEntry> table_;
    std::unordered_map<std::string, std::weak_ptr<NtObject>> named_objects_;
    std::vector<std::shared_ptr<NtObject>> kernel_objects_;
};

class NtVfs {
public:
    static NtVfs& instance();

    void set_root(const std::string& host_root);
    const std::string& root() const { return root_; }

    static std::string utf16_to_utf8(const UNICODE_STRING& us);

    bool resolve_nt_path(const std::string& nt_path, std::string& host_path) const;

private:
    NtVfs() = default;
    std::string root_ = ".";
};
}
