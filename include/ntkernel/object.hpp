#pragma once

#include "ntkernel/nt_types.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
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
};

struct IoCompletionPacket {
    uint64_t key_context = 0;
    uint64_t apc_context = 0;
    NTSTATUS status = STATUS_SUCCESS;
    uint64_t information = 0;
};

struct NtObject {
    NtObjectType type;
    int fd = -1;
    std::string name;
    std::string host_path;
    std::string link_target;
    std::string key_path;
    bool manual_reset = false;
    bool signaled = false;
    int32_t sem_count = 0;
    int32_t sem_max = 1;
    uint64_t session_sync_id = 0;
    bool section_is_image = false;
    uint64_t section_size = 0;
    uint32_t key_hive_id = 0;
    uint32_t key_cell_offset = 0;
    std::vector<std::string> dir_entries;
    size_t dir_index = 0;
    bool dir_initialized = false;
    int child_pid = -1;
    NTSTATUS child_exit_status = STATUS_PENDING;
    bool child_exited = false;
    bool child_started = false;
    std::string child_host_exe;
    std::string child_cmdline;
    std::shared_ptr<NtObject> owner_process;
    bool thread_is_local = false;
    bool thread_owns_mem = false;
    bool thread_suspended = false;
    bool thread_exited = false;
    bool thread_skip_attach = false;
    uint32_t thread_suspend_count = 0;
    int thread_tid = -1;
    NTSTATUS thread_exit_status = STATUS_PENDING;
    uint64_t thread_teb_va = 0;
    uint64_t thread_stack_base = 0;
    uint64_t thread_stack_limit = 0;
    uint64_t thread_start_routine = 0;
    uint64_t thread_start_param = 0;
    std::deque<IoCompletionPacket> iocp_queue;
    std::weak_ptr<NtObject> iocp_worker_factory;
    HANDLE wf_iocp_handle = 0;
    HANDLE wf_process_handle = 0;
    uint64_t wf_start_routine = 0;
    uint64_t wf_start_parameter = 0;
    uint32_t wf_max_threads = 4;
    uint32_t wf_min_threads = 0;
    uint64_t wf_stack_reserve = 0;
    uint64_t wf_stack_commit = 0;
    uint32_t wf_pending_releases = 0;
    uint32_t wf_live_workers = 0;
    uint32_t wf_waiting_workers = 0;
    bool wf_paused = false;
    bool wf_shutdown = false;
    bool timer_armed = false;
    int32_t timer_period_ms = 0;
    std::chrono::steady_clock::time_point timer_deadline{};
    bool close_fd_on_destroy = true;

    virtual ~NtObject();
};

std::mutex& global_sync_mutex();
std::condition_variable& global_sync_cv();
void notify_all_sync_waiters();
void on_guest_thread_started();
void on_guest_thread_exited();
uint32_t spawned_guest_thread_count();
uint32_t active_guest_thread_count();
void alert_thread_by_tid(uint32_t tid);

class ObjectManager {
public:
    static ObjectManager& instance();

    void init_standard_handles();

    HANDLE insert(std::shared_ptr<NtObject> obj);
    HANDLE insert_fixed(HANDLE fixed_handle, std::shared_ptr<NtObject> obj);
    std::shared_ptr<NtObject> get(HANDLE h);
    bool close(HANDLE h);

    void register_named(const std::string& full_name, std::shared_ptr<NtObject> obj);
    std::shared_ptr<NtObject> find_named(const std::string& full_name, NtObjectType expected_type);
    static std::string normalize_obj_name(const std::string& raw);

private:
    ObjectManager() = default;

    std::mutex mu_;
    HANDLE next_handle_ = 0x100;
    std::unordered_map<HANDLE, std::shared_ptr<NtObject>> table_;
    std::unordered_map<std::string, std::weak_ptr<NtObject>> named_objects_;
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
