#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <linux/futex.h>
#include <mutex>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace ntkernel {
namespace {
constexpr NTSTATUS kStatusObjectNameExists = 0x40000000u;
constexpr NTSTATUS kStatusObjectNameCollision = 0xC0000035u;
constexpr NTSTATUS kStatusAlerted = 0x00000101u;
constexpr ULONG kObjOpenIf = 0x00000080u;

std::mutex g_sync_mu;
std::condition_variable g_sync_cv;
std::atomic<uint32_t> g_spawned_threads{0};
std::atomic<uint32_t> g_active_threads{0};

std::mutex g_alert_mu;
std::unordered_map<uint32_t, std::unique_ptr<uint32_t>> g_thread_alerts;

uint32_t* get_thread_alert_word(uint32_t tid) {
    std::lock_guard<std::mutex> lk(g_alert_mu);
    auto& ptr = g_thread_alerts[tid];
    if (!ptr) {
        ptr = std::make_unique<uint32_t>(0);
    }
    return ptr.get();
}

struct ExtractedObjAttr {
    std::string full_name;
    ULONG attributes = 0;
};

ExtractedObjAttr parse_sync_obj_attr(uint64_t oa_va) {
    ExtractedObjAttr res{};
    if (oa_va < 0x10000ULL) return res;
    const auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(oa_va);
    res.attributes = oa->Attributes;
    if (oa->ObjectName < 0x10000ULL) return res;
    const auto* us = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    if (us->Length == 0 || us->Buffer < 0x10000ULL) return res;
    std::string rel = NtVfs::utf16_to_utf8(*us);
    while (!rel.empty() && rel.back() == '\0') rel.pop_back();
    if (rel.empty()) return res;

    if (oa->RootDirectory != 0) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (root && !root->name.empty()) {
            res.full_name = root->name;
            if (res.full_name.back() != '\\' && rel.front() != '\\') {
                res.full_name.push_back('\\');
            }
            res.full_name += rel;
            return res;
        }
    }
    res.full_name = rel;
    return res;
}

void refresh_timer_state_unlocked(const std::shared_ptr<NtObject>& obj) {
    if (!obj || obj->type != NtObjectType::Timer || !obj->timer_armed) return;
    auto now = std::chrono::steady_clock::now();
    if (now >= obj->timer_deadline) {
        obj->signaled = true;
        if (obj->timer_period_ms > 0) {
            obj->timer_deadline = now + std::chrono::milliseconds(obj->timer_period_ms);
        } else {
            obj->timer_armed = false;
        }
    }
}

NTSTATUS wait_on_child_process(const std::shared_ptr<NtObject>& proc, const int64_t* timeout_ptr) {
    if (!proc) return STATUS_WAIT_0;
    if (proc->child_exited || proc->child_pid <= 0) {
        return STATUS_WAIT_0;
    }
    int flags = (timeout_ptr && *timeout_ptr == 0) ? WNOHANG : 0;
    int wstatus = 0;
    pid_t r = ::waitpid(static_cast<pid_t>(proc->child_pid), &wstatus, flags);
    if (r == 0 && (flags & WNOHANG)) {
        return STATUS_TIMEOUT;
    }
    if (r == static_cast<pid_t>(proc->child_pid)) {
        proc->child_exited = true;
        proc->signaled = true;
        if (WIFEXITED(wstatus)) {
            proc->child_exit_status = static_cast<NTSTATUS>(WEXITSTATUS(wstatus));
        } else if (WIFSIGNALED(wstatus)) {
            proc->child_exit_status = static_cast<NTSTATUS>(0xC0000005u);
        } else {
            proc->child_exit_status = STATUS_SUCCESS;
        }
    }
    return STATUS_WAIT_0;
}

std::chrono::nanoseconds clamp_rel_100ns(int64_t due, uint64_t max_100ns) {
    if (due >= 0) return std::chrono::nanoseconds(0);
    uint64_t mag = 0ULL - static_cast<uint64_t>(due);
    if (mag > max_100ns) mag = max_100ns;
    return std::chrono::nanoseconds(mag * 100ULL);
}

std::chrono::nanoseconds compute_wait_budget(const int64_t* timeout_ptr, bool has_timer_or_threads) {
    if (timeout_ptr && *timeout_ptr == 0) {
        return std::chrono::nanoseconds(0);
    }
    if (!has_timer_or_threads) {
        return std::chrono::nanoseconds(0);
    }
    if (!timeout_ptr) {
        return std::chrono::seconds(10);
    }
    int64_t raw = *timeout_ptr;
    if (raw < 0) {
        return clamp_rel_100ns(raw, 10ULL * 10000000ULL);
    }
    auto now_sys = std::chrono::system_clock::now().time_since_epoch();
    uint64_t now_100ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now_sys).count() / 100ULL) +
        116444736000000000ULL;
    uint64_t target = static_cast<uint64_t>(raw);
    if (target <= now_100ns) return std::chrono::nanoseconds(0);
    uint64_t diff = std::min<uint64_t>(target - now_100ns, 10ULL * 10000000ULL);
    return std::chrono::nanoseconds(diff * 100ULL);
}

bool try_consume_object_unlocked(const std::shared_ptr<NtObject>& obj) {
    if (!obj) return true;
    if (obj->type == NtObjectType::Timer) {
        refresh_timer_state_unlocked(obj);
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return true;
        }
        return false;
    }
    if (obj->type == NtObjectType::Thread && obj->thread_is_local) {
        return obj->thread_exited;
    }
    if (obj->type == NtObjectType::Event) {
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return true;
        }
        return false;
    }
    if (obj->type == NtObjectType::IoCompletion) {
        return obj->signaled || !obj->iocp_queue.empty();
    }
    if (obj->type == NtObjectType::Mutant) {
        obj->signaled = false;
        return true;
    }
    if (obj->type == NtObjectType::Semaphore) {
        if (obj->sem_count > 0) {
            --obj->sem_count;
            return true;
        }
        return false;
    }
    return true;
}

NTSTATUS sys_NtAlertThreadByThreadId(TrapFrame& tf) {
    uint32_t tid = static_cast<uint32_t>(arg_at(tf, 0));
    if (tid == 0) return STATUS_INVALID_CID;
    alert_thread_by_tid(tid);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForAlertByThreadId(TrapFrame& tf) {
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    uint32_t tid = static_cast<uint32_t>(::gettid());
    uint32_t* word = get_thread_alert_word(tid);

    if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) {
        return kStatusAlerted;
    }
    if (timeout_ptr && *timeout_ptr == 0) {
        return STATUS_TIMEOUT;
    }

    auto budget = compute_wait_budget(timeout_ptr, true);
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u)
                ? kStatusAlerted
                : STATUS_TIMEOUT;
        }
        auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now);
        struct timespec ts{};
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(rem);
        auto nsecs = rem - secs;
        ts.tv_sec = static_cast<time_t>(secs.count());
        ts.tv_nsec = static_cast<long>(nsecs.count());

        long rc = ::syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, 0u, &ts, nullptr, 0);
        if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) {
            return kStatusAlerted;
        }
        if (rc < 0 && errno == ETIMEDOUT) {
            return STATUS_TIMEOUT;
        }
    }
}

NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (!interval_ptr) return STATUS_INVALID_PARAMETER;
    int64_t interval = *interval_ptr;
    if (interval < 0) {
        auto ns = clamp_rel_100ns(interval, 200ULL * 10000ULL); // cap sleep at 200ms
        std::this_thread::sleep_for(ns);
    } else if (interval == 0) {
        std::this_thread::yield();
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySystemTime(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    if (!out) return STATUS_INVALID_PARAMETER;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    *out = (ns / 100ULL) + kEpochDiff100ns;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryPerformanceCounter(TrapFrame& tf) {
    auto* counter = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    auto* freq = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    if (!counter) return STATUS_INVALID_PARAMETER;
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    auto us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(now).count());
    *counter = us * 10ULL;
    if (freq) *freq = 10000000ULL;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateEvent(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    ULONG event_type = static_cast<ULONG>(arg_at(tf, 3));
    BOOLEAN init_state = static_cast<BOOLEAN>(arg_at(tf, 4));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        if (SessionClient::instance().sync_create(1, oa.full_name, event_type == 0,
            init_state != 0 ? 1 : 0, 1, open_if, sid, st)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0) return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Event;
            obj->name = oa.full_name;
            obj->manual_reset = (event_type == 0);
            obj->signaled = (init_state != 0);
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Event)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->name = oa.full_name;
    obj->manual_reset = (event_type == 0);
    obj->signaled = (init_state != 0);
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenEvent(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenEvent] '%s'\n", oa.full_name.c_str());
    }
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        if (SessionClient::instance().sync_open(1, oa.full_name, sid) && sid != 0) {
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Event;
            obj->name = oa.full_name;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Event);
    if (!existing) {
        std::string lower = oa.full_name;
        for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        static const char* const kLowConds[] = {
            "\\kernelobjects\\maximumcommitcondition",
            "\\kernelobjects\\lowmemorycondition",
            "\\kernelobjects\\lowcommitcondition",
            "\\kernelobjects\\lowpagedpoolcondition",
            "\\kernelobjects\\lownonpagedpoolcondition",
        };
        static const char* const kHighConds[] = {
            "\\kernelobjects\\highmemorycondition",
            "\\kernelobjects\\highcommitcondition",
            "\\kernelobjects\\highpagedpoolcondition",
            "\\kernelobjects\\highnonpagedpoolcondition",
        };
        bool matched = false;
        bool init_sig = false;
        for (const char* s : kLowConds) {
            if (lower == s) {
                matched = true;
                init_sig = false;
                break;
            }
        }
        if (!matched) {
            for (const char* s : kHighConds) {
                if (lower == s) {
                    matched = true;
                    init_sig = true;
                    break;
                }
            }
        }
        if (!matched) return STATUS_OBJECT_NAME_NOT_FOUND;
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Event;
        obj->name = oa.full_name;
        obj->manual_reset = true;
        obj->signaled = init_sig;
        ObjectManager::instance().register_named(oa.full_name, obj);
        existing = std::move(obj);
    }
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 1, 0, prev);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
        obj->signaled = true;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtResetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 2, 0, prev);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    std::lock_guard<std::mutex> lk(g_sync_mu);
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClearEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 2, 0, prev);
        return STATUS_SUCCESS;
    }
    std::lock_guard<std::mutex> lk(g_sync_mu);
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPulseEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
        obj->signaled = false;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (cls != 0 || !buf || len < 8) return STATUS_INVALID_PARAMETER;
    uint32_t ev_type = 0;
    int32_t ev_state = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        ev_type = obj->manual_reset ? 0u : 1u;
        ev_state = obj->signaled ? 1 : 0;
    }
    std::memcpy(buf, &ev_type, 4);
    std::memcpy(buf + 4, &ev_state, 4);
    if (ret_len) *ret_len = 8;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    BOOLEAN initial_owner = static_cast<BOOLEAN>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        if (SessionClient::instance().sync_create(2, oa.full_name, initial_owner != 0,
            0, 1, open_if, sid, st)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0) return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Mutant;
            obj->name = oa.full_name;
            obj->signaled = (initial_owner == 0);
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Mutant;
    obj->name = oa.full_name;
    obj->signaled = (initial_owner == 0);
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenMutant] '%s'\n", oa.full_name.c_str());
    }
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        if (SessionClient::instance().sync_open(2, oa.full_name, sid) && sid != 0) {
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Mutant;
            obj->name = oa.full_name;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseMutant(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Mutant) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 3, 0, prev);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
        obj->signaled = true;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    int32_t init_count = static_cast<int32_t>(arg_at(tf, 3));
    int32_t max_count = static_cast<int32_t>(arg_at(tf, 4));
    if (!out_h || max_count <= 0 || init_count < 0 || init_count > max_count) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        if (SessionClient::instance().sync_create(3, oa.full_name, false,
            init_count, max_count, open_if, sid, st)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0) return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->sem_count = init_count;
            obj->sem_max = max_count;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Semaphore;
    obj->name = oa.full_name;
    obj->sem_count = init_count;
    obj->sem_max = max_count;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        if (SessionClient::instance().sync_open(3, oa.full_name, sid) && sid != 0) {
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseSemaphore(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    int32_t rel_count = static_cast<int32_t>(arg_at(tf, 1));
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Semaphore) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 4, rel_count, prev);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (prev_ptr) *prev_ptr = obj->sem_count;
        obj->sem_count += rel_count;
        if (obj->sem_count > obj->sem_max) obj->sem_count = obj->sem_max;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    ULONG timer_type = static_cast<ULONG>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->name = oa.full_name;
    obj->manual_reset = (timer_type == 0);
    obj->signaled = false;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer2(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG attrs = static_cast<ULONG>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->manual_reset = (attrs & 1u) != 0;
    obj->signaled = false;
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* due_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    int32_t period = static_cast<int32_t>(arg_at(tf, 5));
    auto* prev_ptr = reinterpret_cast<BOOLEAN*>(arg_at(tf, 6));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer || !due_ptr) return STATUS_INVALID_HANDLE;

    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        refresh_timer_state_unlocked(obj);
        if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;

        int64_t due = *due_ptr;
        obj->timer_period_ms = std::max(0, period);
        if (due == 0) {
            obj->signaled = true;
            obj->timer_armed = (obj->timer_period_ms > 0);
            obj->timer_deadline = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(obj->timer_period_ms);
        } else if (due < 0) {
            auto ns = clamp_rel_100ns(due, 3600ULL * 10000000ULL);
            obj->signaled = false;
            obj->timer_armed = true;
            obj->timer_deadline = std::chrono::steady_clock::now() +
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(ns);
        } else {
            obj->signaled = true;
            obj->timer_armed = false;
        }
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer2(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* due_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    auto* per_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer || !due_ptr) return STATUS_INVALID_HANDLE;

    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        int64_t due = *due_ptr;
        int64_t per = per_ptr ? *per_ptr : 0;
        obj->timer_period_ms = (per > 0) ? static_cast<int32_t>(per / 10000LL) : 0;
        if (due <= 0) {
            auto ns = clamp_rel_100ns(due, 3600ULL * 10000000ULL);
            obj->signaled = (due == 0);
            obj->timer_armed = (due < 0 || obj->timer_period_ms > 0);
            obj->timer_deadline = std::chrono::steady_clock::now() +
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(ns);
        } else {
            obj->signaled = true;
            obj->timer_armed = false;
        }
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimerEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* info = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    if (cls == 0 && info && len >= 8) {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        int64_t due = info[0];
        if (due <= 0) {
            auto ns = clamp_rel_100ns(due, 3600ULL * 10000000ULL);
            obj->signaled = (due == 0);
            obj->timer_armed = (due < 0);
            obj->timer_deadline = std::chrono::steady_clock::now() +
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(ns);
        }
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<BOOLEAN*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> lk(g_sync_mu);
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->timer_armed = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer2(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> lk(g_sync_mu);
    obj->timer_armed = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimerResolution(TrapFrame& tf) {
    ULONG desired = static_cast<ULONG>(arg_at(tf, 0));
    BOOLEAN set_res = static_cast<BOOLEAN>(arg_at(tf, 1));
    auto* current = reinterpret_cast<ULONG*>(arg_at(tf, 2));
    static std::atomic<ULONG> s_resolution{156250u};
    if (set_res && desired >= 5000u && desired <= 156250u) {
        s_resolution.store(desired, std::memory_order_relaxed);
    }
    if (current) *current = s_resolution.load(std::memory_order_relaxed);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForSingleObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (obj->type == NtObjectType::Process) {
        return wait_on_child_process(obj, timeout_ptr);
    }
    if (obj->type == NtObjectType::Thread && obj->owner_process) {
        return wait_on_child_process(obj->owner_process, timeout_ptr);
    }
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        if (SessionClient::instance().sync_try_acquire(obj->session_sync_id)) {
            return STATUS_WAIT_0;
        }
        auto budget = compute_wait_budget(timeout_ptr, true);
        if (budget.count() == 0) return STATUS_TIMEOUT;
        auto deadline = std::chrono::steady_clock::now() +
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            if (SessionClient::instance().sync_try_acquire(obj->session_sync_id)) {
                return STATUS_WAIT_0;
            }
        }
        return STATUS_TIMEOUT;
    }

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (try_consume_object_unlocked(obj)) {
        return STATUS_WAIT_0;
    }

    bool can_block = (g_spawned_threads.load(std::memory_order_acquire) > 0) ||
        (obj->type == NtObjectType::Timer && obj->timer_armed) ||
        (obj->type == NtObjectType::Thread && obj->thread_is_local);
    auto budget = compute_wait_budget(timeout_ptr, can_block);
    if (budget <= std::chrono::nanoseconds(0)) {
        return STATUS_TIMEOUT;
    }
    if (obj->type == NtObjectType::Timer && g_spawned_threads.load(std::memory_order_acquire) == 0) {
        budget = std::min<std::chrono::nanoseconds>(budget, std::chrono::milliseconds(50));
    }

    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    while (std::chrono::steady_clock::now() < deadline) {
        auto wake_at = deadline;
        if (obj->type == NtObjectType::Timer && obj->timer_armed && obj->timer_deadline < wake_at) {
            wake_at = obj->timer_deadline;
        }
        g_sync_cv.wait_until(lk, wake_at);
        if (try_consume_object_unlocked(obj)) {
            return STATUS_WAIT_0;
        }
    }
    return try_consume_object_unlocked(obj) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
}

NTSTATUS sys_NtWaitForMultipleObjects(TrapFrame& tf) {
    ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    auto* handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    ULONG wait_type = static_cast<ULONG>(arg_at(tf, 2));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    if (count == 0 || count > 64 || !handles) return STATUS_INVALID_PARAMETER;

    std::vector<std::shared_ptr<NtObject>> objs(count);
    bool any_timer = false;
    for (ULONG i = 0; i < count; ++i) {
        objs[i] = ObjectManager::instance().get(handles[i]);
        if (!objs[i]) return STATUS_INVALID_HANDLE;
        if (objs[i]->type == NtObjectType::Process) {
            NTSTATUS st = wait_on_child_process(objs[i], timeout_ptr);
            if (st != STATUS_WAIT_0) return st;
            if (wait_type != 0) return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
        } else if (objs[i]->type == NtObjectType::Thread && objs[i]->owner_process) {
            NTSTATUS st = wait_on_child_process(objs[i]->owner_process, timeout_ptr);
            if (st != STATUS_WAIT_0) return st;
            if (wait_type != 0) return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
        } else if (objs[i]->type == NtObjectType::Timer) {
            any_timer = true;
        }
    }

    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (wait_type == 0) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            for (ULONG i = 0; i < count; ++i) {
                try_consume_object_unlocked(objs[i]);
            }
            out_status = STATUS_WAIT_0;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            if (try_consume_object_unlocked(objs[i])) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
                return true;
            }
        }
        return false;
    };

    std::unique_lock<std::mutex> lk(g_sync_mu);
    NTSTATUS ready_status = STATUS_WAIT_0;
    if (check_ready(ready_status)) return ready_status;

    bool can_block = (g_spawned_threads.load(std::memory_order_acquire) > 0) || any_timer;
    auto budget = compute_wait_budget(timeout_ptr, can_block);
    if (budget <= std::chrono::nanoseconds(0)) {
        return (g_spawned_threads.load(std::memory_order_acquire) > 0) ? STATUS_TIMEOUT : STATUS_WAIT_0;
    }

    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    while (std::chrono::steady_clock::now() < deadline) {
        g_sync_cv.wait_for(lk, std::chrono::milliseconds(10));
        if (check_ready(ready_status)) return ready_status;
    }
    return check_ready(ready_status) ? ready_status : STATUS_TIMEOUT;
}

NTSTATUS sys_NtCreateIoCompletion(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::IoCompletion;
    obj->name = oa.full_name.empty() ? "\\IoCompletion" : oa.full_name;
    obj->signaled = false;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenIoCompletion(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

void maybe_spawn_wf_worker(const std::shared_ptr<NtObject>& wf, uint64_t caller_teb_va) {
    if (!wf) return;
    uint64_t start_fn = 0;
    uint64_t start_param = 0;
    size_t s_res = 0, s_com = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (wf->wf_shutdown || wf->wf_paused || wf->wf_start_routine < 0x10000ULL) return;
        uint32_t cap = std::min<uint32_t>(std::max<uint32_t>(wf->wf_max_threads, 1u), 32u);
        if (wf->wf_waiting_workers > 0 || wf->wf_live_workers >= cap) return;
        ++wf->wf_live_workers;
        start_fn = wf->wf_start_routine;
        start_param = wf->wf_start_parameter;
        s_res = static_cast<size_t>(wf->wf_stack_reserve);
        s_com = static_cast<size_t>(wf->wf_stack_commit);
    }
    if (spawn_worker_guest_thread(start_fn, start_param, caller_teb_va, s_res, s_com) != STATUS_SUCCESS) {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (wf->wf_live_workers > 0) --wf->wf_live_workers;
    }
}

NTSTATUS sys_NtSetIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 1);
    uint64_t apc = arg_at(tf, 2);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 3));
    uint64_t info = arg_at(tf, 4);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    std::shared_ptr<NtObject> wf;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        obj->iocp_queue.push_back(IoCompletionPacket{key, apc, status, info});
        obj->signaled = true;
        wf = obj->iocp_worker_factory.lock();
    }
    g_sync_cv.notify_all();
    maybe_spawn_wf_worker(wf, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetIoCompletionEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 2);
    uint64_t apc = arg_at(tf, 3);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 4));
    uint64_t info = arg_at(tf, 5);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    std::shared_ptr<NtObject> wf;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        obj->iocp_queue.push_back(IoCompletionPacket{key, apc, status, info});
        obj->signaled = true;
        wf = obj->iocp_worker_factory.lock();
    }
    g_sync_cv.notify_all();
    maybe_spawn_wf_worker(wf, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* out_key = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* out_apc = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    auto* out_ios = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0;
        auto budget = compute_wait_budget(timeout_ptr, can_block);
        if (budget > std::chrono::nanoseconds(0)) {
            g_sync_cv.wait_for(lk, budget, [&]() { return !obj->iocp_queue.empty(); });
        }
        if (obj->iocp_queue.empty()) {
            obj->signaled = false;
            return STATUS_TIMEOUT;
        }
    }

    IoCompletionPacket pkt = obj->iocp_queue.front();
    obj->iocp_queue.pop_front();
    obj->signaled = !obj->iocp_queue.empty();
    lk.unlock();

    if (out_key) *out_key = pkt.key_context;
    if (out_apc) *out_apc = pkt.apc_context;
    if (out_ios) {
        out_ios->Status = pkt.status;
        out_ios->Information = pkt.information;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletionEx(TrapFrame& tf) {
    struct GuestFileIoCompletionInfo {
        uint64_t KeyContext;
        uint64_t ApcContext;
        IO_STATUS_BLOCK IoStatusBlock;
    };
    HANDLE h = arg_at(tf, 0);
    auto* entries = reinterpret_cast<GuestFileIoCompletionInfo*>(arg_at(tf, 1));
    ULONG max_count = static_cast<ULONG>(arg_at(tf, 2));
    auto* num_removed = reinterpret_cast<ULONG*>(arg_at(tf, 3));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion || !entries || !num_removed || max_count == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0;
        auto budget = compute_wait_budget(timeout_ptr, can_block);
        if (budget > std::chrono::nanoseconds(0)) {
            g_sync_cv.wait_for(lk, budget, [&]() { return !obj->iocp_queue.empty(); });
        }
        if (obj->iocp_queue.empty()) {
            *num_removed = 0;
            obj->signaled = false;
            return STATUS_TIMEOUT;
        }
    }

    ULONG removed = 0;
    while (removed < max_count && !obj->iocp_queue.empty()) {
        IoCompletionPacket pkt = obj->iocp_queue.front();
        obj->iocp_queue.pop_front();
        entries[removed].KeyContext = pkt.key_context;
        entries[removed].ApcContext = pkt.apc_context;
        entries[removed].IoStatusBlock.Status = pkt.status;
        entries[removed].IoStatusBlock.Information = pkt.information;
        ++removed;
    }
    obj->signaled = !obj->iocp_queue.empty();
    *num_removed = removed;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;
    if (cls != 0 || !buf || len < 4) return STATUS_INVALID_PARAMETER;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        *buf = static_cast<uint32_t>(obj->iocp_queue.size());
    }
    if (ret_len) *ret_len = 4;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWaitCompletionPacket(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::WaitCompletionPacket;
    obj->name = "\\WaitCompletionPacket";
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAssociateWaitCompletionPacket(TrapFrame& tf) {
    auto* already_signaled = reinterpret_cast<BOOLEAN*>(arg_at(tf, 7));
    if (already_signaled) *already_signaled = 0;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelWaitCompletionPacket(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateReserveObject(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::IoCompletion;
    obj->name = "\\ReserveObject";
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWorkerFactory(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    HANDLE iocp_h = arg_at(tf, 3);
    HANDLE proc_h = arg_at(tf, 4);
    uint64_t start_routine = arg_at(tf, 5);
    uint64_t start_parameter = arg_at(tf, 6);
    uint32_t max_threads = static_cast<uint32_t>(arg_at(tf, 7));
    uint64_t stack_reserve = arg_at(tf, 8);
    uint64_t stack_commit = arg_at(tf, 9);
    if (!out_h) return STATUS_INVALID_PARAMETER;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::WorkerFactory;
    obj->name = oa.full_name.empty() ? "\\WorkerFactory" : oa.full_name;
    obj->wf_iocp_handle = iocp_h;
    obj->wf_process_handle = proc_h;
    obj->wf_start_routine = start_routine;
    obj->wf_start_parameter = start_parameter;
    obj->wf_max_threads = (max_threads > 0) ? max_threads : 32u;
    obj->wf_stack_reserve = stack_reserve;
    obj->wf_stack_commit = stack_commit;

    if (auto iocp = ObjectManager::instance().get(iocp_h)) {
        if (iocp->type == NtObjectType::IoCompletion) {
            std::lock_guard<std::mutex> lk(g_sync_mu);
            iocp->iocp_worker_factory = obj;
        }
    }

    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;

    if (buf && len >= 4) {
        uint32_t val = 0;
        std::memcpy(&val, buf, 4);
        if (cls == 4) {
            obj->wf_min_threads = val;
        } else if (cls == 5) {
            obj->wf_max_threads = val;
        } else if (cls == 6) {
            obj->wf_paused = (val != 0);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    if (!buf || len == 0) return STATUS_INVALID_PARAMETER;

    std::memset(buf, 0, len);
    if (cls == 7 && len >= 0x78) {
        buf[0x10] = obj->wf_paused ? 1 : 0;
        buf[0x12] = obj->wf_shutdown ? 1 : 0;
        std::memcpy(buf + 0x20, &obj->wf_min_threads, 4);
        std::memcpy(buf + 0x24, &obj->wf_max_threads, 4);
        std::memcpy(buf + 0x40, &obj->wf_start_routine, 8);
        std::memcpy(buf + 0x48, &obj->wf_start_parameter, 8);
        uint64_t pid = static_cast<uint64_t>(::getpid());
        std::memcpy(buf + 0x50, &pid, 8);
        std::memcpy(buf + 0x58, &obj->wf_stack_reserve, 8);
        std::memcpy(buf + 0x60, &obj->wf_stack_commit, 8);
    }
    if (ret_len) *ret_len = len;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseWorkerFactoryWorker(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        ++obj->wf_pending_releases;
    }
    g_sync_cv.notify_one();
    maybe_spawn_wf_worker(obj, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWorkerFactoryWorkerReady(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtShutdownWorkerFactory(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        obj->wf_shutdown = true;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForWorkViaWorkerFactory(TrapFrame& tf) {
    struct GuestFileIoCompletionInfo {
        uint64_t KeyContext;
        uint64_t ApcContext;
        IO_STATUS_BLOCK IoStatusBlock;
    };
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    auto* packets = reinterpret_cast<GuestFileIoCompletionInfo*>(arg_at(tf, 1));
    ULONG max_count = static_cast<ULONG>(arg_at(tf, 2));
    auto* returned_ptr = reinterpret_cast<ULONG*>(arg_at(tf, 3));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    if (!packets || max_count == 0 || !returned_ptr) return STATUS_INVALID_PARAMETER;

    auto iocp = ObjectManager::instance().get(obj->wf_iocp_handle);
    if (iocp && iocp->type != NtObjectType::IoCompletion) iocp.reset();

    std::unique_lock<std::mutex> lk(g_sync_mu);
    ++obj->wf_waiting_workers;
    auto ready = [&]() {
        return obj->wf_shutdown || obj->wf_pending_releases > 0 ||
            (iocp && !iocp->iocp_queue.empty());
    };
    if (!ready()) {
        g_sync_cv.wait_for(lk, std::chrono::seconds(5), ready);
    }
    if (obj->wf_waiting_workers > 0) --obj->wf_waiting_workers;

    if (obj->wf_shutdown) {
        if (obj->wf_live_workers > 0) --obj->wf_live_workers;
        *returned_ptr = 0;
        return static_cast<NTSTATUS>(0x00000080u);
    }

    if (iocp && !iocp->iocp_queue.empty()) {
        ULONG n = 0;
        while (n < max_count && !iocp->iocp_queue.empty()) {
            IoCompletionPacket pkt = iocp->iocp_queue.front();
            iocp->iocp_queue.pop_front();
            packets[n].KeyContext = pkt.key_context;
            packets[n].ApcContext = pkt.apc_context;
            packets[n].IoStatusBlock.Status = pkt.status;
            packets[n].IoStatusBlock.Information = pkt.information;
            ++n;
        }
        iocp->signaled = !iocp->iocp_queue.empty();
        *returned_ptr = n;
        return STATUS_SUCCESS;
    }

    if (obj->wf_pending_releases > 0) {
        --obj->wf_pending_releases;
        std::memset(&packets[0], 0, sizeof(GuestFileIoCompletionInfo));
        *returned_ptr = 1;
        return STATUS_SUCCESS;
    }

    if (obj->wf_live_workers > obj->wf_min_threads) --obj->wf_live_workers;
    *returned_ptr = 0;
    return STATUS_TIMEOUT;
}

REGISTER_NT_SYSCALL(NtWorkerFactoryWorkerReady, 0x0001, sys_NtWorkerFactoryWorkerReady);
REGISTER_NT_SYSCALL(NtWaitForSingleObject, 0x0004, sys_NtWaitForSingleObject);
REGISTER_NT_SYSCALL(NtRemoveIoCompletion, 0x0009, sys_NtRemoveIoCompletion);
REGISTER_NT_SYSCALL(NtReleaseSemaphore, 0x000A, sys_NtReleaseSemaphore);
REGISTER_NT_SYSCALL(NtSetEvent, 0x000E, sys_NtSetEvent);
REGISTER_NT_SYSCALL(NtReleaseMutant, 0x0020, sys_NtReleaseMutant);
REGISTER_NT_SYSCALL(NtQueryPerformanceCounter, 0x0031, sys_NtQueryPerformanceCounter);
REGISTER_NT_SYSCALL(NtDelayExecution, 0x0034, sys_NtDelayExecution);
REGISTER_NT_SYSCALL(NtClearEvent, 0x003E, sys_NtClearEvent);
REGISTER_NT_SYSCALL(NtOpenEvent, 0x0040, sys_NtOpenEvent);
REGISTER_NT_SYSCALL(NtCreateEvent, 0x0048, sys_NtCreateEvent);
REGISTER_NT_SYSCALL(NtQueryEvent, 0x0056, sys_NtQueryEvent);
REGISTER_NT_SYSCALL(NtQuerySystemTime, 0x005A, sys_NtQuerySystemTime);
REGISTER_NT_SYSCALL(NtWaitForMultipleObjects, 0x005B, sys_NtWaitForMultipleObjects);
REGISTER_NT_SYSCALL(NtCancelTimer, 0x0061, sys_NtCancelTimer);
REGISTER_NT_SYSCALL(NtSetTimer, 0x0062, sys_NtSetTimer);
REGISTER_NT_SYSCALL(NtAlertThreadByThreadId, 0x0071, sys_NtAlertThreadByThreadId);
REGISTER_NT_SYSCALL(NtAlertThreadByThreadIdEx, 0x0072, sys_NtAlertThreadByThreadId);
REGISTER_NT_SYSCALL(NtAssociateWaitCompletionPacket, 0x0078, sys_NtAssociateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCancelTimer2, 0x0085, sys_NtCancelTimer2);
REGISTER_NT_SYSCALL(NtCancelWaitCompletionPacket, 0x0086, sys_NtCancelWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCreateIoCompletion, 0x00B2, sys_NtCreateIoCompletion);
REGISTER_NT_SYSCALL(NtCreateMutant, 0x00B3, sys_NtCreateMutant);
REGISTER_NT_SYSCALL(NtCreateSemaphore, 0x00C2, sys_NtCreateSemaphore);
REGISTER_NT_SYSCALL(NtCreateTimer, 0x00CB, sys_NtCreateTimer);
REGISTER_NT_SYSCALL(NtCreateTimer2, 0x00CC, sys_NtCreateTimer2);
REGISTER_NT_SYSCALL(NtCreateWaitCompletionPacket, 0x00D2, sys_NtCreateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtAllocateReserveObject, 0x0074, sys_NtAllocateReserveObject);
REGISTER_NT_SYSCALL(NtCreateWorkerFactory, 0x00D5, sys_NtCreateWorkerFactory);
REGISTER_NT_SYSCALL(NtOpenIoCompletion, 0x0129, sys_NtOpenIoCompletion);
REGISTER_NT_SYSCALL(NtOpenMutant, 0x012F, sys_NtOpenMutant);
REGISTER_NT_SYSCALL(NtOpenSemaphore, 0x0136, sys_NtOpenSemaphore);
REGISTER_NT_SYSCALL(NtOpenTimer, 0x013A, sys_NtOpenTimer);
REGISTER_NT_SYSCALL(NtPulseEvent, 0x0144, sys_NtPulseEvent);
REGISTER_NT_SYSCALL(NtQueryInformationWorkerFactory, 0x015B, sys_NtQueryInformationWorkerFactory);
REGISTER_NT_SYSCALL(NtQueryIoCompletion, 0x015E, sys_NtQueryIoCompletion);
REGISTER_NT_SYSCALL(NtReleaseWorkerFactoryWorker, 0x017E, sys_NtReleaseWorkerFactoryWorker);
REGISTER_NT_SYSCALL(NtRemoveIoCompletionEx, 0x017F, sys_NtRemoveIoCompletionEx);
REGISTER_NT_SYSCALL(NtResetEvent, 0x0184, sys_NtResetEvent);
REGISTER_NT_SYSCALL(NtSetInformationWorkerFactory, 0x01B1, sys_NtSetInformationWorkerFactory);
REGISTER_NT_SYSCALL(NtSetIoCompletion, 0x01B3, sys_NtSetIoCompletion);
REGISTER_NT_SYSCALL(NtSetIoCompletionEx, 0x01B4, sys_NtSetIoCompletionEx);
REGISTER_NT_SYSCALL(NtSetTimer2, 0x01C0, sys_NtSetTimer2);
REGISTER_NT_SYSCALL(NtSetTimerEx, 0x01C1, sys_NtSetTimerEx);
REGISTER_NT_SYSCALL(NtSetTimerResolution, 0x01C2, sys_NtSetTimerResolution);
REGISTER_NT_SYSCALL(NtShutdownWorkerFactory, 0x01C7, sys_NtShutdownWorkerFactory);
REGISTER_NT_SYSCALL(NtWaitForAlertByThreadId, 0x01E3, sys_NtWaitForAlertByThreadId);
REGISTER_NT_SYSCALL(NtWaitForWorkViaWorkerFactory, 0x01E6, sys_NtWaitForWorkViaWorkerFactory);
}

std::mutex& global_sync_mutex() {
    return g_sync_mu;
}

std::condition_variable& global_sync_cv() {
    return g_sync_cv;
}

void notify_all_sync_waiters() {
    g_sync_cv.notify_all();
}

void on_guest_thread_started() {
    g_spawned_threads.fetch_add(1, std::memory_order_acq_rel);
    g_active_threads.fetch_add(1, std::memory_order_acq_rel);
}

void on_guest_thread_exited() {
    g_active_threads.fetch_sub(1, std::memory_order_acq_rel);
    g_sync_cv.notify_all();
}

uint32_t spawned_guest_thread_count() {
    return g_spawned_threads.load(std::memory_order_acquire);
}

uint32_t active_guest_thread_count() {
    return g_active_threads.load(std::memory_order_acquire);
}

void alert_thread_by_tid(uint32_t tid) {
    uint32_t* word = get_thread_alert_word(tid);
    __atomic_store_n(word, 1u, __ATOMIC_SEQ_CST);
    ::syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

NTSTATUS wait_for_objects_timeout_ms(ULONG count, const HANDLE* handles,
    bool wait_all, uint32_t timeout_ms) {
    if (count == 0 || count > 64 || !handles) return STATUS_INVALID_PARAMETER;
    std::vector<std::shared_ptr<NtObject>> objs(count);
    for (ULONG i = 0; i < count; ++i) {
        objs[i] = ObjectManager::instance().get(handles[i]);
        if (!objs[i]) return STATUS_INVALID_HANDLE;
    }

    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (wait_all) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            for (ULONG i = 0; i < count; ++i) try_consume_object_unlocked(objs[i]);
            out_status = STATUS_WAIT_0;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            if (try_consume_object_unlocked(objs[i])) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
                return true;
            }
        }
        return false;
    };

    std::unique_lock<std::mutex> lk(g_sync_mu);
    NTSTATUS ready_status = STATUS_WAIT_0;
    if (check_ready(ready_status)) return ready_status;
    if (timeout_ms == 0) return STATUS_TIMEOUT;

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (rem <= std::chrono::milliseconds(0)) break;
        g_sync_cv.wait_for(lk, std::min(rem, std::chrono::milliseconds(10)));
        if (check_ready(ready_status)) return ready_status;
    }
    return check_ready(ready_status) ? ready_status : STATUS_TIMEOUT;
}

void link_syscalls_sync() {}
}
