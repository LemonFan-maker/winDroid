#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace ntkernel {
namespace {
constexpr NTSTATUS kStatusObjectNameExists = 0x40000000u;
constexpr NTSTATUS kStatusObjectNameCollision = 0xC0000035u;
constexpr ULONG kObjOpenIf = 0x00000080u;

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

void refresh_timer_state(const std::shared_ptr<NtObject>& obj) {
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

NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (!interval_ptr) return STATUS_INVALID_PARAMETER;
    int64_t interval = *interval_ptr;
    if (interval < 0) {
        auto ns = clamp_rel_100ns(interval, 200ULL * 10000ULL); // cap single-threaded sleep at 200ms
        std::this_thread::sleep_for(ns);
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
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Event);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtResetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClearEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPulseEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = false;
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
    uint32_t ev_type = obj->manual_reset ? 0u : 1u;
    int32_t ev_state = obj->signaled ? 1 : 0;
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
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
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
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = true;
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
    if (prev_ptr) *prev_ptr = obj->sem_count;
    obj->sem_count += rel_count;
    if (obj->sem_count > obj->sem_max) obj->sem_count = obj->sem_max;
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

    refresh_timer_state(obj);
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
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer2(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* due_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    auto* per_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer || !due_ptr) return STATUS_INVALID_HANDLE;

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
        int64_t due = info[0];
        if (due <= 0) {
            auto ns = std::chrono::nanoseconds((-due) * 100LL);
            obj->signaled = (due == 0);
            obj->timer_armed = (due < 0);
            obj->timer_deadline = std::chrono::steady_clock::now() +
                std::chrono::duration_cast<std::chrono::steady_clock::duration>(ns);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<BOOLEAN*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->timer_armed = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer2(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    obj->timer_armed = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimerResolution(TrapFrame& tf) {
    ULONG desired = static_cast<ULONG>(arg_at(tf, 0));
    BOOLEAN set_res = static_cast<BOOLEAN>(arg_at(tf, 1));
    auto* current = reinterpret_cast<ULONG*>(arg_at(tf, 2));
    static ULONG s_resolution = 156250u;
    if (set_res && desired >= 5000u && desired <= 156250u) {
        s_resolution = desired;
    }
    if (current) *current = s_resolution;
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
    if (obj->type == NtObjectType::Timer) {
        refresh_timer_state(obj);
        if (!obj->signaled && obj->timer_armed) {
            auto now = std::chrono::steady_clock::now();
            auto rem = obj->timer_deadline - now;
            if ((!timeout_ptr || *timeout_ptr != 0) &&
                rem > std::chrono::nanoseconds(0) &&
                rem <= std::chrono::milliseconds(50)) {
                std::this_thread::sleep_for(rem);
                refresh_timer_state(obj);
            }
        }
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return STATUS_WAIT_0;
        }
        return STATUS_TIMEOUT;
    }
    if (obj->type == NtObjectType::Event || obj->type == NtObjectType::IoCompletion) {
        if (obj->signaled) {
            if (obj->type == NtObjectType::Event && !obj->manual_reset) obj->signaled = false;
            return STATUS_WAIT_0;
        }
        return STATUS_TIMEOUT;
    }
    if (obj->type == NtObjectType::Mutant) {
        obj->signaled = false;
        return STATUS_WAIT_0;
    }
    if (obj->type == NtObjectType::Semaphore) {
        if (obj->sem_count > 0) {
            --obj->sem_count;
            return STATUS_WAIT_0;
        }
        return STATUS_TIMEOUT;
    }
    return STATUS_WAIT_0;
}

NTSTATUS sys_NtWaitForMultipleObjects(TrapFrame& tf) {
    ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    auto* handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    if (count == 0 || !handles) return STATUS_INVALID_PARAMETER;
    for (ULONG i = 0; i < count; ++i) {
        auto obj = ObjectManager::instance().get(handles[i]);
        if (!obj) continue;
        if (obj->type == NtObjectType::Process) {
            NTSTATUS st = wait_on_child_process(obj, timeout_ptr);
            if (st == STATUS_WAIT_0) return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
            return st;
        }
        if (obj->type == NtObjectType::Thread && obj->owner_process) {
            NTSTATUS st = wait_on_child_process(obj->owner_process, timeout_ptr);
            if (st == STATUS_WAIT_0) return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
            return st;
        }
        if (obj->type == NtObjectType::Timer) {
            refresh_timer_state(obj);
        }
        if (obj->signaled) {
            if ((obj->type == NtObjectType::Event || obj->type == NtObjectType::Timer) &&
                !obj->manual_reset) {
                obj->signaled = false;
            }
            return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
        }
    }
    return STATUS_WAIT_0;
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

NTSTATUS sys_NtSetIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 1);
    uint64_t apc = arg_at(tf, 2);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 3));
    uint64_t info = arg_at(tf, 4);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    obj->iocp_queue.push_back(IoCompletionPacket{key, apc, status, info});
    obj->signaled = true;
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

    obj->iocp_queue.push_back(IoCompletionPacket{key, apc, status, info});
    obj->signaled = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* out_key = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* out_apc = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    auto* out_ios = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    if (obj->iocp_queue.empty()) {
        obj->signaled = false;
        return STATUS_TIMEOUT;
    }

    IoCompletionPacket pkt = obj->iocp_queue.front();
    obj->iocp_queue.pop_front();
    obj->signaled = !obj->iocp_queue.empty();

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
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion || !entries || !num_removed || max_count == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    if (obj->iocp_queue.empty()) {
        *num_removed = 0;
        obj->signaled = false;
        return STATUS_TIMEOUT;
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
    *buf = static_cast<uint32_t>(obj->iocp_queue.size());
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
    obj->wf_max_threads = (max_threads > 0) ? max_threads : 4u;
    obj->wf_stack_reserve = stack_reserve;
    obj->wf_stack_commit = stack_commit;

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
    obj->wf_shutdown = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForWorkViaWorkerFactory(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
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
REGISTER_NT_SYSCALL(NtAssociateWaitCompletionPacket, 0x0078, sys_NtAssociateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCancelTimer2, 0x0085, sys_NtCancelTimer2);
REGISTER_NT_SYSCALL(NtCancelWaitCompletionPacket, 0x0086, sys_NtCancelWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCreateIoCompletion, 0x00B2, sys_NtCreateIoCompletion);
REGISTER_NT_SYSCALL(NtCreateMutant, 0x00B3, sys_NtCreateMutant);
REGISTER_NT_SYSCALL(NtCreateSemaphore, 0x00C2, sys_NtCreateSemaphore);
REGISTER_NT_SYSCALL(NtCreateTimer, 0x00CB, sys_NtCreateTimer);
REGISTER_NT_SYSCALL(NtCreateTimer2, 0x00CC, sys_NtCreateTimer2);
REGISTER_NT_SYSCALL(NtCreateWaitCompletionPacket, 0x00D2, sys_NtCreateWaitCompletionPacket);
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
REGISTER_NT_SYSCALL(NtWaitForWorkViaWorkerFactory, 0x01E6, sys_NtWaitForWorkViaWorkerFactory);
}

void link_syscalls_sync() {}
}
