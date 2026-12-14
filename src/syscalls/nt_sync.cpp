#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <chrono>
#include <ctime>
#include <sys/wait.h>
#include <thread>

namespace ntkernel {
namespace {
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

NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (!interval_ptr) return STATUS_INVALID_PARAMETER;
    int64_t interval = *interval_ptr;
    if (interval < 0) {
        auto ns = std::chrono::nanoseconds((-interval) * 100LL);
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
    ULONG event_type = static_cast<ULONG>(arg_at(tf, 3));
    BOOLEAN init_state = static_cast<BOOLEAN>(arg_at(tf, 4));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->manual_reset = (event_type == 0);
    obj->signaled = (init_state != 0);
    *out_h = ObjectManager::instance().insert(std::move(obj));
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

NTSTATUS sys_NtCreateMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    BOOLEAN initial_owner = static_cast<BOOLEAN>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Mutant;
    obj->signaled = (initial_owner == 0);
    *out_h = ObjectManager::instance().insert(std::move(obj));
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
    int32_t init_count = static_cast<int32_t>(arg_at(tf, 3));
    int32_t max_count = static_cast<int32_t>(arg_at(tf, 4));
    if (!out_h || max_count <= 0 || init_count < 0 || init_count > max_count) {
        return STATUS_INVALID_PARAMETER;
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Semaphore;
    obj->sem_count = init_count;
    obj->sem_max = max_count;
    *out_h = ObjectManager::instance().insert(std::move(obj));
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
    if (obj->type == NtObjectType::Event) {
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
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
        if (obj->signaled) {
            if (obj->type == NtObjectType::Event && !obj->manual_reset) obj->signaled = false;
            return static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
        }
    }
    return STATUS_WAIT_0;
}

NTSTATUS sys_NtCreateIoCompletion(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->name = "\\IoCompletion";
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWaitCompletionPacket(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->name = "\\WaitCompletionPacket";
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSemaphore(TrapFrame& /*tf*/) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

REGISTER_NT_SYSCALL(NtWaitForSingleObject, 0x0004, sys_NtWaitForSingleObject);
REGISTER_NT_SYSCALL(NtReleaseSemaphore, 0x000A, sys_NtReleaseSemaphore);
REGISTER_NT_SYSCALL(NtSetEvent, 0x000E, sys_NtSetEvent);
REGISTER_NT_SYSCALL(NtReleaseMutant, 0x0020, sys_NtReleaseMutant);
REGISTER_NT_SYSCALL(NtQueryPerformanceCounter, 0x0031, sys_NtQueryPerformanceCounter);
REGISTER_NT_SYSCALL(NtDelayExecution, 0x0034, sys_NtDelayExecution);
REGISTER_NT_SYSCALL(NtCreateEvent, 0x0048, sys_NtCreateEvent);
REGISTER_NT_SYSCALL(NtQuerySystemTime, 0x005A, sys_NtQuerySystemTime);
REGISTER_NT_SYSCALL(NtWaitForMultipleObjects, 0x005B, sys_NtWaitForMultipleObjects);
REGISTER_NT_SYSCALL(NtCreateIoCompletion, 0x00B2, sys_NtCreateIoCompletion);
REGISTER_NT_SYSCALL(NtCreateMutant, 0x00B3, sys_NtCreateMutant);
REGISTER_NT_SYSCALL(NtCreateSemaphore, 0x00C2, sys_NtCreateSemaphore);
REGISTER_NT_SYSCALL(NtCreateWaitCompletionPacket, 0x00D2, sys_NtCreateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtOpenSemaphore, 0x0136, sys_NtOpenSemaphore);
}

void link_syscalls_sync() {}
}
