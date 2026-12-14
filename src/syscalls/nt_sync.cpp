#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <chrono>
#include <ctime>
#include <thread>

namespace ntkernel {
namespace {
NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (!interval_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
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
    if (freq) {
        *freq = 10000000ULL;
    }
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
    if (!obj || obj->type != NtObjectType::Event) {
        return STATUS_INVALID_HANDLE;
    }
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForSingleObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (obj->type == NtObjectType::Event) {
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return STATUS_WAIT_0;
        }
        return STATUS_TIMEOUT;
    }
    return STATUS_WAIT_0;
}

REGISTER_NT_SYSCALL(NtWaitForSingleObject, 0x0004, sys_NtWaitForSingleObject);
REGISTER_NT_SYSCALL(NtSetEvent, 0x000E, sys_NtSetEvent);
REGISTER_NT_SYSCALL(NtQueryPerformanceCounter, 0x0031, sys_NtQueryPerformanceCounter);
REGISTER_NT_SYSCALL(NtDelayExecution, 0x0034, sys_NtDelayExecution);
REGISTER_NT_SYSCALL(NtCreateEvent, 0x0048, sys_NtCreateEvent);
REGISTER_NT_SYSCALL(NtQuerySystemTime, 0x005A, sys_NtQuerySystemTime);
}

void link_syscalls_sync() {}
}
