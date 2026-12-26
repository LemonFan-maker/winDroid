#include "ntkernel/syscall.hpp"

#include <cstdio>
#include <sys/syscall.h>
#include <unistd.h>

namespace ntkernel {
namespace {
struct RecentSyscall {
    uint16_t ssn = 0;
    uint64_t a0 = 0;
    uint64_t a1 = 0;
    uint64_t a2 = 0;
    uint64_t a3 = 0;
    uint64_t ret = 0;
    uint64_t lr = 0;
    bool valid = false;
};

constexpr size_t kRecentSyscalls = 16;
thread_local RecentSyscall g_recent_syscalls[kRecentSyscalls];
thread_local size_t g_recent_syscall_idx = 0;
}

void dump_recent_syscalls() {
    std::fprintf(stderr, "                  recent syscalls:\n");
    for (size_t i = 0; i < kRecentSyscalls; ++i) {
        const auto& e = g_recent_syscalls[(g_recent_syscall_idx + i) % kRecentSyscalls];
        if (!e.valid) continue;
        std::fprintf(stderr,
            "                    ssn=0x%04x (0x%llx, 0x%llx, 0x%llx, 0x%llx) -> 0x%llx lr=0x%llx\n",
            e.ssn,
            static_cast<unsigned long long>(e.a0),
            static_cast<unsigned long long>(e.a1),
            static_cast<unsigned long long>(e.a2),
            static_cast<unsigned long long>(e.a3),
            static_cast<unsigned long long>(e.ret),
            static_cast<unsigned long long>(e.lr));
    }
}

SyscallTable::SyscallTable() {
    for (auto& slot : fast_handlers_) {
        slot.store(nullptr, std::memory_order_relaxed);
    }
}

SyscallTable& SyscallTable::instance() {
    static SyscallTable table;
    return table;
}

size_t SyscallTable::implemented_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return name_to_handler_.size();
}

void SyscallTable::register_handler(const char* name, uint16_t default_ssn, SyscallHandler fn) {
    std::lock_guard<std::mutex> lk(mu_);
    name_to_handler_[name] = fn;
    if (default_ssn != 0xFFFFu) {
        ssn_to_name_[default_ssn] = name;
        fast_handlers_[default_ssn].store(fn, std::memory_order_release);
    }
}

void SyscallTable::bind_dynamic_ssns(const std::unordered_map<uint16_t, std::string>& ssn_to_name) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [ssn, name] : ssn_to_name) {
        ssn_to_name_[ssn] = name;
        auto it = name_to_handler_.find(name);
        SyscallHandler fn = (it != name_to_handler_.end()) ? it->second : nullptr;
        fast_handlers_[ssn].store(fn, std::memory_order_release);
    }
}

NTSTATUS SyscallTable::dispatch(TrapFrame& tf) {
    SyscallHandler fn = fast_handlers_[tf.ssn].load(std::memory_order_acquire);
    if (!fn) {
        std::string resolved = "<unknown>";
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto name_it = ssn_to_name_.find(tf.ssn);
            if (name_it != ssn_to_name_.end()) {
                resolved = name_it->second;
                auto fn_it = name_to_handler_.find(resolved);
                if (fn_it != name_to_handler_.end()) {
                    fn = fn_it->second;
                    fast_handlers_[tf.ssn].store(fn, std::memory_order_release);
                }
            }
        }
        if (!fn) {
            std::fprintf(stderr,
                "[ntkernel][UNIMPLEMENTED] %s (SSN=0x%04x) pc=0x%llx lr=0x%llx "
                "x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx "
                "x4=0x%llx x5=0x%llx x6=0x%llx x7=0x%llx\n",
                resolved.c_str(),
                tf.ssn,
                static_cast<unsigned long long>(tf.pc),
                static_cast<unsigned long long>(tf.x[30]),
                static_cast<unsigned long long>(tf.x[0]),
                static_cast<unsigned long long>(tf.x[1]),
                static_cast<unsigned long long>(tf.x[2]),
                static_cast<unsigned long long>(tf.x[3]),
                static_cast<unsigned long long>(tf.x[4]),
                static_cast<unsigned long long>(tf.x[5]),
                static_cast<unsigned long long>(tf.x[6]),
                static_cast<unsigned long long>(tf.x[7]));
            return STATUS_NOT_IMPLEMENTED;
        }
    }

    const uint16_t ssn = tf.ssn;
    const unsigned long long args[] = {
        tf.x[0], tf.x[1], tf.x[2], tf.x[3], tf.x[4], tf.x[5], tf.x[6], tf.x[7],
    };
    const auto lr = static_cast<unsigned long long>(tf.x[30]);
    NTSTATUS st = fn(tf);
    const auto result = static_cast<unsigned long long>(tf.preserve_x0 ? tf.x[0] : st);
    g_recent_syscalls[g_recent_syscall_idx % kRecentSyscalls] = {
        ssn, args[0], args[1], args[2], args[3], result, lr, true,
    };
    ++g_recent_syscall_idx;

    if (!trace_enabled_) return st;

    std::string resolved = "<unknown>";
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = ssn_to_name_.find(ssn);
        if (it != ssn_to_name_.end()) resolved = it->second;
    }
    std::fprintf(stderr,
        "[ntkernel][TRACE] %s (SSN=0x%04x) "
        "(0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx, 0x%llx) "
        "-> 0x%llx host_tid=%ld lr=0x%llx\n",
        resolved.c_str(), ssn, args[0], args[1], args[2], args[3], args[4], args[5],
        args[6], args[7], result, ::syscall(SYS_gettid), lr);
    return st;
}

KernelLaunchConfig& kernel_launch_config() {
    static KernelLaunchConfig cfg;
    return cfg;
}

extern void link_syscalls_process();
extern void link_syscalls_vm();
extern void link_syscalls_file();
extern void link_syscalls_section();
extern void link_syscalls_registry();
extern void link_syscalls_object();
extern void link_syscalls_alpc();
extern void link_syscalls_sync();
extern void link_syscalls_system();
extern void link_syscalls_wnf();
extern void link_syscalls_win32k_user();
extern void link_syscalls_win32k_gdi();
extern void link_syscalls_win32k_dxgk();

void register_builtin_syscalls() {
    link_syscalls_process();
    link_syscalls_vm();
    link_syscalls_file();
    link_syscalls_section();
    link_syscalls_registry();
    link_syscalls_object();
    link_syscalls_alpc();
    link_syscalls_sync();
    link_syscalls_system();
    link_syscalls_wnf();
    link_syscalls_win32k_user();
    link_syscalls_win32k_gdi();
    link_syscalls_win32k_dxgk();
}
}
