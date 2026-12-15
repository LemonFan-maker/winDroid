#include "ntkernel/syscall.hpp"

#include <cstdio>

namespace ntkernel {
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
                "[ntkernel][UNIMPLEMENTED] %s (SSN=0x%04x) pc=0x%llx "
                "x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
                resolved.c_str(),
                tf.ssn,
                static_cast<unsigned long long>(tf.pc),
                static_cast<unsigned long long>(tf.x[0]),
                static_cast<unsigned long long>(tf.x[1]),
                static_cast<unsigned long long>(tf.x[2]),
                static_cast<unsigned long long>(tf.x[3]));
            return STATUS_NOT_IMPLEMENTED;
        }
    }

    NTSTATUS st = fn(tf);

    if (trace_enabled_) {
        std::string resolved = "<unknown>";
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = ssn_to_name_.find(tf.ssn);
            if (it != ssn_to_name_.end()) resolved = it->second;
        }
        std::fprintf(stderr,
            "[ntkernel][TRACE] %-28s (SSN=0x%04x) "
            "(0x%llx, 0x%llx, 0x%llx, 0x%llx) -> 0x%08x\n",
            resolved.c_str(),
            tf.ssn,
            static_cast<unsigned long long>(tf.x[0]),
            static_cast<unsigned long long>(tf.x[1]),
            static_cast<unsigned long long>(tf.x[2]),
            static_cast<unsigned long long>(tf.x[3]),
            static_cast<unsigned int>(st));
    }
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
extern void link_syscalls_win32k_user();
extern void link_syscalls_win32k_gdi();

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
    link_syscalls_win32k_user();
    link_syscalls_win32k_gdi();
}
}
