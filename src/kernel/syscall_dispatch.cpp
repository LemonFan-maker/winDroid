#include "ntkernel/syscall.hpp"

#include <cstdio>

namespace ntkernel {
SyscallTable& SyscallTable::instance() {
    static SyscallTable table;
    return table;
}

void SyscallTable::register_handler(const char* name, uint16_t default_ssn, SyscallHandler fn) {
    name_to_handler_[name] = fn;
    if (default_ssn != 0xFFFFu) {
        ssn_to_name_[default_ssn] = name;
    }
}

void SyscallTable::bind_dynamic_ssns(const std::unordered_map<uint16_t, std::string>& ssn_to_name) {
    for (const auto& [ssn, name] : ssn_to_name) {
        ssn_to_name_[ssn] = name;
    }
}

NTSTATUS SyscallTable::dispatch(TrapFrame& tf) {
    auto name_it = ssn_to_name_.find(tf.ssn);
    const char* name = (name_it != ssn_to_name_.end()) ? name_it->second.c_str() : "<unknown>";

    SyscallHandler fn = nullptr;
    if (name_it != ssn_to_name_.end()) {
        auto fn_it = name_to_handler_.find(name_it->second);
        if (fn_it != name_to_handler_.end()) {
            fn = fn_it->second;
        }
    }

    if (!fn) {
        std::fprintf(stderr,
            "[ntkernel][UNIMPLEMENTED] %s (SSN=0x%04x) pc=0x%llx "
            "x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
            name,
            tf.ssn,
            static_cast<unsigned long long>(tf.pc),
            static_cast<unsigned long long>(tf.x[0]),
            static_cast<unsigned long long>(tf.x[1]),
            static_cast<unsigned long long>(tf.x[2]),
            static_cast<unsigned long long>(tf.x[3]));
        return STATUS_NOT_IMPLEMENTED;
    }

    NTSTATUS st = fn(tf);

    if (trace_enabled_) {
        std::fprintf(stderr,
            "[ntkernel][TRACE] %-28s (SSN=0x%04x) "
            "(0x%llx, 0x%llx, 0x%llx, 0x%llx) -> 0x%08x\n",
            name,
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
