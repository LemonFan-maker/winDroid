#pragma once

#include "ntkernel/nt_types.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>

namespace ntkernel {
struct TrapFrame {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint16_t ssn;
    bool preserve_x0 = false;
};

inline uint64_t arg_at(const TrapFrame& tf, size_t index) {
    if (index < 8) {
        return tf.x[index];
    }
    const auto* stack_args = reinterpret_cast<const uint64_t*>(tf.sp);
    return stack_args[index - 8];
}

using SyscallHandler = NTSTATUS (*)(TrapFrame& tf);

class SyscallTable {
public:
    static SyscallTable& instance();

    void register_handler(const char* name, uint16_t default_ssn, SyscallHandler fn);

    void bind_dynamic_ssns(const std::unordered_map<uint16_t, std::string>& ssn_to_name);

    NTSTATUS dispatch(TrapFrame& tf);

    void set_trace(bool enabled) { trace_enabled_ = enabled; }
    bool trace_enabled() const { return trace_enabled_; }

    size_t implemented_count() const { return name_to_handler_.size(); }

private:
    SyscallTable() = default;

    std::unordered_map<std::string, SyscallHandler> name_to_handler_;
    std::unordered_map<uint16_t, std::string> ssn_to_name_;
    bool trace_enabled_ = false;
};

struct SyscallAutoRegistrar {
    SyscallAutoRegistrar(const char* name, uint16_t default_ssn, SyscallHandler fn) {
        SyscallTable::instance().register_handler(name, default_ssn, fn);
    }
};

#define REGISTER_NT_SYSCALL(name, default_ssn, fn) \
    static ::ntkernel::SyscallAutoRegistrar g_reg_##name(#name, (default_ssn), (fn))

struct KernelLaunchConfig {
    std::string self_exe;
    std::string root_dir;
    std::string ntdll_path;
    std::string trap_arg;
    bool trace = false;
};

KernelLaunchConfig& kernel_launch_config();

void register_builtin_syscalls();
}
