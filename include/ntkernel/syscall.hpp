#pragma once

#include "ntkernel/nt_types.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ntkernel {
struct NtObject;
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
    size_t implemented_count() const;

private:
    SyscallTable();

    mutable std::mutex mu_;
    std::unordered_map<std::string, SyscallHandler> name_to_handler_;
    std::unordered_map<uint16_t, std::string> ssn_to_name_;
    std::atomic<SyscallHandler> fast_handlers_[65536];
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
    std::string target_exe;
    std::string root_dir;
    std::string ntdll_path;
    std::string trap_arg;
    std::string session_sock;
    bool trace = false;
    uint64_t peb_addr = 0;
    uint64_t main_teb_addr = 0;
    uint64_t ntdll_base = 0;
    uint64_t ldr_initialize_thunk = 0;
    uint64_t rtl_user_thread_start = 0;
    uint64_t ki_user_exception_dispatcher = 0;
};

KernelLaunchConfig& kernel_launch_config();

void register_builtin_syscalls();
void dump_recent_syscalls();
bool is_local_guest_thread(uint32_t tid);
NTSTATUS spawn_worker_guest_thread(uint64_t start_routine, uint64_t start_param,
    uint64_t caller_teb_va, size_t stack_reserve, size_t stack_commit);
std::string lookup_global_atom(uint16_t atom);
uint16_t add_global_atom(const std::string& name);
NTSTATUS wait_for_objects_timeout_ms(ULONG count, const HANDLE* handles,
    bool wait_all, uint32_t timeout_ms);
NTSTATUS wait_for_objects_timeout_ms(ULONG count,
    const std::shared_ptr<NtObject>* objects, bool wait_all,
    uint32_t timeout_ms);
uint64_t create_kernel_temp_wnf_state();
}
