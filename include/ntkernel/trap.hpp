#pragma once

#include "ntkernel/pe_loader.hpp"

#include <cstdint>
#include <string>

namespace ntkernel {
enum class TrapMode {
    Auto,
    Seccomp,
    Patch,
};

void snapshot_host_exec_ranges();

bool install_trap_engine(TrapMode mode,
    const GuestProcessContext& ctx,
    TrapMode& active_mode,
    std::string& err);

TrapMode active_trap_mode();

size_t patch_svc_in_range(uint64_t start, size_t len);

extern "C" uint64_t windroid_enter_guest(uint64_t entry_pc,
    uint64_t guest_sp,
    uint64_t guest_teb,
    uint64_t arg0,
    uint64_t arg1 = 0,
    uint64_t* out_saved_host_sp = nullptr);

extern "C" void windroid_guest_exit_from_saved_sp(uint64_t saved_host_sp,
    uint64_t ret_val);

extern "C" uint64_t windroid_call_guest4(uint64_t entry_pc,
    uint64_t guest_sp,
    uint64_t guest_teb,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2,
    uint64_t arg3);
}
