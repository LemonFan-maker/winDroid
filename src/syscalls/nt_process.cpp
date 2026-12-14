#include "ntkernel/syscall.hpp"

#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace ntkernel {
namespace {
NTSTATUS sys_NtTerminateProcess(TrapFrame& tf) {
    HANDLE proc_handle = arg_at(tf, 0);
    NTSTATUS exit_status = static_cast<NTSTATUS>(arg_at(tf, 1));

    if (proc_handle == 0 || proc_handle == NT_CURRENT_PROCESS) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr,
                "[ntkernel][TRACE] %-28s (SSN=0x%04x) exit_status=0x%08x -> exiting\n",
                "NtTerminateProcess", tf.ssn, static_cast<unsigned int>(exit_status));
        }
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(static_cast<int>(exit_status & 0xFF));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationProcess(TrapFrame& tf) {
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    constexpr ULONG ProcessBasicInformation = 0;
    if (info_class == ProcessBasicInformation) {
        struct PROCESS_BASIC_INFORMATION {
            NTSTATUS ExitStatus;
            ULONG Padding0;
            PVOID PebBaseAddress;
            ULONG_PTR AffinityMask;
            LONG BasePriority;
            ULONG Padding1;
            ULONG_PTR UniqueProcessId;
            ULONG_PTR InheritedFromUniqueProcessId;
        };
        if (ret_len) *ret_len = sizeof(PROCESS_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(PROCESS_BASIC_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        PROCESS_BASIC_INFORMATION pbi{};
        auto* teb = reinterpret_cast<const TEB*>(tf.x[18]);
        pbi.ExitStatus = STATUS_PENDING;
        pbi.PebBaseAddress = teb ? teb->ProcessEnvironmentBlock : 0;
        pbi.AffinityMask = 1;
        pbi.BasePriority = 8;
        pbi.UniqueProcessId = static_cast<ULONG_PTR>(getpid());
        pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(getppid());
        std::memcpy(buf, &pbi, sizeof(pbi));
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

REGISTER_NT_SYSCALL(NtTerminateProcess, 0x002C, sys_NtTerminateProcess);
REGISTER_NT_SYSCALL(NtQueryInformationProcess, 0x0019, sys_NtQueryInformationProcess);
}

void link_syscalls_process() {}
}
