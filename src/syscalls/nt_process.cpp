#include "ntkernel/syscall.hpp"

#include <cstdio>
#include <cstring>
#include <sched.h>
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
    constexpr ULONG ProcessDebugPort = 7;
    constexpr ULONG ProcessWow64Information = 26;
    constexpr ULONG ProcessCookie = 36;
    constexpr ULONG ProcessMitigationPolicy = 52;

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
    if (info_class == ProcessDebugPort || info_class == ProcessWow64Information) {
        if (ret_len) *ret_len = 8;
        if (!buf || buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        uint64_t zero = 0;
        std::memcpy(buf, &zero, 8);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessCookie) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        ULONG cookie = 0x57494E44u;
        std::memcpy(buf, &cookie, 4);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessMitigationPolicy) {
        if (buf && buf_len > 0) std::memset(buf, 0, buf_len);
        if (ret_len) *ret_len = buf_len;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationProcess(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationThread(TrapFrame& tf) {
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (info_class == 0) {
        struct THREAD_BASIC_INFORMATION {
            NTSTATUS ExitStatus;
            ULONG Padding0;
            PVOID TebBaseAddress;
            CLIENT_ID ClientId;
            ULONG_PTR AffinityMask;
            LONG Priority;
            LONG BasePriority;
        };
        if (ret_len) *ret_len = sizeof(THREAD_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(THREAD_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        THREAD_BASIC_INFORMATION tbi{};
        tbi.ExitStatus = STATUS_PENDING;
        tbi.TebBaseAddress = tf.x[18];
        tbi.ClientId.UniqueProcess = static_cast<HANDLE>(getpid());
        tbi.ClientId.UniqueThread = static_cast<HANDLE>(gettid());
        tbi.AffinityMask = 1;
        tbi.Priority = 8;
        tbi.BasePriority = 8;
        std::memcpy(buf, &tbi, sizeof(tbi));
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationThread(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFlushInstructionCache(TrapFrame& tf) {
    uint64_t base = arg_at(tf, 1);
    size_t len = static_cast<size_t>(arg_at(tf, 2));
    if (base != 0 && len > 0) {
        __builtin___clear_cache(reinterpret_cast<char*>(base),
            reinterpret_cast<char*>(base + len));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtContinue(TrapFrame& tf) {
    const auto* ctx = reinterpret_cast<const ARM64_CONTEXT*>(arg_at(tf, 0));
    if (!ctx) return STATUS_INVALID_PARAMETER;

    for (int i = 0; i < 29; ++i) {
        if (i == 18 && ctx->X[18] == 0) continue;
        tf.x[i] = ctx->X[i];
    }
    tf.x[29] = ctx->Fp;
    tf.x[30] = ctx->Lr;
    tf.sp = ctx->Sp;
    tf.pc = ctx->Pc;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtYieldExecution(TrapFrame& /*tf*/) {
    ::sched_yield();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRaiseHardError(TrapFrame& tf) {
    NTSTATUS err_status = static_cast<NTSTATUS>(arg_at(tf, 0));
    std::fprintf(stderr, "[ntkernel][HARD_ERROR] NtRaiseHardError status=0x%08x\n",
        static_cast<unsigned int>(err_status));
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtSetInformationThread, 0x000D, sys_NtSetInformationThread);
REGISTER_NT_SYSCALL(NtQueryInformationProcess, 0x0019, sys_NtQueryInformationProcess);
REGISTER_NT_SYSCALL(NtSetInformationProcess, 0x001C, sys_NtSetInformationProcess);
REGISTER_NT_SYSCALL(NtQueryInformationThread, 0x0025, sys_NtQueryInformationThread);
REGISTER_NT_SYSCALL(NtTerminateProcess, 0x002C, sys_NtTerminateProcess);
REGISTER_NT_SYSCALL(NtContinue, 0x0043, sys_NtContinue);
REGISTER_NT_SYSCALL(NtYieldExecution, 0x0046, sys_NtYieldExecution);
REGISTER_NT_SYSCALL(NtFlushInstructionCache, 0x00DF, sys_NtFlushInstructionCache);
REGISTER_NT_SYSCALL(NtRaiseHardError, 0x0169, sys_NtRaiseHardError);
}

void link_syscalls_process() {}
}
