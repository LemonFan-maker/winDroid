#include "ntkernel/syscall.hpp"

#include <cstring>
#include <unistd.h>

namespace ntkernel {
namespace {
NTSTATUS sys_NtQuerySystemInformation(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 0));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 3));

    constexpr ULONG SystemBasicInformation = 0;
    if (info_cls == SystemBasicInformation) {
        struct SYSTEM_BASIC_INFORMATION {
            ULONG Reserved;
            ULONG TimerResolution;
            ULONG PageSize;
            ULONG NumberOfPhysicalPages;
            ULONG LowestPhysicalPageNumber;
            ULONG HighestPhysicalPageNumber;
            ULONG AllocationGranularity;
            ULONG_PTR MinimumUserModeAddress;
            ULONG_PTR MaximumUserModeAddress;
            ULONG_PTR ActiveProcessorsAffinityMask;
            UCHAR NumberOfProcessors;
            UCHAR Padding[7];
        };
        if (ret_len) *ret_len = sizeof(SYSTEM_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_BASIC_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
        if (nprocs < 1) nprocs = 1;
        SYSTEM_BASIC_INFORMATION sbi{};
        sbi.TimerResolution = 156250;
        sbi.PageSize = static_cast<ULONG>(sysconf(_SC_PAGESIZE));
        sbi.NumberOfPhysicalPages = 4 * 1024 * 1024;
        sbi.LowestPhysicalPageNumber = 1;
        sbi.HighestPhysicalPageNumber = 4 * 1024 * 1024;
        sbi.AllocationGranularity = 65536;
        sbi.MinimumUserModeAddress = 0x0000000000010000ULL;
        sbi.MaximumUserModeAddress = 0x00007FFFFFFEFFFFULL;
        sbi.ActiveProcessorsAffinityMask = (1ULL << (nprocs > 64 ? 64 : nprocs)) - 1;
        sbi.NumberOfProcessors = static_cast<UCHAR>(nprocs);
        std::memcpy(buf, &sbi, sizeof(sbi));
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtOpenKey(TrapFrame& /*tf*/) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS sys_NtQueryValueKey(TrapFrame& /*tf*/) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

REGISTER_NT_SYSCALL(NtOpenKey, 0x0012, sys_NtOpenKey);
REGISTER_NT_SYSCALL(NtQueryValueKey, 0x0017, sys_NtQueryValueKey);
REGISTER_NT_SYSCALL(NtQuerySystemInformation, 0x0036, sys_NtQuerySystemInformation);
}

void link_syscalls_system() {}
}
