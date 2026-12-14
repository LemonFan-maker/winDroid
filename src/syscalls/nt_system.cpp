#include "ntkernel/syscall.hpp"

#include <chrono>
#include <cstring>
#include <unistd.h>

namespace ntkernel {
namespace {
NTSTATUS sys_NtQuerySystemInformation(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 0));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 3));

    if (info_cls == 0) {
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
        if (!buf || buf_len < sizeof(SYSTEM_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;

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

    if (info_cls == 1) {
        struct SYSTEM_PROCESSOR_INFORMATION {
            USHORT ProcessorArchitecture;
            USHORT ProcessorLevel;
            USHORT ProcessorRevision;
            USHORT MaximumProcessors;
            ULONG ProcessorFeatureBits;
        };
        if (ret_len) *ret_len = sizeof(SYSTEM_PROCESSOR_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_PROCESSOR_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        SYSTEM_PROCESSOR_INFORMATION spi{};
        spi.ProcessorArchitecture = 12;
        spi.ProcessorLevel = 8;
        spi.ProcessorRevision = 0x0100;
        spi.MaximumProcessors = static_cast<USHORT>(sysconf(_SC_NPROCESSORS_ONLN));
        std::memcpy(buf, &spi, sizeof(spi));
        return STATUS_SUCCESS;
    }

    if (info_cls == 3) {
        struct SYSTEM_TIMEOFDAY_INFORMATION {
            uint64_t BootTime;
            uint64_t CurrentTime;
            uint64_t TimeZoneBias;
            ULONG TimeZoneId;
            ULONG Reserved;
            uint64_t BootTimeBias;
            uint64_t SleepTimeBias;
        };
        if (ret_len) *ret_len = sizeof(SYSTEM_TIMEOFDAY_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_TIMEOFDAY_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        auto now = std::chrono::system_clock::now().time_since_epoch();
        auto ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
        uint64_t ft = (ns / 100ULL) + 116444736000000000ULL;
        SYSTEM_TIMEOFDAY_INFORMATION stdi{};
        stdi.BootTime = ft - 100000000ULL;
        stdi.CurrentTime = ft;
        std::memcpy(buf, &stdi, sizeof(stdi));
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

REGISTER_NT_SYSCALL(NtQuerySystemInformation, 0x0036, sys_NtQuerySystemInformation);
}

void link_syscalls_system() {}
}
