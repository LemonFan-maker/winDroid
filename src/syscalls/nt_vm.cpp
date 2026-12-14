#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <cstring>

namespace ntkernel {
namespace {
NTSTATUS sys_NtAllocateVirtualMemory(TrapFrame& tf) {
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 3));
    ULONG alloc_type = static_cast<ULONG>(arg_at(tf, 4));
    ULONG protect = static_cast<ULONG>(arg_at(tf, 5));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    NTSTATUS st = VirtualMemoryManager::instance().allocate(base, size, alloc_type, protect);
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
    }
    return st;
}

NTSTATUS sys_NtFreeVirtualMemory(TrapFrame& tf) {
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG free_type = static_cast<ULONG>(arg_at(tf, 3));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    NTSTATUS st = VirtualMemoryManager::instance().free(base, size, free_type);
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
    }
    return st;
}

NTSTATUS sys_NtProtectVirtualMemory(TrapFrame& tf) {
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG new_prot = static_cast<ULONG>(arg_at(tf, 3));
    auto* old_ptr = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    ULONG old_prot = 0;
    NTSTATUS st = VirtualMemoryManager::instance().protect(base, size, new_prot, old_prot);
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
        if (old_ptr) *old_ptr = old_prot;
    }
    return st;
}

NTSTATUS sys_NtQueryVirtualMemory(TrapFrame& tf) {
    uint64_t addr = arg_at(tf, 1);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    size_t buf_len = static_cast<size_t>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<size_t*>(arg_at(tf, 5));

    if (info_cls != 0) {
        return STATUS_INVALID_INFO_CLASS;
    }

    struct MEMORY_BASIC_INFORMATION {
        PVOID BaseAddress;
        PVOID AllocationBase;
        ULONG AllocationProtect;
        USHORT PartitionId;
        USHORT Padding0;
        SIZE_T RegionSize;
        ULONG State;
        ULONG Protect;
        ULONG Type;
        ULONG Padding1;
    };
    if (ret_len) *ret_len = sizeof(MEMORY_BASIC_INFORMATION);
    if (!buf || buf_len < sizeof(MEMORY_BASIC_INFORMATION)) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    VmRegion reg{};
    NTSTATUS st = VirtualMemoryManager::instance().query(addr, reg);
    if (st != STATUS_SUCCESS) return st;

    MEMORY_BASIC_INFORMATION mbi{};
    mbi.BaseAddress = reg.base;
    mbi.AllocationBase = reg.base;
    mbi.AllocationProtect = reg.protect;
    mbi.RegionSize = reg.size;
    mbi.State = reg.state;
    mbi.Protect = reg.protect;
    mbi.Type = 0x20000;
    std::memcpy(buf, &mbi, sizeof(mbi));
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtAllocateVirtualMemory, 0x0018, sys_NtAllocateVirtualMemory);
REGISTER_NT_SYSCALL(NtFreeVirtualMemory, 0x001E, sys_NtFreeVirtualMemory);
REGISTER_NT_SYSCALL(NtProtectVirtualMemory, 0x0050, sys_NtProtectVirtualMemory);
REGISTER_NT_SYSCALL(NtQueryVirtualMemory, 0x0023, sys_NtQueryVirtualMemory);
}

void link_syscalls_vm() {}
}
