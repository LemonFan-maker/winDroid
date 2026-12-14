#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <cstdio>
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

    if (info_cls == 6) {
        struct MEMORY_IMAGE_INFORMATION {
            PVOID ImageBase;
            SIZE_T SizeOfImage;
            ULONG ImageFlags;
            ULONG Padding;
        };
        if (ret_len) *ret_len = sizeof(MEMORY_IMAGE_INFORMATION);
        if (!buf || buf_len < sizeof(MEMORY_IMAGE_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        uint64_t base = addr & ~0xFFFULL;
        SIZE_T img_sz = 0x10000;
        if (base >= 0x10000 && *reinterpret_cast<const uint16_t*>(base) == IMAGE_DOS_SIGNATURE) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                img_sz = nt->OptionalHeader.SizeOfImage;
            }
        }
        MEMORY_IMAGE_INFORMATION mii{};
        mii.ImageBase = base;
        mii.SizeOfImage = img_sz;
        mii.ImageFlags = 0;
        std::memcpy(buf, &mii, sizeof(mii));
        return STATUS_SUCCESS;
    }

    if (info_cls == 0xE) {
        if (buf && buf_len > 0) std::memset(buf, 0, buf_len);
        if (ret_len) *ret_len = buf_len;
        return STATUS_SUCCESS;
    }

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

NTSTATUS sys_NtAllocateVirtualMemoryEx(TrapFrame& tf) {
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG alloc_type = static_cast<ULONG>(arg_at(tf, 3));
    ULONG protect = static_cast<ULONG>(arg_at(tf, 4));
    uint64_t ext_ptr = arg_at(tf, 5);
    ULONG ext_cnt = static_cast<ULONG>(arg_at(tf, 6));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t in_base = *base_ptr;
    size_t in_size = *size_ptr;
    uint64_t base = in_base;
    size_t size = in_size;

    size_t req_align = 65536;
    if (ext_ptr && ext_cnt > 0 && ext_cnt <= 8) {
        struct MEM_EXTENDED_PARAMETER {
            uint64_t Type;
            uint64_t ULong64;
        };
        struct MEM_ADDRESS_REQUIREMENTS {
            uint64_t LowestStartingAddress;
            uint64_t HighestEndingAddress;
            size_t Alignment;
        };
        const auto* params = reinterpret_cast<const MEM_EXTENDED_PARAMETER*>(ext_ptr);
        for (ULONG i = 0; i < ext_cnt; ++i) {
            if ((params[i].Type & 0xFFu) == 1 && params[i].ULong64 != 0) {
                const auto* req = reinterpret_cast<const MEM_ADDRESS_REQUIREMENTS*>(params[i].ULong64);
                if (req->Alignment > req_align && (req->Alignment & (req->Alignment - 1)) == 0) {
                    req_align = req->Alignment;
                }
            }
        }
    }

    NTSTATUS st = VirtualMemoryManager::instance().allocate(base, size, alloc_type, protect, req_align);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "    [VMEx] in=(base=0x%llx size=0x%zx type=0x%x prot=0x%x align=0x%zx) -> out=(base=0x%llx size=0x%zx) st=0x%08x\n",
            static_cast<unsigned long long>(in_base), in_size, alloc_type, protect, req_align,
            static_cast<unsigned long long>(base), size, static_cast<unsigned int>(st));
    }
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
    }
    return st;
}

REGISTER_NT_SYSCALL(NtAllocateVirtualMemory, 0x0018, sys_NtAllocateVirtualMemory);
REGISTER_NT_SYSCALL(NtFreeVirtualMemory, 0x001E, sys_NtFreeVirtualMemory);
REGISTER_NT_SYSCALL(NtProtectVirtualMemory, 0x0050, sys_NtProtectVirtualMemory);
REGISTER_NT_SYSCALL(NtQueryVirtualMemory, 0x0023, sys_NtQueryVirtualMemory);
REGISTER_NT_SYSCALL(NtAllocateVirtualMemoryEx, 0x0078, sys_NtAllocateVirtualMemoryEx);
}

void link_syscalls_vm() {}
}
