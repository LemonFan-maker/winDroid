#include "ntkernel/vm.hpp"
#include "ntkernel/trap.hpp"

#include <algorithm>
#include <sys/mman.h>
#include <unistd.h>

namespace ntkernel {
namespace {
inline size_t page_size() {
    static const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    return ps;
}

inline size_t align_up(size_t v, size_t a) {
    return (v + a - 1) & ~(a - 1);
}

inline uint64_t align_down(uint64_t v, size_t a) {
    return v & ~(static_cast<uint64_t>(a) - 1);
}
}

VirtualMemoryManager& VirtualMemoryManager::instance() {
    static VirtualMemoryManager vm;
    return vm;
}

int VirtualMemoryManager::nt_protect_to_posix(ULONG protect) {
    switch (protect & 0xFFu) {
        case PAGE_NOACCESS: return PROT_NONE;
        case PAGE_READONLY: return PROT_READ;
        case PAGE_READWRITE: return PROT_READ | PROT_WRITE;
        case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
        case PAGE_EXECUTE: return PROT_EXEC;
        case PAGE_EXECUTE_READ: return PROT_READ | PROT_EXEC;
        case PAGE_EXECUTE_READWRITE: return PROT_READ | PROT_WRITE | PROT_EXEC;
        case PAGE_EXECUTE_WRITECOPY: return PROT_READ | PROT_WRITE | PROT_EXEC;
        default: return PROT_READ | PROT_WRITE;
    }
}

NTSTATUS VirtualMemoryManager::allocate(uint64_t& base_addr,
    size_t& region_size,
    ULONG alloc_type,
    ULONG protect) {
    if (region_size == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    const size_t ps = page_size();
    const size_t aligned_size = align_up(region_size, ps);
    const int posix_prot = (alloc_type & MEM_COMMIT) ? nt_protect_to_posix(protect) : PROT_NONE;

    std::lock_guard<std::mutex> lk(mu_);

    if (base_addr != 0 && !(alloc_type & MEM_RESERVE) && (alloc_type & MEM_COMMIT)) {
        uint64_t aligned_base = align_down(base_addr, ps);
        for (auto& r : regions_) {
            if (aligned_base >= r.base && aligned_base + aligned_size <= r.base + r.size) {
                if (mprotect(reinterpret_cast<void*>(aligned_base), aligned_size, posix_prot) != 0) {
                    return STATUS_NO_MEMORY;
                }
                if (posix_prot & PROT_EXEC) {
                    patch_svc_in_range(aligned_base, aligned_size);
                }
                r.state |= MEM_COMMIT;
                r.protect = protect;
                base_addr = aligned_base;
                region_size = aligned_size;
                return STATUS_SUCCESS;
            }
        }
    }

    void* hint = base_addr ? reinterpret_cast<void*>(align_down(base_addr, ps)) : nullptr;
    void* mapped = mmap(hint, aligned_size, posix_prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        return STATUS_NO_MEMORY;
    }

    VmRegion reg{};
    reg.base = reinterpret_cast<uint64_t>(mapped);
    reg.size = aligned_size;
    reg.protect = protect;
    reg.state = alloc_type & (MEM_RESERVE | MEM_COMMIT);
    regions_.push_back(reg);

    base_addr = reg.base;
    region_size = reg.size;
    return STATUS_SUCCESS;
}

NTSTATUS VirtualMemoryManager::free(uint64_t& base_addr,
    size_t& region_size,
    ULONG free_type) {
    if (base_addr == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    const size_t ps = page_size();
    std::lock_guard<std::mutex> lk(mu_);

    auto it = std::find_if(regions_.begin(), regions_.end(), [&](const VmRegion& r) {
        return base_addr >= r.base && base_addr < r.base + r.size;
        });
    if (it == regions_.end()) {
        return STATUS_INVALID_PARAMETER;
    }

    if (free_type & MEM_RELEASE) {
        uint64_t b = it->base;
        size_t s = it->size;
        munmap(reinterpret_cast<void*>(b), s);
        regions_.erase(it);
        base_addr = b;
        region_size = s;
        return STATUS_SUCCESS;
    }

    if (free_type & MEM_DECOMMIT) {
        uint64_t aligned_base = align_down(base_addr, ps);
        size_t aligned_size = region_size ? align_up(region_size, ps) : it->size;
        mprotect(reinterpret_cast<void*>(aligned_base), aligned_size, PROT_NONE);
        madvise(reinterpret_cast<void*>(aligned_base), aligned_size, MADV_DONTNEED);
        base_addr = aligned_base;
        region_size = aligned_size;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}

NTSTATUS VirtualMemoryManager::protect(uint64_t& base_addr,
    size_t& region_size,
    ULONG new_protect,
    ULONG& old_protect) {
    if (base_addr == 0 || region_size == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    const size_t ps = page_size();
    const uint64_t aligned_base = align_down(base_addr, ps);
    const size_t aligned_size = align_up((base_addr - aligned_base) + region_size, ps);
    const int posix_prot = nt_protect_to_posix(new_protect);

    std::lock_guard<std::mutex> lk(mu_);
    old_protect = PAGE_READWRITE;
    for (auto& r : regions_) {
        if (aligned_base >= r.base && aligned_base < r.base + r.size) {
            old_protect = r.protect;
            r.protect = new_protect;
            break;
        }
    }

    if (mprotect(reinterpret_cast<void*>(aligned_base), aligned_size, posix_prot) != 0) {
        return STATUS_ACCESS_VIOLATION;
    }

    if (posix_prot & PROT_EXEC) {
        patch_svc_in_range(aligned_base, aligned_size);
    }

    base_addr = aligned_base;
    region_size = aligned_size;
    return STATUS_SUCCESS;
}

NTSTATUS VirtualMemoryManager::query(uint64_t addr, VmRegion& out_region) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& r : regions_) {
        if (addr >= r.base && addr < r.base + r.size) {
            out_region = r;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_INVALID_PARAMETER;
}
}
