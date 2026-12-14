#pragma once

#include "ntkernel/nt_types.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

namespace ntkernel {
struct VmRegion {
    uint64_t base = 0;
    size_t size = 0;
    ULONG protect = 0;
    ULONG state = 0;
};

class VirtualMemoryManager {
public:
    static VirtualMemoryManager& instance();

    static int nt_protect_to_posix(ULONG protect);

    NTSTATUS allocate(uint64_t& base_addr,
        size_t& region_size,
        ULONG alloc_type,
        ULONG protect);

    NTSTATUS free(uint64_t& base_addr,
        size_t& region_size,
        ULONG free_type);

    NTSTATUS protect(uint64_t& base_addr,
        size_t& region_size,
        ULONG new_protect,
        ULONG& old_protect);

    NTSTATUS query(uint64_t addr, VmRegion& out_region);

private:
    VirtualMemoryManager() = default;
    std::mutex mu_;
    std::vector<VmRegion> regions_;
};
}
