#include "ntkernel/vm.hpp"
#include "ntkernel/trap.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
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

std::mutex g_win_va_mu;
std::atomic<uint64_t> g_win_va_cursor{0x00006F0000000000ULL};
}

void* mmap_win_va(size_t size, int prot, int flags, int fd, off_t offset, size_t alignment) {
    std::lock_guard<std::mutex> lk(g_win_va_mu);
    const size_t ps = page_size();
    const size_t gran = std::max<size_t>({ps, 65536u, alignment});
    const size_t map_size = align_up(size, ps);

    for (int attempt = 0; attempt < 64; ++attempt) {
        uint64_t cur = g_win_va_cursor.load(std::memory_order_relaxed);
        uint64_t step = align_up(map_size + gran, gran);
        if (cur <= 0x0000010000000000ULL + step) {
            cur = 0x00006F0000000000ULL;
        }
        uint64_t candidate = align_down(cur - map_size, gran);
        g_win_va_cursor.store(candidate, std::memory_order_relaxed);

        void* p = mmap(reinterpret_cast<void*>(candidate), map_size, prot, flags, fd, offset);
        if (p == MAP_FAILED) {
            continue;
        }
        uint64_t addr = reinterpret_cast<uint64_t>(p);
        if (addr < 0x00007FFFFFFE0000ULL && (addr & (gran - 1)) == 0) {
            return p;
        }
        munmap(p, map_size);
    }

    uint64_t fallback = align_down(g_win_va_cursor.fetch_sub(align_up(map_size + gran, gran)) - map_size, gran);
    void* p = mmap(reinterpret_cast<void*>(fallback), map_size, prot, flags | MAP_FIXED_NOREPLACE, fd, offset);
    return p;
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
    ULONG protect,
    size_t alignment) {
    if (region_size == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    const size_t ps = page_size();
    const size_t aligned_size = align_up(region_size, ps);
    const int posix_prot = (alloc_type & MEM_COMMIT) ? nt_protect_to_posix(protect) : PROT_NONE;

    std::lock_guard<std::mutex> lk(mu_);

    if (base_addr != 0 && !(alloc_type & MEM_RESERVE) && (alloc_type & MEM_COMMIT)) {
        uint64_t aligned_base = align_down(base_addr, ps);
        size_t commit_size = align_up((base_addr - aligned_base) + region_size, ps);
        for (auto& r : regions_) {
            if (aligned_base >= r.base && aligned_base + commit_size <= r.base + r.size) {
                if (mprotect(reinterpret_cast<void*>(aligned_base), commit_size, posix_prot) != 0) {
                    return STATUS_NO_MEMORY;
                }
                if (posix_prot & PROT_EXEC) {
                    patch_svc_in_range(aligned_base, commit_size);
                }
                r.state |= MEM_COMMIT;
                r.protect = protect;
                base_addr = aligned_base;
                region_size = commit_size;
                return STATUS_SUCCESS;
            }
        }
        if (mprotect(reinterpret_cast<void*>(aligned_base), commit_size, posix_prot) == 0) {
            if (posix_prot & PROT_EXEC) {
                patch_svc_in_range(aligned_base, commit_size);
            }
            base_addr = aligned_base;
            region_size = commit_size;
            return STATUS_SUCCESS;
        }
        return STATUS_CONFLICTING_ADDRESSES;
    }

    const size_t kGranularity = std::max<size_t>(65536, alignment);
    const size_t reserve_size = align_up(aligned_size, ps);
    void* mapped = MAP_FAILED;

    if (base_addr != 0) {
        uint64_t aligned_hint = align_down(base_addr, kGranularity);
        mapped = mmap(reinterpret_cast<void*>(aligned_hint),
            reserve_size, posix_prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    if (mapped == MAP_FAILED ||
        reinterpret_cast<uint64_t>(mapped) >= 0x00007FFFFFFE0000ULL ||
        (reinterpret_cast<uint64_t>(mapped) & (kGranularity - 1)) != 0) {
        if (mapped != MAP_FAILED) {
            munmap(mapped, reserve_size);
        }
        mapped = mmap_win_va(reserve_size, posix_prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, kGranularity);
        if (mapped == MAP_FAILED) {
            return STATUS_NO_MEMORY;
        }
    }

    VmRegion reg{};
    reg.base = reinterpret_cast<uint64_t>(mapped);
    reg.size = reserve_size;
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
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& r : regions_) {
            if (addr >= r.base && addr < r.base + r.size) {
                out_region = r;
                return STATUS_SUCCESS;
            }
        }
    }
    FILE* f = std::fopen("/proc/self/maps", "r");
    if (f) {
        char line[512];
        while (std::fgets(line, sizeof(line), f)) {
            unsigned long long start = 0, end = 0;
            char perms[8] = {0};
            if (std::sscanf(line, "%llx-%llx %7s", &start, &end, perms) == 3) {
                if (addr >= start && addr < end) {
                    out_region.base = start;
                    out_region.size = static_cast<size_t>(end - start);
                    out_region.state = MEM_COMMIT;
                    bool r = (perms[0] == 'r'), w = (perms[1] == 'w'), x = (perms[2] == 'x');
                    if (x && w) out_region.protect = PAGE_EXECUTE_READWRITE;
                    else if (x && r) out_region.protect = PAGE_EXECUTE_READ;
                    else if (w) out_region.protect = PAGE_READWRITE;
                    else if (r) out_region.protect = PAGE_READONLY;
                    else out_region.protect = PAGE_NOACCESS;
                    std::fclose(f);
                    return STATUS_SUCCESS;
                }
            }
        }
        std::fclose(f);
    }
    return STATUS_INVALID_PARAMETER;
}

void VirtualMemoryManager::register_image(uint64_t base, size_t size) {
    if (base == 0 || size == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    images_.emplace_back(base, size);
}

bool VirtualMemoryManager::find_image(uint64_t addr, uint64_t& out_base, size_t& out_size) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [base, size] : images_) {
        if (addr >= base && addr < base + size) {
            out_base = base;
            out_size = size;
            return true;
        }
    }
    return false;
}

void VirtualMemoryManager::register_view(uint64_t base, size_t size, const std::string& nt_path,
    uint64_t dev, uint64_t ino, bool has_file_id) {
    if (base == 0 || size == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    views_.erase(std::remove_if(views_.begin(), views_.end(),
        [&](const MappedView& v) { return v.base == base; }), views_.end());
    views_.push_back(MappedView{base, size, nt_path, dev, ino, has_file_id});
}

void VirtualMemoryManager::unregister_view(uint64_t base) {
    std::lock_guard<std::mutex> lk(mu_);
    views_.erase(std::remove_if(views_.begin(), views_.end(),
        [&](const MappedView& v) { return base >= v.base && base < v.base + v.size; }), views_.end());
    images_.erase(std::remove_if(images_.begin(), images_.end(),
        [&](const auto& img) { return base >= img.first && base < img.first + img.second; }), images_.end());
}

bool VirtualMemoryManager::find_view(uint64_t addr, uint64_t& out_base, size_t& out_size, std::string& out_path) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& v : views_) {
        if (addr >= v.base && addr < v.base + v.size) {
            out_base = v.base;
            out_size = v.size;
            out_path = v.nt_path;
            return true;
        }
    }
    return false;
}

NTSTATUS VirtualMemoryManager::are_mapped_files_same(uint64_t addr1, uint64_t addr2) {
    constexpr NTSTATUS kStatusConflictingAddresses = static_cast<NTSTATUS>(0xC0000018u);
    constexpr NTSTATUS kStatusNotSameDevice = static_cast<NTSTATUS>(0xC00000D4u);
    constexpr NTSTATUS kStatusInvalidAddress = static_cast<NTSTATUS>(0xC0000141u);
    if (!addr1 || !addr2) return kStatusInvalidAddress;

    std::lock_guard<std::mutex> lk(mu_);
    const MappedView* v1 = nullptr;
    const MappedView* v2 = nullptr;
    for (const auto& v : views_) {
        if (!v1 && addr1 >= v.base && addr1 < v.base + v.size) v1 = &v;
        if (!v2 && addr2 >= v.base && addr2 < v.base + v.size) v2 = &v;
    }
    if (!v1 || !v2) {
        auto in_alloc = [&](uint64_t a) {
            for (const auto& r : regions_) {
                if (a >= r.base && a < r.base + r.size) return true;
            }
            return false;
        };
        if (in_alloc(addr1) || in_alloc(addr2)) return kStatusConflictingAddresses;
        return kStatusInvalidAddress;
    }
    if (v1 == v2) return STATUS_SUCCESS;
    if (v1->has_file_id && v2->has_file_id) {
        return (v1->dev == v2->dev && v1->ino == v2->ino) ? STATUS_SUCCESS : kStatusNotSameDevice;
    }
    if (!v1->nt_path.empty() && !v2->nt_path.empty()) {
        if (v1->nt_path.size() == v2->nt_path.size()) {
            bool eq = true;
            for (size_t i = 0; i < v1->nt_path.size(); ++i) {
                char a = v1->nt_path[i];
                char b = v2->nt_path[i];
                if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
                if (a != b) { eq = false; break; }
            }
            if (eq) return STATUS_SUCCESS;
        }
    }
    return kStatusNotSameDevice;
}
}
