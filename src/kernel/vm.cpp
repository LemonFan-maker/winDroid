#include "ntkernel/vm.hpp"
#include "ntkernel/trap.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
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

std::mutex write_mutex;
std::vector<PendingUserWrite*> pending_writes;
std::mutex g_host_maps_mu;
std::vector<VmRegion> g_host_maps;
bool g_host_maps_valid = false;
std::mutex g_win_va_mu;
std::atomic<uint64_t> g_win_va_cursor{0x00006F0000000000ULL};
struct WinVaFreeRange {
    uint64_t base = 0;
    size_t size = 0;
};

std::vector<WinVaFreeRange> g_win_va_free;

void remember_win_va_range(uint64_t base, size_t size) {
    if (!base || !size) return;
    const size_t ps = page_size();
    const uint64_t aligned_base = align_down(base, ps);
    const size_t aligned_size = align_up((base - aligned_base) + size, ps);
    std::lock_guard<std::mutex> lk(g_win_va_mu);
    auto it = std::lower_bound(g_win_va_free.begin(), g_win_va_free.end(), aligned_base,
        [](const WinVaFreeRange& range, uint64_t address) { return range.base < address; });
    it = g_win_va_free.insert(it, {aligned_base, aligned_size});
    if (it != g_win_va_free.begin()) {
        auto previous = it - 1;
        if (previous->base + previous->size >= it->base) {
            const uint64_t end = std::max(previous->base + previous->size,
                it->base + it->size);
            previous->size = static_cast<size_t>(end - previous->base);
            it = g_win_va_free.erase(it);
            it = previous;
        }
    }
    auto next = it + 1;
    if (next != g_win_va_free.end() && it->base + it->size >= next->base) {
        const uint64_t end = std::max(it->base + it->size, next->base + next->size);
        it->size = static_cast<size_t>(end - it->base);
        g_win_va_free.erase(next);
    }
}
}

void invalidate_host_mappings() {
    std::lock_guard<std::mutex> lk(g_host_maps_mu);
    g_host_maps_valid = false;
}

void* host_mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset) {
    std::lock_guard<std::mutex> lk(g_host_maps_mu);
    void* p = ::mmap(addr, length, prot, flags, fd, offset);
    if (p != MAP_FAILED) g_host_maps_valid = false;
    return p;
}

int host_munmap(void* addr, size_t length) {
    std::lock_guard<std::mutex> lk(g_host_maps_mu);
    const int rc = ::munmap(addr, length);
    if (rc == 0) g_host_maps_valid = false;
    return rc;
}

int host_mprotect(void* addr, size_t length, int prot) {
    std::lock_guard<std::mutex> lk(g_host_maps_mu);
    const int rc = ::mprotect(addr, length, prot);
    g_host_maps_valid = false;
    return rc;
}

bool unmap_win_va_range(uint64_t base, size_t size) {
    if (host_munmap(reinterpret_cast<void*>(base), size) != 0) return false;
    remember_win_va_range(base, size);
    return true;
}

PendingUserWrite::~PendingUserWrite() {
    std::lock_guard lock(write_mutex);
    std::erase(pending_writes, this);
    if (pipe_[0] >= 0) ::close(pipe_[0]);
    if (pipe_[1] >= 0) ::close(pipe_[1]);
}

NTSTATUS PendingUserWrite::bind(void* buffer, size_t length) {
    std::lock_guard lock(write_mutex);
    if (length_ || !length || !writable_user_buffer(buffer, length))
        return STATUS_ACCESS_VIOLATION;
    if (::pipe2(pipe_, O_CLOEXEC | O_NONBLOCK) != 0)
        return static_cast<NTSTATUS>(0xc000009au);
    address_ = reinterpret_cast<uint64_t>(buffer);
    length_ = length;
    pending_writes.push_back(this);
    return STATUS_SUCCESS;
}

std::unique_lock<std::mutex> PendingUserWrite::revoke(uint64_t base, size_t length) {
    std::unique_lock lock(write_mutex);
    for (auto* write : pending_writes) {
        if (write->address_ < base + length && base < write->address_ + write->length_)
            write->address_ = 0;
    }
    return lock;
}

bool PendingUserWrite::put(const void* data, size_t size, size_t start) {
    std::lock_guard lock(write_mutex);
    if (!address_ || start > length_ || size > length_ - start) return false;
    // Kernel fault handling, including qemu-user.
    size_t offset = 0;
    while (offset < size) {
        const ssize_t n = std::min<size_t>(4096, size - offset);
        ssize_t result;
        do result = ::write(pipe_[1], static_cast<const uint8_t*>(data) + offset, n);
        while (result < 0 && errno == EINTR);
        if (result != n) break;
        do result = ::read(pipe_[0], reinterpret_cast<void*>(address_ + start + offset), n);
        while (result < 0 && errno == EINTR);
        if (result != n) break;
        offset += n;
    }
    return offset == size;
}

void* mmap_win_va(size_t size, int prot, int flags, int fd, off_t offset, size_t alignment) {
    std::lock_guard<std::mutex> lk(g_win_va_mu);
    const size_t ps = page_size();
    const size_t gran = std::max<size_t>({ps, 65536u, alignment});
    const size_t map_size = align_up(size, ps);

    for (auto it = g_win_va_free.begin(); it != g_win_va_free.end(); ++it) {
        const uint64_t range_end = it->base + it->size;
        const uint64_t candidate = align_down(it->base + gran - 1, gran);
        if (candidate < it->base || candidate > range_end ||
            map_size > range_end - candidate) {
            continue;
        }

        void* p = host_mmap(reinterpret_cast<void*>(candidate), map_size, prot,
            flags | MAP_FIXED_NOREPLACE, fd, offset);
        if (p == MAP_FAILED || reinterpret_cast<uint64_t>(p) != candidate) {
            if (p != MAP_FAILED) host_munmap(p, map_size);
            continue;
        }

        const size_t before = static_cast<size_t>(candidate - it->base);
        const size_t after = static_cast<size_t>(range_end - candidate - map_size);
        if (!before && !after) {
            g_win_va_free.erase(it);
        } else if (!before) {
            it->base = candidate + map_size;
            it->size = after;
        } else if (!after) {
            it->size = before;
        } else {
            it->size = before;
            g_win_va_free.insert(it + 1, {candidate + map_size, after});
        }
        return p;
    }

    for (int attempt = 0; attempt < 64; ++attempt) {
        uint64_t cur = g_win_va_cursor.load(std::memory_order_relaxed);
        uint64_t step = align_up(map_size + gran, gran);
        if (cur <= 0x0000010000000000ULL + step) {
            cur = 0x00006F0000000000ULL;
        }
        uint64_t candidate = align_down(cur - map_size, gran);
        g_win_va_cursor.store(candidate, std::memory_order_relaxed);

        void* p = host_mmap(reinterpret_cast<void*>(candidate), map_size, prot, flags, fd, offset);
        if (p == MAP_FAILED) {
            continue;
        }
        uint64_t addr = reinterpret_cast<uint64_t>(p);
        if (addr < 0x00007FFFFFFE0000ULL && (addr & (gran - 1)) == 0) {
            return p;
        }
        host_munmap(p, map_size);
    }

    uint64_t fallback = align_down(g_win_va_cursor.fetch_sub(align_up(map_size + gran, gran)) - map_size, gran);
    void* p = host_mmap(reinterpret_cast<void*>(fallback), map_size, prot, flags | MAP_FIXED_NOREPLACE, fd, offset);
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
                if (host_mprotect(reinterpret_cast<void*>(aligned_base), commit_size, posix_prot) != 0) {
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
        if (host_mprotect(reinterpret_cast<void*>(aligned_base), commit_size, posix_prot) == 0) {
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
        mapped = host_mmap(reinterpret_cast<void*>(aligned_hint),
            reserve_size, posix_prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }

    if (mapped == MAP_FAILED ||
        reinterpret_cast<uint64_t>(mapped) >= 0x00007FFFFFFE0000ULL ||
        (reinterpret_cast<uint64_t>(mapped) & (kGranularity - 1)) != 0) {
        if (mapped != MAP_FAILED) {
            host_munmap(mapped, reserve_size);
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
        auto guard = PendingUserWrite::revoke(b, s);
        if (!unmap_win_va_range(b, s)) return STATUS_UNSUCCESSFUL;
        regions_.erase(it);
        base_addr = b;
        region_size = s;
        return STATUS_SUCCESS;
    }

    if (free_type & MEM_DECOMMIT) {
        uint64_t aligned_base = align_down(base_addr, ps);
        size_t aligned_size = region_size ? align_up(region_size, ps) : it->size;
        auto guard = PendingUserWrite::revoke(aligned_base, aligned_size);
        host_mprotect(reinterpret_cast<void*>(aligned_base), aligned_size, PROT_NONE);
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

    std::unique_lock<std::mutex> guard;
    if (!(posix_prot & PROT_WRITE)) guard = PendingUserWrite::revoke(aligned_base, aligned_size);
    if (host_mprotect(reinterpret_cast<void*>(aligned_base), aligned_size, posix_prot) != 0) {
        return STATUS_ACCESS_VIOLATION;
    }

    if (posix_prot & PROT_EXEC) {
        patch_svc_in_range(aligned_base, aligned_size);
    }

    base_addr = aligned_base;
    region_size = aligned_size;
    return STATUS_SUCCESS;
}

namespace {
bool parse_mapping(const char* line, size_t size, VmRegion& region) {
    uint64_t begin = 0, end = 0;
    const char* limit = line + size;
    const auto first = std::from_chars(line, limit, begin, 16);
    if (first.ec != std::errc{} || first.ptr == limit || *first.ptr != '-') return false;
    const auto second = std::from_chars(first.ptr + 1, limit, end, 16);
    if (second.ec != std::errc{} || begin >= end || limit - second.ptr < 5 ||
        *second.ptr != ' ') return false;
    const char* perms = second.ptr + 1;
    region.base = begin;
    region.size = static_cast<size_t>(end - begin);
    region.state = MEM_COMMIT;
    if (perms[2] == 'x' && perms[1] == 'w') region.protect = PAGE_EXECUTE_READWRITE;
    else if (perms[2] == 'x' && perms[0] == 'r') region.protect = PAGE_EXECUTE_READ;
    else if (perms[1] == 'w') region.protect = PAGE_READWRITE;
    else if (perms[0] == 'r') region.protect = PAGE_READONLY;
    else region.protect = PAGE_NOACCESS;
    return true;
}

bool scan_host_mappings(uint64_t address, size_t length, int access, VmRegion* out) {
    std::lock_guard<std::mutex> lk(g_host_maps_mu);
    if (!g_host_maps_valid) {
        g_host_maps.clear();
        FILE* maps = std::fopen("/proc/self/maps", "r");
        if (!maps) return false;
        char* line = nullptr;
        size_t capacity = 0;
        for (ssize_t size; (size = getline(&line, &capacity, maps)) > 0;) {
            VmRegion region{};
            if (parse_mapping(line, static_cast<size_t>(size), region)) {
                g_host_maps.push_back(region);
            }
        }
        const bool bad = std::ferror(maps) != 0;
        std::free(line);
        std::fclose(maps);
        if (bad) return false;
        g_host_maps_valid = true;
    }
    bool found = false;
    for (const auto& region : g_host_maps) {
        if (address < region.base) break;
        if (address - region.base >= region.size) continue;
        if (out) {
            *out = region;
            found = true;
            break;
        }
        if (!(VirtualMemoryManager::nt_protect_to_posix(region.protect) & access)) break;
        const auto span = std::min<size_t>(length, region.size - (address - region.base));
        length -= span;
        if (!length) {
            found = true;
            break;
        }
        address += span;
    }
    return found;
}

NTSTATUS query_host_mapping(uint64_t addr, VmRegion& out_region) {
    return scan_host_mappings(addr, 0, 0, &out_region) ?
        STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

bool user_buffer(const void* buffer, size_t length, int access) {
    constexpr uint64_t top = 0x00007FFFFFFF0000ULL;
    auto address = reinterpret_cast<uint64_t>(buffer);
    if (address < 0x10000 || address >= top || length > top - address) return false;
    return !length || scan_host_mappings(address, length, access, nullptr);
}
}

bool readable_user_buffer(const void* buffer, size_t length) {
    return user_buffer(buffer, length, PROT_READ);
}

bool writable_user_buffer(const void* buffer, size_t length) {
    return user_buffer(buffer, length, PROT_WRITE);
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
    return query_host_mapping(addr, out_region);
}

void VirtualMemoryManager::register_image(uint64_t base, size_t size) {
    if (base == 0 || size == 0) return;
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& image : images_) {
        if (image.first == base) {
            image.second = size;
            return;
        }
    }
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

NTSTATUS VirtualMemoryManager::unregister_view(uint64_t base) {
    if (base == 0) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> lk(mu_);

    uint64_t map_base = 0;
    size_t map_size = 0;
    for (const auto& view : views_) {
        if (base >= view.base && base < view.base + view.size) {
            map_base = view.base;
            map_size = view.size;
            break;
        }
    }
    if (!map_base) {
        for (const auto& image : images_) {
            if (base >= image.first && base < image.first + image.second) {
                map_base = image.first;
                map_size = image.second;
                break;
            }
        }
    }
    if (!map_base) return STATUS_NOT_MAPPED_VIEW;

    auto guard = PendingUserWrite::revoke(map_base, map_size);
    if (!unmap_win_va_range(map_base, map_size)) return STATUS_UNSUCCESSFUL;

    const uint64_t map_end = map_base + map_size;
    const auto overlaps = [&](uint64_t range_base, size_t range_size) {
        return range_base < map_end && map_base < range_base + range_size;
    };
    views_.erase(std::remove_if(views_.begin(), views_.end(),
        [&](const MappedView& view) { return overlaps(view.base, view.size); }), views_.end());
    images_.erase(std::remove_if(images_.begin(), images_.end(),
        [&](const auto& image) { return overlaps(image.first, image.second); }), images_.end());
    return STATUS_SUCCESS;
}

NTSTATUS VirtualMemoryManager::flush_view(uint64_t& base, size_t& size) {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& view : views_) {
        if (base < view.base || base - view.base >= view.size) continue;
        const size_t remaining = view.size - static_cast<size_t>(base - view.base);
        if (size > remaining) return STATUS_INVALID_VIEW_SIZE;

        const size_t page = page_size();
        const uint64_t aligned_base = align_down(base, page);
        const size_t length = align_up(static_cast<size_t>(base - aligned_base) +
            (size ? size : remaining), page);
        if (::msync(reinterpret_cast<void*>(aligned_base), length, MS_SYNC) != 0) {
            if (errno == ENOSPC || errno == EDQUOT) return STATUS_DISK_FULL;
            if (errno == ENOMEM) return STATUS_NOT_MAPPED_VIEW;
            return STATUS_UNSUCCESSFUL;
        }
        base = aligned_base;
        size = length;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_MAPPED_VIEW;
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

bool VirtualMemoryManager::find_view_by_basename(const std::string& basename,
    uint64_t& out_base, size_t& out_size) {
    if (basename.empty()) return false;
    auto lower = [](std::string s) {
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return s;
    };
    std::string want = basename;
    size_t slash = want.find_last_of("\\/");
    if (slash != std::string::npos) want = want.substr(slash + 1);
    want = lower(std::move(want));
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& v : views_) {
        std::string leaf = v.nt_path;
        size_t p = leaf.find_last_of("\\/");
        if (p != std::string::npos) leaf = leaf.substr(p + 1);
        if (lower(std::move(leaf)) == want) {
            out_base = v.base;
            out_size = v.size;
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
