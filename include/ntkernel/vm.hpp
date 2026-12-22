#pragma once

#include "ntkernel/nt_types.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <vector>

namespace ntkernel {
struct VmRegion {
    uint64_t base = 0;
    size_t size = 0;
    ULONG protect = 0;
    ULONG state = 0;
};

void* mmap_win_va(size_t size, int prot, int flags, int fd, off_t offset, size_t alignment = 65536);
bool unmap_win_va_range(uint64_t base, size_t size);
void invalidate_host_mappings();
void* host_mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset);
int host_munmap(void* addr, size_t length);
int host_mprotect(void* addr, size_t length, int prot);

bool readable_user_buffer(const void* buffer, size_t length);
bool writable_user_buffer(const void* buffer, size_t length);

class PendingUserWrite {
public:
    PendingUserWrite() = default;
    PendingUserWrite(const PendingUserWrite&) = delete;
    PendingUserWrite& operator=(const PendingUserWrite&) = delete;
    ~PendingUserWrite();
    NTSTATUS bind(void* buffer, size_t length);
    bool put(const void* data, size_t size, size_t start = 0);
    static std::unique_lock<std::mutex> revoke(uint64_t base, size_t length);

private:
    int pipe_[2] = {-1, -1};
    uint64_t address_ = 0;
    size_t length_ = 0;
};

class VirtualMemoryManager {
public:
    static VirtualMemoryManager& instance();

    static int nt_protect_to_posix(ULONG protect);

    NTSTATUS allocate(uint64_t& base_addr,
        size_t& region_size,
        ULONG alloc_type,
        ULONG protect,
        size_t alignment = 65536);

    NTSTATUS free(uint64_t& base_addr,
        size_t& region_size,
        ULONG free_type);

    NTSTATUS protect(uint64_t& base_addr,
        size_t& region_size,
        ULONG new_protect,
        ULONG& old_protect);

    NTSTATUS query(uint64_t addr, VmRegion& out_region);

    void register_image(uint64_t base, size_t size);
    bool find_image(uint64_t addr, uint64_t& out_base, size_t& out_size);

    void register_view(uint64_t base, size_t size, const std::string& nt_path,
        uint64_t dev = 0, uint64_t ino = 0, bool has_file_id = false);
    NTSTATUS unregister_view(uint64_t base);
    NTSTATUS flush_view(uint64_t& base, size_t& size);
    bool find_view(uint64_t addr, uint64_t& out_base, size_t& out_size, std::string& out_path);
    bool find_view_by_basename(const std::string& basename, uint64_t& out_base, size_t& out_size);
    NTSTATUS are_mapped_files_same(uint64_t addr1, uint64_t addr2);

private:
    struct MappedView {
        uint64_t base = 0;
        size_t size = 0;
        std::string nt_path;
        uint64_t dev = 0;
        uint64_t ino = 0;
        bool has_file_id = false;
    };
    VirtualMemoryManager() = default;
    std::mutex mu_;
    std::vector<VmRegion> regions_;
    std::vector<std::pair<uint64_t, size_t>> images_;
    std::vector<MappedView> views_;
};

void start_child_vm_server(int fd);
void stop_child_vm_server();
}
