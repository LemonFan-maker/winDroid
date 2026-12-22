#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace ntkernel {
namespace {
constexpr NTSTATUS STATUS_PROCESS_IS_TERMINATING = static_cast<NTSTATUS>(0xC000010Au);
constexpr ULONG MEM_FREE_STATE = 0x00010000u;
constexpr NTSTATUS STATUS_INVALID_ADDRESS = static_cast<NTSTATUS>(0xC0000141u);
constexpr NTSTATUS STATUS_INVALID_PAGE_PROTECTION = static_cast<NTSTATUS>(0xC0000045u);
constexpr uint64_t kUserMin = 0x00010000ULL;
constexpr uint64_t kUserTop = 0x00007FFFFFFF0000ULL;
constexpr uint64_t kPageSize = 0x1000ULL;
constexpr uint64_t kAllocationGranularity = 0x10000ULL;
constexpr ULONG kMemReset = 0x00080000u;
constexpr ULONG kMemReservePlaceholder = 0x00040000u;
constexpr ULONG kMemWriteWatch = 0x00200000u;
constexpr ULONG kMemPhysical = 0x00400000u;
constexpr ULONG kMemLargePages = 0x20000000u;
constexpr ULONG kMemReplacePlaceholder = 0x40000000u;
constexpr ULONG kAllocTypeKnown = MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN |
    kMemReset | kMemReservePlaceholder | kMemWriteWatch | kMemPhysical |
    kMemLargePages | kMemReplacePlaceholder;
constexpr ULONG kAllocTypeSupported = MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN;

bool valid_page_protection(ULONG protect) {
    switch (protect & 0xFFu) {
    case PAGE_NOACCESS:
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        break;
    default:
        return false;
    }
    constexpr ULONG kAllowedFlags = 0x100u | 0x200u | 0x400u | 0x10000000u |
        0x20000000u | 0x40000000u | 0x80000000u;
    return (protect & ~(0xFFu | kAllowedFlags)) == 0;
}

bool checked_align_up(uint64_t value, uint64_t alignment, uint64_t& out) {
    if (alignment == 0 || (alignment & (alignment - 1)) != 0) return false;
    if (value > ~uint64_t{0} - (alignment - 1)) return false;
    out = (value + alignment - 1) & ~(alignment - 1);
    return true;
}

NTSTATUS validate_alloc_type(ULONG alloc_type) {
    if (alloc_type & ~kAllocTypeKnown) return STATUS_INVALID_PARAMETER;
    if (!(alloc_type & (MEM_COMMIT | MEM_RESERVE | kMemReset | kMemReservePlaceholder)))
        return STATUS_INVALID_PARAMETER;
    if ((alloc_type & kMemReplacePlaceholder) && !(alloc_type & MEM_RESERVE))
        return STATUS_INVALID_PARAMETER;
    if (alloc_type & ~kAllocTypeSupported) {
        const uint32_t bits = alloc_type & ~kAllocTypeSupported;
        static std::atomic<uint32_t> reported{0};
        if (!(reported.fetch_or(bits) & bits)) {
            std::fprintf(stderr, "[ntkernel] virtual allocation flags 0x%x not supported\n",
                alloc_type);
        }
        return STATUS_NOT_SUPPORTED;
    }
    if (!(alloc_type & (MEM_COMMIT | MEM_RESERVE))) return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

struct ChildVmMsg {
    uint32_t op;
    uint32_t arg1;
    uint32_t arg2;
    uint32_t status;
    uint64_t addr;
    uint64_t size;
    uint32_t data_len;
    uint32_t pad;
};

enum : uint32_t {
    kChildVmAlloc = 1,
    kChildVmFree = 2,
    kChildVmRead = 3,
    kChildVmWrite = 4,
    kChildVmProtect = 5,
};

bool sock_send_all(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::send(fd, p + done, len - done, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool sock_recv_all(int fd, void* buf, size_t len) {
    auto* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::recv(fd, p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

NTSTATUS child_vm_rpc(NtObject& target, ChildVmMsg& msg, const void* send_buf, size_t send_len,
    void* recv_buf, size_t recv_cap) {
    std::lock_guard<std::mutex> lk(target.child_ctrl_mu);
    if (target.child_ctrl_fd < 0) return STATUS_PROCESS_IS_TERMINATING;
    msg.data_len = static_cast<uint32_t>(send_len);
    if (!sock_send_all(target.child_ctrl_fd, &msg, sizeof(msg)) ||
        (send_len && !sock_send_all(target.child_ctrl_fd, send_buf, send_len))) {
        ::close(target.child_ctrl_fd);
        target.child_ctrl_fd = -1;
        return STATUS_PROCESS_IS_TERMINATING;
    }
    ChildVmMsg rep{};
    if (!sock_recv_all(target.child_ctrl_fd, &rep, sizeof(rep))) {
        ::close(target.child_ctrl_fd);
        target.child_ctrl_fd = -1;
        return STATUS_PROCESS_IS_TERMINATING;
    }
    if (rep.data_len > 0) {
        if (rep.data_len > recv_cap || !recv_buf ||
            !sock_recv_all(target.child_ctrl_fd, recv_buf, rep.data_len)) {
            ::close(target.child_ctrl_fd);
            target.child_ctrl_fd = -1;
            return STATUS_PROCESS_IS_TERMINATING;
        }
    }
    msg = rep;
    return static_cast<NTSTATUS>(rep.status);
}

std::atomic<int> g_child_vm_fd{-1};
std::thread g_child_vm_thread;

void run_child_vm_server(int fd) {
    constexpr size_t kMaxChunk = 4u * 1024u * 1024u;
    for (;;) {
        ChildVmMsg req{};
        if (!sock_recv_all(fd, &req, sizeof(req))) break;
        std::vector<uint8_t> in_data;
        if (req.data_len > kMaxChunk) break;
        if (req.data_len > 0) {
            in_data.resize(req.data_len);
            if (!sock_recv_all(fd, in_data.data(), in_data.size())) break;
        }
        ChildVmMsg rep{};
        rep.op = req.op;
        rep.status = static_cast<uint32_t>(STATUS_INVALID_PARAMETER);
        std::vector<uint8_t> out_data;
        if (req.op == kChildVmAlloc) {
            uint64_t base = req.addr;
            size_t sz = static_cast<size_t>(req.size);
            NTSTATUS st = VirtualMemoryManager::instance().allocate(base, sz, req.arg1, req.arg2);
            rep.status = static_cast<uint32_t>(st);
            rep.addr = base;
            rep.size = sz;
        } else if (req.op == kChildVmFree) {
            uint64_t base = req.addr;
            size_t sz = static_cast<size_t>(req.size);
            NTSTATUS st = VirtualMemoryManager::instance().free(base, sz, req.arg1);
            rep.status = static_cast<uint32_t>(st);
            rep.addr = base;
            rep.size = sz;
        } else if (req.op == kChildVmProtect) {
            uint64_t base = req.addr;
            size_t sz = static_cast<size_t>(req.size);
            ULONG old_p = 0;
            NTSTATUS st = VirtualMemoryManager::instance().protect(base, sz, req.arg1, old_p);
            rep.status = static_cast<uint32_t>(st);
            rep.addr = base;
            rep.size = sz;
            rep.arg2 = old_p;
        } else if (req.op == kChildVmRead) {
            size_t len = static_cast<size_t>(req.size);
            if (len > kMaxChunk) {
                rep.status = static_cast<uint32_t>(STATUS_INVALID_PARAMETER);
            } else if (len == 0) {
                rep.status = static_cast<uint32_t>(STATUS_SUCCESS);
            } else if (!req.addr || !readable_user_buffer(reinterpret_cast<const void*>(req.addr), len)) {
                rep.status = static_cast<uint32_t>(STATUS_ACCESS_VIOLATION);
            } else {
                out_data.resize(len);
                std::memcpy(out_data.data(), reinterpret_cast<const void*>(req.addr), len);
                rep.size = len;
                rep.data_len = static_cast<uint32_t>(len);
                rep.status = static_cast<uint32_t>(STATUS_SUCCESS);
            }
        } else if (req.op == kChildVmWrite) {
            size_t len = in_data.size();
            if (len == 0) {
                rep.status = static_cast<uint32_t>(STATUS_SUCCESS);
            } else if (!req.addr || !writable_user_buffer(reinterpret_cast<void*>(req.addr), len)) {
                rep.status = static_cast<uint32_t>(STATUS_ACCESS_VIOLATION);
            } else {
                std::memcpy(reinterpret_cast<void*>(req.addr), in_data.data(), len);
                rep.size = len;
                rep.status = static_cast<uint32_t>(STATUS_SUCCESS);
            }
        }
        if (!sock_send_all(fd, &rep, sizeof(rep)) ||
            (!out_data.empty() && !sock_send_all(fd, out_data.data(), out_data.size()))) {
            break;
        }
    }
    int expected = fd;
    if (g_child_vm_fd.compare_exchange_strong(expected, -1)) {
        ::close(fd);
    }
}

NTSTATUS resolve_vm_target(HANDLE proc_h, bool& is_remote, uint32_t& target_pid,
    std::shared_ptr<NtObject>* out_obj = nullptr, bool allow_null = false) {
    is_remote = false;
    target_pid = 0;
    if (out_obj) out_obj->reset();
    if (proc_h == NT_CURRENT_PROCESS) return STATUS_SUCCESS;
    if (proc_h == 0) return allow_null ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    auto obj = ObjectManager::instance().get(proc_h);
    if (!obj || obj->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
    if (obj->child_pid < 0 && obj->sender_pid == 0 && obj->name == "\\Process\\Self")
        return STATUS_SUCCESS;
    uint64_t pid = obj->sender_pid ? obj->sender_pid :
        (obj->child_pid > 0 ? static_cast<uint64_t>(obj->child_pid) : 0);
    if (!pid) return STATUS_INVALID_HANDLE;
    is_remote = true;
    target_pid = static_cast<uint32_t>(pid);
    if (out_obj) *out_obj = std::move(obj);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    uint64_t zero_bits = arg_at(tf, 2);
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 3));
    ULONG alloc_type = static_cast<ULONG>(arg_at(tf, 4));
    ULONG protect = static_cast<ULONG>(arg_at(tf, 5));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(base_ptr, sizeof(*base_ptr)) ||
        !writable_user_buffer(size_ptr, sizeof(*size_ptr)))
        return STATUS_ACCESS_VIOLATION;

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    if (size == 0) return STATUS_INVALID_PARAMETER;
    if ((zero_bits > 21 && zero_bits < 32) ||
        (zero_bits > 32 && zero_bits < kAllocationGranularity - 1))
        return STATUS_INVALID_PARAMETER;
    if (NTSTATUS ast = validate_alloc_type(alloc_type); ast != STATUS_SUCCESS) return ast;
    if (!valid_page_protection(protect)) return STATUS_INVALID_PAGE_PROTECTION;
    if (base != 0 && (base < kUserMin || base >= kUserTop || size > kUserTop - base))
        return STATUS_INVALID_PARAMETER;
    uint64_t aligned_size = 0;
    if (!checked_align_up(size, kPageSize, aligned_size) || aligned_size > kUserTop)
        return STATUS_NO_MEMORY;
    NTSTATUS st = STATUS_SUCCESS;
    if (is_remote) {
        if (SessionClient::instance().is_connected()) {
            st = SessionClient::instance().remote_vm_alloc(target_pid, base, size, alloc_type, protect);
        } else if (target_obj && target_obj->child_ctrl_fd >= 0) {
            ChildVmMsg m{kChildVmAlloc, alloc_type, protect, 0, base, size, 0, 0};
            st = child_vm_rpc(*target_obj, m, nullptr, 0, nullptr, 0);
            if (st == STATUS_SUCCESS) {
                base = m.addr;
                size = static_cast<size_t>(m.size);
            }
        } else {
            return STATUS_NOT_SUPPORTED;
        }
    } else {
        st = VirtualMemoryManager::instance().allocate(base, size, alloc_type, protect);
    }
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
    }
    return st;
}

NTSTATUS sys_NtFreeVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG free_type = static_cast<ULONG>(arg_at(tf, 3));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(base_ptr, sizeof(*base_ptr)) ||
        !writable_user_buffer(size_ptr, sizeof(*size_ptr)))
        return STATUS_ACCESS_VIOLATION;

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    NTSTATUS st = STATUS_SUCCESS;
    if (is_remote) {
        if (SessionClient::instance().is_connected()) {
            st = SessionClient::instance().remote_vm_free(target_pid, base, size, free_type);
        } else if (target_obj && target_obj->child_ctrl_fd >= 0) {
            ChildVmMsg m{kChildVmFree, free_type, 0, 0, base, size, 0, 0};
            st = child_vm_rpc(*target_obj, m, nullptr, 0, nullptr, 0);
            if (st == STATUS_SUCCESS) {
                base = m.addr;
                size = static_cast<size_t>(m.size);
            }
        } else {
            return STATUS_NOT_SUPPORTED;
        }
    } else {
        st = VirtualMemoryManager::instance().free(base, size, free_type);
    }
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
    }
    return st;
}

NTSTATUS sys_NtProtectVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG new_prot = static_cast<ULONG>(arg_at(tf, 3));
    auto* old_ptr = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(base_ptr, sizeof(*base_ptr)) ||
        !writable_user_buffer(size_ptr, sizeof(*size_ptr)))
        return STATUS_ACCESS_VIOLATION;
    if (!old_ptr) return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(old_ptr, sizeof(*old_ptr)))
        return STATUS_ACCESS_VIOLATION;
    if (!valid_page_protection(new_prot)) return STATUS_INVALID_PAGE_PROTECTION;

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
    ULONG old_prot = 0;
    NTSTATUS st = STATUS_SUCCESS;
    if (is_remote) {
        if (SessionClient::instance().is_connected()) {
            st = SessionClient::instance().remote_vm_protect(target_pid, base, size, new_prot, old_prot);
        } else if (target_obj && target_obj->child_ctrl_fd >= 0) {
            ChildVmMsg m{kChildVmProtect, new_prot, 0, 0, base, size, 0, 0};
            st = child_vm_rpc(*target_obj, m, nullptr, 0, nullptr, 0);
            if (st == STATUS_SUCCESS) {
                base = m.addr;
                size = static_cast<size_t>(m.size);
                old_prot = m.arg2;
            }
        } else {
            return STATUS_NOT_SUPPORTED;
        }
    } else {
        st = VirtualMemoryManager::instance().protect(base, size, new_prot, old_prot);
    }
    if (st == STATUS_SUCCESS) {
        *base_ptr = base;
        *size_ptr = size;
        if (old_ptr) *old_ptr = old_prot;
    }
    return st;
}

NTSTATUS sys_NtQueryVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    uint64_t addr = arg_at(tf, 1);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    size_t buf_len = static_cast<size_t>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<size_t*>(arg_at(tf, 5));
    if (is_remote) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] NtQueryVirtualMemory remote process not supported\n");
        return STATUS_NOT_SUPPORTED;
    }
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
        return STATUS_ACCESS_VIOLATION;

    if (info_cls == 2) {
        uint64_t vbase = 0;
        size_t vsz = 0;
        std::string nt_path;
        if (!VirtualMemoryManager::instance().find_view(addr, vbase, vsz, nt_path) || nt_path.empty()) {
            return static_cast<NTSTATUS>(0xC0000098u);
        }
        if (!buf) return STATUS_ACCESS_VIOLATION;
        std::string dev_path = nt_path;
        if (dev_path.size() >= 6 && dev_path.rfind("\\??\\", 0) == 0 && dev_path[5] == ':') {
            dev_path = "\\Device\\HarddiskVolume1" + dev_path.substr(6);
        }
        size_t chars = dev_path.size();
        size_t need = sizeof(UNICODE_STRING) + (chars + 1) * 2;
        if (buf_len < sizeof(UNICODE_STRING)) return STATUS_INFO_LENGTH_MISMATCH;
        if (buf_len < need) {
            if (ret_len) *ret_len = need;
            return static_cast<NTSTATUS>(0x80000005u);
        }
        if (!writable_user_buffer(buf, need))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = need;
        auto* us = reinterpret_cast<UNICODE_STRING*>(buf);
        uint64_t str_va = reinterpret_cast<uint64_t>(buf + sizeof(UNICODE_STRING));
        us->Length = static_cast<USHORT>(chars * 2);
        us->MaximumLength = static_cast<USHORT>((chars + 1) * 2);
        us->Buffer = str_va;
        auto* dst = reinterpret_cast<uint16_t*>(buf + sizeof(UNICODE_STRING));
        for (size_t i = 0; i < chars; ++i) dst[i] = static_cast<uint8_t>(dev_path[i]);
        dst[chars] = 0;
        return STATUS_SUCCESS;
    }

    if (info_cls == 3) {
        struct MEMORY_REGION_INFORMATION {
            PVOID AllocationBase;
            ULONG AllocationProtect;
            ULONG RegionType;
            SIZE_T RegionSize;
            SIZE_T CommitSize;
            ULONG_PTR PartitionId;
            ULONG_PTR NodePreference;
        };
        if (buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf) return STATUS_ACCESS_VIOLATION;
        const size_t out_sz = buf_len >= sizeof(MEMORY_REGION_INFORMATION)
            ? sizeof(MEMORY_REGION_INFORMATION)
            : buf_len;
        if (!writable_user_buffer(buf, out_sz))
            return STATUS_ACCESS_VIOLATION;

        MEMORY_REGION_INFORMATION mri{};
        uint64_t img_base = 0;
        size_t img_sz = 0;
        if (VirtualMemoryManager::instance().find_image(addr, img_base, img_sz)) {
            mri.AllocationBase = img_base;
            mri.AllocationProtect = PAGE_EXECUTE_READ;
            mri.RegionType = 0x00000004u;
            mri.RegionSize = img_sz;
            mri.CommitSize = img_sz;
        } else {
            uint64_t vbase = 0;
            size_t vsz = 0;
            std::string vpath;
            if (VirtualMemoryManager::instance().find_view(addr, vbase, vsz, vpath)) {
                mri.AllocationBase = vbase;
                mri.AllocationProtect = PAGE_READONLY;
                mri.RegionType = 0x00000002u;
                mri.RegionSize = vsz;
                mri.CommitSize = vsz;
            } else {
                VmRegion reg{};
                if (VirtualMemoryManager::instance().query(addr, reg) != STATUS_SUCCESS)
                    return STATUS_INVALID_ADDRESS;
                mri.AllocationBase = reg.base;
                mri.AllocationProtect = reg.protect;
                mri.RegionType = 0x00000001u;
                mri.RegionSize = reg.size;
                mri.CommitSize = (reg.state & MEM_COMMIT) ? reg.size : 0;
            }
        }
        if (ret_len) *ret_len = sizeof(MEMORY_REGION_INFORMATION);
        std::memcpy(buf, &mri, out_sz);
        return STATUS_SUCCESS;
    }

    if (info_cls == 6) {
        struct MEMORY_IMAGE_INFORMATION {
            PVOID ImageBase;
            SIZE_T SizeOfImage;
            ULONG ImageFlags;
            ULONG Padding;
        };
        if (buf_len < sizeof(MEMORY_IMAGE_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf) return STATUS_ACCESS_VIOLATION;
        if (!writable_user_buffer(buf, sizeof(MEMORY_IMAGE_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        uint64_t base = 0;
        size_t img_sz = 0;
        if (!VirtualMemoryManager::instance().find_image(addr, base, img_sz))
            return STATUS_INVALID_ADDRESS;
        MEMORY_IMAGE_INFORMATION mii{};
        mii.ImageBase = base;
        mii.SizeOfImage = img_sz;
        mii.ImageFlags = 0;
        if (ret_len) *ret_len = sizeof(MEMORY_IMAGE_INFORMATION);
        std::memcpy(buf, &mii, sizeof(mii));
        return STATUS_SUCCESS;
    }

    if (info_cls == 0xE) {
        if (buf && buf_len > 0 && !writable_user_buffer(buf, buf_len))
            return STATUS_ACCESS_VIOLATION;
        if (buf && buf_len > 0) std::memset(buf, 0, buf_len);
        if (ret_len) *ret_len = buf_len;
        return STATUS_SUCCESS;
    }

    if (info_cls != 0) {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
        if (!(reported.fetch_or(bit) & bit)) {
            std::fprintf(stderr, "[ntkernel] NtQueryVirtualMemory unsupported class %u\n",
                info_cls);
        }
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
    const bool can_write = buf && buf_len >= sizeof(MEMORY_BASIC_INFORMATION);
    if (can_write && !writable_user_buffer(buf, sizeof(MEMORY_BASIC_INFORMATION)))
        return STATUS_ACCESS_VIOLATION;
    if (addr >= kUserTop || !addr) return STATUS_INVALID_PARAMETER;
    if (ret_len) *ret_len = sizeof(MEMORY_BASIC_INFORMATION);
    if (!can_write) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    VmRegion reg{};
    NTSTATUS st = VirtualMemoryManager::instance().query(addr, reg);
    MEMORY_BASIC_INFORMATION mbi{};
    if (st == STATUS_SUCCESS) {
        mbi.BaseAddress = reg.base;
        mbi.AllocationBase = reg.base;
        mbi.AllocationProtect = reg.protect;
        mbi.RegionSize = reg.size;
        mbi.State = reg.state;
        mbi.Protect = reg.protect;
        mbi.Type = 0x20000;
        uint64_t img_base = 0;
        size_t img_sz = 0;
        if (VirtualMemoryManager::instance().find_image(addr, img_base, img_sz)) {
            mbi.AllocationBase = img_base;
            mbi.AllocationProtect = PAGE_EXECUTE_READ;
            mbi.Type = 0x01000000u;
        } else {
            uint64_t vbase = 0;
            size_t vsz = 0;
            std::string vpath;
            if (VirtualMemoryManager::instance().find_view(addr, vbase, vsz, vpath)) {
                mbi.AllocationBase = vbase;
                mbi.Type = 0x00040000u;
            }
        }
    } else {
        if (!addr) return st;
        mbi.BaseAddress = addr & ~0xFFFULL;
        mbi.RegionSize = 0x1000;
        mbi.State = MEM_FREE_STATE;
        mbi.Protect = PAGE_NOACCESS;
        mbi.Type = 0;
    }
    std::memcpy(buf, &mbi, sizeof(mbi));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateVirtualMemoryEx(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj, true); r != STATUS_SUCCESS)
        return r;
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 2));
    ULONG alloc_type = static_cast<ULONG>(arg_at(tf, 3));
    ULONG protect = static_cast<ULONG>(arg_at(tf, 4));
    uint64_t ext_ptr = arg_at(tf, 5);
    ULONG ext_cnt = static_cast<ULONG>(arg_at(tf, 6));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(base_ptr, sizeof(*base_ptr)) ||
        !writable_user_buffer(size_ptr, sizeof(*size_ptr)))
        return STATUS_ACCESS_VIOLATION;
    struct MEM_EXTENDED_PARAMETER {
        uint64_t Type;
        uint64_t ULong64;
    };
    struct MEM_ADDRESS_REQUIREMENTS {
        uint64_t LowestStartingAddress;
        uint64_t HighestEndingAddress;
        size_t Alignment;
    };
    static_assert(sizeof(MEM_EXTENDED_PARAMETER) == 16);
    static_assert(sizeof(MEM_ADDRESS_REQUIREMENTS) == 24);
    size_t req_align = kAllocationGranularity;
    bool has_align = false;
    uint64_t limit_low = 0;
    uint64_t limit_high = 0;
    static std::atomic<uint32_t> reported_params{0};
    auto report_param = [&](unsigned type, const char* what) {
        const uint32_t bit = 1u << type;
        if (!(reported_params.fetch_or(bit) & bit)) {
            std::fprintf(stderr, "[ntkernel] NtAllocateVirtualMemoryEx parameter %s not supported\n", what);
        }
    };
    if (ext_cnt > 0) {
        if (!ext_ptr) return STATUS_INVALID_PARAMETER;
        const size_t ext_bytes = static_cast<size_t>(ext_cnt) * sizeof(MEM_EXTENDED_PARAMETER);
        if (!readable_user_buffer(reinterpret_cast<const void*>(ext_ptr), ext_bytes))
            return STATUS_ACCESS_VIOLATION;
        if (ext_cnt > 6) return STATUS_INVALID_PARAMETER;
        uint32_t seen = 0;
        for (ULONG i = 0; i < ext_cnt; ++i) {
            MEM_EXTENDED_PARAMETER p{};
            std::memcpy(&p, reinterpret_cast<const uint8_t*>(ext_ptr) + i * sizeof(p), sizeof(p));
            if (p.Type < 1 || p.Type > 6) return STATUS_INVALID_PARAMETER;
            const unsigned type = static_cast<unsigned>(p.Type);
            if (seen & (1u << type)) return STATUS_INVALID_PARAMETER;
            seen |= 1u << type;
            switch (type) {
            case 1: {
                if (!readable_user_buffer(reinterpret_cast<const void*>(p.ULong64),
                    sizeof(MEM_ADDRESS_REQUIREMENTS)))
                    return STATUS_ACCESS_VIOLATION;
                MEM_ADDRESS_REQUIREMENTS ar{};
                std::memcpy(&ar, reinterpret_cast<const void*>(p.ULong64), sizeof(ar));
                if (ar.Alignment) {
                    if ((ar.Alignment & (ar.Alignment - 1)) != 0 ||
                        ar.Alignment < kAllocationGranularity)
                        return STATUS_INVALID_PARAMETER;
                    req_align = ar.Alignment;
                    has_align = true;
                }
                if (ar.LowestStartingAddress) {
                    if (ar.LowestStartingAddress >= kUserTop ||
                        (ar.LowestStartingAddress & (kAllocationGranularity - 1)) != 0)
                        return STATUS_INVALID_PARAMETER;
                    limit_low = ar.LowestStartingAddress;
                }
                if (ar.HighestEndingAddress) {
                    const uint64_t high = ar.HighestEndingAddress;
                    if (high > kUserTop || high <= limit_low ||
                        ((high + 1) & (kPageSize - 1)) != 0)
                        return STATUS_INVALID_PARAMETER;
                    limit_high = high;
                }
                break;
            }
            case 2:
                if (p.ULong64 != 0) {
                    if (p.ULong64 > 0xFFFFFFFFULL) return STATUS_INVALID_PARAMETER;
                    report_param(type, "NumaNode");
                    return STATUS_NOT_SUPPORTED;
                }
                break;
            case 3:
                report_param(type, "PartitionHandle");
                return STATUS_NOT_SUPPORTED;
            case 4:
                report_param(type, "UserPhysicalHandle");
                return STATUS_NOT_SUPPORTED;
            case 5:
                if (p.ULong64 & ~uint64_t{0xFFu}) return STATUS_INVALID_PARAMETER;
                if (p.ULong64 != 0) {
                    report_param(type, "AttributeFlags");
                    return STATUS_NOT_SUPPORTED;
                }
                break;
            case 6:
                if (p.ULong64 != 0) {
                    if (p.ULong64 > 0xFFFFULL) return STATUS_INVALID_PARAMETER;
                    report_param(type, "ImageMachine");
                    return STATUS_NOT_SUPPORTED;
                }
                break;
            }
        }
    }

    uint64_t in_base = *base_ptr;
    size_t in_size = *size_ptr;
    if (in_size == 0) return STATUS_INVALID_PARAMETER;
    if (NTSTATUS ast = validate_alloc_type(alloc_type); ast != STATUS_SUCCESS) return ast;
    if (!valid_page_protection(protect)) return STATUS_INVALID_PAGE_PROTECTION;
    uint64_t aligned_size = 0;
    if (!checked_align_up(in_size, kPageSize, aligned_size) || aligned_size > kUserTop)
        return STATUS_INVALID_PARAMETER;
    if (in_base != 0 && (has_align || limit_low || limit_high))
        return STATUS_INVALID_PARAMETER;
    if (in_base != 0 &&
        (in_base < kUserMin || in_base >= kUserTop || aligned_size > kUserTop - in_base))
        return STATUS_INVALID_PARAMETER;
    if (has_align && req_align > kUserTop) return STATUS_NO_MEMORY;

    uint64_t base = in_base;
    size_t size = in_size;
    NTSTATUS st = STATUS_SUCCESS;
    if (is_remote) {
        if (has_align || limit_low || limit_high) {
            report_param(7, "address range/alignment");
            return STATUS_NOT_SUPPORTED;
        }
        if (SessionClient::instance().is_connected()) {
            st = SessionClient::instance().remote_vm_alloc(target_pid, base, size, alloc_type, protect);
        } else if (target_obj && target_obj->child_ctrl_fd >= 0) {
            ChildVmMsg m{kChildVmAlloc, alloc_type, protect, 0, base, size, 0, 0};
            st = child_vm_rpc(*target_obj, m, nullptr, 0, nullptr, 0);
            if (st == STATUS_SUCCESS) {
                base = m.addr;
                size = static_cast<size_t>(m.size);
            }
        } else {
            return STATUS_NOT_SUPPORTED;
        }
    } else if (limit_low || limit_high) {
        const uint64_t lo = limit_low ? limit_low : kUserMin;
        const uint64_t hi_end = limit_high ? limit_high + 1 : kUserTop;
        const uint64_t gran = req_align > kAllocationGranularity ? req_align : kAllocationGranularity;
        uint64_t start = 0;
        if (!checked_align_up(lo, gran, start) || start >= hi_end) {
            st = STATUS_NO_MEMORY;
        } else if (aligned_size > hi_end - start) {
            st = STATUS_NO_MEMORY;
        } else if (!(alloc_type & MEM_RESERVE)) {
            uint64_t b = 0;
            size_t s = in_size;
            st = VirtualMemoryManager::instance().allocate(b, s, alloc_type, protect, req_align);
            if (st == STATUS_SUCCESS) {
                if (b < lo || b >= hi_end || s > hi_end - b ||
                    (has_align && (b & (req_align - 1)) != 0)) {
                    uint64_t fb = b;
                    size_t fs = s;
                    VirtualMemoryManager::instance().free(fb, fs, MEM_RELEASE);
                    b = 0;
                    s = 0;
                    st = STATUS_NO_MEMORY;
                } else {
                    base = b;
                    size = s;
                }
            }
        } else {
            uint64_t candidate = start;
            st = STATUS_NO_MEMORY;
            for (int attempt = 0; attempt < 64; ++attempt) {
                uint64_t b = candidate;
                size_t s = in_size;
                NTSTATUS ast = VirtualMemoryManager::instance().allocate(
                    b, s, alloc_type, protect, req_align);
                if (ast != STATUS_SUCCESS) {
                    st = ast;
                    break;
                }
                if (b >= lo && b < hi_end && s <= hi_end - b &&
                    (!has_align || (b & (req_align - 1)) == 0)) {
                    base = b;
                    size = s;
                    st = STATUS_SUCCESS;
                    break;
                }
                uint64_t fb = b;
                size_t fs = s;
                VirtualMemoryManager::instance().free(fb, fs, MEM_RELEASE);
                if (candidate > ~uint64_t{0} - gran) break;
                candidate += gran;
                if (candidate >= hi_end) break;
            }
        }
    } else {
        st = VirtualMemoryManager::instance().allocate(base, size, alloc_type, protect, req_align);
        if (st == STATUS_SUCCESS && has_align && (base & (req_align - 1)) != 0) {
            uint64_t fb = base;
            size_t fs = size;
            VirtualMemoryManager::instance().free(fb, fs, MEM_RELEASE);
            base = in_base;
            size = in_size;
            st = STATUS_NO_MEMORY;
        }
    }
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

NTSTATUS sys_NtReadVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    uint64_t addr = arg_at(tf, 1);
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    size_t len = static_cast<size_t>(arg_at(tf, 3));
    auto* read_p = reinterpret_cast<size_t*>(arg_at(tf, 4));
    if (!buf && len) return STATUS_INVALID_PARAMETER;
    if (len && !writable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;
    if (read_p && !writable_user_buffer(read_p, sizeof(*read_p)))
        return STATUS_ACCESS_VIOLATION;

    if (!is_remote) {
        if (len && (!addr || !readable_user_buffer(reinterpret_cast<const void*>(addr), len)))
            return STATUS_ACCESS_VIOLATION;
        if (len) std::memcpy(buf, reinterpret_cast<const void*>(addr), len);
        if (read_p) *read_p = len;
        return STATUS_SUCCESS;
    }

    if (SessionClient::instance().is_connected()) {
        size_t got = 0;
        NTSTATUS st = SessionClient::instance().remote_vm_read(target_pid, addr, buf, len, got);
        if (st == STATUS_SUCCESS && read_p) *read_p = got;
        return st;
    }
    if (target_obj && target_obj->child_ctrl_fd >= 0) {
        ChildVmMsg m{kChildVmRead, 0, 0, 0, addr, len, 0, 0};
        NTSTATUS st = child_vm_rpc(*target_obj, m, nullptr, 0, buf, len);
        if (st == STATUS_SUCCESS && read_p) *read_p = static_cast<size_t>(m.size);
        return st;
    }
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtWriteVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj, true); r != STATUS_SUCCESS)
        return r;
    uint64_t addr = arg_at(tf, 1);
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    size_t len = static_cast<size_t>(arg_at(tf, 3));
    auto* written_p = reinterpret_cast<size_t*>(arg_at(tf, 4));
    if (!buf && len) return STATUS_INVALID_PARAMETER;
    if (len && !readable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;
    if (written_p && !writable_user_buffer(written_p, sizeof(*written_p)))
        return STATUS_ACCESS_VIOLATION;

    if (!is_remote) {
        if (len && (!addr || !writable_user_buffer(reinterpret_cast<void*>(addr), len)))
            return STATUS_ACCESS_VIOLATION;
        if (len) std::memcpy(reinterpret_cast<void*>(addr), buf, len);
        if (written_p) *written_p = len;
        return STATUS_SUCCESS;
    }

    if (SessionClient::instance().is_connected()) {
        size_t done = 0;
        NTSTATUS st = SessionClient::instance().remote_vm_write(target_pid, addr, buf, len, done);
        if (st == STATUS_SUCCESS && written_p) *written_p = done;
        return st;
    }
    if (target_obj && target_obj->child_ctrl_fd >= 0) {
        ChildVmMsg m{kChildVmWrite, 0, 0, 0, addr, len, 0, 0};
        NTSTATUS st = child_vm_rpc(*target_obj, m, buf, len, nullptr, 0);
        if (st == STATUS_SUCCESS && written_p) *written_p = static_cast<size_t>(m.size);
        return st;
    }
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtFlushVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    if (is_remote) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] NtFlushVirtualMemory remote process not supported\n");
        return STATUS_NOT_SUPPORTED;
    }
    auto* base = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size = reinterpret_cast<size_t*>(arg_at(tf, 2));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    if (!base || !size) return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(base, sizeof(*base)) ||
        !writable_user_buffer(size, sizeof(*size)))
        return STATUS_ACCESS_VIOLATION;
    if (iosb && !writable_user_buffer(iosb, sizeof(*iosb)))
        return STATUS_ACCESS_VIOLATION;

    uint64_t flush_base = *base;
    size_t flush_size = *size;
    const NTSTATUS status = VirtualMemoryManager::instance().flush_view(flush_base, flush_size);
    if (status == STATUS_SUCCESS) {
        *base = flush_base;
        *size = flush_size;
        if (iosb) {
            iosb->Status = status;
            iosb->Information = flush_size;
        }
    }
    return status;
}

NTSTATUS sys_NtAreMappedFilesTheSame(TrapFrame& tf) {
    return VirtualMemoryManager::instance().are_mapped_files_same(arg_at(tf, 0), arg_at(tf, 1));
}

NTSTATUS sys_NtSetInformationVirtualMemory(TrapFrame& tf) {
    const HANDLE proc_h = arg_at(tf, 0);
    const ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    const uint64_t count = arg_at(tf, 2);
    const uint64_t entries_addr = arg_at(tf, 3);
    const auto* info = reinterpret_cast<const uint8_t*>(arg_at(tf, 4));
    const ULONG info_len = static_cast<ULONG>(arg_at(tf, 5));

    constexpr uint64_t user_top = 0x00007FFFFFFF0000ULL;
    constexpr ULONG max_vm_info_class = 8;
    struct MemoryRangeEntry {
        uint64_t address;
        uint64_t bytes;
    };
    static_assert(sizeof(MemoryRangeEntry) == 16);

    auto report = [&](const char* what) {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
        if (!(reported.fetch_or(bit) & bit)) {
            std::fprintf(stderr, "[ntkernel] NtSetInformationVirtualMemory %s class %u\n",
                what, info_cls);
        }
    };

    if (proc_h == 0) return STATUS_INVALID_HANDLE;
    if (proc_h != NT_CURRENT_PROCESS) {
        auto obj = ObjectManager::instance().get(proc_h);
        if (!obj) return STATUS_INVALID_HANDLE;
        if (obj->type != NtObjectType::Process)
            return static_cast<NTSTATUS>(0xC0000024u);
    }
    bool is_remote = false;
    uint32_t target_pid = 0;
    if (NTSTATUS r = resolve_vm_target(proc_h, is_remote, target_pid); r != STATUS_SUCCESS)
        return r;

    if (info_cls >= max_vm_info_class) {
        report("unknown");
        return STATUS_INVALID_INFO_CLASS;
    }
    if (count == 0 || count > SIZE_MAX / sizeof(MemoryRangeEntry))
        return STATUS_INVALID_PARAMETER;

    const auto* entries = reinterpret_cast<const uint8_t*>(entries_addr);
    const size_t span = static_cast<size_t>(count) * sizeof(MemoryRangeEntry);
    if (!entries || !readable_user_buffer(entries, span)) return STATUS_ACCESS_VIOLATION;

    for (uint64_t i = 0; i < count; ++i) {
        MemoryRangeEntry entry{};
        std::memcpy(&entry, entries + i * sizeof(MemoryRangeEntry), sizeof(entry));
        if (entry.bytes == 0) return STATUS_INVALID_PARAMETER;
        if (info_cls == 0) continue;
        if (entry.address < 0x10000 || entry.address >= user_top)
            return STATUS_INVALID_PARAMETER;
        if (entry.bytes > user_top - entry.address) return STATUS_INVALID_PARAMETER;
    }

    const ULONG min_len = info_cls == 2 ? 40u : 4u;
    if (info_cls == 0) {
        if (info_len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!info || !readable_user_buffer(info, info_len)) return STATUS_ACCESS_VIOLATION;
        return STATUS_SUCCESS;
    }
    if (info_len < min_len) return STATUS_INFO_LENGTH_MISMATCH;
    if (!info || !readable_user_buffer(info, info_len)) return STATUS_ACCESS_VIOLATION;
    report("not implemented");
    return STATUS_NOT_IMPLEMENTED;
}

REGISTER_NT_SYSCALL(NtAllocateVirtualMemory, 0x0018, sys_NtAllocateVirtualMemory);
REGISTER_NT_SYSCALL(NtFreeVirtualMemory, 0x001E, sys_NtFreeVirtualMemory);
REGISTER_NT_SYSCALL(NtQueryVirtualMemory, 0x0023, sys_NtQueryVirtualMemory);
REGISTER_NT_SYSCALL(NtWriteVirtualMemory, 0x003A, sys_NtWriteVirtualMemory);
REGISTER_NT_SYSCALL(NtReadVirtualMemory, 0x003F, sys_NtReadVirtualMemory);
REGISTER_NT_SYSCALL(NtProtectVirtualMemory, 0x0050, sys_NtProtectVirtualMemory);
REGISTER_NT_SYSCALL(NtAllocateVirtualMemoryEx, 0x0078, sys_NtAllocateVirtualMemoryEx);
REGISTER_NT_SYSCALL(NtAreMappedFilesTheSame, 0x0090, sys_NtAreMappedFilesTheSame);
REGISTER_NT_SYSCALL(NtFlushVirtualMemory, 0x00F4, sys_NtFlushVirtualMemory);
REGISTER_NT_SYSCALL(NtSetInformationVirtualMemory, 0x01B0, sys_NtSetInformationVirtualMemory);
}

void start_child_vm_server(int fd) {
    if (fd < 0) return;
    g_child_vm_fd.store(fd, std::memory_order_release);
    g_child_vm_thread = std::thread(run_child_vm_server, fd);
}

void stop_child_vm_server() {
    int fd = g_child_vm_fd.exchange(-1, std::memory_order_acq_rel);
    if (fd >= 0) {
        ::shutdown(fd, SHUT_RDWR);
        ::close(fd);
    }
    if (g_child_vm_thread.joinable()) {
        g_child_vm_thread.join();
    }
}

void link_syscalls_vm() {}
}
