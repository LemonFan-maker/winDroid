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
    std::shared_ptr<NtObject>* out_obj = nullptr) {
    is_remote = false;
    target_pid = 0;
    if (out_obj) out_obj->reset();
    if (proc_h == 0 || proc_h == NT_CURRENT_PROCESS) return STATUS_SUCCESS;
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
    auto* size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 3));
    ULONG alloc_type = static_cast<ULONG>(arg_at(tf, 4));
    ULONG protect = static_cast<ULONG>(arg_at(tf, 5));

    if (!base_ptr || !size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t base = *base_ptr;
    size_t size = *size_ptr;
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
    uint64_t addr = arg_at(tf, 1);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    size_t buf_len = static_cast<size_t>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<size_t*>(arg_at(tf, 5));

    if (info_cls == 2) {
        uint64_t vbase = 0;
        size_t vsz = 0;
        std::string nt_path;
        if (!VirtualMemoryManager::instance().find_view(addr, vbase, vsz, nt_path) || nt_path.empty()) {
            return static_cast<NTSTATUS>(0xC0000098u);
        }
        std::string dev_path = nt_path;
        if (dev_path.size() >= 6 && dev_path.rfind("\\??\\", 0) == 0 && dev_path[5] == ':') {
            dev_path = "\\Device\\HarddiskVolume1" + dev_path.substr(6);
        }
        size_t chars = dev_path.size();
        size_t need = sizeof(UNICODE_STRING) + (chars + 1) * 2;
        if (ret_len) *ret_len = need;
        if (!buf || buf_len < need) return static_cast<NTSTATUS>(0x80000005u);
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
        const size_t out_sz = (buf_len >= sizeof(MEMORY_REGION_INFORMATION))
            ? sizeof(MEMORY_REGION_INFORMATION)
                : 32;
        if (ret_len) *ret_len = out_sz;
        if (!buf || buf_len < 32) return STATUS_INFO_LENGTH_MISMATCH;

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
                if (VirtualMemoryManager::instance().query(addr, reg) != STATUS_SUCCESS) {
                    reg.base = addr & ~0xFFFULL;
                    reg.size = 0x10000;
                    reg.protect = PAGE_READONLY;
                }
                mri.AllocationBase = reg.base;
                mri.AllocationProtect = reg.protect;
                mri.RegionType = 0x00000002u;
                mri.RegionSize = reg.size;
                mri.CommitSize = reg.size;
            }
        }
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
        if (ret_len) *ret_len = sizeof(MEMORY_IMAGE_INFORMATION);
        if (!buf || buf_len < sizeof(MEMORY_IMAGE_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        uint64_t base = 0;
        size_t img_sz = 0;
        if (!VirtualMemoryManager::instance().find_image(addr, base, img_sz)) {
            base = addr & ~0xFFFULL;
            img_sz = 0x10000;
            if (base >= 0x10000 && *reinterpret_cast<const uint16_t*>(base) == IMAGE_DOS_SIGNATURE) {
                const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) {
                    img_sz = nt->OptionalHeader.SizeOfImage;
                }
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
        if (read_p) *read_p = got;
        return st;
    }
    if (target_obj && target_obj->child_ctrl_fd >= 0) {
        ChildVmMsg m{kChildVmRead, 0, 0, 0, addr, len, 0, 0};
        NTSTATUS st = child_vm_rpc(*target_obj, m, nullptr, 0, buf, len);
        if (read_p) *read_p = (st == STATUS_SUCCESS) ? static_cast<size_t>(m.size) : 0;
        return st;
    }
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtWriteVirtualMemory(TrapFrame& tf) {
    bool is_remote = false;
    uint32_t target_pid = 0;
    std::shared_ptr<NtObject> target_obj;
    if (NTSTATUS r = resolve_vm_target(arg_at(tf, 0), is_remote, target_pid, &target_obj); r != STATUS_SUCCESS)
        return r;
    uint64_t addr = arg_at(tf, 1);
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    size_t len = static_cast<size_t>(arg_at(tf, 3));
    auto* written_p = reinterpret_cast<size_t*>(arg_at(tf, 4));
    if (!buf && len) return STATUS_INVALID_PARAMETER;
    if (len && !readable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;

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
        if (written_p) *written_p = done;
        return st;
    }
    if (target_obj && target_obj->child_ctrl_fd >= 0) {
        ChildVmMsg m{kChildVmWrite, 0, 0, 0, addr, len, 0, 0};
        NTSTATUS st = child_vm_rpc(*target_obj, m, buf, len, nullptr, 0);
        if (written_p) *written_p = (st == STATUS_SUCCESS) ? static_cast<size_t>(m.size) : 0;
        return st;
    }
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtFlushVirtualMemory(TrapFrame& tf) {
    if (arg_at(tf, 0) != NT_CURRENT_PROCESS) return STATUS_INVALID_HANDLE;
    auto* base = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* size = reinterpret_cast<size_t*>(arg_at(tf, 2));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    if (!base || !size || !iosb) return STATUS_ACCESS_VIOLATION;

    const NTSTATUS status = VirtualMemoryManager::instance().flush_view(*base, *size);
    iosb->Status = status;
    iosb->Information = status == STATUS_SUCCESS ? *size : 0;
    return status;
}

NTSTATUS sys_NtAreMappedFilesTheSame(TrapFrame& tf) {
    return VirtualMemoryManager::instance().are_mapped_files_same(arg_at(tf, 0), arg_at(tf, 1));
}

NTSTATUS sys_NtSetInformationVirtualMemory(TrapFrame& /*tf*/) { return STATUS_SUCCESS; }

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
