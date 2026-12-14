#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ntkernel {
namespace {
inline uint64_t timespec_to_filetime(const struct timespec& ts) {
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    uint64_t ns = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
    return (ns / 100ULL) + kEpochDiff100ns;
}

inline ULONG stat_to_file_attrs(const struct stat& st) {
    if (S_ISDIR(st.st_mode)) return 0x00000010u;
    return 0x00000080u;
}

NTSTATUS sys_NtWriteFile(TrapFrame& tf) {
    HANDLE file_handle = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    const auto* buffer = reinterpret_cast<const void*>(arg_at(tf, 5));
    ULONG length = static_cast<ULONG>(arg_at(tf, 6));
    auto* byte_offset = reinterpret_cast<const int64_t*>(arg_at(tf, 7));

    auto obj = ObjectManager::instance().get(file_handle);
    if (!obj || obj->fd < 0) {
        return STATUS_INVALID_HANDLE;
    }

    ssize_t written = 0;
    if (byte_offset && *byte_offset >= 0 && obj->type == NtObjectType::File) {
        written = ::pwrite(obj->fd, buffer, length, static_cast<off_t>(*byte_offset));
    } else {
        written = ::write(obj->fd, buffer, length);
    }

    if (written < 0) {
        if (iosb) {
            iosb->Status = STATUS_UNSUCCESSFUL;
            iosb->Information = 0;
        }
        return STATUS_UNSUCCESSFUL;
    }

    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = static_cast<ULONG_PTR>(written);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReadFile(TrapFrame& tf) {
    HANDLE file_handle = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    void* buffer = reinterpret_cast<void*>(arg_at(tf, 5));
    ULONG length = static_cast<ULONG>(arg_at(tf, 6));
    auto* byte_offset = reinterpret_cast<const int64_t*>(arg_at(tf, 7));

    auto obj = ObjectManager::instance().get(file_handle);
    if (!obj || obj->fd < 0) {
        return STATUS_INVALID_HANDLE;
    }

    ssize_t nread = 0;
    if (byte_offset && *byte_offset >= 0 && obj->type == NtObjectType::File) {
        nread = ::pread(obj->fd, buffer, length, static_cast<off_t>(*byte_offset));
    } else {
        nread = ::read(obj->fd, buffer, length);
    }

    if (nread < 0) {
        if (iosb) {
            iosb->Status = STATUS_UNSUCCESSFUL;
            iosb->Information = 0;
        }
        return STATUS_UNSUCCESSFUL;
    }
    if (nread == 0 && length > 0) {
        if (iosb) {
            iosb->Status = STATUS_END_OF_FILE;
            iosb->Information = 0;
        }
        return STATUS_END_OF_FILE;
    }

    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = static_cast<ULONG_PTR>(nread);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateFile(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    ULONG disp = static_cast<ULONG>(arg_at(tf, 7));

    if (!handle_out || !oa || !oa->ObjectName) {
        return STATUS_INVALID_PARAMETER;
    }

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string nt_path = NtVfs::utf16_to_utf8(*ustr);
    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path(nt_path, host_path)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    bool want_write = (access & (0x40000000u | 0x00000002u | 0x00000004u)) != 0;
    int flags = want_write ? O_RDWR : O_RDONLY;
    if (disp == 2) flags |= O_CREAT | O_EXCL;
    else if (disp == 3) flags |= O_CREAT;
    else if (disp == 0 || disp == 5) flags |= O_CREAT | O_TRUNC;
    else if (disp == 4) flags |= O_TRUNC;

    int fd = ::open(host_path.c_str(), flags, 0644);
    if (fd < 0) {
        return (errno == ENOENT) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::File;
    obj->fd = fd;
    obj->name = nt_path;
    obj->host_path = host_path;

    *handle_out = ObjectManager::instance().insert(std::move(obj));
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 1;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenFile(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));

    if (!handle_out || !oa || !oa->ObjectName) {
        return STATUS_INVALID_PARAMETER;
    }
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string nt_path = NtVfs::utf16_to_utf8(*ustr);
    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path(nt_path, host_path)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    bool want_write = (access & (0x40000000u | 0x00000002u | 0x00000004u)) != 0;
    int fd = ::open(host_path.c_str(), want_write ? O_RDWR : O_RDONLY);
    if (fd < 0) {
        return (errno == ENOENT) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::File;
    obj->fd = fd;
    obj->name = nt_path;
    obj->host_path = host_path;

    *handle_out = ObjectManager::instance().insert(std::move(obj));
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 1;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryAttributesFile(TrapFrame& tf) {
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!oa || !oa->ObjectName || !info) return STATUS_INVALID_PARAMETER;

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path(NtVfs::utf16_to_utf8(*ustr), host_path)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    struct stat st{};
    if (::stat(host_path.c_str(), &st) != 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    struct FILE_BASIC_INFORMATION {
        uint64_t CreationTime;
        uint64_t LastAccessTime;
        uint64_t LastWriteTime;
        uint64_t ChangeTime;
        ULONG FileAttributes;
        ULONG Padding;
    };
    FILE_BASIC_INFORMATION fbi{};
    fbi.CreationTime = timespec_to_filetime(st.st_ctim);
    fbi.LastAccessTime = timespec_to_filetime(st.st_atim);
    fbi.LastWriteTime = timespec_to_filetime(st.st_mtim);
    fbi.ChangeTime = fbi.LastWriteTime;
    fbi.FileAttributes = stat_to_file_attrs(st);
    std::memcpy(info, &fbi, sizeof(fbi));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryFullAttributesFile(TrapFrame& tf) {
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!oa || !oa->ObjectName || !info) return STATUS_INVALID_PARAMETER;

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path(NtVfs::utf16_to_utf8(*ustr), host_path)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    struct stat st{};
    if (::stat(host_path.c_str(), &st) != 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    struct FILE_NETWORK_OPEN_INFORMATION {
        uint64_t CreationTime;
        uint64_t LastAccessTime;
        uint64_t LastWriteTime;
        uint64_t ChangeTime;
        uint64_t AllocationSize;
        uint64_t EndOfFile;
        ULONG FileAttributes;
        ULONG Padding;
    };
    FILE_NETWORK_OPEN_INFORMATION fnoi{};
    fnoi.CreationTime = timespec_to_filetime(st.st_ctim);
    fnoi.LastAccessTime = timespec_to_filetime(st.st_atim);
    fnoi.LastWriteTime = timespec_to_filetime(st.st_mtim);
    fnoi.ChangeTime = fnoi.LastWriteTime;
    fnoi.EndOfFile = static_cast<uint64_t>(st.st_size);
    fnoi.AllocationSize = (fnoi.EndOfFile + 4095ULL) & ~4095ULL;
    fnoi.FileAttributes = stat_to_file_attrs(st);
    std::memcpy(info, &fnoi, sizeof(fnoi));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->fd < 0) return STATUS_INVALID_HANDLE;

    struct stat st{};
    if (::fstat(obj->fd, &st) != 0) return STATUS_UNSUCCESSFUL;

    if (info_cls == 4) {
        if (buf_len < 40) return STATUS_INFO_LENGTH_MISMATCH;
        struct { uint64_t c, a, w, ch; ULONG attr, pad; } fbi{
            timespec_to_filetime(st.st_ctim), timespec_to_filetime(st.st_atim),
            timespec_to_filetime(st.st_mtim), timespec_to_filetime(st.st_mtim),
            stat_to_file_attrs(st), 0
        };
        std::memcpy(buf, &fbi, sizeof(fbi));
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(fbi); }
        return STATUS_SUCCESS;
    }
    if (info_cls == 5) {
        if (buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
        struct { uint64_t alloc, eof; ULONG links; BOOLEAN del, dir; uint16_t pad; } fsi{
            (static_cast<uint64_t>(st.st_size) + 4095ULL) & ~4095ULL,
            static_cast<uint64_t>(st.st_size),
            static_cast<ULONG>(st.st_nlink),
            0, static_cast<BOOLEAN>(S_ISDIR(st.st_mode) ? 1 : 0), 0
        };
        std::memcpy(buf, &fsi, sizeof(fsi));
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(fsi); }
        return STATUS_SUCCESS;
    }
    if (info_cls == 14) {
        if (buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        off_t pos = ::lseek(obj->fd, 0, SEEK_CUR);
        uint64_t p = (pos < 0) ? 0 : static_cast<uint64_t>(pos);
        std::memcpy(buf, &p, sizeof(p));
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = sizeof(p); }
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->fd < 0) return STATUS_INVALID_HANDLE;

    if (info_cls == 14 && buf && buf_len >= 8) {
        int64_t new_pos = 0;
        std::memcpy(&new_pos, buf, sizeof(new_pos));
        ::lseek(obj->fd, static_cast<off_t>(new_pos), SEEK_SET);
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 0; }
        return STATUS_SUCCESS;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClose(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    return ObjectManager::instance().close(h) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

REGISTER_NT_SYSCALL(NtReadFile, 0x0006, sys_NtReadFile);
REGISTER_NT_SYSCALL(NtWriteFile, 0x0008, sys_NtWriteFile);
REGISTER_NT_SYSCALL(NtClose, 0x000F, sys_NtClose);
REGISTER_NT_SYSCALL(NtQueryInformationFile, 0x0011, sys_NtQueryInformationFile);
REGISTER_NT_SYSCALL(NtSetInformationFile, 0x0027, sys_NtSetInformationFile);
REGISTER_NT_SYSCALL(NtOpenFile, 0x0033, sys_NtOpenFile);
REGISTER_NT_SYSCALL(NtQueryAttributesFile, 0x003D, sys_NtQueryAttributesFile);
REGISTER_NT_SYSCALL(NtCreateFile, 0x0055, sys_NtCreateFile);
REGISTER_NT_SYSCALL(NtQueryFullAttributesFile, 0x00E4, sys_NtQueryFullAttributesFile);
}

void link_syscalls_file() {}
}
