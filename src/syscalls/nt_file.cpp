#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace ntkernel {
namespace {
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

    *handle_out = ObjectManager::instance().insert(std::move(obj));
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 1;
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
REGISTER_NT_SYSCALL(NtOpenFile, 0x0033, sys_NtOpenFile);
REGISTER_NT_SYSCALL(NtCreateFile, 0x0055, sys_NtCreateFile);
}

void link_syscalls_file() {}
}
