#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace fs = std::filesystem;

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

bool resolve_oa_path(const OBJECT_ATTRIBUTES* oa, std::string& out_nt_path, std::string& out_host_path) {
    if (!oa || !oa->ObjectName) return false;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string rel = NtVfs::utf16_to_utf8(*ustr);

    if (oa->RootDirectory != 0) {
        auto root_obj = ObjectManager::instance().get(oa->RootDirectory);
        if (root_obj && !root_obj->name.empty()) {
            std::string base = root_obj->name;
            if (!base.empty() && base.back() != '\\' && base.back() != '/' &&
                !rel.empty() && rel.front() != '\\' && rel.front() != '/') {
                base.push_back('\\');
            }
            out_nt_path = base + rel;
            return NtVfs::instance().resolve_nt_path(out_nt_path, out_host_path);
        }
    }

    out_nt_path = rel;
    return NtVfs::instance().resolve_nt_path(out_nt_path, out_host_path);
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

    if (nt_path == "\\Device\\CNG" || nt_path == "\\Device\\KsecDD") {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::File;
        obj->fd = ::open("/dev/urandom", O_RDONLY);
        obj->name = nt_path;
        obj->close_fd_on_destroy = (obj->fd >= 0);
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 1;
        }
        return STATUS_SUCCESS;
    }

    if (nt_path.find("ConDrv") != std::string::npos ||
        nt_path.find("condrv") != std::string::npos ||
        nt_path == "\\Reference" || nt_path == "\\Connect" ||
        nt_path == "\\Input" || nt_path == "\\Output" ||
        (oa->RootDirectory != 0 && ObjectManager::instance().get(oa->RootDirectory) &&
        ObjectManager::instance().get(oa->RootDirectory)->type == NtObjectType::Console)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [ConDrv] NtCreateFile('%s', root=0x%llx) -> virtual console handle\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Console;
        if (nt_path.find("In") != std::string::npos) {
            obj->fd = STDIN_FILENO;
        } else {
            obj->fd = STDOUT_FILENO;
        }
        obj->name = nt_path;
        obj->close_fd_on_destroy = false;
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 1;
        }
        return STATUS_SUCCESS;
    }

    std::string host_path;
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CreateFile] path_not_found '%s' root=0x%llx\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    bool want_write = (access & (0x40000000u | 0x00000002u | 0x00000004u)) != 0;
    int flags = want_write ? O_RDWR : O_RDONLY;
    if (disp == 2) flags |= O_CREAT | O_EXCL;
    else if (disp == 3) flags |= O_CREAT;
    else if (disp == 0 || disp == 5) flags |= O_CREAT | O_TRUNC;
    else if (disp == 4) flags |= O_TRUNC;

    struct stat st_check{};
    if (::stat(host_path.c_str(), &st_check) == 0 && S_ISDIR(st_check.st_mode)) {
        flags = O_RDONLY;
    }

    int fd = ::open(host_path.c_str(), flags, 0644);
    if (fd < 0) {
        if (SyscallTable::instance().trace_enabled()) std::fprintf(stderr, "    [CreateFile] open_failed '%s' -> '%s' errno=%d\n", nt_path.c_str(), host_path.c_str(), errno);
        return (errno == ENOENT) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
    }

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenFile] '%s' -> '%s' (fd=%d)\n",
            nt_path.c_str(), host_path.c_str(), fd);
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

    if (nt_path == "\\Device\\CNG" || nt_path == "\\Device\\KsecDD") {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::File;
        obj->fd = ::open("/dev/urandom", O_RDONLY);
        obj->name = nt_path;
        obj->close_fd_on_destroy = (obj->fd >= 0);
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 1;
        }
        return STATUS_SUCCESS;
    }

    if (nt_path.find("ConDrv") != std::string::npos ||
        nt_path.find("condrv") != std::string::npos ||
        nt_path == "\\Reference" || nt_path == "\\Connect" ||
        nt_path == "\\Input" || nt_path == "\\Output" ||
        (oa->RootDirectory != 0 && ObjectManager::instance().get(oa->RootDirectory) &&
        ObjectManager::instance().get(oa->RootDirectory)->type == NtObjectType::Console)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [ConDrv] NtCreateFile('%s', root=0x%llx) -> virtual console handle\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Console;
        if (nt_path.find("In") != std::string::npos) {
            obj->fd = STDIN_FILENO;
        } else {
            obj->fd = STDOUT_FILENO;
        }
        obj->name = nt_path;
        obj->close_fd_on_destroy = false;
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 1;
        }
        return STATUS_SUCCESS;
    }

    std::string host_path;
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [OpenFile] path_not_found '%s' root=0x%llx\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    bool want_write = (access & (0x40000000u | 0x00000002u | 0x00000004u)) != 0;
    int open_flags = want_write ? O_RDWR : O_RDONLY;
    struct stat st_check{};
    if (::stat(host_path.c_str(), &st_check) == 0 && S_ISDIR(st_check.st_mode)) {
        open_flags = O_RDONLY;
    }
    int fd = ::open(host_path.c_str(), open_flags);
    if (fd < 0) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [OpenFile] not_found '%s' -> '%s'\n",
                nt_path.c_str(), host_path.c_str());
        }
        return (errno == ENOENT) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
    }

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenFile] '%s' -> '%s' (fd=%d)\n",
            nt_path.c_str(), host_path.c_str(), fd);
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
    std::string nt_path = NtVfs::utf16_to_utf8(*ustr);
    if (nt_path.find('*') != std::string::npos || nt_path.find('?') != std::string::npos) {
        size_t check_from = (nt_path.rfind("\\??\\", 0) == 0) ? 4 : 0;
        if (nt_path.find('*', check_from) != std::string::npos ||
            nt_path.find('?', check_from) != std::string::npos) {
            return static_cast<NTSTATUS>(0xC0000033u);
        }
    }
    std::string host_path;
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [QueryAttr] path_not_found '%s'\n", nt_path.c_str());
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    struct stat st{};
    if (::stat(host_path.c_str(), &st) != 0) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [QueryAttr] not_found '%s' (host='%s')\n",
                nt_path.c_str(), host_path.c_str());
        }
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
    std::string nt_path = NtVfs::utf16_to_utf8(*ustr);
    if (nt_path.find('*') != std::string::npos || nt_path.find('?') != std::string::npos) {
        size_t check_from = (nt_path.rfind("\\??\\", 0) == 0) ? 4 : 0;
        if (nt_path.find('*', check_from) != std::string::npos ||
            nt_path.find('?', check_from) != std::string::npos) {
            return static_cast<NTSTATUS>(0xC0000033u);
        }
    }
    std::string host_path;
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [QueryAttr] path_not_found '%s'\n", nt_path.c_str());
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    struct stat st{};
    if (::stat(host_path.c_str(), &st) != 0) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [QueryAttr] not_found '%s' (host='%s')\n",
                nt_path.c_str(), host_path.c_str());
        }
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
    if (info_cls == 9) {
        std::string rel = obj->name;
        if (rel.rfind("\\??\\", 0) == 0) rel.erase(0, 4);
        if (rel.size() >= 2 && rel[1] == ':') rel.erase(0, 2);
        if (rel.empty() || rel[0] != '\\') rel = "\\" + rel;
        const ULONG name_bytes = static_cast<ULONG>(rel.size() * 2);
        const ULONG needed = 4 + name_bytes;
        if (buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        std::memcpy(buf, &name_bytes, 4);
        if (buf_len < needed) {
            size_t fit_chars = (buf_len - 4) / 2;
            for (size_t i = 0; i < fit_chars; ++i) {
                uint16_t ch = static_cast<uint8_t>(rel[i]);
                std::memcpy(buf + 4 + i * 2, &ch, 2);
            }
            if (iosb) { iosb->Status = STATUS_BUFFER_OVERFLOW; iosb->Information = 4 + fit_chars * 2; }
            return STATUS_BUFFER_OVERFLOW;
        }
        for (size_t i = 0; i < rel.size(); ++i) {
            uint16_t ch = static_cast<uint8_t>(rel[i]);
            std::memcpy(buf + 4 + i * 2, &ch, 2);
        }
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = needed; }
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
    if (info_cls == 18) {
        if (buf_len < 100) return STATUS_INFO_LENGTH_MISMATCH;
        std::memset(buf, 0, buf_len);
        struct { uint64_t c, a, w, ch; ULONG attr, pad; } fbi{
            timespec_to_filetime(st.st_ctim), timespec_to_filetime(st.st_atim),
            timespec_to_filetime(st.st_mtim), timespec_to_filetime(st.st_mtim),
            stat_to_file_attrs(st), 0
        };
        struct { uint64_t alloc, eof; ULONG links; BOOLEAN del, dir; uint16_t pad; } fsi{
            (static_cast<uint64_t>(st.st_size) + 4095ULL) & ~4095ULL,
            static_cast<uint64_t>(st.st_size),
            static_cast<ULONG>(st.st_nlink),
            0, static_cast<BOOLEAN>(S_ISDIR(st.st_mode) ? 1 : 0), 0
        };
        uint64_t ino = static_cast<uint64_t>(st.st_ino);
        off_t pos = ::lseek(obj->fd, 0, SEEK_CUR);
        uint64_t fpos = (pos < 0) ? 0 : static_cast<uint64_t>(pos);
        std::memcpy(buf + 0, &fbi, 40);
        std::memcpy(buf + 40, &fsi, 24);
        std::memcpy(buf + 64, &ino, 8);
        std::memcpy(buf + 80, &fpos, 8);
        std::string rel = obj->name;
        if (rel.rfind("\\??\\", 0) == 0) rel.erase(0, 4);
        if (rel.size() >= 2 && rel[1] == ':') rel.erase(0, 2);
        if (rel.empty() || rel[0] != '\\') rel = "\\" + rel;
        ULONG name_bytes = static_cast<ULONG>(rel.size() * 2);
        std::memcpy(buf + 96, &name_bytes, 4);
        size_t fit = (buf_len > 100) ? std::min(rel.size(), static_cast<size_t>((buf_len - 100) / 2)) : 0;
        for (size_t i = 0; i < fit; ++i) {
            uint16_t ch = static_cast<uint8_t>(rel[i]);
            std::memcpy(buf + 100 + i * 2, &ch, 2);
        }
        bool overflow = (100 + name_bytes > buf_len);
        ULONG written = static_cast<ULONG>(100 + fit * 2);
        if (iosb) {
            iosb->Status = overflow ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
            iosb->Information = written;
        }
        return overflow ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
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

bool win_wildcard_match(const std::string& pattern, const std::string& text) {
    if (pattern.empty() || pattern == "*" || pattern == "*.*") return true;
    size_t p = 0, t = 0, star_p = std::string::npos, star_t = 0;
    while (t < text.size()) {
        char pc = (p < pattern.size()) ? static_cast<char>(std::tolower(static_cast<unsigned char>(pattern[p]))) : 0;
        char tc = static_cast<char>(std::tolower(static_cast<unsigned char>(text[t])));
        if (p < pattern.size() && (pc == '?' || pc == '>' || pc == tc)) {
            ++p; ++t;
        } else if (p < pattern.size() && (pc == '*' || pc == '<')) {
            star_p = p++;
            star_t = t;
        } else if (star_p != std::string::npos) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && (pattern[p] == '*' || pattern[p] == '<' || pattern[p] == '"')) {
        ++p;
    }
    return p == pattern.size();
}

NTSTATUS query_directory_common(HANDLE h,
    IO_STATUS_BLOCK* iosb,
    uint8_t* buf,
    ULONG buf_len,
    ULONG info_cls,
    bool return_single,
    const UNICODE_STRING* file_name_filter,
    bool restart_scan) {
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->host_path.empty()) return STATUS_INVALID_HANDLE;
    if (!buf || buf_len < 32) return STATUS_INFO_LENGTH_MISMATCH;

    std::string pattern = file_name_filter ? NtVfs::utf16_to_utf8(*file_name_filter) : "*";
    if (!obj->dir_initialized || restart_scan) {
        obj->dir_entries.clear();
        obj->dir_index = 0;
        obj->dir_initialized = true;

        if (!fs::exists(obj->host_path) || !fs::is_directory(obj->host_path)) {
            return STATUS_NO_SUCH_FILE;
        }
        if (win_wildcard_match(pattern, ".")) obj->dir_entries.push_back(".");
        if (win_wildcard_match(pattern, "..")) obj->dir_entries.push_back("..");

        std::vector<std::string> names;
        std::error_code ec;
        for (const auto& entry : fs::directory_iterator(obj->host_path, ec)) {
            std::string name = entry.path().filename().string();
            if (win_wildcard_match(pattern, name)) {
                names.push_back(std::move(name));
            }
        }
        std::sort(names.begin(), names.end());
        for (auto& n : names) obj->dir_entries.push_back(std::move(n));
    }

    if (obj->dir_index >= obj->dir_entries.size()) {
        if (iosb) { iosb->Status = STATUS_NO_MORE_FILES; iosb->Information = 0; }
        return STATUS_NO_MORE_FILES;
    }

    size_t hdr_size = 0;
    size_t name_len_off = 60;
    switch (info_cls) {
        case 1: hdr_size = 64; name_len_off = 60; break;
        case 2: hdr_size = 68; name_len_off = 60; break;
        case 3: hdr_size = 94; name_len_off = 60; break;
        case 12: hdr_size = 12; name_len_off = 8; break;
        case 37: hdr_size = 104; name_len_off = 60; break;
        case 38: hdr_size = 80; name_len_off = 60; break;
        default: return STATUS_INVALID_INFO_CLASS;
    }

    size_t pos = 0;
    size_t prev_off = 0;
    bool wrote_any = false;

    while (obj->dir_index < obj->dir_entries.size()) {
        const std::string& name = obj->dir_entries[obj->dir_index];
        const size_t name_bytes = name.size() * 2;
        const size_t rec_size = (hdr_size + name_bytes + 7) & ~7ULL;

        if (pos + hdr_size + name_bytes > buf_len) {
            if (!wrote_any) return STATUS_BUFFER_OVERFLOW;
            break;
        }

        if (wrote_any) {
            ULONG delta = static_cast<ULONG>(pos - prev_off);
            std::memcpy(buf + prev_off, &delta, 4);
        }

        prev_off = pos;
        std::memset(buf + pos, 0, std::min<size_t>(rec_size, buf_len - pos));

        fs::path full_p = (name == ".") ? fs::path(obj->host_path)
                        : (name == "..") ? fs::path(obj->host_path).parent_path()
                            : (fs::path(obj->host_path) / name);
        struct stat st{};
        ::stat(full_p.c_str(), &st);

        if (info_cls != 12) {
            uint64_t ct = timespec_to_filetime(st.st_ctim);
            uint64_t at = timespec_to_filetime(st.st_atim);
            uint64_t wt = timespec_to_filetime(st.st_mtim);
            uint64_t eof = S_ISDIR(st.st_mode) ? 0ULL : static_cast<uint64_t>(st.st_size);
            uint64_t alloc = (eof + 4095ULL) & ~4095ULL;
            ULONG attrs = stat_to_file_attrs(st);
            std::memcpy(buf + pos + 8, &ct, 8);
            std::memcpy(buf + pos + 16, &at, 8);
            std::memcpy(buf + pos + 24, &wt, 8);
            std::memcpy(buf + pos + 32, &wt, 8);
            std::memcpy(buf + pos + 40, &eof, 8);
            std::memcpy(buf + pos + 48, &alloc, 8);
            std::memcpy(buf + pos + 56, &attrs, 4);
            if (info_cls == 37) {
                uint64_t fid = static_cast<uint64_t>(st.st_ino);
                std::memcpy(buf + pos + 96, &fid, 8);
            } else if (info_cls == 38) {
                uint64_t fid = static_cast<uint64_t>(st.st_ino);
                std::memcpy(buf + pos + 72, &fid, 8);
            }
        }

        ULONG nb = static_cast<ULONG>(name_bytes);
        std::memcpy(buf + pos + name_len_off, &nb, 4);
        for (size_t k = 0; k < name.size(); ++k) {
            uint16_t ch = static_cast<uint8_t>(name[k]);
            std::memcpy(buf + pos + hdr_size + k * 2, &ch, 2);
        }

        pos += rec_size;
        ++obj->dir_index;
        wrote_any = true;
        if (return_single) break;
    }

    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = pos;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryDirectoryFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 5));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 6));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 7));
    bool single = (arg_at(tf, 8) & 0xFFu) != 0;
    auto* filter = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 9));
    bool restart = (arg_at(tf, 10) & 0xFFu) != 0;
    return query_directory_common(h, iosb, buf, buf_len, info_cls, single, filter, restart);
}

NTSTATUS sys_NtQueryDirectoryFileEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 5));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 6));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 7));
    ULONG qflags = static_cast<ULONG>(arg_at(tf, 8));
    auto* filter = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 9));
    bool restart = (qflags & 0x01u) != 0;
    bool single = (qflags & 0x02u) != 0;
    return query_directory_common(h, iosb, buf, buf_len, info_cls, single, filter, restart);
}

NTSTATUS sys_NtQueryVolumeInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (info_cls == 1) {
        const char* label = "winDroid";
        const ULONG label_bytes = 8 * 2;
        const ULONG needed = 18 + label_bytes;
        if (!buf || buf_len < needed) return STATUS_BUFFER_OVERFLOW;
        std::memset(buf, 0, needed);
        ULONG serial = 0x20261214u;
        std::memcpy(buf + 8, &serial, 4);
        std::memcpy(buf + 12, &label_bytes, 4);
        for (size_t i = 0; i < 8; ++i) {
            uint16_t ch = static_cast<uint8_t>(label[i]);
            std::memcpy(buf + 18 + i * 2, &ch, 2);
        }
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = needed; }
        return STATUS_SUCCESS;
    }
    if (info_cls == 3 || info_cls == 7) {
        struct statvfs sv{};
        uint64_t total_units = 1024ULL * 1024ULL;
        uint64_t free_units = 512ULL * 1024ULL;
        if (::statvfs(NtVfs::instance().root().c_str(), &sv) == 0 && sv.f_frsize > 0) {
            total_units = (static_cast<uint64_t>(sv.f_blocks) * sv.f_frsize) / 4096ULL;
            free_units = (static_cast<uint64_t>(sv.f_bavail) * sv.f_frsize) / 4096ULL;
        }
        if (info_cls == 3) {
            if (!buf || buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
            struct { uint64_t total, avail; ULONG spau, bps; } fsi{ total_units, free_units, 8, 512 };
            std::memcpy(buf, &fsi, 24);
            if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 24; }
            return STATUS_SUCCESS;
        } else {
            if (!buf || buf_len < 32) return STATUS_INFO_LENGTH_MISMATCH;
            struct { uint64_t total, caller_avail, actual_avail; ULONG spau, bps; } ffsi{
                total_units, free_units, free_units, 8, 512
            };
            std::memcpy(buf, &ffsi, 32);
            if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 32; }
            return STATUS_SUCCESS;
        }
    }
    if (info_cls == 4) {
        if (!buf || buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        ULONG dev[2] = {
            (obj->type == NtObjectType::Console) ? 0x00000050u : 0x00000007u /*FILE_DEVICE_DISK*/,
            0x00000020u
        };
        std::memcpy(buf, dev, 8);
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 8; }
        return STATUS_SUCCESS;
    }
    if (info_cls == 5) {
        const char* fsname = "NTFS";
        const ULONG fs_bytes = 4 * 2;
        const ULONG needed = 12 + fs_bytes;
        if (!buf || buf_len < needed) return STATUS_BUFFER_OVERFLOW;
        std::memset(buf, 0, needed);
        ULONG hdr[3] = { 0x00000003u, 255u, fs_bytes };
        std::memcpy(buf, hdr, 12);
        for (size_t i = 0; i < 4; ++i) {
            uint16_t ch = static_cast<uint8_t>(fsname[i]);
            std::memcpy(buf + 12 + i * 2, &ch, 2);
        }
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = needed; }
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtDeviceIoControlFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    ULONG ioctl = static_cast<ULONG>(arg_at(tf, 5));
    auto* in_buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    ULONG in_len = static_cast<ULONG>(arg_at(tf, 7));
    auto* out_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 8));
    ULONG out_len = static_cast<ULONG>(arg_at(tf, 9));

    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [IOCTL] handle=0x%llx('%s') code=0x%08x in_len=%u out_len=%u\n",
            static_cast<unsigned long long>(h), obj->name.c_str(), ioctl, in_len, out_len);
    }

    if (obj->name == "\\Device\\CNG" || obj->name == "\\Device\\KsecDD") {
        if (out_buf && out_len > 0 && obj->fd >= 0) {
            ssize_t n = ::read(obj->fd, out_buf, out_len);
            if (n < 0) n = 0;
            if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = static_cast<ULONG_PTR>(n); }
        } else if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 0;
        }
        return STATUS_SUCCESS;
    }

    if (ioctl == 0x00500016u && in_buf && in_len >= 16) {
        struct CD_IO_BUFFER {
            ULONG Size;
            ULONG Pad;
            PVOID Buffer;
        };
        struct CD_USER_DEFINED_IO {
            HANDLE Object;
            ULONG InputCount;
            ULONG OutputCount;
        };
        const auto* uio = reinterpret_cast<const CD_USER_DEFINED_IO*>(in_buf);
        const auto* bufs = reinterpret_cast<const CD_IO_BUFFER*>(in_buf + sizeof(CD_USER_DEFINED_IO));
        const size_t total_bufs = static_cast<size_t>(uio->InputCount) + uio->OutputCount;
        if (sizeof(CD_USER_DEFINED_IO) + total_bufs * sizeof(CD_IO_BUFFER) <= in_len &&
            uio->InputCount >= 1 && bufs[0].Buffer != 0 && bufs[0].Size >= 8) {
            const auto* hdr = reinterpret_cast<const uint32_t*>(bufs[0].Buffer);
            const uint32_t api_num = hdr[0];

            uint8_t* out_msg = (uio->OutputCount >= 1 && bufs[uio->InputCount].Buffer != 0)
                ? reinterpret_cast<uint8_t*>(bufs[uio->InputCount].Buffer)
                    : nullptr;
            uint32_t out_msg_sz = (uio->OutputCount >= 1) ? bufs[uio->InputCount].Size : 0;

            if (SyscallTable::instance().trace_enabled()) {
                std::fprintf(stderr, "    [ConDrv:UserIO] api=0x%08x in_cnt=%u out_cnt=%u buf0_sz=%u\n",
                    api_num, uio->InputCount, uio->OutputCount, bufs[0].Size);
            }

            if (api_num == 0x01000001u) {
                if (out_msg && out_msg_sz >= 4) {
                    uint32_t cp = 65001u;
                    std::memcpy(out_msg, &cp, 4);
                }
            } else if (api_num == 0x01000002u) {
                if (out_msg && out_msg_sz >= 4) {
                    uint32_t mode = 0x0007u;
                    std::memcpy(out_msg, &mode, 4);
                }
            } else if (api_num == 0x02000007u) {
                if (out_msg && out_msg_sz >= 22) {
                    std::memset(out_msg, 0, out_msg_sz);
                    int16_t sz[2] = {80, 300};
                    int16_t win[2] = {80, 25};
                    uint16_t attr = 0x0007u;
                    std::memcpy(out_msg + 0x00, sz, 4);
                    std::memcpy(out_msg + 0x0C, &attr, 2);
                    std::memcpy(out_msg + 0x0E, win, 4);
                    std::memcpy(out_msg + 0x12, win, 4);
                }
            } else if (api_num == 0x01000005u && uio->OutputCount >= 2 &&
                bufs[uio->InputCount + 1].Buffer != 0) {
                uint8_t* dst_buf = reinterpret_cast<uint8_t*>(bufs[uio->InputCount + 1].Buffer);
                uint32_t dst_cap = bufs[uio->InputCount + 1].Size;
                bool is_unicode = (bufs[0].Size >= 9)
                                        ? (reinterpret_cast<const uint8_t*>(bufs[0].Buffer)[8] != 0)
                                        : true;

                std::string line;
                char ch = 0;
                while (true) {
                    ssize_t r = ::read(STDIN_FILENO, &ch, 1);
                    if (r <= 0) break;
                    if (ch == '\n') {
                        line.push_back('\r');
                        line.push_back('\n');
                        break;
                    }
                    line.push_back(ch);
                    if (line.size() + 2 >= dst_cap / (is_unicode ? 2 : 1)) break;
                }

                if (line.empty()) {
                    if (out_msg && out_msg_sz >= 20) {
                        std::memset(out_msg, 0, out_msg_sz);
                    }
                    if (iosb) {
                        iosb->Status = STATUS_END_OF_FILE;
                        iosb->Information = 0;
                    }
                    return STATUS_END_OF_FILE;
                }

                uint32_t bytes_written = 0;
                if (is_unicode) {
                    auto* wdst = reinterpret_cast<uint16_t*>(dst_buf);
                    size_t max_chars = dst_cap / 2;
                    size_t n = std::min(line.size(), max_chars);
                    for (size_t i = 0; i < n; ++i) {
                        wdst[i] = static_cast<uint8_t>(line[i]);
                    }
                    bytes_written = static_cast<uint32_t>(n * 2);
                } else {
                    size_t n = std::min<size_t>(line.size(), dst_cap);
                    std::memcpy(dst_buf, line.data(), n);
                    bytes_written = static_cast<uint32_t>(n);
                }

                if (out_msg && out_msg_sz >= 20) {
                    std::memset(out_msg, 0, out_msg_sz);
                    std::memcpy(out_msg + 0x10, &bytes_written, 4);
                } else if (out_msg && out_msg_sz >= 4) {
                    std::memset(out_msg, 0, out_msg_sz);
                    std::memcpy(out_msg, &bytes_written, 4);
                }
            } else if (api_num == 0x01000006u && uio->InputCount >= 2 && bufs[1].Buffer != 0) {
                const uint8_t* payload = reinterpret_cast<const uint8_t*>(bufs[1].Buffer);
                uint32_t plen = bufs[1].Size;
                bool is_unicode = (bufs[0].Size >= 13) ? (reinterpret_cast<const uint8_t*>(bufs[0].Buffer)[12] != 0) : true;
                if (is_unicode) {
                    UNICODE_STRING us{};
                    us.Length = static_cast<USHORT>(plen);
                    us.MaximumLength = static_cast<USHORT>(plen);
                    us.Buffer = bufs[1].Buffer;
                    std::string utf8 = NtVfs::utf16_to_utf8(us);
                    ::write(STDOUT_FILENO, utf8.data(), utf8.size());
                } else {
                    ::write(STDOUT_FILENO, payload, plen);
                }
                if (out_msg && out_msg_sz >= 4) {
                    std::memcpy(out_msg, &plen, 4);
                }
            }
        }
        if (iosb) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 0;
        }
        return STATUS_SUCCESS;
    }

    (void)in_buf;
    if (out_buf && out_len > 0) {
        std::memset(out_buf, 0, out_len);
    }
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = out_len;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySecurityObject(TrapFrame& tf) {
    auto* sd = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* len_needed = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    constexpr ULONG kSdSize = 20;
    if (len_needed) *len_needed = kSdSize;
    if (!sd || len < kSdSize) return STATUS_BUFFER_TOO_SMALL;
    std::memset(sd, 0, kSdSize);
    sd[0] = 1;
    uint16_t ctrl = 0x8004u; // SE_SELF_RELATIVE | SE_DACL_PRESENT
    std::memcpy(sd + 2, &ctrl, 2);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClose(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    return ObjectManager::instance().close(h) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

REGISTER_NT_SYSCALL(NtReadFile, 0x0006, sys_NtReadFile);
REGISTER_NT_SYSCALL(NtDeviceIoControlFile, 0x0007, sys_NtDeviceIoControlFile);
REGISTER_NT_SYSCALL(NtWriteFile, 0x0008, sys_NtWriteFile);
REGISTER_NT_SYSCALL(NtClose, 0x000F, sys_NtClose);
REGISTER_NT_SYSCALL(NtQueryInformationFile, 0x0011, sys_NtQueryInformationFile);
REGISTER_NT_SYSCALL(NtSetInformationFile, 0x0027, sys_NtSetInformationFile);
REGISTER_NT_SYSCALL(NtOpenFile, 0x0033, sys_NtOpenFile);
REGISTER_NT_SYSCALL(NtQueryDirectoryFile, 0x0035, sys_NtQueryDirectoryFile);
REGISTER_NT_SYSCALL(NtQueryAttributesFile, 0x003D, sys_NtQueryAttributesFile);
REGISTER_NT_SYSCALL(NtQueryVolumeInformationFile, 0x0049, sys_NtQueryVolumeInformationFile);
REGISTER_NT_SYSCALL(NtCreateFile, 0x0055, sys_NtCreateFile);
REGISTER_NT_SYSCALL(NtQueryFullAttributesFile, 0x00E4, sys_NtQueryFullAttributesFile);
REGISTER_NT_SYSCALL(NtQueryDirectoryFileEx, 0x0158, sys_NtQueryDirectoryFileEx);
REGISTER_NT_SYSCALL(NtQuerySecurityObject, 0x0168, sys_NtQuerySecurityObject);
}

void link_syscalls_file() {}
}
