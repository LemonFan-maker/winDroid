#include "ntkernel/cng.hpp"
#include "ntkernel/desktop_trace.hpp"
#include "ntkernel/host_name.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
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

bool device_api_path(std::string_view path) {
    constexpr std::string_view prefix = "\\Device\\DeviceApi";
    if (!ObjectManager::equal_name_ci(path.substr(0, prefix.size()), prefix)) return false;
    return path.size() == prefix.size() || path[prefix.size()] == '\\' || path[prefix.size()] == '/';
}

bool resolve_oa_path(const OBJECT_ATTRIBUTES* oa, std::string& name, std::string& host) {
    if (oa->RootDirectory) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (root && root->type == NtObjectType::CmApi) return false;
        if (root && !root->name.empty()) {
            std::string base = root->name;
            if (base.back() != '\\' && base.back() != '/' &&
                !name.empty() && name.front() != '\\' && name.front() != '/') base.push_back('\\');
            name = base + name;
        }
    }
    if (device_api_path(name)) return false;
    return NtVfs::instance().resolve_nt_path(name, host);
}

struct FileShare {
    dev_t device;
    ino_t inode;
    ULONG access;
    ULONG share;
    std::weak_ptr<NtObject> owner;
};

std::vector<FileShare> file_opens;

ULONG share_access(ULONG access) {
    constexpr ULONG generic_all = 0x10000000u;
    constexpr ULONG read = 0x80000001u;
    constexpr ULONG execute = 0x20000020u;
    constexpr ULONG write = 0x40000006u;
    constexpr ULONG remove = 0x00010000u;
    if (access & generic_all) return 7;
    ULONG modes = 0;
    if (access & (read | execute)) modes |= 1;
    if (access & write) modes |= 2;
    if (access & remove) modes |= 4;
    return modes;
}

NTSTATUS share_file(const std::shared_ptr<NtObject>& file, ULONG share, ULONG disp, ULONG& info) {
    struct stat st{};
    if (::fstat(file->fd, &st) < 0) return STATUS_INVALID_HANDLE;
    if (S_ISDIR(st.st_mode)) file->directory_io = std::make_unique<DirectoryIo>();
    if (!S_ISREG(st.st_mode)) return STATUS_SUCCESS;
    const ULONG access = share_access(file->file_access);
    const bool supersede = info == 1 && disp == 0;
    const bool overwrite = info == 1 && (disp == 4 || disp == 5);
    if (supersede && !(access & 4)) return STATUS_ACCESS_DENIED;
    if (overwrite && !(file->file_access & 0x50000002u)) return STATUS_ACCESS_DENIED;
    if (!access) share = 7;

    std::erase_if(file_opens, [](const FileShare& f) { return f.owner.expired(); });
    for (const auto& f : file_opens) {
        if (f.device != st.st_dev || f.inode != st.st_ino) continue;
        if ((access & ~f.share) || (f.access & ~share)) return STATUS_SHARING_VIOLATION;
    }
    if (supersede) return STATUS_NOT_SUPPORTED;
    if (overwrite) {
        if (::ftruncate(file->fd, 0) < 0) return STATUS_ACCESS_DENIED;
        info = 3;
    }
    file_opens.push_back({st.st_dev, st.st_ino, access, share, file});
    return STATUS_SUCCESS;
}

NTSTATUS publish_file(HANDLE* out, IO_STATUS_BLOCK* iosb, std::shared_ptr<NtObject> file,
    ULONG share, ULONG info, ULONG disp, ULONG options) {
    const NTSTATUS status = share_file(file, share, disp, info);
    if (file->directory_io) file->directory_io->options = options;
    if (status == STATUS_SUCCESS) *out = ObjectManager::instance().insert(file, file->file_access);
    if (iosb) {
        iosb->Status = status;
        iosb->Information = status == STATUS_SUCCESS ? info : 0;
    }
    return status;
}

NTSTATUS flush_file(int fd) {
    constexpr NTSTATUS media_write_protected = static_cast<NTSTATUS>(0xC00000A2u);
    constexpr NTSTATUS io_device_error = static_cast<NTSTATUS>(0xC0000185u);
    while (::fsync(fd) < 0) {
        switch (errno) {
        case EINTR: continue;
        case EBADF: return STATUS_INVALID_HANDLE;
        case ENOSPC:
        case EDQUOT: return STATUS_DISK_FULL;
        case EROFS: return media_write_protected;
        case EINVAL:
        case ENOSYS:
        case EOPNOTSUPP: return STATUS_INVALID_DEVICE_REQUEST;
        default: return io_device_error;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFlushBuffersFile(TrapFrame& tf) {
    constexpr NTSTATUS type_mismatch = static_cast<NTSTATUS>(0xC0000024u);
    auto* iosb = reinterpret_cast<void*>(arg_at(tf, 1));
    if (!writable_user_buffer(iosb, sizeof(IO_STATUS_BLOCK))) return STATUS_ACCESS_VIOLATION;

    ULONG access = 0;
    auto file = ObjectManager::instance().get(arg_at(tf, 0), &access);
    if (!file || file->type == NtObjectType::Console) return STATUS_INVALID_HANDLE;
    if (file->type != NtObjectType::File) return type_mismatch;
    struct stat st{};
    if (file->fd < 0 || ::fstat(file->fd, &st) < 0) return STATUS_INVALID_HANDLE;
    if (!S_ISREG(st.st_mode)) return STATUS_INVALID_DEVICE_REQUEST;
    constexpr ULONG write_or_append = 0x6;
    if (!(access & write_or_append)) return STATUS_ACCESS_DENIED;
    const int flags = ::fcntl(file->fd, F_GETFL);
    if (flags < 0) return STATUS_INVALID_HANDLE;
    if ((flags & O_ACCMODE) == O_RDONLY) return STATUS_ACCESS_DENIED;

    IO_STATUS_BLOCK result{};
    result.Status = flush_file(file->fd);
    std::memcpy(iosb, &result, sizeof(result));
    return result.Status;
}

struct CmApiFile final : NtObject {
    std::u16string ids;
};

NTSTATUS open_cm_api(const TrapFrame& tf, const OBJECT_ATTRIBUTES& oa,
    const std::string& name, bool create) {
    if (name != "\\Device\\DeviceApi\\CMApi") return STATUS_OBJECT_NAME_NOT_FOUND;
    if (oa.Length != sizeof(oa) || oa.RootDirectory || oa.Attributes ||
        oa.SecurityDescriptor || oa.SecurityQualityOfService) return STATUS_INVALID_PARAMETER;
    const ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    if (access != 0x80000000u) return STATUS_ACCESS_DENIED;
    if (create) {
        if (arg_at(tf, 4) || static_cast<ULONG>(arg_at(tf, 5)) ||
            static_cast<ULONG>(arg_at(tf, 6)) || static_cast<ULONG>(arg_at(tf, 7)) != 1 ||
            static_cast<ULONG>(arg_at(tf, 8)) || arg_at(tf, 9) || static_cast<ULONG>(arg_at(tf, 10)))
            return STATUS_INVALID_PARAMETER;
    } else if (static_cast<ULONG>(arg_at(tf, 4)) || static_cast<ULONG>(arg_at(tf, 5))) {
        return STATUS_INVALID_PARAMETER;
    }
    auto* dest = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    if (!writable_user_buffer(dest, sizeof(*dest)) || !writable_user_buffer(iosb, sizeof(*iosb)))
        return STATUS_ACCESS_VIOLATION;
    auto obj = std::make_shared<CmApiFile>();
    if (!RegistryManager::instance().persisted_device_ids(obj->ids))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    obj->type = NtObjectType::CmApi;
    obj->name = name;
    const auto handle = ObjectManager::instance().insert(std::move(obj), access);
    IO_STATUS_BLOCK result{};
    result.Information = 1;
    std::memcpy(iosb, &result, sizeof(result));
    std::memcpy(dest, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

NTSTATUS file_open_name(const TrapFrame& tf, bool probe, OBJECT_ATTRIBUTES& oa, std::string& name) {
    auto* source = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!source) return STATUS_INVALID_PARAMETER;
    if (probe && !readable_user_buffer(source, sizeof(oa))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&oa, source, sizeof(oa));
    const auto* str = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!str) return STATUS_INVALID_PARAMETER;
    if (probe && !readable_user_buffer(str, sizeof(*str))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us;
    std::memcpy(&us, str, sizeof(us));
    if (probe && us.Length && !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    name = NtVfs::utf16_to_utf8(us);
    if (device_api_path(name) && ((us.Length & 1) || us.Length > us.MaximumLength))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

const char* wallpaper_file_category(std::string_view path) {
    std::string_view root = NtVfs::instance().root();
    while (root.ends_with('/')) root.remove_suffix(1);
    if (!path.starts_with(root)) return nullptr;
    path.remove_prefix(root.size());
    if (!path.starts_with('/')) return nullptr;
    while (path.starts_with("//")) path.remove_prefix(1);

    const auto equal = ObjectManager::equal_name_ci;
    if (equal(path, "/Windows/Web/Wallpaper/Windows/img0.jpg")) return "default-image";
    if (equal(path, "/Windows/Web/4K/Wallpaper/Windows/img0_1920x1200.jpg")) return "default-4k";

    const auto split = path.rfind('/');
    const auto parent = path.substr(0, split);
    constexpr std::string_view themes = "/Microsoft/Windows/Themes";
    if (parent.size() < themes.size() ||
        !equal(parent.substr(parent.size() - themes.size()), themes)) return nullptr;
    const auto file = path.substr(split + 1);
    if (equal(file, "TranscodedWallpaper")) return "transcoded-cache";
    constexpr std::string_view prefix = "Transcoded_";
    if (file.size() != prefix.size() + 3 || !equal(file.substr(0, prefix.size()), prefix))
        return nullptr;
    for (char digit : file.substr(prefix.size())) {
        if (digit < '0' || digit > '9') return nullptr;
    }
    return "transcoded-cache";
}

NTSTATUS trace_wallpaper_file(const char* api, std::string_view path, NTSTATUS status) {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_WALLPAPER_FILE");
        return value && std::strcmp(value, "1") == 0;
    }();
    if (!enabled || path.empty()) return status;
    static std::atomic_uint budget{32};
    unsigned left = budget.load(std::memory_order_relaxed);
    if (!left) return status;
    const char* category = wallpaper_file_category(path);
    if (!category) return status;
    while (left) {
        if (budget.compare_exchange_weak(left, left - 1, std::memory_order_relaxed)) {
            std::fprintf(stderr, "[WALLPAPERFILE] api=%s target=%s status=0x%08x\n",
                api, category, static_cast<ULONG>(status));
            break;
        }
    }
    return status;
}

template<auto operation>
NTSTATUS wallpaper_file_call(TrapFrame& tf, const char* api) {
    std::string host_path;
    const NTSTATUS status = operation(tf, host_path);
    return trace_wallpaper_file(api, host_path, status);
}

NTSTATUS nt_create_file(TrapFrame& tf, std::string& host_path) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    OBJECT_ATTRIBUTES attributes;
    const auto* oa = &attributes;
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    ULONG disp = static_cast<ULONG>(arg_at(tf, 7));
    ULONG create_opts = static_cast<ULONG>(arg_at(tf, 8));

    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string nt_path;
    const bool probe = access == 0x80000000u &&
        disp == 1 && !create_opts && !static_cast<ULONG>(arg_at(tf, 6));
    const NTSTATUS status = file_open_name(tf, probe, attributes, nt_path);
    if (status != STATUS_SUCCESS) return status;
    if (device_api_path(nt_path)) return open_cm_api(tf, *oa, nt_path, true);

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

    std::lock_guard lock(file_namespace_mutex);
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CreateFile] path_not_found '%s' root=0x%llx\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    bool want_dir = (create_opts & 0x00000001u) != 0;
    bool want_non_dir = (create_opts & 0x00000040u) != 0;
    struct stat st_check{};
    bool existed = (::stat(host_path.c_str(), &st_check) == 0);
    int fd = -1;
    ULONG iosb_info = 1;

    if (want_dir) {
        if (existed) {
            if (!S_ISDIR(st_check.st_mode)) return static_cast<NTSTATUS>(0xC0000103u);
            if (disp == 2) return STATUS_OBJECT_NAME_COLLISION;
            fd = ::open(host_path.c_str(), O_RDONLY | O_DIRECTORY);
            iosb_info = 1;
        } else {
            if (disp == 1) return STATUS_OBJECT_NAME_NOT_FOUND;
            if (::mkdir(host_path.c_str(), 0755) != 0) {
                if (errno == EEXIST) return STATUS_OBJECT_NAME_COLLISION;
                if (errno == ENOENT) return STATUS_OBJECT_PATH_NOT_FOUND;
                return STATUS_ACCESS_DENIED;
            }
            fd = ::open(host_path.c_str(), O_RDONLY | O_DIRECTORY);
            iosb_info = 2;
        }
    } else {
        if (existed && S_ISDIR(st_check.st_mode)) {
            if (want_non_dir) return static_cast<NTSTATUS>(0xC00000BAu);
            if (disp == 2) return STATUS_OBJECT_NAME_COLLISION;
            fd = ::open(host_path.c_str(), O_RDONLY);
            iosb_info = 1;
        } else {
            const bool want_write = (share_access(access) & 2) != 0;
            const int flags = want_write ? O_RDWR : O_RDONLY;
            if (disp == 0 || disp == 2 || disp == 3 || disp == 5) {
                fd = ::open(host_path.c_str(), flags | O_CREAT | O_EXCL, 0644);
                if (fd >= 0) iosb_info = 2;
                else if (errno == EEXIST && disp != 2) fd = ::open(host_path.c_str(), flags);
            } else {
                fd = ::open(host_path.c_str(), flags);
            }
        }
    }
    if (fd < 0) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CreateFile] open_failed '%s' -> '%s' errno=%d\n",
                nt_path.c_str(), host_path.c_str(), errno);
        }
        if (errno == EEXIST) return STATUS_OBJECT_NAME_COLLISION;
        if (errno == ENOENT) return STATUS_OBJECT_NAME_NOT_FOUND;
        if (errno == ENOTDIR) return static_cast<NTSTATUS>(0xC0000103u);
        return STATUS_ACCESS_DENIED;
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
    obj->file_access = access;
    const ULONG share = static_cast<ULONG>(arg_at(tf, 6));
    return publish_file(handle_out, iosb, std::move(obj), share, iosb_info, disp, create_opts);
}

NTSTATUS nt_open_file(TrapFrame& tf, std::string& host_path) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    OBJECT_ATTRIBUTES attributes;
    const auto* oa = &attributes;
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));

    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string nt_path;
    const bool probe = access == 0x80000000u &&
        !static_cast<ULONG>(arg_at(tf, 4)) && !static_cast<ULONG>(arg_at(tf, 5));
    const NTSTATUS status = file_open_name(tf, probe, attributes, nt_path);
    if (status != STATUS_SUCCESS) return status;
    if (device_api_path(nt_path)) return open_cm_api(tf, *oa, nt_path, false);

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

    std::lock_guard lock(file_namespace_mutex);
    if (!resolve_oa_path(oa, nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [OpenFile] path_not_found '%s' root=0x%llx\n",
                nt_path.c_str(), static_cast<unsigned long long>(oa->RootDirectory));
        }
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    const bool want_write = (share_access(access) & 2) != 0;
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
    obj->file_access = access;
    const ULONG share = static_cast<ULONG>(arg_at(tf, 4));
    return publish_file(handle_out, iosb, std::move(obj), share, 1, 1, static_cast<ULONG>(arg_at(tf, 5)));
}

NTSTATUS nt_query_attributes_file(TrapFrame& tf, std::string& host_path) {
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

NTSTATUS nt_query_full_attributes_file(TrapFrame& tf, std::string& host_path) {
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

NTSTATUS sys_NtCreateFile(TrapFrame& tf) {
    return wallpaper_file_call<nt_create_file>(tf, "NtCreateFile");
}

NTSTATUS sys_NtOpenFile(TrapFrame& tf) {
    return wallpaper_file_call<nt_open_file>(tf, "NtOpenFile");
}

NTSTATUS sys_NtQueryAttributesFile(TrapFrame& tf) {
    return wallpaper_file_call<nt_query_attributes_file>(tf, "NtQueryAttributesFile");
}

NTSTATUS sys_NtQueryFullAttributesFile(TrapFrame& tf) {
    return wallpaper_file_call<nt_query_full_attributes_file>(tf, "NtQueryFullAttributesFile");
}

NTSTATUS query_file_name(const NtObject& file, uint8_t* buf, ULONG len, ULONG offset,
    IO_STATUS_BLOCK* iosb) {
    const ULONG header = offset + sizeof(ULONG);
    if (len < header) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buf) return STATUS_ACCESS_VIOLATION;
    std::string name = file.file_location().name;
    if (name.starts_with("\\??\\")) name.erase(0, 4);
    if (name.size() >= 2 && name[1] == ':') name.erase(0, 2);
    if (name.empty() || name[0] != '\\') name.insert(name.begin(), '\\');
    const auto wide = host_name_wide(name);
    const auto bytes = static_cast<ULONG>(wide.size() * sizeof(char16_t));
    const ULONG copied = std::min(bytes, (len - header) & ~1u);
    std::memcpy(buf + offset, &bytes, sizeof(bytes));
    std::memcpy(buf + header, wide.data(), copied);
    const NTSTATUS status = copied == bytes ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
    if (iosb) { iosb->Status = status; iosb->Information = header + copied; }
    return status;
}

NTSTATUS query_information_file(TrapFrame& tf) {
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
    if (info_cls == 6 || info_cls == 35) {
        if (buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf) return STATUS_ACCESS_VIOLATION;
        if (info_cls == 6) {
            const uint64_t file_id = static_cast<uint64_t>(st.st_ino);
            std::memcpy(buf, &file_id, sizeof(file_id));
        } else {
            const ULONG attributes[2] = {stat_to_file_attrs(st), 0};
            std::memcpy(buf, attributes, sizeof(attributes));
        }
        if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 8; }
        return STATUS_SUCCESS;
    }
    if (info_cls == 9) return query_file_name(*obj, buf, buf_len, 0, iosb);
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
        if (!buf) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, 100);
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
        return query_file_name(*obj, buf, buf_len, 96, iosb);
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtQueryInformationFile(TrapFrame& tf) {
    const NTSTATUS status = query_information_file(tf);
    if (shell_flow_enabled()) {
        auto obj = ObjectManager::instance().get(arg_at(tf, 0));
        static std::atomic_uint samples{0};
        if (obj && is_desktop_path(obj->host_path) && sample_desktop_trace(samples)) {
            std::fprintf(stderr, "[DESKTOPMETA] tid=%ld class=%u status=0x%08x lr=0x%llx name='%s'\n",
                ::syscall(SYS_gettid), static_cast<ULONG>(arg_at(tf, 4)), static_cast<ULONG>(status),
                static_cast<unsigned long long>(tf.x[30]), obj->name.c_str());
        }
    }
    return status;
}

struct FileParent {
    int fd = -1;
    dev_t device = 0;
    ino_t inode = 0;
    std::string name;

    ~FileParent() {
        if (fd >= 0) ::close(fd);
    }
};

NTSTATUS checked_parent(const NtObject& obj, ULONG access, FileParent& parent) {
    if (obj.type != NtObjectType::File || obj.host_path.empty()) return STATUS_INVALID_HANDLE;
    if (!(access & 0x10000u)) return STATUS_ACCESS_DENIED;

    struct stat opened{};
    if (::fstat(obj.fd, &opened) != 0) return STATUS_INVALID_HANDLE;
    if (!S_ISREG(opened.st_mode)) return STATUS_NOT_SUPPORTED;

    const auto& path = obj.renamed_file ? obj.renamed_file->host_path : obj.host_path;
    const fs::path root = fs::path(NtVfs::instance().root()).lexically_normal();
    const fs::path relative = fs::path(path).lexically_normal().lexically_relative(root);
    if (relative.empty() || relative.is_absolute() || relative.filename() == ".")
        return STATUS_ACCESS_DENIED;

    constexpr int dir_flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
    parent.fd = ::open(root.c_str(), dir_flags);
    if (parent.fd < 0) return STATUS_ACCESS_DENIED;
    for (const auto& part : relative.parent_path()) {
        if (part == "..") return STATUS_ACCESS_DENIED;
        const int child = ::openat(parent.fd, part.c_str(), dir_flags | O_NOFOLLOW);
        if (child < 0) return STATUS_ACCESS_DENIED;
        ::close(parent.fd);
        parent.fd = child;
    }

    parent.name = relative.filename().string();
    struct stat entry{};
    if (parent.name == ".." ||
        ::fstatat(parent.fd, parent.name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) ||
        entry.st_dev != opened.st_dev || entry.st_ino != opened.st_ino || !S_ISREG(entry.st_mode))
        return STATUS_ACCESS_DENIED;
    parent.device = opened.st_dev;
    parent.inode = opened.st_ino;
    return STATUS_SUCCESS;
}

NTSTATUS unlink_posix_file(const NtObject& obj, ULONG access) {
    std::lock_guard lock(file_namespace_mutex);
    FileParent parent;
    const auto status = checked_parent(obj, access, parent);
    if (status != STATUS_SUCCESS) return status;
    if (!::unlinkat(parent.fd, parent.name.c_str(), 0)) return STATUS_SUCCESS;
    return errno == ENOENT ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
}

NTSTATUS rename_target(int parent, const std::string& leaf, bool replace, bool& replace_existing) {
    const int fd = ::openat(parent, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return STATUS_ACCESS_DENIED;
    DIR* dir = ::fdopendir(fd);
    if (!dir) {
        ::close(fd);
        return STATUS_ACCESS_DENIED;
    }
    errno = 0;
    while (const auto* entry = ::readdir(dir)) {
        if (leaf != entry->d_name && ObjectManager::equal_name_ci(leaf, entry->d_name)) {
            ::closedir(dir);
            return STATUS_OBJECT_NAME_COLLISION;
        }
    }
    const int error = errno;
    ::closedir(dir);
    if (error) return STATUS_ACCESS_DENIED;
    struct stat target{};
    if (::fstatat(parent, leaf.c_str(), &target, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    if (!replace) return STATUS_OBJECT_NAME_COLLISION;
    if (!S_ISREG(target.st_mode) || target.st_nlink != 1) return STATUS_NOT_SUPPORTED;
    if (!(target.st_mode & 0222)) return STATUS_ACCESS_DENIED;
    for (const auto& open : file_opens) {
        if (open.device == target.st_dev && open.inode == target.st_ino && !open.owner.expired())
            return STATUS_SHARING_VIOLATION;
    }
    replace_existing = true;
    return STATUS_SUCCESS;
}

NTSTATUS rename_file(NtObject& obj, ULONG access, const uint8_t* buf, ULONG len) {
    constexpr ULONG header = 20;
    constexpr ULONG replace = 1;
    constexpr ULONG suppress_pin_inheritance = 4;
    if (len < header) return STATUS_INFO_LENGTH_MISMATCH;
    if (!readable_user_buffer(buf, header)) return STATUS_ACCESS_VIOLATION;
    ULONG flags, size;
    HANDLE root;
    std::memcpy(&flags, buf, sizeof(flags));
    std::memcpy(&root, buf + 8, sizeof(root));
    std::memcpy(&size, buf + 16, sizeof(size));
    if (root || (flags & ~(replace | suppress_pin_inheritance))) return STATUS_NOT_SUPPORTED;
    if (!size || (size & 1) || size > 65534 || size > len - header)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(buf + header, size)) return STATUS_ACCESS_VIOLATION;
    std::u16string wide(size / 2, 0);
    std::memcpy(wide.data(), buf + header, size);
    UNICODE_STRING text{static_cast<USHORT>(size), 0, 0, reinterpret_cast<PVOID>(wide.data())};
    auto name = NtVfs::utf16_to_utf8(text);
    if (!name.starts_with("\\??\\C:\\") || name.find('\0') != std::string::npos ||
        name.find('/') != std::string::npos || name.find(':', 6) != std::string::npos)
        return STATUS_NOT_SUPPORTED;
    const auto cut = name.rfind('\\');
    const auto leaf = name.substr(cut + 1);
    if (leaf.empty() || leaf == "." || leaf == ".." || leaf.size() > 255 ||
        leaf.find_first_of("*?\"<>|") != std::string::npos || host_name_wide(name) != wide)
        return STATUS_INVALID_PARAMETER;

    std::lock_guard lock(file_namespace_mutex);
    FileParent parent;
    const auto status = checked_parent(obj, access, parent);
    if (status != STATUS_SUCCESS) return status;
    const auto& source = obj.renamed_file ? obj.renamed_file->name : obj.name;
    if (source.rfind('\\') != cut || name.compare(0, cut, source, 0, cut))
        return STATUS_NOT_SUPPORTED;
    bool replace_existing = false;
    const auto check = rename_target(parent.fd, leaf, flags & replace, replace_existing);
    if (check != STATUS_SUCCESS) return check;
    const auto old_path = obj.renamed_file ? obj.renamed_file->host_path : obj.host_path;
    auto location = std::make_shared<FileLocation>();
    location->name = std::move(name);
    location->host_path = (fs::path(obj.host_path).parent_path() / leaf).string();
    if (::syscall(SYS_renameat2, parent.fd, parent.name.c_str(), parent.fd, leaf.c_str(),
            replace_existing ? 0 : RENAME_NOREPLACE)) {
        switch (errno) {
        case EEXIST: return STATUS_OBJECT_NAME_COLLISION;
        case ENOENT: return STATUS_OBJECT_NAME_NOT_FOUND;
        case ENOSYS:
        case EOPNOTSUPP:
        case EINVAL: return STATUS_NOT_SUPPORTED;
        case ENOSPC:
        case EDQUOT: return STATUS_DISK_FULL;
        default: return STATUS_ACCESS_DENIED;
        }
    }
    for (const auto& open : file_opens) {
        if (open.device != parent.device || open.inode != parent.inode) continue;
        if (auto file = open.owner.lock()) {
            const auto& path = file->renamed_file ? file->renamed_file->host_path : file->host_path;
            if (path == old_path) file->renamed_file = location;
        }
    }
    obj.renamed_file = std::move(location);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    ULONG access = 0;
    auto obj = ObjectManager::instance().get(h, &access);
    if (!obj || obj->fd < 0) return STATUS_INVALID_HANDLE;

    if (info_cls == 65) {
        if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
        IO_STATUS_BLOCK result{};
        result.Status = rename_file(*obj, access, buf, buf_len);
        std::memcpy(iosb, &result, sizeof(result));
        return result.Status;
    }

    if (info_cls == 30 && obj->directory_io) {
        struct Association { HANDLE port; uint64_t key; };
        if (buf_len < sizeof(Association)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(Association)) ||
            !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
        Association association;
        std::memcpy(&association, buf, sizeof(association));
        auto port = ObjectManager::instance().get(association.port);
        if (!port || port->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;
        auto& io = *obj->directory_io;
        std::lock_guard lock(io.mutex);
        if ((io.options & 0x30u) || io.queue) return STATUS_INVALID_PARAMETER;
        io.queue = port;
        io.key = association.key;
        iosb->Information = 0;
        iosb->Status = STATUS_SUCCESS;
        return STATUS_SUCCESS;
    }
    if (info_cls == 13) return STATUS_INVALID_INFO_CLASS;
    if (info_cls == 64) {
        constexpr ULONG posix_delete = 3u;
        NTSTATUS status = STATUS_INFO_LENGTH_MISMATCH;
        if (buf_len >= sizeof(ULONG)) {
            if (!buf) return STATUS_ACCESS_VIOLATION;
            ULONG flags;
            std::memcpy(&flags, buf, sizeof(flags));
            status = flags == posix_delete ? unlink_posix_file(*obj, access) : STATUS_NOT_SUPPORTED;
        }
        if (iosb) { iosb->Status = status; iosb->Information = 0; }
        return status;
    }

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

    bool trace = false;
    if (desktop_trace_enabled()) {
        auto leaf = fs::path(obj->host_path).filename().string();
        std::transform(leaf.begin(), leaf.end(), leaf.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        static std::atomic_uint events{0};
        trace = leaf == "desktop" && sample_desktop_trace(events);
    }
    const auto start = restart_scan ? 0 : obj->dir_index;
    const auto is_probe = [](const std::string& name) {
        return name.starts_with("windroid-probe-") && name.ends_with(".txt");
    };
    bool probe_returned = false;
    auto report = [&](NTSTATUS status, size_t bytes = 0) {
        if (trace) {
            bool probe_matched = std::any_of(obj->dir_entries.begin(), obj->dir_entries.end(), is_probe);
            std::fprintf(stderr,
                "[DESKTOPDIR] class=%u status=0x%08x entries=%zu returned=%zu "
                "bytes=%zu probe_matched=%d probe_returned=%d name='%s'\n",
                info_cls, static_cast<ULONG>(status), obj->dir_entries.size(),
                obj->dir_index >= start ? obj->dir_index - start : 0,
                bytes, probe_matched, probe_returned, obj->name.c_str());
        }
        return status;
    };

    std::string pattern = file_name_filter ? NtVfs::utf16_to_utf8(*file_name_filter) : "*";
    if (!obj->dir_initialized || restart_scan) {
        obj->dir_entries.clear();
        obj->dir_index = 0;
        obj->dir_initialized = true;

        if (!fs::exists(obj->host_path) || !fs::is_directory(obj->host_path)) {
            return report(STATUS_NO_SUCH_FILE);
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
        return report(STATUS_NO_MORE_FILES);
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
        default: return report(STATUS_INVALID_INFO_CLASS);
    }

    size_t used = 0;
    size_t prev_off = 0;

    while (obj->dir_index < obj->dir_entries.size()) {
        const std::string& name = obj->dir_entries[obj->dir_index];
        const fs::path filename(name);
        const auto wide = host_name_wide(name);
        const size_t name_bytes = wide.size() * sizeof(char16_t);
        const size_t pos = (used + 7) & ~size_t{7};

        if (pos + hdr_size + name_bytes > buf_len) {
            if (!used) return report(STATUS_BUFFER_OVERFLOW);
            break;
        }

        if (used) {
            ULONG delta = static_cast<ULONG>(pos - prev_off);
            std::memcpy(buf + prev_off, &delta, 4);
        }

        prev_off = pos;
        std::memset(buf + used, 0, pos - used + hdr_size);

        fs::path full_p = (name == ".") ? fs::path(obj->host_path)
            : (name == "..") ? fs::path(obj->host_path).parent_path()
            : (fs::path(obj->host_path) / filename);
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
        std::memcpy(buf + pos + hdr_size, wide.data(), name_bytes);

        used = pos + hdr_size + name_bytes;
        if (trace && is_probe(name)) probe_returned = true;
        ++obj->dir_index;
        if (return_single) break;
    }

    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = used;
    }
    return report(STATUS_SUCCESS, used);
}

void trace_desktop_query_completion(const TrapFrame& tf, NTSTATUS status, const char* api) {
    if (!shell_flow_enabled()) return;
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    static std::atomic_uint samples{0};
    if (!obj || !is_desktop_path(obj->host_path) || !sample_desktop_trace(samples)) return;
    std::fprintf(stderr, "[DESKTOPCOMPLETE] api=%s tid=%ld class=%u event=0x%llx apc=%d "
        "context=%d status=0x%08x lr=0x%llx name='%s'\n", api, ::syscall(SYS_gettid),
        static_cast<ULONG>(arg_at(tf, 7)), static_cast<unsigned long long>(arg_at(tf, 1)),
        arg_at(tf, 2) != 0, arg_at(tf, 3) != 0, static_cast<ULONG>(status),
        static_cast<unsigned long long>(tf.x[30]), obj->name.c_str());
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
    const auto status = query_directory_common(h, iosb, buf, buf_len, info_cls, single, filter, restart);
    trace_desktop_query_completion(tf, status, "NtQueryDirectoryFile");
    return status;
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
    const auto status = query_directory_common(h, iosb, buf, buf_len, info_cls, single, filter, restart);
    trace_desktop_query_completion(tf, status, "NtQueryDirectoryFileEx");
    return status;
}

NTSTATUS sys_NtQueryVolumeInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (obj->type == NtObjectType::CmApi) return STATUS_INVALID_DEVICE_REQUEST;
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

NTSTATUS sys_NtFsControlFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    HANDLE event = arg_at(tf, 1);
    auto obj = ObjectManager::instance().get(h);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    if (!obj || (obj->type != NtObjectType::File && obj->type != NtObjectType::Console)) {
        status = STATUS_INVALID_HANDLE;
    } else if (!arg_at(tf, 4)) {
        status = STATUS_ACCESS_VIOLATION;
    } else if (event) {
        auto ev = ObjectManager::instance().get(event & ~HANDLE{1});
        if (!ev || ev->type != NtObjectType::Event) status = STATUS_INVALID_HANDLE;
    }

    const char* trace = std::getenv("WINDROID_TRACE_FSCTL");
    if (SyscallTable::instance().trace_enabled() || (trace && std::strcmp(trace, "1") == 0)) {
        std::fprintf(stderr, "[FSCTL] tid=%d handle=0x%llx code=0x%08x "
            "in_len=%u out_len=%u event=0x%llx apc=%d context=%d "
            "lr=0x%llx status=0x%08x name='%s'\n",
            static_cast<int>(::gettid()), static_cast<unsigned long long>(h),
            static_cast<ULONG>(arg_at(tf, 5)), static_cast<ULONG>(arg_at(tf, 7)),
            static_cast<ULONG>(arg_at(tf, 9)), static_cast<unsigned long long>(event),
            arg_at(tf, 2) != 0, arg_at(tf, 3) != 0,
            static_cast<unsigned long long>(tf.x[30]), static_cast<ULONG>(status),
            obj ? obj->file_location().name.c_str() : "");
    }
    // Immediate rejection, no I/O completion.
    return status;
}

constexpr ULONG cm_device_ids = 0x00470803;

NTSTATUS query_cm_api(const TrapFrame& tf, const CmApiFile& file, ULONG access,
    ULONG code, const uint8_t* in, ULONG len, uint8_t* out, ULONG cap, IO_STATUS_BLOCK* iosb) {
    if (code != cm_device_ids) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(access & 1)) return STATUS_ACCESS_DENIED;
    if (arg_at(tf, 1) || arg_at(tf, 2) || arg_at(tf, 3)) return STATUS_NOT_SUPPORTED;
    struct Query {
        ULONG size;
        ULONG flags;
        uint64_t filter;
        ULONG bytes;
        ULONG header;
    };
    static_assert(sizeof(Query) == 24);
    constexpr ULONG header = 20;
    if (len < sizeof(Query) || cap < header) return STATUS_INVALID_PARAMETER;
    if ((reinterpret_cast<uintptr_t>(in) & 7) || (reinterpret_cast<uintptr_t>(out) & 3))
        return static_cast<NTSTATUS>(0x80000002u);
    if (!readable_user_buffer(in, len) || !writable_user_buffer(iosb, sizeof(*iosb)) ||
        !writable_user_buffer(out, cap)) return STATUS_ACCESS_VIOLATION;
    Query q;
    std::memcpy(&q, in, sizeof(q));
    if (q.size != sizeof(Query) || q.header != header) return STATUS_INVALID_PARAMETER;
    if (q.flags || q.filter || q.bytes) return STATUS_NOT_SUPPORTED;

    const auto bytes = static_cast<ULONG>(file.ids.size() * sizeof(char16_t));
    const ULONG copied = cap - header < bytes ? 0 : bytes;
    const NTSTATUS status = copied ? STATUS_SUCCESS : STATUS_BUFFER_TOO_SMALL;
    const ULONG reply[] = {header, static_cast<ULONG>(status), bytes, 0, 0};
    std::memcpy(out, reply, sizeof(reply));
    // Payload overlaps the last DWORD.
    if (copied) std::memcpy(out + 16, file.ids.data(), copied);
    IO_STATUS_BLOCK result{};
    result.Information = header + copied;
    std::memcpy(iosb, &result, sizeof(result));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeviceIoControlFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    ULONG ioctl = static_cast<ULONG>(arg_at(tf, 5));
    auto* in_buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    ULONG in_len = static_cast<ULONG>(arg_at(tf, 7));
    auto* out_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 8));
    ULONG out_len = static_cast<ULONG>(arg_at(tf, 9));

    ULONG access = 0;
    auto obj = ObjectManager::instance().get(h, &access);
    if (!obj) return STATUS_INVALID_HANDLE;

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [IOCTL] handle=0x%llx('%s') code=0x%08x in_len=%u out_len=%u\n",
            static_cast<unsigned long long>(h), obj->name.c_str(), ioctl, in_len, out_len);
    }

    if (obj->type == NtObjectType::CmApi) {
        return query_cm_api(tf, static_cast<const CmApiFile&>(*obj), access,
            ioctl, in_buf, in_len, out_buf, out_len, iosb);
    }
    if (ioctl == cm_device_ids) return STATUS_INVALID_DEVICE_REQUEST;

    if (obj->name == "\\Device\\CNG" || obj->name == "\\Device\\KsecDD") {
        bool async = arg_at(tf, 1) || arg_at(tf, 2);
        return cng_request(obj->fd, ioctl, in_buf, in_len, out_buf, out_len, iosb, async);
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
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (obj && obj->type == NtObjectType::CmApi) return STATUS_NOT_SUPPORTED;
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

NTSTATUS sys_NtLockFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::File) return STATUS_INVALID_HANDLE;
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUnlockFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::File) return STATUS_INVALID_HANDLE;
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
    }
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
REGISTER_NT_SYSCALL(NtFsControlFile, 0x0039, sys_NtFsControlFile);
REGISTER_NT_SYSCALL(NtQueryAttributesFile, 0x003D, sys_NtQueryAttributesFile);
REGISTER_NT_SYSCALL(NtQueryVolumeInformationFile, 0x0049, sys_NtQueryVolumeInformationFile);
REGISTER_NT_SYSCALL(NtFlushBuffersFile, 0x004B, sys_NtFlushBuffersFile);
REGISTER_NT_SYSCALL(NtCreateFile, 0x0055, sys_NtCreateFile);
REGISTER_NT_SYSCALL(NtQueryFullAttributesFile, 0x00E4, sys_NtQueryFullAttributesFile);
REGISTER_NT_SYSCALL(NtLockFile, 0x0114, sys_NtLockFile);
REGISTER_NT_SYSCALL(NtQueryDirectoryFileEx, 0x0158, sys_NtQueryDirectoryFileEx);
REGISTER_NT_SYSCALL(NtQuerySecurityObject, 0x0168, sys_NtQuerySecurityObject);
REGISTER_NT_SYSCALL(NtUnlockFile, 0x01DB, sys_NtUnlockFile);
}

void link_syscalls_file() {}
}
