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
#include <sys/socket.h>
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

constexpr NTSTATUS kStatusPipeBusy = static_cast<NTSTATUS>(0xC00000AEu);
constexpr NTSTATUS kStatusPipeBroken = static_cast<NTSTATUS>(0xC000014Bu);
constexpr NTSTATUS kStatusPipeConnected = static_cast<NTSTATUS>(0xC0000148u);
constexpr NTSTATUS kStatusPipeListening = static_cast<NTSTATUS>(0xC0000149u);
constexpr NTSTATUS kStatusCancelled = static_cast<NTSTATUS>(0xC0000120u);
constexpr NTSTATUS kStatusInsufficientResources = static_cast<NTSTATUS>(0xC000009Au);
constexpr NTSTATUS kStatusObjectNameInvalid = static_cast<NTSTATUS>(0xC0000033u);
constexpr NTSTATUS kStatusFileLockConflict = static_cast<NTSTATUS>(0xC0000054u);
constexpr NTSTATUS kStatusLockNotGranted = static_cast<NTSTATUS>(0xC0000055u);
constexpr NTSTATUS kStatusRangeNotLocked = static_cast<NTSTATUS>(0xC000007Eu);

struct PendingPipeListen {
    PendingUserWrite iosb;
    std::shared_ptr<NtObject> event;
    std::shared_ptr<NtObject> queue;
    std::weak_ptr<NtObject> server;
    uint64_t key = 0;
    uint64_t apc_context = 0;
};

void complete_pipe_listen(const std::shared_ptr<PendingPipeListen>& req, NTSTATUS status,
    ULONG_PTR info = 0) {
    if (!req) return;
    IO_STATUS_BLOCK io{};
    io.Status = status;
    io.Information = info;
    req->iosb.put(&io, sizeof(io));
    const uint64_t teb = kernel_launch_config().main_teb_addr;
    if (req->event) signal_local_event(req->event, teb);
    auto server = req->server.lock();
    {
        std::lock_guard lock(global_sync_mutex());
        if (req->event && req->event->pending_io) --req->event->pending_io;
        if (req->queue && req->queue->pending_io) --req->queue->pending_io;
        if (server) {
            if (server->pending_io) --server->pending_io;
            server->signaled = true;
        }
    }
    notify_all_sync_waiters();
    if (req->queue) {
        post_io_completion(req->queue, {req->key, req->apc_context, status, info}, teb);
    }
}

struct NamedPipeInstance {
    std::string key;
    uint32_t pipe_type = 0;
    uint32_t read_mode = 0;
    uint32_t completion_mode = 0;
    int pending_peer_fd = -1;
    bool connected = false;
    std::shared_ptr<PendingPipeListen> listen;

    ~NamedPipeInstance() {
        if (pending_peer_fd >= 0) ::close(pending_peer_fd);
    }
};

struct NamedPipeFile final : NtObject {
    std::shared_ptr<NamedPipeInstance> pipe;
    bool server = false;
    uint32_t pipe_type = 0;
    uint32_t read_mode = 0;
    uint32_t completion_mode = 0;
};

std::mutex g_named_pipe_mutex;
std::unordered_map<std::string, std::vector<std::weak_ptr<NamedPipeInstance>>> g_named_pipes;

void pipe_on_close(NtObject* raw) {
    auto* pf = static_cast<NamedPipeFile*>(raw);
    if (!pf->server || !pf->pipe) return;
    std::shared_ptr<PendingPipeListen> pending;
    {
        std::lock_guard lock(g_named_pipe_mutex);
        pending = std::move(pf->pipe->listen);
    }
    if (pending) complete_pipe_listen(pending, kStatusCancelled);
}

enum class PipePathMatch { None, Invalid, Valid };

PipePathMatch named_pipe_path(const OBJECT_ATTRIBUTES* oa, std::string name, std::string& key) {
    if (oa && oa->RootDirectory) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (root && root->type == NtObjectType::CmApi) return PipePathMatch::None;
        if (root && !root->name.empty()) {
            std::string base = root->name;
            if (base.back() != '\\' && base.back() != '/' &&
                !name.empty() && name.front() != '\\' && name.front() != '/') base.push_back('\\');
            name = base + name;
        }
    }
    constexpr std::string_view prefixes[] = {
        "\\??\\pipe\\", "\\DosDevices\\pipe\\", "\\pipe\\", "\\Device\\NamedPipe\\"
    };
    std::string_view sv(name);
    for (auto prefix : prefixes) {
        if (sv.size() < prefix.size() ||
            !ObjectManager::equal_name_ci(sv.substr(0, prefix.size()), prefix))
            continue;
        auto rest = sv.substr(prefix.size());
        if (rest.empty() || rest.front() == '\\' || rest.back() == '\\')
            return PipePathMatch::Invalid;
        key.clear();
        key.reserve(rest.size());
        for (char c : rest) {
            const auto ch = static_cast<unsigned char>(c);
            if (ch < 0x20 || c == '/') return PipePathMatch::Invalid;
            key.push_back(static_cast<char>(std::tolower(ch)));
        }
        return PipePathMatch::Valid;
    }
    return PipePathMatch::None;
}

std::shared_ptr<NtObject> open_named_pipe(const std::string& nt_path, const std::string& key,
    ULONG access, ULONG options, NTSTATUS& status) {
    std::shared_ptr<PendingPipeListen> pending;
    std::shared_ptr<NtObject> result;
    {
        std::lock_guard lock(g_named_pipe_mutex);
        auto it = g_named_pipes.find(key);
        if (it == g_named_pipes.end()) {
            status = STATUS_OBJECT_NAME_NOT_FOUND;
            return nullptr;
        }
        bool had_instance = false;
        for (auto& entry : it->second) {
            auto instance = entry.lock();
            if (!instance) continue;
            had_instance = true;
            if (instance->connected || instance->pending_peer_fd < 0) continue;
            const int fd = ::dup(instance->pending_peer_fd);
            if (fd < 0) {
                status = kStatusInsufficientResources;
                return nullptr;
            }
            ::close(instance->pending_peer_fd);
            instance->pending_peer_fd = -1;
            instance->connected = true;
            pending = std::move(instance->listen);

            auto obj = std::make_shared<NamedPipeFile>();
            obj->type = NtObjectType::Pipe;
            obj->fd = fd;
            obj->name = nt_path;
            obj->file_access = access;
            obj->file_synchronous = (options & 0x30u) != 0;
            obj->close_fd_on_destroy = true;
            obj->directory_io = std::make_unique<DirectoryIo>();
            obj->directory_io->options = options;
            obj->directory_io->on_close.store(pipe_on_close);
            obj->pipe = instance;
            obj->server = false;
            obj->pipe_type = instance->pipe_type;
            obj->read_mode = instance->read_mode;
            obj->completion_mode = instance->completion_mode;
            result = obj;
            break;
        }
        if (!result) {
            status = had_instance ? kStatusPipeBusy : STATUS_OBJECT_NAME_NOT_FOUND;
            return nullptr;
        }
        status = STATUS_SUCCESS;
    }
    if (pending) complete_pipe_listen(pending, STATUS_SUCCESS);
    return result;
}

// Linux merges adjacent locks on an open file description. Keep the NT
// boundaries and keys so an unlock must match one original request.
struct ByteLock {
    int64_t start;
    int64_t length;
    ULONG key;
    bool exclusive;

    bool overlaps(int64_t offset, int64_t size) const {
        return start < offset + size && offset < start + length;
    }
};

struct DiskFile final : NtObject {
    bool regular = false;
    bool synchronous = false;
    std::mutex mutex;
    std::vector<ByteLock> locks;
};

NTSTATUS file_lock_error(int error) {
    switch (error) {
    case EACCES:
    case EAGAIN: return kStatusLockNotGranted;
    case EBADF: return STATUS_ACCESS_DENIED;
    case ENOLCK: return kStatusInsufficientResources;
    case EINVAL:
    case ENOSYS:
    case EOPNOTSUPP: return STATUS_NOT_SUPPORTED;
    case EINTR: return kStatusCancelled;
    default: return STATUS_UNSUCCESSFUL;
    }
}

NTSTATUS complete_file_status(IO_STATUS_BLOCK* iosb, NTSTATUS status) {
    if (iosb) {
        IO_STATUS_BLOCK result{};
        result.Status = status;
        std::memcpy(iosb, &result, sizeof(result));
    }
    return status;
}

NTSTATUS check_io_locks(const TrapFrame& tf, DiskFile& file, const int64_t* offset,
    ULONG size, bool write) {
    const int64_t start = offset && *offset >= 0 ? *offset : ::lseek(file.fd, 0, SEEK_CUR);
    if (start < 0 || start > INT64_MAX - size) return STATUS_INVALID_PARAMETER;
    // OFD_GETLK excludes locks held by this open, including its duplicates.
    // Shared locks prohibit even the owner from writing the locked bytes.
    for (const auto& lock : file.locks) {
        if (!lock.overlaps(start, size)) continue;
        if (!lock.exclusive) {
            if (write) return kStatusFileLockConflict;
            continue;
        }
        const auto* key = reinterpret_cast<const ULONG*>(arg_at(tf, 8));
        if (key && !readable_user_buffer(key, sizeof(*key))) return STATUS_ACCESS_VIOLATION;
        if (lock.key != (key ? *key : 0)) return kStatusFileLockConflict;
    }
    struct flock probe{};
    probe.l_type = write ? F_WRLCK : F_RDLCK;
    probe.l_whence = SEEK_SET;
    probe.l_start = start;
    probe.l_len = size;
    if (::fcntl(file.fd, F_OFD_GETLK, &probe) < 0) return file_lock_error(errno);
    return probe.l_type == F_UNLCK ? STATUS_SUCCESS : kStatusFileLockConflict;
}

NTSTATUS sys_NtWriteFile(TrapFrame& tf) {
    HANDLE file_handle = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    const auto* buffer = reinterpret_cast<const void*>(arg_at(tf, 5));
    ULONG length = static_cast<ULONG>(arg_at(tf, 6));
    auto* byte_offset = reinterpret_cast<const int64_t*>(arg_at(tf, 7));
    const auto* key = reinterpret_cast<const ULONG*>(arg_at(tf, 8));

    ULONG access = 0;
    auto obj = ObjectManager::instance().get(file_handle, &access);
    if (!obj || obj->fd < 0) return STATUS_INVALID_HANDLE;
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
    if (dynamic_cast<DiskFile*>(obj.get()) != nullptr || obj->type == NtObjectType::Pipe) {
        if (!(access & 0x6u)) return STATUS_ACCESS_DENIED;
    }
    if (byte_offset && !readable_user_buffer(byte_offset, sizeof(*byte_offset)))
        return STATUS_ACCESS_VIOLATION;
    int64_t offset_value = 0;
    if (byte_offset) std::memcpy(&offset_value, byte_offset, sizeof(offset_value));
    const int64_t* offset_ptr = byte_offset ? &offset_value : nullptr;
    if (byte_offset && (offset_value < 0 ||
        (length && offset_value > INT64_MAX - static_cast<int64_t>(length))))
        return STATUS_INVALID_PARAMETER;
    if (length && (!buffer || !readable_user_buffer(buffer, length)))
        return STATUS_ACCESS_VIOLATION;
    if (key && !readable_user_buffer(key, sizeof(*key))) return STATUS_ACCESS_VIOLATION;

    std::unique_lock<std::mutex> guard;
    if (auto* file = dynamic_cast<DiskFile*>(obj.get()); file && file->regular && length) {
        guard = std::unique_lock(file->mutex);
        const auto status = check_io_locks(tf, *file, offset_ptr, length, true);
        if (status != STATUS_SUCCESS) return complete_file_status(iosb, status);
    }

    ssize_t written = 0;
    if (obj->type == NtObjectType::Pipe) {
        written = ::send(obj->fd, buffer, length, MSG_NOSIGNAL);
    } else if (offset_ptr && obj->type == NtObjectType::File) {
        written = ::pwrite(obj->fd, buffer, length, static_cast<off_t>(offset_value));
    } else {
        written = ::write(obj->fd, buffer, length);
    }

    if (written < 0) {
        const NTSTATUS status = (obj->type == NtObjectType::Pipe &&
            (errno == EPIPE || errno == ECONNRESET)) ? kStatusPipeBroken : STATUS_UNSUCCESSFUL;
        iosb->Status = status;
        iosb->Information = 0;
        return status;
    }

    iosb->Status = STATUS_SUCCESS;
    iosb->Information = static_cast<ULONG_PTR>(written);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReadFile(TrapFrame& tf) {
    HANDLE file_handle = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    void* buffer = reinterpret_cast<void*>(arg_at(tf, 5));
    ULONG length = static_cast<ULONG>(arg_at(tf, 6));
    auto* byte_offset = reinterpret_cast<const int64_t*>(arg_at(tf, 7));
    const auto* key = reinterpret_cast<const ULONG*>(arg_at(tf, 8));

    ULONG access = 0;
    auto obj = ObjectManager::instance().get(file_handle, &access);
    if (!obj || obj->fd < 0) return STATUS_INVALID_HANDLE;
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
    if (dynamic_cast<DiskFile*>(obj.get()) != nullptr || obj->type == NtObjectType::Pipe) {
        if (!(access & 0x1u)) return STATUS_ACCESS_DENIED;
    }
    if (byte_offset && !readable_user_buffer(byte_offset, sizeof(*byte_offset)))
        return STATUS_ACCESS_VIOLATION;
    int64_t offset_value = 0;
    if (byte_offset) std::memcpy(&offset_value, byte_offset, sizeof(offset_value));
    const int64_t* offset_ptr = byte_offset ? &offset_value : nullptr;
    if (byte_offset && (offset_value < 0 ||
        (length && offset_value > INT64_MAX - static_cast<int64_t>(length))))
        return STATUS_INVALID_PARAMETER;
    if (length && (!buffer || !writable_user_buffer(buffer, length)))
        return STATUS_ACCESS_VIOLATION;
    if (key && !readable_user_buffer(key, sizeof(*key))) return STATUS_ACCESS_VIOLATION;

    std::unique_lock<std::mutex> guard;
    if (auto* file = dynamic_cast<DiskFile*>(obj.get()); file && file->regular && length) {
        guard = std::unique_lock(file->mutex);
        const auto status = check_io_locks(tf, *file, offset_ptr, length, false);
        if (status != STATUS_SUCCESS) return complete_file_status(iosb, status);
    }

    ssize_t nread = 0;
    if (obj->type == NtObjectType::Pipe) {
        nread = ::recv(obj->fd, buffer, length, 0);
    } else if (offset_ptr && obj->type == NtObjectType::File) {
        nread = ::pread(obj->fd, buffer, length, static_cast<off_t>(offset_value));
    } else {
        nread = ::read(obj->fd, buffer, length);
    }

    if (nread < 0) {
        const NTSTATUS status = (obj->type == NtObjectType::Pipe &&
            (errno == EPIPE || errno == ECONNRESET)) ? kStatusPipeBroken : STATUS_UNSUCCESSFUL;
        iosb->Status = status;
        iosb->Information = 0;
        return status;
    }
    if (nread == 0 && length > 0) {
        const NTSTATUS status = obj->type == NtObjectType::Pipe
            ? kStatusPipeBroken : STATUS_END_OF_FILE;
        iosb->Status = status;
        iosb->Information = 0;
        return status;
    }

    iosb->Status = STATUS_SUCCESS;
    iosb->Information = static_cast<ULONG_PTR>(nread);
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

NTSTATUS share_file(const std::shared_ptr<DiskFile>& file, ULONG share, ULONG disp, ULONG& info) {
    struct stat st{};
    if (::fstat(file->fd, &st) < 0) return STATUS_INVALID_HANDLE;
    if (S_ISDIR(st.st_mode)) file->directory_io = std::make_unique<DirectoryIo>();
    if (!S_ISREG(st.st_mode)) return STATUS_SUCCESS;
    file->regular = true;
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

NTSTATUS publish_file(HANDLE* out, IO_STATUS_BLOCK* iosb, std::shared_ptr<DiskFile> file,
    ULONG share, ULONG info, ULONG disp, ULONG options) {
    const NTSTATUS status = share_file(file, share, disp, info);
    file->synchronous = (options & 0x30u) != 0;
    file->file_synchronous = file->synchronous;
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
    bool is_notify = false;
    uint64_t notify_reg_id = 0;
    std::u16string ids;
};

NTSTATUS open_cm_api(const TrapFrame& tf, const OBJECT_ATTRIBUTES& oa,
    const std::string& name, bool create) {
    const bool is_notify = (name == "\\Device\\DeviceApi\\CMNotify");
    if (name != "\\Device\\DeviceApi\\CMApi" && !is_notify) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [DeviceApi] unsupported path '%s' access=0x%x attrs=0x%x\n",
                name.c_str(), static_cast<ULONG>(arg_at(tf, 1)), oa.Attributes);
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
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
    obj->is_notify = is_notify;
    if (!is_notify && !RegistryManager::instance().persisted_device_ids(obj->ids))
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
    (void)probe;
    auto* source = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!source) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(source, sizeof(oa))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&oa, source, sizeof(oa));
    const auto* str = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!str) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(str, sizeof(*str))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us;
    std::memcpy(&us, str, sizeof(us));
    if (us.Length && (!us.Buffer || !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length)))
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
    if (!writable_user_buffer(handle_out, sizeof(*handle_out))) return STATUS_ACCESS_VIOLATION;
    if (iosb && !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
    std::string nt_path;
    const bool probe = access == 0x80000000u &&
        disp == 1 && !create_opts && !static_cast<ULONG>(arg_at(tf, 6));
    const NTSTATUS status = file_open_name(tf, probe, attributes, nt_path);
    if (status != STATUS_SUCCESS) return status;
    if (device_api_path(nt_path)) return open_cm_api(tf, *oa, nt_path, true);
    {
        std::string pipe_key;
        const auto match = named_pipe_path(oa, nt_path, pipe_key);
        if (match == PipePathMatch::Invalid) return kStatusObjectNameInvalid;
        if (match == PipePathMatch::Valid) {
            NTSTATUS pipe_status = STATUS_SUCCESS;
            auto pipe = open_named_pipe(nt_path, pipe_key, access, create_opts, pipe_status);
            if (!pipe) {
                if (iosb) { iosb->Status = pipe_status; iosb->Information = 0; }
                return pipe_status;
            }
            *handle_out = ObjectManager::instance().insert(std::move(pipe), access);
            if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 1; }
            return STATUS_SUCCESS;
        }
    }

    if (nt_path == "\\Device\\CNG" || nt_path == "\\Device\\KsecDD") {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::File;
        obj->fd = ::open("/dev/urandom", O_RDONLY);
        obj->name = nt_path;
        obj->file_synchronous = (create_opts & 0x30u) != 0;
        obj->directory_io = std::make_unique<DirectoryIo>();
        obj->directory_io->options = create_opts;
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

    auto obj = std::make_shared<DiskFile>();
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
    if (!writable_user_buffer(handle_out, sizeof(*handle_out))) return STATUS_ACCESS_VIOLATION;
    if (iosb && !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
    std::string nt_path;
    const bool probe = access == 0x80000000u &&
        !static_cast<ULONG>(arg_at(tf, 4)) && !static_cast<ULONG>(arg_at(tf, 5));
    const NTSTATUS status = file_open_name(tf, probe, attributes, nt_path);
    if (status != STATUS_SUCCESS) return status;
    if (device_api_path(nt_path)) return open_cm_api(tf, *oa, nt_path, false);
    {
        std::string pipe_key;
        const auto match = named_pipe_path(oa, nt_path, pipe_key);
        if (match != PipePathMatch::None) {
            if (match == PipePathMatch::Invalid) return kStatusObjectNameInvalid;
            NTSTATUS pipe_status = STATUS_SUCCESS;
            auto pipe = open_named_pipe(nt_path, pipe_key, access,
                static_cast<ULONG>(arg_at(tf, 5)), pipe_status);
            if (!pipe) {
                if (iosb) { iosb->Status = pipe_status; iosb->Information = 0; }
                return pipe_status;
            }
            *handle_out = ObjectManager::instance().insert(std::move(pipe), access);
            if (iosb) { iosb->Status = STATUS_SUCCESS; iosb->Information = 1; }
            return STATUS_SUCCESS;
        }
    }

    if (nt_path == "\\Device\\CNG" || nt_path == "\\Device\\KsecDD") {
        const ULONG open_opts = static_cast<ULONG>(arg_at(tf, 5));
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::File;
        obj->fd = ::open("/dev/urandom", O_RDONLY);
        obj->name = nt_path;
        obj->file_synchronous = (open_opts & 0x30u) != 0;
        obj->directory_io = std::make_unique<DirectoryIo>();
        obj->directory_io->options = open_opts;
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

    auto obj = std::make_shared<DiskFile>();
    obj->type = NtObjectType::File;
    obj->fd = fd;
    obj->name = nt_path;
    obj->host_path = host_path;
    obj->file_access = access;
    const ULONG share = static_cast<ULONG>(arg_at(tf, 4));
    return publish_file(handle_out, iosb, std::move(obj), share, 1, 1, static_cast<ULONG>(arg_at(tf, 5)));
}

NTSTATUS nt_query_attributes_file(TrapFrame& tf, std::string& host_path) {
    struct FILE_BASIC_INFORMATION {
        uint64_t CreationTime;
        uint64_t LastAccessTime;
        uint64_t LastWriteTime;
        uint64_t ChangeTime;
        ULONG FileAttributes;
        ULONG Padding;
    };
    auto* oa_ptr = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!oa_ptr || !info) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr))) return STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, oa_ptr, sizeof(oa));
    if (!oa.ObjectName) return STATUS_INVALID_PARAMETER;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, ustr, sizeof(us));
    if (us.Length && !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(info, sizeof(FILE_BASIC_INFORMATION))) return STATUS_ACCESS_VIOLATION;

    std::string nt_path = NtVfs::utf16_to_utf8(us);
    if (nt_path.find('*') != std::string::npos || nt_path.find('?') != std::string::npos) {
        size_t check_from = (nt_path.rfind("\\??\\", 0) == 0) ? 4 : 0;
        if (nt_path.find('*', check_from) != std::string::npos ||
            nt_path.find('?', check_from) != std::string::npos) {
            return static_cast<NTSTATUS>(0xC0000033u);
        }
    }
    if (!resolve_oa_path(&oa, nt_path, host_path)) {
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
    auto* oa_ptr = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* info = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    if (!oa_ptr || !info) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr))) return STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, oa_ptr, sizeof(oa));
    if (!oa.ObjectName) return STATUS_INVALID_PARAMETER;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, ustr, sizeof(us));
    if (us.Length && !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(info, sizeof(FILE_NETWORK_OPEN_INFORMATION))) return STATUS_ACCESS_VIOLATION;

    std::string nt_path = NtVfs::utf16_to_utf8(us);
    if (nt_path.find('*') != std::string::npos || nt_path.find('?') != std::string::npos) {
        size_t check_from = (nt_path.rfind("\\??\\", 0) == 0) ? 4 : 0;
        if (nt_path.find('*', check_from) != std::string::npos ||
            nt_path.find('?', check_from) != std::string::npos) {
            return static_cast<NTSTATUS>(0xC0000033u);
        }
    }
    if (!resolve_oa_path(&oa, nt_path, host_path)) {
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

NTSTATUS sys_NtCreateNamedPipeFile(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(handle_out, sizeof(*handle_out))) return STATUS_ACCESS_VIOLATION;
    if (iosb && !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;

    OBJECT_ATTRIBUTES oa{};
    std::string nt_path;
    const NTSTATUS parse = file_open_name(tf, true, oa, nt_path);
    if (parse != STATUS_SUCCESS) return parse;
    std::string key;
    if (named_pipe_path(&oa, nt_path, key) != PipePathMatch::Valid)
        return kStatusObjectNameInvalid;

    ULONG disp = static_cast<ULONG>(arg_at(tf, 5));
    ULONG options = static_cast<ULONG>(arg_at(tf, 6));
    ULONG pipe_type = static_cast<ULONG>(arg_at(tf, 7));
    ULONG read_mode = static_cast<ULONG>(arg_at(tf, 8));
    ULONG completion_mode = static_cast<ULONG>(arg_at(tf, 9));
    ULONG max_instances = static_cast<ULONG>(arg_at(tf, 10));
    ULONG inbound_quota = static_cast<ULONG>(arg_at(tf, 11));
    ULONG outbound_quota = static_cast<ULONG>(arg_at(tf, 12));

    if (disp != 2 && disp != 3) return STATUS_INVALID_PARAMETER;
    if ((pipe_type & ~3u) || read_mode > 1 || completion_mode > 1 || max_instances == 0)
        return STATUS_INVALID_PARAMETER;
    constexpr ULONG supported_options =
        0x30u | 0x2u | 0x4u | 0x8u | 0x800u | 0x1000u | 0x20000u | 0x40000u;
    if (options & ~supported_options) {
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "[NamedPipe] unsupported create options=0x%x\n", options);
        return STATUS_NOT_SUPPORTED;
    }

    int pair[2] = {-1, -1};
    const int sock_type = (pipe_type & 1u) ? SOCK_SEQPACKET : SOCK_STREAM;
    if (::socketpair(AF_UNIX, sock_type | SOCK_CLOEXEC, 0, pair) != 0)
        return kStatusInsufficientResources;

    std::shared_ptr<NamedPipeInstance> instance;
    {
        std::lock_guard lock(g_named_pipe_mutex);
        auto& list = g_named_pipes[key];
        std::erase_if(list, [](const std::weak_ptr<NamedPipeInstance>& entry) {
            return entry.expired();
        });
        if (max_instances != 0xFFFFFFFFu && list.size() >= max_instances) {
            ::close(pair[0]);
            ::close(pair[1]);
            return kStatusPipeBusy;
        }
        instance = std::make_shared<NamedPipeInstance>();
        instance->key = key;
        instance->pipe_type = pipe_type;
        instance->read_mode = read_mode;
        instance->completion_mode = completion_mode;
        instance->pending_peer_fd = pair[1];
        list.push_back(instance);
    }

    auto obj = std::make_shared<NamedPipeFile>();
    obj->type = NtObjectType::Pipe;
    obj->fd = pair[0];
    obj->name = nt_path;
    obj->file_access = access;
    obj->file_synchronous = (options & 0x30u) != 0;
    obj->close_fd_on_destroy = true;
    obj->directory_io = std::make_unique<DirectoryIo>();
    obj->directory_io->options = options;
    obj->directory_io->on_close.store(pipe_on_close);
    obj->pipe = instance;
    obj->server = true;
    obj->pipe_type = pipe_type;
    obj->read_mode = read_mode;
    obj->completion_mode = completion_mode;

    *handle_out = ObjectManager::instance().insert(std::move(obj), access);
    if (iosb) {
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 1;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[NamedPipe] create '%s' access=0x%x disp=%u opts=0x%x type=%u read=%u comp=%u "
            "max=%u in=%u out=%u\n",
            nt_path.c_str(), access, disp, options, pipe_type, read_mode,
            completion_mode, max_instances, inbound_quota, outbound_quota);
    }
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
    if (offset > 0xFFFFFFFFu - sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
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
    if (!buf || !writable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;
    if (iosb && !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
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
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;

    if (info_cls == 4) {
        if (buf_len < 40) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        struct { uint64_t c, a, w, ch; ULONG attr, pad; } fbi{
            timespec_to_filetime(st.st_ctim), timespec_to_filetime(st.st_atim),
            timespec_to_filetime(st.st_mtim), timespec_to_filetime(st.st_mtim),
            stat_to_file_attrs(st), 0
        };
        std::memcpy(buf, &fbi, sizeof(fbi));
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(fbi);
        return STATUS_SUCCESS;
    }
    if (info_cls == 5) {
        if (buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        struct { uint64_t alloc, eof; ULONG links; BOOLEAN del, dir; uint16_t pad; } fsi{
            (static_cast<uint64_t>(st.st_size) + 4095ULL) & ~4095ULL,
            static_cast<uint64_t>(st.st_size),
            static_cast<ULONG>(st.st_nlink),
            0, static_cast<BOOLEAN>(S_ISDIR(st.st_mode) ? 1 : 0), 0
        };
        std::memcpy(buf, &fsi, sizeof(fsi));
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(fsi);
        return STATUS_SUCCESS;
    }
    if (info_cls == 6 || info_cls == 35) {
        if (buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        if (info_cls == 6) {
            const uint64_t file_id = static_cast<uint64_t>(st.st_ino);
            std::memcpy(buf, &file_id, sizeof(file_id));
        } else {
            const ULONG attributes[2] = {stat_to_file_attrs(st), 0};
            std::memcpy(buf, attributes, sizeof(attributes));
        }
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 8;
        return STATUS_SUCCESS;
    }
    if (info_cls == 9) return query_file_name(*obj, buf, buf_len, 0, iosb);
    if (info_cls == 14) {
        if (buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        off_t pos = ::lseek(obj->fd, 0, SEEK_CUR);
        if (pos < 0) return errno == ESPIPE ? STATUS_INVALID_PARAMETER : STATUS_UNSUCCESSFUL;
        uint64_t p = static_cast<uint64_t>(pos);
        std::memcpy(buf, &p, sizeof(p));
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(p);
        return STATUS_SUCCESS;
    }
    if (info_cls == 18) {
        if (buf_len < 100) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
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
    if (info_cls == 41) {
        if (buf_len < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        ULONG flags = obj->file_comp_flags & 0x3u;
        std::memcpy(buf, &flags, sizeof(flags));
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(flags);
        return STATUS_SUCCESS;
    }
    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtQueryInformationFile class %u not implemented\n", info_cls);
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
    if (!buf || !readable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;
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
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;

    if (info_cls == 13) {
        if (buf_len != sizeof(BOOLEAN)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        BOOLEAN remove = 0;
        std::memcpy(&remove, buf, sizeof(remove));
        if (!(access & 0x10000u)) return STATUS_ACCESS_DENIED;
        NTSTATUS status = STATUS_SUCCESS;
        if (remove) status = unlink_posix_file(*obj, access);
        if (status == STATUS_SUCCESS) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 0;
        }
        return status;
    }

    if (info_cls == 65) {
        const NTSTATUS status = rename_file(*obj, access, buf, buf_len);
        if (status == STATUS_SUCCESS) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 0;
        }
        return status;
    }

    if (info_cls == 30) {
        if (!obj->directory_io) {
            static std::atomic<bool> reported{false};
            if (!reported.exchange(true))
                std::fprintf(stderr, "[ntkernel] NtSetInformationFile class 30 non-directory not implemented\n");
            return STATUS_NOT_IMPLEMENTED;
        }
        struct Association { HANDLE port; uint64_t key; };
        if (buf_len != sizeof(Association)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        Association association;
        std::memcpy(&association, buf, sizeof(association));
        auto port = ObjectManager::instance().get(association.port);
        if (!port || port->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;
        auto& io = *obj->directory_io;
        std::lock_guard lock(io.mutex);
        if ((io.options & 0x30u) || io.queue) return STATUS_INVALID_PARAMETER;
        io.queue = port;
        io.key = association.key;
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }

    if (info_cls == 64) {
        constexpr ULONG posix_delete = 3u;
        if (buf_len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        ULONG flags;
        std::memcpy(&flags, buf, sizeof(flags));
        if (flags != posix_delete) {
            static std::atomic<bool> reported{false};
            if (!reported.exchange(true))
                std::fprintf(stderr, "[ntkernel] NtSetInformationFile class 64 flags 0x%x not supported\n", flags);
            return STATUS_NOT_SUPPORTED;
        }
        const NTSTATUS status = unlink_posix_file(*obj, access);
        if (status == STATUS_SUCCESS) {
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 0;
        }
        return status;
    }

    if (info_cls == 14) {
        if (buf_len != sizeof(int64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        int64_t new_pos = 0;
        std::memcpy(&new_pos, buf, sizeof(new_pos));
        if (new_pos < 0) return STATUS_INVALID_PARAMETER;
        if (::lseek(obj->fd, static_cast<off_t>(new_pos), SEEK_SET) < 0)
            return errno == ESPIPE ? STATUS_INVALID_PARAMETER : STATUS_UNSUCCESSFUL;
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }

    if (info_cls == 19 || info_cls == 20) {
        if (buf_len < sizeof(int64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, sizeof(int64_t))) return STATUS_ACCESS_VIOLATION;
        if ((share_access(access) & 2) == 0) return STATUS_ACCESS_DENIED;
        int64_t new_size = 0;
        std::memcpy(&new_size, buf, sizeof(new_size));
        if (new_size < 0) return STATUS_INVALID_PARAMETER;
        bool need_trunc = (info_cls == 20);
        if (info_cls == 19) {
            struct stat st{};
            if (::fstat(obj->fd, &st) == 0 && new_size < st.st_size) need_trunc = true;
        }
        if (need_trunc && ::ftruncate(obj->fd, static_cast<off_t>(new_size)) < 0) {
            if (errno == ENOSPC || errno == EDQUOT) return STATUS_DISK_FULL;
            if (errno == EACCES || errno == EBADF) return STATUS_ACCESS_DENIED;
            return STATUS_INVALID_PARAMETER;
        }
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }

    if (info_cls == 41) {
        if (buf_len < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        if (obj->file_synchronous) return STATUS_INVALID_PARAMETER;
        ULONG flags = 0;
        std::memcpy(&flags, buf, sizeof(flags));
        if (flags & 0x2u) {
            std::lock_guard sync(global_sync_mutex());
            obj->signaled = false;
        }
        obj->file_comp_flags |= flags & 0x7u;
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }
    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtSetInformationFile class %u not implemented\n", info_cls);
    return STATUS_INVALID_INFO_CLASS;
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

    size_t hdr_size = 0;
    size_t name_len_off = 60;
    switch (info_cls) {
        case 1: hdr_size = 64; name_len_off = 60; break;
        case 2: hdr_size = 68; name_len_off = 60; break;
        case 3: hdr_size = 94; name_len_off = 60; break;
        case 12: hdr_size = 12; name_len_off = 8; break;
        case 37: hdr_size = 104; name_len_off = 60; break;
        case 38: hdr_size = 80; name_len_off = 60; break;
        default: {
            static std::atomic<uint64_t> reported{0};
            const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
            if (!(reported.fetch_or(bit) & bit))
                std::fprintf(stderr, "[ntkernel] NtQueryDirectoryFile class %u not implemented\n", info_cls);
            return STATUS_INVALID_INFO_CLASS;
        }
    }
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;

    std::string pattern = "*";
    if (file_name_filter) {
        if (!readable_user_buffer(file_name_filter, sizeof(*file_name_filter)))
            return STATUS_ACCESS_VIOLATION;
        UNICODE_STRING filter{};
        std::memcpy(&filter, file_name_filter, sizeof(filter));
        if (filter.Length && (!filter.Buffer ||
            !readable_user_buffer(reinterpret_cast<const void*>(filter.Buffer), filter.Length)))
            return STATUS_ACCESS_VIOLATION;
        pattern = NtVfs::utf16_to_utf8(filter);
    }
    if (buf_len < hdr_size) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;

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
        iosb->Status = STATUS_NO_MORE_FILES;
        iosb->Information = 0;
        return report(STATUS_NO_MORE_FILES);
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
            if (!used) {
                iosb->Status = STATUS_BUFFER_OVERFLOW;
                iosb->Information = 0;
                return report(STATUS_BUFFER_OVERFLOW);
            }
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

    iosb->Status = STATUS_SUCCESS;
    iosb->Information = used;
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
    if (!ObjectManager::instance().get(h)) return STATUS_INVALID_HANDLE;
    if (qflags & ~0x03u) {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (qflags & 63);
        if (!(reported.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtQueryDirectoryFileEx flags 0x%x not supported\n", qflags);
        return STATUS_NOT_SUPPORTED;
    }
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
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
    if (obj->type == NtObjectType::CmApi) return STATUS_INVALID_DEVICE_REQUEST;

    if (info_cls == 1) {
        const char* label = "winDroid";
        const ULONG label_bytes = 8 * 2;
        const ULONG needed = 18 + label_bytes;
        if (buf_len < needed) return STATUS_BUFFER_OVERFLOW;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        ULONG serial = 0x20261214u;
        std::memcpy(buf + 8, &serial, 4);
        std::memcpy(buf + 12, &label_bytes, 4);
        for (size_t i = 0; i < 8; ++i) {
            uint16_t ch = static_cast<uint8_t>(label[i]);
            std::memcpy(buf + 18 + i * 2, &ch, 2);
        }
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = needed;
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
            if (buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
            if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
            struct { uint64_t total, avail; ULONG spau, bps; } fsi{ total_units, free_units, 8, 512 };
            std::memcpy(buf, &fsi, 24);
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 24;
            return STATUS_SUCCESS;
        } else {
            if (buf_len < 32) return STATUS_INFO_LENGTH_MISMATCH;
            if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
            struct { uint64_t total, caller_avail, actual_avail; ULONG spau, bps; } ffsi{
                total_units, free_units, free_units, 8, 512
            };
            std::memcpy(buf, &ffsi, 32);
            iosb->Status = STATUS_SUCCESS;
            iosb->Information = 32;
            return STATUS_SUCCESS;
        }
    }
    if (info_cls == 11) {
        struct SectorSizeInfo {
            ULONG logical_bps;
            ULONG physical_atomicity;
            ULONG physical_perf;
            ULONG effective_atomicity;
            ULONG flags;
            ULONG sector_align_off;
            ULONG partition_align_off;
        } out{512, 4096, 4096, 4096, 3, 0, 0};
        if (buf_len < sizeof(out)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(buf, &out, sizeof(out));
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(out);
        return STATUS_SUCCESS;
    }
    if (info_cls == 4) {
        if (buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        ULONG dev[2] = {
            (obj->type == NtObjectType::Console) ? 0x00000050u : 0x00000007u /*FILE_DEVICE_DISK*/,
            0x00000020u
        };
        std::memcpy(buf, dev, 8);
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 8;
        return STATUS_SUCCESS;
    }
    if (info_cls == 5) {
        const char* fsname = "NTFS";
        const ULONG fs_bytes = 4 * 2;
        const ULONG needed = 12 + fs_bytes;
        if (buf_len < needed) return STATUS_BUFFER_OVERFLOW;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        ULONG hdr[3] = { 0x00000003u, 255u, fs_bytes };
        std::memcpy(buf, hdr, 12);
        for (size_t i = 0; i < 4; ++i) {
            uint16_t ch = static_cast<uint8_t>(fsname[i]);
            std::memcpy(buf + 12 + i * 2, &ch, 2);
        }
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = needed;
        return STATUS_SUCCESS;
    }
    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtQueryVolumeInformationFile class %u not implemented\n", info_cls);
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtFsControlFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    HANDLE event = arg_at(tf, 1);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    ULONG code = static_cast<ULONG>(arg_at(tf, 5));
    const auto* in_buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    ULONG in_len = static_cast<ULONG>(arg_at(tf, 7));
    const auto* out_buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 8));
    ULONG out_len = static_cast<ULONG>(arg_at(tf, 9));
    auto obj = ObjectManager::instance().get(h);
    std::shared_ptr<NtObject> ev;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    auto pipe_control = [&] {
        auto* pf = static_cast<NamedPipeFile*>(obj.get());
        if (code != 0x00110008u) return STATUS_NOT_SUPPORTED;
        if (!pf->server || !pf->pipe) return STATUS_INVALID_DEVICE_REQUEST;
        if (in_len && (!in_buf || !readable_user_buffer(in_buf, in_len)))
            return STATUS_ACCESS_VIOLATION;
        if (out_len && (!out_buf || !writable_user_buffer(out_buf, out_len)))
            return STATUS_ACCESS_VIOLATION;
        auto req = std::make_shared<PendingPipeListen>();
        NTSTATUS result = req->iosb.bind(iosb, sizeof(*iosb));
        if (result == STATUS_SUCCESS) {
            req->event = ev;
            req->server = obj;
            req->apc_context = arg_at(tf, 3);
            if (obj->directory_io) {
                std::lock_guard lock(obj->directory_io->mutex);
                req->queue = obj->directory_io->queue;
                req->key = obj->directory_io->key;
            }
            {
                std::lock_guard lock(g_named_pipe_mutex);
                auto& pipe = *pf->pipe;
                if (pipe.listen) {
                    result = kStatusPipeListening;
                } else if (pipe.connected) {
                    result = kStatusPipeConnected;
                } else {
                    {
                        std::lock_guard sync(global_sync_mutex());
                        ++obj->pending_io;
                        if (req->event) ++req->event->pending_io;
                        if (req->queue) ++req->queue->pending_io;
                    }
                    IO_STATUS_BLOCK io{};
                    io.Status = STATUS_PENDING;
                    io.Information = 0;
                    if (req->iosb.put(&io, sizeof(io))) {
                        pipe.listen = std::move(req);
                        result = STATUS_PENDING;
                    } else {
                        std::lock_guard sync(global_sync_mutex());
                        if (obj->pending_io) --obj->pending_io;
                        if (req->event && req->event->pending_io) --req->event->pending_io;
                        if (req->queue && req->queue->pending_io) --req->queue->pending_io;
                        result = STATUS_ACCESS_VIOLATION;
                    }
                }
            }
            if (req && !req->server.expired() && result != STATUS_PENDING) {
                IO_STATUS_BLOCK io{};
                io.Status = result;
                io.Information = 0;
                req->iosb.put(&io, sizeof(io));
            }
        }
        return result;
    };

    if (!obj || (obj->type != NtObjectType::File && obj->type != NtObjectType::Console &&
        obj->type != NtObjectType::Pipe)) {
        status = STATUS_INVALID_HANDLE;
    } else if (!writable_user_buffer(iosb, sizeof(*iosb))) {
        status = STATUS_ACCESS_VIOLATION;
    } else if (event) {
        ev = ObjectManager::instance().get(event & ~HANDLE{1});
        if (!ev || ev->type != NtObjectType::Event) {
            status = STATUS_INVALID_HANDLE;
        } else if (obj->type == NtObjectType::Pipe) {
            status = pipe_control();
        }
    } else if (obj->type == NtObjectType::Pipe) {
        status = pipe_control();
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
    return status;
}

constexpr ULONG cm_device_ids = 0x00470803;
constexpr ULONG cm_notify_register = 0x00470800;
constexpr ULONG cm_notify_unregister = 0x0047080c;

NTSTATUS query_cm_api(const TrapFrame& tf, CmApiFile& file, ULONG access,
    ULONG code, const uint8_t* in, ULONG len, uint8_t* out, ULONG cap, IO_STATUS_BLOCK* iosb) {
    if (file.is_notify) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CMNotify] ioctl=0x%08x ev=0x%llx apc=0x%llx ctx=0x%llx in=%u out=%u\n",
                code, static_cast<unsigned long long>(arg_at(tf, 1)),
                static_cast<unsigned long long>(arg_at(tf, 2)),
                static_cast<unsigned long long>(arg_at(tf, 3)), len, cap);
        }
        if (code == cm_notify_register) {
            if (!in || len < 520 || !out || cap < sizeof(uint64_t)) return STATUS_INVALID_PARAMETER;
            if (!readable_user_buffer(in, len) || !writable_user_buffer(out, sizeof(uint64_t)) ||
                (iosb && !writable_user_buffer(iosb, sizeof(*iosb)))) return STATUS_ACCESS_VIOLATION;
            file.notify_reg_id = create_kernel_temp_wnf_state();
            std::memcpy(out, &file.notify_reg_id, sizeof(file.notify_reg_id));
            if (iosb) {
                IO_STATUS_BLOCK result{};
                result.Information = sizeof(file.notify_reg_id);
                std::memcpy(iosb, &result, sizeof(result));
            }
            return STATUS_SUCCESS;
        }
        if (code == cm_notify_unregister) {
            if (len != 0 || cap != 0) return STATUS_INVALID_PARAMETER;
            if (iosb && !writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;
            file.notify_reg_id = 0;
            if (iosb) {
                IO_STATUS_BLOCK result{};
                std::memcpy(iosb, &result, sizeof(result));
            }
            return STATUS_SUCCESS;
        }
        return STATUS_INVALID_DEVICE_REQUEST;
    }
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
    if (!writable_user_buffer(iosb, sizeof(*iosb))) return STATUS_ACCESS_VIOLATION;

    auto unsupported = [&] {
        std::fprintf(stderr, "[IOCTL] unsupported code=0x%08x handle=0x%llx type=%s "
            "in_len=%u out_len=%u status=0x%08x\n", ioctl, static_cast<unsigned long long>(h),
            ObjectManager::type_name(obj->type), in_len, out_len,
            static_cast<ULONG>(STATUS_INVALID_DEVICE_REQUEST));
        return STATUS_INVALID_DEVICE_REQUEST;
    };
    constexpr ULONG ioctl_mountdev_query_device_name = 0x004d0008u;
    const bool cng = obj->name == "\\Device\\CNG" || obj->name == "\\Device\\KsecDD";
    const bool console = obj->type == NtObjectType::Console && ioctl == 0x00500016u;
    const bool launch_server = obj->type == NtObjectType::Console && ioctl == 0x00500037u;
    const bool mountdev_name = obj->type == NtObjectType::File && ioctl == ioctl_mountdev_query_device_name;
    if (obj->type != NtObjectType::CmApi && !cng && !console && !launch_server && !mountdev_name)
        return unsupported();
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [IOCTL] handle=0x%llx('%s') code=0x%08x in_len=%u out_len=%u\n",
            static_cast<unsigned long long>(h), obj->name.c_str(), ioctl, in_len, out_len);
    }
    if (mountdev_name) {
        if (arg_at(tf, 1) || arg_at(tf, 2) || arg_at(tf, 3)) {
            std::fprintf(stderr, "[IOCTL] async not supported code=0x%08x\n", ioctl);
            return STATUS_NOT_SUPPORTED;
        }
        if (in_len && (!in_buf || !readable_user_buffer(in_buf, in_len)))
            return STATUS_ACCESS_VIOLATION;
        if (out_len < sizeof(USHORT)) return STATUS_INVALID_PARAMETER;
        if (!out_buf || !writable_user_buffer(out_buf, out_len)) return STATUS_ACCESS_VIOLATION;
        constexpr char16_t kDevName[] = u"\\Device\\HarddiskVolume1";
        constexpr USHORT kNameBytes = static_cast<USHORT>((sizeof(kDevName) / sizeof(char16_t) - 1) * 2);
        std::memcpy(out_buf, &kNameBytes, sizeof(kNameBytes));
        if (out_len < sizeof(kNameBytes) + kNameBytes) {
            iosb->Status = STATUS_BUFFER_OVERFLOW;
            iosb->Information = sizeof(kNameBytes);
            return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(out_buf + sizeof(kNameBytes), kDevName, kNameBytes);
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = sizeof(kNameBytes) + kNameBytes;
        return STATUS_SUCCESS;
    }
    if (launch_server) {
        if (arg_at(tf, 1) || arg_at(tf, 2) || arg_at(tf, 3)) {
            std::fprintf(stderr, "[IOCTL] async not supported code=0x%08x\n", ioctl);
            return STATUS_NOT_SUPPORTED;
        }
        if (in_len && (!in_buf || !readable_user_buffer(in_buf, in_len)))
            return STATUS_ACCESS_VIOLATION;
        if (out_len && (!out_buf || !writable_user_buffer(out_buf, out_len)))
            return STATUS_ACCESS_VIOLATION;
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }

    if (obj->type == NtObjectType::CmApi) {
        auto status = query_cm_api(tf, static_cast<CmApiFile&>(*obj), access,
            ioctl, in_buf, in_len, out_buf, out_len, iosb);
        return status == STATUS_INVALID_DEVICE_REQUEST ? unsupported() : status;
    }
    if (ioctl == cm_device_ids) return unsupported();

    if (cng) {
        bool async = arg_at(tf, 1) || arg_at(tf, 2) || arg_at(tf, 3);
        auto status = cng_request(obj->fd, ioctl, in_buf, in_len, out_buf, out_len, iosb, async);
        return status == STATUS_INVALID_DEVICE_REQUEST ? unsupported() : status;
    }

    if (arg_at(tf, 1) || arg_at(tf, 2) || arg_at(tf, 3)) {
        std::fprintf(stderr, "[IOCTL] async not supported code=0x%08x\n", ioctl);
        return STATUS_NOT_SUPPORTED;
    }
    if (in_len >= 16) {
        if (!readable_user_buffer(in_buf, in_len)) return STATUS_ACCESS_VIOLATION;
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
            if (!readable_user_buffer(reinterpret_cast<const void*>(bufs[0].Buffer), bufs[0].Size))
                return STATUS_ACCESS_VIOLATION;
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
                    if (!writable_user_buffer(out_msg, 4)) return STATUS_ACCESS_VIOLATION;
                    uint32_t cp = 65001u;
                    std::memcpy(out_msg, &cp, 4);
                }
            } else if (api_num == 0x01000002u) {
                if (out_msg && out_msg_sz >= 4) {
                    if (!writable_user_buffer(out_msg, 4)) return STATUS_ACCESS_VIOLATION;
                    uint32_t mode = 0x0007u;
                    std::memcpy(out_msg, &mode, 4);
                }
            } else if (api_num == 0x02000007u) {
                if (out_msg && out_msg_sz >= 22) {
                    if (!writable_user_buffer(out_msg, out_msg_sz)) return STATUS_ACCESS_VIOLATION;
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
                if (dst_cap && !writable_user_buffer(dst_buf, dst_cap))
                    return STATUS_ACCESS_VIOLATION;
                if (out_msg && out_msg_sz >= 4 &&
                    !writable_user_buffer(out_msg, out_msg_sz)) return STATUS_ACCESS_VIOLATION;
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
                    iosb->Status = STATUS_END_OF_FILE;
                    iosb->Information = 0;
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
                if (plen && !readable_user_buffer(payload, plen)) return STATUS_ACCESS_VIOLATION;
                if (out_msg && out_msg_sz >= 4 &&
                    !writable_user_buffer(out_msg, 4)) return STATUS_ACCESS_VIOLATION;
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
            } else {
                return unsupported();
            }
        } else {
            return STATUS_INVALID_PARAMETER;
        }
        iosb->Status = STATUS_SUCCESS;
        iosb->Information = 0;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}

NTSTATUS change_file_lock(DiskFile& file, const ByteLock& range, bool unlock, bool immediate) {
    std::lock_guard guard(file.mutex);
    auto& locks = file.locks;
    auto match = locks.end();
    if (unlock) {
        match = std::find_if(locks.begin(), locks.end(), [&](const ByteLock& held) {
            return held.start == range.start && held.length == range.length && held.key == range.key;
        });
        if (match == locks.end()) return kStatusRangeNotLocked;
    } else {
        for (const auto& held : locks) {
            if (!held.overlaps(range.start, range.length)) continue;
            if (range.exclusive) return kStatusLockNotGranted;
            // Linux would silently convert or merge overlapping locks on one fd.
            return STATUS_NOT_SUPPORTED;
        }
    }

    struct flock request{};
    request.l_type = unlock ? F_UNLCK : range.exclusive ? F_WRLCK : F_RDLCK;
    request.l_whence = SEEK_SET;
    request.l_start = range.start;
    request.l_len = range.length;
    const bool wait = !unlock && !immediate && file.synchronous;
    if (::fcntl(file.fd, wait ? F_OFD_SETLKW : F_OFD_SETLK, &request) < 0) {
        const auto status = file_lock_error(errno);
        if (!immediate && !file.synchronous && status == kStatusLockNotGranted)
            return STATUS_NOT_SUPPORTED;
        return status;
    }
    if (unlock) locks.erase(match);
    else locks.push_back(range);
    return STATUS_SUCCESS;
}

NTSTATUS file_lock_call(TrapFrame& tf, bool unlock) {
    ULONG access = 0;
    auto obj = ObjectManager::instance().get(arg_at(tf, 0), &access);
    if (!obj || obj->type != NtObjectType::File || obj->fd < 0) return STATUS_INVALID_HANDLE;
    auto* file = dynamic_cast<DiskFile*>(obj.get());
    if (!file || !file->regular) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(access & 3u)) return STATUS_ACCESS_DENIED;
    // KernelBase!LockFileEx passes ApcContext=IoStatusBlock even without Event/ApcRoutine
    if (!unlock && (arg_at(tf, 1) || arg_at(tf, 2))) return STATUS_NOT_SUPPORTED;

    const size_t index = unlock ? 1 : 4;
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, index));
    const auto* start = reinterpret_cast<const void*>(arg_at(tf, index + 1));
    const auto* length = reinterpret_cast<const void*>(arg_at(tf, index + 2));
    ByteLock range{};
    if (!writable_user_buffer(iosb, sizeof(*iosb)) || !readable_user_buffer(start, sizeof(range.start)) ||
        !readable_user_buffer(length, sizeof(range.length))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&range.start, start, sizeof(range.start));
    std::memcpy(&range.length, length, sizeof(range.length));
    if (range.start < 0 || range.length <= 0 || range.start > INT64_MAX - range.length)
        return complete_file_status(iosb, STATUS_INVALID_PARAMETER);
    range.key = static_cast<ULONG>(arg_at(tf, index + 3));
    range.exclusive = !unlock && (arg_at(tf, 9) & 0xff);
    const bool immediate = unlock || (arg_at(tf, 8) & 0xff);
    return complete_file_status(iosb, change_file_lock(*file, range, unlock, immediate));
}

NTSTATUS sys_NtLockFile(TrapFrame& tf) { return file_lock_call(tf, false); }
NTSTATUS sys_NtUnlockFile(TrapFrame& tf) { return file_lock_call(tf, true); }

NTSTATUS sys_NtClose(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    bool inherit = false;
    bool protect = false;
    if (ObjectManager::instance().get_handle_flags(h, inherit, protect) && protect) {
        return static_cast<NTSTATUS>(0xC0000235u); // STATUS_HANDLE_NOT_CLOSABLE
    }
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
REGISTER_NT_SYSCALL(NtCreateNamedPipeFile, 0x00BB, sys_NtCreateNamedPipeFile);
REGISTER_NT_SYSCALL(NtQueryFullAttributesFile, 0x00E4, sys_NtQueryFullAttributesFile);
REGISTER_NT_SYSCALL(NtLockFile, 0x0114, sys_NtLockFile);
REGISTER_NT_SYSCALL(NtQueryDirectoryFileEx, 0x0158, sys_NtQueryDirectoryFileEx);
REGISTER_NT_SYSCALL(NtUnlockFile, 0x01DB, sys_NtUnlockFile);
}

void link_syscalls_file() {}
}
