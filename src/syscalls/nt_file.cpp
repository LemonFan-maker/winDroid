#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <cerrno>
#include <cstdio>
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
    if (!NtVfs::instance().resolve_nt_path(nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CreateFile] path_not_found '%s'\n", nt_path.c_str());
        }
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
    if (!NtVfs::instance().resolve_nt_path(nt_path, host_path)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [CreateFile] path_not_found '%s'\n", nt_path.c_str());
        }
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

NTSTATUS sys_NtQueryVolumeInformationFile(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* iosb = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;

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
REGISTER_NT_SYSCALL(NtQueryAttributesFile, 0x003D, sys_NtQueryAttributesFile);
REGISTER_NT_SYSCALL(NtQueryVolumeInformationFile, 0x0049, sys_NtQueryVolumeInformationFile);
REGISTER_NT_SYSCALL(NtCreateFile, 0x0055, sys_NtCreateFile);
REGISTER_NT_SYSCALL(NtQueryFullAttributesFile, 0x00E4, sys_NtQueryFullAttributesFile);
}

void link_syscalls_file() {}
}
