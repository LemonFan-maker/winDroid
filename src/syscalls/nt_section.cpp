#include "ntkernel/object.hpp"
#include "ntkernel/pe_loader.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/vm.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace ntkernel {
namespace {
inline size_t align_up(size_t v, size_t a) {
    return (v + a - 1) & ~(a - 1);
}

NTSTATUS section_size_result(const char* op, const NtObject& sec, uint64_t size,
    uint64_t offset, uint64_t length, NTSTATUS status) {
    static const bool trace = [] {
        const char* value = std::getenv("WINDROID_TRACE_SECTION");
        return value && std::strcmp(value, "1") == 0;
    }();
    if (trace) {
        std::fprintf(stderr, "[SECTION] op=%s file_size=%llu offset=%llu length=%llu "
            "status=0x%08x name='%s'\n", op, static_cast<unsigned long long>(size),
            static_cast<unsigned long long>(offset), static_cast<unsigned long long>(length),
            static_cast<ULONG>(status), sec.name.c_str());
    }
    return status;
}

std::string canonical_session_section_name(std::string s) {
    if (s.size() >= 9) {
        std::string lo = s.substr(0, 9);
        for (char& c : lo) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (lo == "\\windows\\") return "\\Sessions\\1" + s;
    }
    return s;
}

NTSTATUS resolve_section_name(uint64_t oa_va, std::string& out_name,
    ULONG* out_attrs = nullptr) {
    out_name.clear();
    if (oa_va == 0) return STATUS_SUCCESS;
    if (!readable_user_buffer(reinterpret_cast<const void*>(oa_va),
        sizeof(OBJECT_ATTRIBUTES))) return STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, reinterpret_cast<const void*>(oa_va), sizeof(oa));
    if (out_attrs) *out_attrs = oa.Attributes;
    if (!oa.ObjectName) return STATUS_SUCCESS;
    const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, us_ptr, sizeof(us));
    if (us.Length == 0 || !us.Buffer) return STATUS_SUCCESS;
    if (!readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    std::string rel = NtVfs::utf16_to_utf8(us);
    while (!rel.empty() && rel.back() == '\0') rel.pop_back();
    if (rel.empty()) return STATUS_SUCCESS;
    if (oa.RootDirectory != 0) {
        auto root = ObjectManager::instance().get(oa.RootDirectory);
        if (root && !root->name.empty()) {
            std::string full = root->name;
            if (full.back() != '\\' && rel.front() != '\\') full.push_back('\\');
            full += rel;
            out_name = canonical_session_section_name(std::move(full));
            return STATUS_SUCCESS;
        }
    }
    out_name = canonical_session_section_name(std::move(rel));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateSection(TrapFrame& tf) {
    const ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    uint64_t oa_va = arg_at(tf, 2);
    auto* max_size_ptr = reinterpret_cast<const uint64_t*>(arg_at(tf, 3));
    ULONG alloc_attrs = static_cast<ULONG>(arg_at(tf, 5));
    HANDLE file_handle = arg_at(tf, 6);

    if (!handle_out) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    if (max_size_ptr && !readable_user_buffer(max_size_ptr, sizeof(*max_size_ptr)))
        return STATUS_ACCESS_VIOLATION;
    uint64_t max_size = 0;
    if (max_size_ptr) std::memcpy(&max_size, max_size_ptr, sizeof(max_size));

    ULONG oa_attrs = 0;
    std::string sec_name;
    NTSTATUS oa_status = resolve_section_name(oa_va, sec_name, &oa_attrs);
    if (oa_status != STATUS_SUCCESS) return oa_status;
    bool open_if = (oa_attrs & 0x00000080u) != 0;
    if (SyscallTable::instance().trace_enabled() && !sec_name.empty()) {
        std::fprintf(stderr, "    [CreateSection] name='%s' file=0x%llx\n",
            sec_name.c_str(), static_cast<unsigned long long>(file_handle));
    }

    auto sec = std::make_shared<NtObject>();
    sec->type = NtObjectType::Section;
    sec->section_is_image = (alloc_attrs & SEC_IMAGE) != 0;
    sec->section_protect = static_cast<ULONG>(arg_at(tf, 4));

    if (file_handle != 0) {
        auto file_obj = ObjectManager::instance().get(file_handle);
        if (!file_obj || file_obj->fd < 0) {
            return STATUS_INVALID_HANDLE;
        }
        int dup_fd = ::dup(file_obj->fd);
        if (dup_fd < 0) {
            return STATUS_NO_MEMORY;
        }
        sec->fd = dup_fd;
        const ULONG granted = file_obj->file_access;
        const bool read = (granted & 0x90000001u) != 0;
        const bool write = (granted & 0x50000002u) != 0;
        if (!read || (!write && sec->section_protect == PAGE_READWRITE)) {
            sec->section_protect = 0;
        }
        auto location = file_obj->file_location();
        sec->name = std::move(location.name);
        sec->host_path = std::move(location.host_path);
        struct stat st{};
        if (::fstat(dup_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
            return STATUS_INVALID_FILE_FOR_SECTION;
        }
        const auto fsize = static_cast<uint64_t>(st.st_size);
        const uint64_t requested = max_size;
        sec->section_size = requested ? requested : fsize;
        if (!sec->section_is_image) {
            if (!sec->section_size) {
                return section_size_result("create", *sec, fsize, 0, requested,
                    STATUS_MAPPED_FILE_SIZE_ZERO);
            }
            if (requested > fsize) {
                ULONG protect = static_cast<ULONG>(arg_at(tf, 4)) & 0xffu;
                if (requested > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) ||
                    (protect != PAGE_READWRITE && protect != PAGE_EXECUTE_READWRITE)) {
                    return section_size_result("create", *sec, fsize, 0, requested,
                        STATUS_SECTION_TOO_BIG);
                }
                if (::ftruncate(dup_fd, static_cast<off_t>(requested)) != 0) {
                    const int error = errno;
                    NTSTATUS status = STATUS_ACCESS_DENIED;
                    if (error == ENOSPC || error == EDQUOT) status = STATUS_DISK_FULL;
                    if (error == EFBIG) status = STATUS_SECTION_TOO_BIG;
                    return section_size_result("extend", *sec, fsize, 0, requested, status);
                }
                section_size_result("extend", *sec, fsize, 0, requested, STATUS_SUCCESS);
            }
        }
    } else {
        uint64_t size = max_size > 0 ? max_size : 65536ULL;
        if (!sec_name.empty() && SessionClient::instance().is_connected()) {
            int mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_section", 0));
            if (mfd < 0 || ::ftruncate(mfd, static_cast<off_t>(size)) != 0) {
                if (mfd >= 0) ::close(mfd);
                return STATUS_NO_MEMORY;
            }
            int shared_fd = -1;
            uint64_t shared_sz = 0;
            uint32_t st = 0;
            bool ok = SessionClient::instance().section_create(
                sec_name, size, mfd, open_if, shared_fd, shared_sz, st);
            ::close(mfd);
            if (!ok) return STATUS_NO_MEMORY;
            if (st == 0xC0000035u) {
                if (shared_fd >= 0) ::close(shared_fd);
                return static_cast<NTSTATUS>(st);
            }
            if (shared_fd < 0) return STATUS_NO_MEMORY;
            sec->fd = shared_fd;
            sec->name = sec_name;
            sec->section_size = shared_sz ? shared_sz : size;
            ObjectManager::instance().register_named(sec_name, sec);
            *handle_out = ObjectManager::instance().insert(std::move(sec), access);
            return static_cast<NTSTATUS>(st);
        }

        if (!sec_name.empty()) {
            if (auto existing = ObjectManager::instance().find_named(sec_name, NtObjectType::Section)) {
                if (open_if) {
                    *handle_out = ObjectManager::instance().insert(existing, access);
                    return static_cast<NTSTATUS>(0x40000000u);
                }
                return static_cast<NTSTATUS>(0xC0000035u);
            }
        }

        int mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_section", 0));
        if (mfd < 0) {
            return STATUS_NO_MEMORY;
        }
        if (::ftruncate(mfd, static_cast<off_t>(size)) != 0) {
            ::close(mfd);
            return STATUS_NO_MEMORY;
        }
        sec->fd = mfd;
        sec->name = sec_name;
        sec->section_size = size;
        if (!sec_name.empty()) {
            ObjectManager::instance().register_named(sec_name, sec);
        }
    }

    *handle_out = ObjectManager::instance().insert(std::move(sec), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSection(TrapFrame& tf) {
    const ULONG access = static_cast<ULONG>(arg_at(tf, 1));
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    uint64_t oa_va = arg_at(tf, 2);
    auto* oa_ptr = reinterpret_cast<const OBJECT_ATTRIBUTES*>(oa_va);
    if (!handle_out || !oa_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr)))
        return STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, oa_ptr, sizeof(oa));
    if (!oa.ObjectName) return STATUS_INVALID_PARAMETER;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, ustr, sizeof(us));
    if (us.Length && !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    std::string name = NtVfs::utf16_to_utf8(us);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenSection] name='%s' root=0x%llx\n",
            name.c_str(), static_cast<unsigned long long>(oa.RootDirectory));
    }

    if (name == "\\Windows\\SharedSection" || name == "\\Sessions\\1\\Windows\\SharedSection" ||
        name.find("SharedSection") != std::string::npos) {
        constexpr size_t kSharedSize = 64 * 1024;
        int mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_csr_shared", 0));
        if (mfd < 0 || ::ftruncate(mfd, static_cast<off_t>(kSharedSize)) != 0) {
            if (mfd >= 0) ::close(mfd);
            return STATUS_NO_MEMORY;
        }
        {
            constexpr uint64_t kSrvBase = 0x7F000000ULL;
            void* sm = host_mmap(nullptr, kSharedSize, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            if (sm != MAP_FAILED) {
                auto* b = reinterpret_cast<uint8_t*>(sm);
                std::memset(b, 0, kSharedSize);
                auto write_wstr = [&](size_t off, const char* ascii) -> uint16_t {
                    auto* dst = reinterpret_cast<uint16_t*>(b + off);
                    size_t n = std::strlen(ascii);
                    for (size_t i = 0; i < n; ++i) dst[i] = static_cast<uint8_t>(ascii[i]);
                    dst[n] = 0;
                    return static_cast<uint16_t>(n * 2);
                };
                uint16_t win_len = write_wstr(0x1000, "C:\\Windows");
                uint16_t sys_len = write_wstr(0x1100, "C:\\Windows\\System32");
                uint16_t bno_len = write_wstr(0x1200, "\\Sessions\\1\\BaseNamedObjects");

                uint64_t bssd_srv = kSrvBase + 0x0100ULL;
                std::memcpy(b + 0x0008, &bssd_srv, 8);

                auto put_ustr = [&](size_t off, uint16_t len, uint64_t srv_buf) {
                    UNICODE_STRING u{};
                    u.Length = len;
                    u.MaximumLength = static_cast<USHORT>(len + 2);
                    u.Buffer = srv_buf;
                    std::memcpy(b + off, &u, sizeof(u));
                };
                put_ustr(0x0100 + 0x00, win_len, kSrvBase + 0x1000ULL);
                put_ustr(0x0100 + 0x10, sys_len, kSrvBase + 0x1100ULL);
                put_ustr(0x0100 + 0x20, bno_len, kSrvBase + 0x1200ULL);
                uint16_t maj = 10, minv = 0, bld = 26100;
                std::memcpy(b + 0x0100 + 0x38, &maj, 2);
                std::memcpy(b + 0x0100 + 0x3A, &minv, 2);
                std::memcpy(b + 0x0100 + 0x3C, &bld, 2);
                uint64_t ini_srv = kSrvBase + 0x1400ULL;
                std::memcpy(b + 0x0100 + 0x170, &ini_srv, 8); // IniFileMapping
                std::memcpy(b + 0x0100 + 0x9E8, &bssd_srv, 8);
                host_munmap(sm, kSharedSize);
            }
        }
        auto sec = std::make_shared<NtObject>();
        sec->type = NtObjectType::Section;
        sec->fd = mfd;
        sec->name = name;
        sec->section_is_image = false;
        sec->section_size = kSharedSize;
        *handle_out = ObjectManager::instance().insert(std::move(sec), access);
        return STATUS_SUCCESS;
    }

    std::string full_name;
    NTSTATUS oa_status = resolve_section_name(oa_va, full_name);
    if (oa_status != STATUS_SUCCESS) return oa_status;
    if (!full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(full_name, NtObjectType::Section)) {
            *handle_out = ObjectManager::instance().insert(existing, access);
            return STATUS_SUCCESS;
        }
        if (SessionClient::instance().is_connected()) {
            int sfd = -1;
            uint64_t ssz = 0;
            if (SessionClient::instance().section_open(full_name, sfd, ssz) && sfd >= 0) {
                auto sec = std::make_shared<NtObject>();
                sec->type = NtObjectType::Section;
                sec->fd = sfd;
                sec->name = full_name;
                sec->section_is_image = false;
                sec->section_size = ssz;
                ObjectManager::instance().register_named(full_name, sec);
                *handle_out = ObjectManager::instance().insert(std::move(sec), access);
                return STATUS_SUCCESS;
            }
        }
    }

    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS sys_NtMapViewOfSection(TrapFrame& tf) {
    HANDLE sec_handle = arg_at(tf, 0);
    auto* base_ptr = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    auto* offset_ptr = reinterpret_cast<const uint64_t*>(arg_at(tf, 5));
    auto* view_size_ptr = reinterpret_cast<size_t*>(arg_at(tf, 6));
    ULONG win_protect = static_cast<ULONG>(arg_at(tf, 9));

    if (!base_ptr || !view_size_ptr) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(base_ptr, sizeof(*base_ptr)) ||
        !writable_user_buffer(view_size_ptr, sizeof(*view_size_ptr)) ||
        (offset_ptr && !readable_user_buffer(offset_ptr, sizeof(*offset_ptr))))
        return STATUS_ACCESS_VIOLATION;

    auto sec = ObjectManager::instance().get(sec_handle);
    if (!sec || sec->type != NtObjectType::Section) {
        return STATUS_INVALID_HANDLE;
    }

    if (sec->section_is_image) {
        if (sec->host_path.empty()) {
            return STATUS_INVALID_PARAMETER;
        }
        LoadedImage img{};
        std::string err;
        bool relocated = false;
        if (!load_pe64_image(sec->host_path, img, err, &relocated)) {
            std::fprintf(stderr, "[ntkernel][SECTION] Failed to map PE image '%s': %s\n",
                sec->host_path.c_str(), err.c_str());
            return STATUS_UNSUCCESSFUL;
        }

        std::unordered_map<uint16_t, std::string> extra_ssns;
        size_t ssn_cnt = extract_ssns_from_pe(img, extra_ssns);
        if (ssn_cnt > 0) {
            SyscallTable::instance().bind_dynamic_ssns(extra_ssns);
        }

        if (active_trap_mode() == TrapMode::Patch) {
            for (const auto& [s, e] : img.exec_ranges) {
                patch_svc_in_range(s, static_cast<size_t>(e - s));
            }
        }

        *base_ptr = img.base;
        *view_size_ptr = img.size;
        struct stat st{};
        bool has_id = (!sec->host_path.empty() && ::stat(sec->host_path.c_str(), &st) == 0);
        VirtualMemoryManager::instance().register_view(img.base, img.size, sec->name,
            has_id ? static_cast<uint64_t>(st.st_dev) : 0,
            has_id ? static_cast<uint64_t>(st.st_ino) : 0, has_id);
        std::fprintf(stderr,
            "[ntkernel] Dynamically mapped DLL '%s' @ 0x%llx (size=0x%zx, ssns=%zu)\n",
            sec->host_path.c_str(),
            static_cast<unsigned long long>(img.base),
            img.size,
            ssn_cnt);
        return STATUS_SUCCESS;
    }

    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uint64_t off = offset_ptr ? *offset_ptr : 0;
    struct stat st{};
    if (::fstat(sec->fd, &st) != 0 || st.st_size < 0) return STATUS_INVALID_FILE_FOR_SECTION;
    const auto fsize = static_cast<uint64_t>(st.st_size);
    const uint64_t limit = sec->section_size < fsize ? sec->section_size : fsize;
    const auto max_size = std::numeric_limits<size_t>::max() - (ps - 1);
    const uint64_t requested = *view_size_ptr;
    if (off >= limit || off % ps || sec->section_size > max_size || requested > max_size) {
        return section_size_result("map", *sec, fsize, off, requested, STATUS_INVALID_VIEW_SIZE);
    }
    const size_t len = align_up(static_cast<size_t>(requested ? requested : sec->section_size - off), ps);
    if (len > align_up(static_cast<size_t>(limit - off), ps)) {
        return section_size_result("map", *sec, fsize, off, requested, STATUS_INVALID_VIEW_SIZE);
    }

    int prot = VirtualMemoryManager::nt_protect_to_posix(win_protect);
    void* mapped = MAP_FAILED;
    if (*base_ptr != 0 && *base_ptr < 0x00007FFFFFFE0000ULL) {
        mapped = host_mmap(reinterpret_cast<void*>(*base_ptr), len, prot, MAP_SHARED, sec->fd, static_cast<off_t>(off));
    }
    if (mapped == MAP_FAILED || reinterpret_cast<uint64_t>(mapped) >= 0x00007FFFFFFE0000ULL) {
        if (mapped != MAP_FAILED) host_munmap(mapped, len);
        mapped = mmap_win_va(len, prot, MAP_SHARED, sec->fd, static_cast<off_t>(off), 65536);
        if (mapped == MAP_FAILED) {
            mapped = mmap_win_va(len, prot, MAP_PRIVATE, sec->fd, static_cast<off_t>(off), 65536);
            if (mapped == MAP_FAILED) {
                return STATUS_NO_MEMORY;
            }
        }
    }

    *base_ptr = reinterpret_cast<uint64_t>(mapped);
    *view_size_ptr = len;
    VirtualMemoryManager::instance().register_view(*base_ptr, len, sec->name,
        static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino), true);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySection(TrapFrame& tf) {
    HANDLE sec_h = arg_at(tf, 0);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    size_t buf_len = static_cast<size_t>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<size_t*>(arg_at(tf, 4));

    auto sec = ObjectManager::instance().get(sec_h);
    if (!sec || sec->type != NtObjectType::Section) return STATUS_INVALID_HANDLE;
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
        return STATUS_ACCESS_VIOLATION;

    if (info_cls == 0) {
        struct SECTION_BASIC_INFORMATION {
            PVOID BaseAddress;
            ULONG AllocationAttributes;
            ULONG Padding;
            uint64_t MaximumSize;
        };
        const bool can_write = buf && buf_len >= sizeof(SECTION_BASIC_INFORMATION);
        if (can_write && !writable_user_buffer(buf, sizeof(SECTION_BASIC_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SECTION_BASIC_INFORMATION);
        if (!can_write) return STATUS_INFO_LENGTH_MISMATCH;
        SECTION_BASIC_INFORMATION sbi{};
        sbi.AllocationAttributes = sec->section_is_image ? SEC_IMAGE : 0x08000000u;
        sbi.MaximumSize = sec->section_size;
        std::memcpy(buf, &sbi, sizeof(sbi));
        return STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        struct SECTION_IMAGE_INFORMATION {
            PVOID TransferAddress;
            ULONG ZeroBits;
            ULONG Padding0;
            SIZE_T MaximumStackSize;
            SIZE_T CommittedStackSize;
            ULONG SubSystemType;
            USHORT SubSystemMinorVersion;
            USHORT SubSystemMajorVersion;
            USHORT MajorOperatingSystemVersion;
            USHORT MinorOperatingSystemVersion;
            USHORT ImageCharacteristics;
            USHORT DllCharacteristics;
            USHORT Machine;
            BOOLEAN ImageContainsCode;
            UCHAR ImageFlags;
            ULONG LoaderFlags;
            ULONG ImageFileSize;
            ULONG CheckSum;
        };
        static_assert(sizeof(SECTION_IMAGE_INFORMATION) == 0x40);

        const bool can_write = buf && buf_len >= sizeof(SECTION_IMAGE_INFORMATION);
        if (can_write && !writable_user_buffer(buf, sizeof(SECTION_IMAGE_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SECTION_IMAGE_INFORMATION);
        if (!can_write) return STATUS_INFO_LENGTH_MISMATCH;
        if (!sec->section_is_image || sec->host_path.empty()) return STATUS_SECTION_NOT_IMAGE;

        std::ifstream f(sec->host_path, std::ios::binary);
        if (!f) return STATUS_INVALID_HANDLE;
        IMAGE_DOS_HEADER dos{};
        f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
        if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return STATUS_INVALID_IMAGE_FORMAT;
        f.seekg(dos.e_lfanew, std::ios::beg);
        uint32_t sig = 0;
        IMAGE_FILE_HEADER fh{};
        IMAGE_OPTIONAL_HEADER64 oh{};
        f.read(reinterpret_cast<char*>(&sig), sizeof(sig));
        f.read(reinterpret_cast<char*>(&fh), sizeof(fh));
        f.read(reinterpret_cast<char*>(&oh), sizeof(oh));
        if (!f || sig != IMAGE_NT_SIGNATURE || oh.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }

        SECTION_IMAGE_INFORMATION sii{};
        sii.TransferAddress = oh.ImageBase + oh.AddressOfEntryPoint;
        sii.MaximumStackSize = oh.SizeOfStackReserve ? oh.SizeOfStackReserve : 0x100000;
        sii.CommittedStackSize = oh.SizeOfStackCommit ? oh.SizeOfStackCommit : 0x10000;
        sii.SubSystemType = oh.Subsystem;
        sii.SubSystemMajorVersion = oh.MajorSubsystemVersion;
        sii.SubSystemMinorVersion = oh.MinorSubsystemVersion;
        sii.MajorOperatingSystemVersion = oh.MajorOperatingSystemVersion;
        sii.MinorOperatingSystemVersion = oh.MinorOperatingSystemVersion;
        sii.ImageCharacteristics = fh.Characteristics;
        sii.DllCharacteristics = oh.DllCharacteristics;
        sii.Machine = fh.Machine;
        sii.ImageContainsCode = 1;
        sii.ImageFileSize = oh.SizeOfImage;
        sii.CheckSum = oh.CheckSum;
        std::memcpy(buf, &sii, sizeof(sii));
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtUnmapViewOfSection(TrapFrame& tf) {
    const HANDLE process = arg_at(tf, 0);
    if (process != NT_CURRENT_PROCESS) {
        auto target = ObjectManager::instance().get(process);
        if (!target || target->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
        if (target->child_pid >= 0 || target->sender_pid != 0 || target->name != "\\Process\\Self")
            return STATUS_NOT_SUPPORTED;
    }
    uint64_t base = arg_at(tf, 1);
    if (base == 0) return STATUS_INVALID_PARAMETER;
    return VirtualMemoryManager::instance().unregister_view(base);
}

REGISTER_NT_SYSCALL(NtCreateSection, 0x004A, sys_NtCreateSection);
REGISTER_NT_SYSCALL(NtOpenSection, 0x0037, sys_NtOpenSection);
REGISTER_NT_SYSCALL(NtMapViewOfSection, 0x0028, sys_NtMapViewOfSection);
REGISTER_NT_SYSCALL(NtUnmapViewOfSection, 0x002A, sys_NtUnmapViewOfSection);
REGISTER_NT_SYSCALL(NtUnmapViewOfSectionEx, 0x01DF, sys_NtUnmapViewOfSection);
REGISTER_NT_SYSCALL(NtQuerySection, 0x0051, sys_NtQuerySection);
}

void link_syscalls_section() {}
}
