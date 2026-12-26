#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>

namespace ntkernel {
namespace {
NTSTATUS sys_NtQuerySystemInformation(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 0));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 3));

    if (info_cls == 0 || info_cls == 0x3E) {
        struct SYSTEM_BASIC_INFORMATION {
            ULONG Reserved;
            ULONG TimerResolution;
            ULONG PageSize;
            ULONG NumberOfPhysicalPages;
            ULONG LowestPhysicalPageNumber;
            ULONG HighestPhysicalPageNumber;
            ULONG AllocationGranularity;
            ULONG_PTR MinimumUserModeAddress;
            ULONG_PTR MaximumUserModeAddress;
            ULONG_PTR ActiveProcessorsAffinityMask;
            UCHAR NumberOfProcessors;
            UCHAR Padding[7];
        };
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SYSTEM_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, sizeof(SYSTEM_BASIC_INFORMATION))) return STATUS_ACCESS_VIOLATION;

        long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
        if (nprocs < 1) nprocs = 1;
        SYSTEM_BASIC_INFORMATION sbi{};
        sbi.TimerResolution = 156250;
        sbi.PageSize = static_cast<ULONG>(sysconf(_SC_PAGESIZE));
        sbi.NumberOfPhysicalPages = 4 * 1024 * 1024;
        sbi.LowestPhysicalPageNumber = 1;
        sbi.HighestPhysicalPageNumber = 4 * 1024 * 1024;
        sbi.AllocationGranularity = 65536;
        sbi.MinimumUserModeAddress = 0x0000000000010000ULL;
        sbi.MaximumUserModeAddress = 0x00007FFFFFFEFFFFULL;
        sbi.ActiveProcessorsAffinityMask = (1ULL << (nprocs > 64 ? 64 : nprocs)) - 1;
        sbi.NumberOfProcessors = static_cast<UCHAR>(nprocs);
        std::memcpy(buf, &sbi, sizeof(sbi));
        return STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        struct SYSTEM_PROCESSOR_INFORMATION {
            USHORT ProcessorArchitecture;
            USHORT ProcessorLevel;
            USHORT ProcessorRevision;
            USHORT MaximumProcessors;
            ULONG ProcessorFeatureBits;
        };
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SYSTEM_PROCESSOR_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_PROCESSOR_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, sizeof(SYSTEM_PROCESSOR_INFORMATION))) return STATUS_ACCESS_VIOLATION;
        SYSTEM_PROCESSOR_INFORMATION spi{};
        spi.ProcessorArchitecture = 12;
        spi.ProcessorLevel = 8;
        spi.ProcessorRevision = 0x0100;
        spi.MaximumProcessors = static_cast<USHORT>(sysconf(_SC_NPROCESSORS_ONLN));
        std::memcpy(buf, &spi, sizeof(spi));
        return STATUS_SUCCESS;
    }

    if (info_cls == 3) {
        struct SYSTEM_TIMEOFDAY_INFORMATION {
            uint64_t BootTime;
            uint64_t CurrentTime;
            uint64_t TimeZoneBias;
            ULONG TimeZoneId;
            ULONG Reserved;
            uint64_t BootTimeBias;
            uint64_t SleepTimeBias;
        };
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SYSTEM_TIMEOFDAY_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_TIMEOFDAY_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, sizeof(SYSTEM_TIMEOFDAY_INFORMATION))) return STATUS_ACCESS_VIOLATION;
        auto now = std::chrono::system_clock::now().time_since_epoch();
        auto ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
        uint64_t ft = (ns / 100ULL) + 116444736000000000ULL;
        SYSTEM_TIMEOFDAY_INFORMATION stdi{};
        stdi.BootTime = ft - 100000000ULL;
        stdi.CurrentTime = ft;
        std::memcpy(buf, &stdi, sizeof(stdi));
        return STATUS_SUCCESS;
    }

    if (info_cls == 0x23) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 2;
        if (buf_len < 2) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, 2)) return STATUS_ACCESS_VIOLATION;
        buf[0] = 0;
        buf[1] = 1;
        return STATUS_SUCCESS;
    }

    if (info_cls == 0x32) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 8;
        if (!buf || buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, 8)) return STATUS_ACCESS_VIOLATION;
        uint64_t range_start = 0xFFFF800000000000ULL;
        std::memcpy(buf, &range_start, 8);
        return STATUS_SUCCESS;
    }

    if (info_cls == 0x37) {
        if (buf_len < 24) return STATUS_INFO_LENGTH_MISMATCH;
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (!buf || !writable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, buf_len);
        long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
        if (nprocs < 1) nprocs = 1;
        uint64_t mask = (nprocs >= 64) ? ~0ULL : ((1ULL << nprocs) - 1);
        std::memcpy(buf + 8, &mask, 8);
        if (ret_len) *ret_len = 24;
        return STATUS_SUCCESS;
    }

    if (info_cls == 0x3A) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(ULONG);
        if (buf_len < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
        const long line = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
        const ULONG alignment = line >= 64 && line <= 4096 && (line & (line - 1)) == 0
            ? static_cast<ULONG>(line) : 64;
        std::memcpy(buf, &alignment, sizeof(alignment));
        return STATUS_SUCCESS;
    }

    if (info_cls == 0x86) { // SystemPolicyInformation
        struct SYSTEM_POLICY_INFORMATION {
            void* input_data;
            void* output_data;
            ULONG input_data_size;
            ULONG output_data_size;
            ULONG version;
            ULONG reserved;
        };
        static_assert(sizeof(SYSTEM_POLICY_INFORMATION) == 0x20);
        constexpr ULONG required = sizeof(ULONG);
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(SYSTEM_POLICY_INFORMATION);
        if (!buf || buf_len < sizeof(SYSTEM_POLICY_INFORMATION))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(SYSTEM_POLICY_INFORMATION)) ||
            !writable_user_buffer(buf, sizeof(SYSTEM_POLICY_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        auto* policy = reinterpret_cast<SYSTEM_POLICY_INFORMATION*>(buf);
        if (policy->input_data_size && (!policy->input_data ||
            !readable_user_buffer(policy->input_data, policy->input_data_size)))
            return STATUS_ACCESS_VIOLATION;
        if (policy->output_data_size < required) {
            policy->output_data_size = required;
            return STATUS_BUFFER_TOO_SMALL;
        }
        if (!policy->output_data || !writable_user_buffer(policy->output_data, required))
            return STATUS_ACCESS_VIOLATION;
        const ULONG policy_state = 0;
        std::memcpy(policy->output_data, &policy_state, sizeof(policy_state));
        return STATUS_SUCCESS;
    }
    if (info_cls == 0xA4) { // SystemCodeIntegrityPolicyInformation
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 32;
        if (buf_len < 32) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !writable_user_buffer(buf, 32)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, 32);
        return STATUS_SUCCESS;
    }

    if (info_cls == 0xC5) {
        return STATUS_NOT_IMPLEMENTED;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtAllocateLocallyUniqueId(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 0));
    if (!out || !writable_user_buffer(out, 8)) return STATUS_ACCESS_VIOLATION;
    static std::atomic<uint64_t> next{1};
    const uint64_t id = next.fetch_add(1, std::memory_order_relaxed);
    const struct {
        ULONG low;
        LONG high;
    } luid{static_cast<ULONG>(id), static_cast<LONG>(id >> 32)};
    std::memcpy(out, &luid, sizeof(luid));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtTraceEvent(TrapFrame& tf) {
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 1));
    const ULONG field_size = static_cast<ULONG>(arg_at(tf, 2));
    const auto* fields = reinterpret_cast<const uint8_t*>(arg_at(tf, 3));
    const ULONG event_type = flags & 0xFF00u;
    if (event_type < 0x100u || event_type > 0x900u) {
        static std::atomic<uint64_t> reported{0};
        const unsigned slot = (flags >> 8) & 0xFFu;
        const uint64_t bit = uint64_t{1} << (slot < 63 ? slot : 63);
        if (!(reported.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtTraceEvent invalid flags 0x%x\n", flags);
        return STATUS_INVALID_PARAMETER;
    }
    if (field_size && (!fields || !readable_user_buffer(fields, field_size)))
        return STATUS_ACCESS_VIOLATION;
    // ETW sinks are not emulated; valid event types succeed without recording.
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtManageHotPatch(TrapFrame& /*tf*/) {
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtApphelpCacheControl(TrapFrame& tf) {
    const ULONG service_class = static_cast<ULONG>(arg_at(tf, 0));
    static std::atomic<uint64_t> reported{0};
    const unsigned slot = service_class < 63 ? service_class : 63;
    const uint64_t bit = uint64_t{1} << slot;
    if (service_class >= 12) {
        if (!(reported.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtApphelpCacheControl invalid service class 0x%x\n",
                service_class);
        return STATUS_INVALID_INFO_CLASS;
    }
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtApphelpCacheControl service class 0x%x not implemented\n",
            service_class);
    return static_cast<NTSTATUS>(0xC0000225u); // STATUS_NOT_FOUND; callers rely on failure
}

NTSTATUS sys_NtGetNlsSectionPtr(TrapFrame& tf) {
    ULONG sec_type = static_cast<ULONG>(arg_at(tf, 0));
    ULONG sec_data = static_cast<ULONG>(arg_at(tf, 1));
    auto* ptr_out = reinterpret_cast<uint64_t*>(arg_at(tf, 3));
    auto* size_out = reinterpret_cast<size_t*>(arg_at(tf, 4));
    if (!ptr_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(ptr_out, sizeof(*ptr_out))) return STATUS_ACCESS_VIOLATION;
    if (size_out && !writable_user_buffer(size_out, sizeof(*size_out))) return STATUS_ACCESS_VIOLATION;

    std::string file_name;
    if (sec_type == 11) {
        file_name = "\\??\\C:\\Windows\\System32\\c_" + std::to_string(sec_data) + ".nls";
    } else if (sec_type == 10) {
        file_name = "\\??\\C:\\Windows\\System32\\l_intl.nls";
    } else {
        file_name = "\\??\\C:\\Windows\\System32\\locale.nls";
    }

    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path(file_name, host_path)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    int fd = ::open(host_path.c_str(), O_RDONLY);
    if (fd < 0) {
        if (!NtVfs::instance().resolve_nt_path("\\??\\C:\\Windows\\System32\\l_intl.nls", host_path)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        fd = ::open(host_path.c_str(), O_RDONLY);
        if (fd < 0) return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
        ::close(fd);
        return STATUS_UNSUCCESSFUL;
    }

    void* mapped = mmap_win_va(static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0, 65536);
    ::close(fd);
    if (mapped == MAP_FAILED) return STATUS_NO_MEMORY;

    *ptr_out = reinterpret_cast<uint64_t>(mapped);
    if (size_out) *size_out = static_cast<size_t>(st.st_size);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySystemInformationEx(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 0));
    const auto* in_b = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    ULONG in_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* out_b = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG out_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    if (info_cls == 0x6B) {
        ULONG rel = 0xFFFFu;
        if (in_b && in_len >= 4) {
            if (!readable_user_buffer(in_b, 4)) return STATUS_ACCESS_VIOLATION;
            std::memcpy(&rel, in_b, 4);
        }

        long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
        if (nprocs < 1) nprocs = 1;
        if (nprocs > 64) nprocs = 64;
        uint64_t mask = (nprocs == 64) ? ~0ULL : ((1ULL << nprocs) - 1);

        uint8_t record[128] = {0};
        ULONG rec_size = 0;

        if (rel == 4 /*RelationGroup*/) {
            rec_size = 0x50;
            ULONG hdr[2] = {4, rec_size};
            std::memcpy(record, hdr, 8);
            USHORT one = 1;
            std::memcpy(record + 0x08, &one, 2);
            std::memcpy(record + 0x0A, &one, 2);
            record[0x20] = static_cast<uint8_t>(nprocs);
            record[0x21] = static_cast<uint8_t>(nprocs);
            std::memcpy(record + 0x48, &mask, 8);
        } else if (rel == 1 /*RelationNumaNode*/ || rel == 6 ) {
            rec_size = 0x30;
            ULONG hdr[2] = {1, rec_size};
            std::memcpy(record, hdr, 8);
            USHORT one = 1;
            std::memcpy(record + 0x1E, &one, 2);
            std::memcpy(record + 0x20, &mask, 8);
        } else {
            rec_size = 0x30;
            ULONG out_rel = (rel == 0xFFFFu) ? 3u : rel;
            ULONG hdr[2] = {out_rel, rec_size};
            std::memcpy(record, hdr, 8);
            USHORT one = 1;
            std::memcpy(record + 0x1E, &one, 2);
            std::memcpy(record + 0x20, &mask, 8);
        }

        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = rec_size;
        if (!out_b || out_len < rec_size) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!writable_user_buffer(out_b, rec_size)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(out_b, record, rec_size);
        return STATUS_SUCCESS;
    }

    if (info_cls == 0xB5 || info_cls == 0xE6) { // SystemSupportedProcessorArchitectures(2)
        if (!in_b || in_len != sizeof(HANDLE)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(in_b, sizeof(HANDLE))) return STATUS_ACCESS_VIOLATION;
        HANDLE proc_h = 0;
        std::memcpy(&proc_h, in_b, sizeof(proc_h));
        if (proc_h != 0 && proc_h != NT_CURRENT_PROCESS) {
            auto pobj = ObjectManager::instance().get(proc_h);
            if (!pobj) return STATUS_INVALID_HANDLE;
            if (pobj->type != NtObjectType::Process) return static_cast<NTSTATUS>(0xC0000024u);
        }
        const ULONG flags = (1u << 16) | (1u << 17) | (1u << 18) | (proc_h ? (1u << 19) : 0u);
        const ULONG entries[2] = {0xAA64u | flags, 0u};
        if (ret_len) {
            if (!writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
            *ret_len = sizeof(entries);
        }
        if (!out_b || out_len < sizeof(entries)) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(out_b, sizeof(entries))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(out_b, entries, sizeof(entries));
        return STATUS_SUCCESS;
    }

    if (info_cls == 0xD2) { // SystemFeatureConfigurationInformation
        auto log_query = [&](uint32_t feature_id, bool have_feature_id, NTSTATUS status) {
            if (have_feature_id) {
                std::fprintf(stderr,
                    "[SYSTEM] NtQuerySystemInformationEx(0xD2) feature_id=0x%08x in_len=%u out_len=%u status=0x%08x\n",
                    feature_id, in_len, out_len, static_cast<uint32_t>(status));
            } else {
                std::fprintf(stderr,
                    "[SYSTEM] NtQuerySystemInformationEx(0xD2) feature_id=unavailable in_len=%u out_len=%u status=0x%08x\n",
                    in_len, out_len, static_cast<uint32_t>(status));
            }
        };
        uint32_t feature_id = 0;
        bool in_readable = in_b && in_len >= 8 && readable_user_buffer(in_b, 8);
        if (in_readable) std::memcpy(&feature_id, in_b + 4, 4);
        if (!in_b || in_len < 8 || !out_b || out_len < 24) {
            if (ret_len && writable_user_buffer(ret_len, sizeof(*ret_len))) *ret_len = 24;
            log_query(feature_id, in_readable, STATUS_INFO_LENGTH_MISMATCH);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!in_readable) {
            log_query(0, false, STATUS_ACCESS_VIOLATION);
            return STATUS_ACCESS_VIOLATION;
        }
        uint32_t config_type = 0;
        std::memcpy(&config_type, in_b, 4);
        if (!writable_user_buffer(out_b, 24) ||
            (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))) {
            log_query(feature_id, true, STATUS_ACCESS_VIOLATION);
            return STATUS_ACCESS_VIOLATION;
        }
        if (config_type >= 2) {
            log_query(feature_id, true, STATUS_INVALID_PARAMETER);
            return STATUS_INVALID_PARAMETER;
        }
        if (ret_len) *ret_len = 24;

        // Disable Win11 fail-fast on missing XAML taskbar extension so explorer uses in-proc tray.
        if (feature_id == 42537950u) {
            std::memset(out_b, 0, 24);
            uint64_t stamp = 1;
            uint32_t flags = 0x8u | (1u << 4); // Priority=8, EnabledState=Disabled
            std::memcpy(out_b, &stamp, 8);
            std::memcpy(out_b + 8, &feature_id, 4);
            std::memcpy(out_b + 12, &flags, 4);
            return STATUS_SUCCESS;
        }
        log_query(feature_id, true, static_cast<NTSTATUS>(0xC0000225u));
        return static_cast<NTSTATUS>(0xC0000225u); // STATUS_NOT_FOUND
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtInitializeNlsFiles(TrapFrame& tf) {
    auto* base_out = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    auto* lcid_out = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    auto* casing_out = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    if (!base_out || !lcid_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(base_out, sizeof(*base_out)) ||
        !writable_user_buffer(lcid_out, sizeof(*lcid_out)))
        return STATUS_ACCESS_VIOLATION;
    if (casing_out && !writable_user_buffer(casing_out, sizeof(*casing_out)))
        return STATUS_ACCESS_VIOLATION;

    std::string host_path;
    if (!NtVfs::instance().resolve_nt_path("\\??\\C:\\Windows\\System32\\locale.nls", host_path)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    int fd = ::open(host_path.c_str(), O_RDONLY);
    if (fd < 0) return STATUS_OBJECT_NAME_NOT_FOUND;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
        ::close(fd);
        return STATUS_UNSUCCESSFUL;
    }
    void* mapped = mmap_win_va(static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0, 65536);
    ::close(fd);
    if (mapped == MAP_FAILED) return STATUS_NO_MEMORY;

    *base_out = reinterpret_cast<uint64_t>(mapped);
    *lcid_out = 0x0804u;
    if (casing_out) *casing_out = 0;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryDefaultLocale(TrapFrame& tf) {
    auto* lcid_out = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    if (!lcid_out || !writable_user_buffer(lcid_out, sizeof(*lcid_out))) return STATUS_ACCESS_VIOLATION;
    // No separate user profile locale; UserProfile (x0) shares the emulated zh-CN LCID.
    *lcid_out = 0x0804u;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInstallUILanguage(TrapFrame& tf) {
    auto* lang_out = reinterpret_cast<USHORT*>(arg_at(tf, 0));
    if (!lang_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(lang_out, sizeof(*lang_out))) return STATUS_ACCESS_VIOLATION;
    *lang_out = 0x0804u;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtIsUILanguageComitted(TrapFrame& /*tf*/) {
    // Emulated zh-CN UI language is committed; contract returns STATUS_SUCCESS only when set.
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGetMUIRegistryInfo(TrapFrame& /*tf*/) {
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS sys_NtQueryLicenseValue(TrapFrame& tf) {
    const auto* name_us = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 0));
    auto* type_p = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    auto* data_p = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG data_sz = static_cast<ULONG>(arg_at(tf, 3));
    auto* res_sz = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    if (!name_us || !res_sz) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(name_us, sizeof(*name_us))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING name_local{};
    std::memcpy(&name_local, name_us, sizeof(name_local));
    if (name_local.Length && (!name_local.Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(name_local.Buffer), name_local.Length)))
        return STATUS_ACCESS_VIOLATION;

    std::string name = NtVfs::utf16_to_utf8(name_local);
    std::fprintf(stderr, "    [License] Query '%s' (data_sz=%u)\n", name.c_str(), data_sz);

    auto ret_dword = [&](uint32_t val) -> NTSTATUS {
        if (!writable_user_buffer(res_sz, sizeof(*res_sz))) return STATUS_ACCESS_VIOLATION;
        if (type_p && !writable_user_buffer(type_p, sizeof(*type_p))) return STATUS_ACCESS_VIOLATION;
        if (data_p && data_sz >= 4 && !writable_user_buffer(data_p, 4))
            return STATUS_ACCESS_VIOLATION;
        if (type_p) *type_p = 4;
        *res_sz = 4;
        if (!data_p || data_sz < 4) return STATUS_BUFFER_TOO_SMALL;
        std::memcpy(data_p, &val, 4);
        return STATUS_SUCCESS;
    };

    if (name == "Kernel-ProductInfo" || name == "Kernel-BrandingInfo") {
        return ret_dword(0x30);
    }
    if (name == "Security-SPP-GenuineLocalStatus") {
        return ret_dword(1);
    }
    if (name == "Kernel-MUI-Number-Allowed") {
        return ret_dword(1000);
    }
    if (name == "Kernel-MUI-Language-Allowed") {
        if (!writable_user_buffer(res_sz, sizeof(*res_sz))) return STATUS_ACCESS_VIOLATION;
        if (type_p && !writable_user_buffer(type_p, sizeof(*type_p))) return STATUS_ACCESS_VIOLATION;
        if (data_p && data_sz >= 2 && !writable_user_buffer(data_p, 2))
            return STATUS_ACCESS_VIOLATION;
        if (type_p) *type_p = 7;
        *res_sz = 2;
        if (!data_p || data_sz < 2) return STATUS_BUFFER_TOO_SMALL;
        std::memset(data_p, 0, 2);
        return STATUS_SUCCESS;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

REGISTER_NT_SYSCALL(NtQuerySystemInformation, 0x0036, sys_NtQuerySystemInformation);
REGISTER_NT_SYSCALL(NtAllocateLocallyUniqueId, 0x0073, sys_NtAllocateLocallyUniqueId);

NTSTATUS sys_NtQueryDebugFilterState(TrapFrame& /*tf*/) {
    // Returns the filter predicate (1 enabled, 0 disabled); no debug filters are enabled.
    return 0;
}
NTSTATUS sys_NtSetSystemInformation(TrapFrame& tf) {
    const ULONG info_cls = static_cast<ULONG>(arg_at(tf, 0));
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    const ULONG len = static_cast<ULONG>(arg_at(tf, 2));

    constexpr ULONG max_system_info_class = 256;
    auto report = [&](const char* what) {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (info_cls < 63 ? info_cls : 63);
        if (!(reported.fetch_or(bit) & bit)) {
            std::fprintf(stderr, "[ntkernel] NtSetSystemInformation %s class %u len=%u\n",
                what, info_cls, len);
        }
    };
    if (info_cls >= max_system_info_class) {
        report("unknown");
        return STATUS_INVALID_INFO_CLASS;
    }
    if (len == 0) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buf || !readable_user_buffer(buf, len)) return STATUS_ACCESS_VIOLATION;
    report("not implemented");
    return STATUS_NOT_IMPLEMENTED;
}
NTSTATUS sys_NtTraceControl(TrapFrame& tf) {
    const ULONG function_code = static_cast<ULONG>(arg_at(tf, 0));
    const auto* in_buffer = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    const ULONG in_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* out_buffer = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    const ULONG out_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    if (!ret_len) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
    if (in_buffer && in_len && !readable_user_buffer(in_buffer, in_len))
        return STATUS_ACCESS_VIOLATION;
    if (out_buffer && out_len && !writable_user_buffer(out_buffer, out_len))
        return STATUS_ACCESS_VIOLATION;

    const bool valid_code = (function_code >= 0x01 && function_code <= 0x05) ||
        (function_code >= 0x0B && function_code <= 0x1C) ||
        (function_code >= 0x1E && function_code <= 0x2A);
    if (!valid_code) {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (function_code < 64 ? function_code : 63);
        if (!(reported.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtTraceControl invalid function code 0x%x\n",
                function_code);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    switch (function_code) {
    case 0x01:
    case 0x02:
    case 0x03:
    case 0x0C:
    case 0x0F:
    case 0x18:
    case 0x1B:
    case 0x1E:
    case 0x2A:
        // ETW control plumbing observed from real guests; no output is produced.
        *ret_len = 0;
        return STATUS_SUCCESS;
    default: {
        static std::atomic<uint64_t> reported{0};
        const uint64_t bit = uint64_t{1} << (function_code < 64 ? function_code : 63);
        if (!(reported.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtTraceControl function code 0x%x not implemented\n",
                function_code);
        return STATUS_NOT_IMPLEMENTED;
    }
    }
}

std::mutex g_atom_mu;
uint16_t g_next_atom = 0xC100u;
std::unordered_map<std::string, uint16_t> g_atom_by_name;
std::unordered_map<uint16_t, std::string> g_atom_by_id;
std::unordered_map<uint16_t, uint32_t> g_atom_refs;

bool read_atom_name(uint64_t ptr, ULONG byte_len, std::string& out, NTSTATUS& error) {
    error = STATUS_SUCCESS;
    if (!ptr) {
        if (byte_len != 0) {
            error = STATUS_ACCESS_VIOLATION;
            return false;
        }
        out.clear();
        return true;
    }
    if (byte_len == 0) {
        const auto* w = reinterpret_cast<const uint16_t*>(ptr);
        size_t n = 0;
        while (n < 256) {
            if (!readable_user_buffer(reinterpret_cast<const void*>(ptr + n * 2), 2)) {
                error = STATUS_ACCESS_VIOLATION;
                return false;
            }
            if (w[n] == 0) break;
            ++n;
        }
        byte_len = static_cast<ULONG>(n * 2);
    }
    if (byte_len > 512) byte_len = 512;
    if (byte_len && !readable_user_buffer(reinterpret_cast<const void*>(ptr), byte_len)) {
        error = STATUS_ACCESS_VIOLATION;
        return false;
    }
    UNICODE_STRING us{static_cast<USHORT>(byte_len), static_cast<USHORT>(byte_len), 0, ptr};
    out = NtVfs::utf16_to_utf8(us);
    return true;
}

std::string lower_atom_key(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

NTSTATUS sys_NtAddAtomEx(TrapFrame& tf) {
    uint64_t name_va = arg_at(tf, 0);
    ULONG byte_len = static_cast<ULONG>(arg_at(tf, 1));
    auto* out_atom = reinterpret_cast<uint16_t*>(arg_at(tf, 2));
    if (!out_atom) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_atom, sizeof(*out_atom))) return STATUS_ACCESS_VIOLATION;
    std::string name;
    NTSTATUS name_error = STATUS_SUCCESS;
    if (!read_atom_name(name_va, byte_len, name, name_error)) return name_error;
    std::string key = lower_atom_key(name);
    if (key.empty()) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> lk(g_atom_mu);
    auto it = g_atom_by_name.find(key);
    if (it != g_atom_by_name.end()) {
        ++g_atom_refs[it->second];
        *out_atom = it->second;
        return STATUS_SUCCESS;
    }
    uint16_t id = g_next_atom++;
    if (g_next_atom == 0xFFFFu) g_next_atom = 0xC100u;
    g_atom_by_name[key] = id;
    g_atom_by_id[id] = name;
    g_atom_refs[id] = 1;
    *out_atom = id;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAddAtom(TrapFrame& tf) {
    return sys_NtAddAtomEx(tf);
}

NTSTATUS sys_NtFindAtom(TrapFrame& tf) {
    uint64_t name_va = arg_at(tf, 0);
    ULONG byte_len = static_cast<ULONG>(arg_at(tf, 1));
    auto* out_atom = reinterpret_cast<uint16_t*>(arg_at(tf, 2));
    std::string name;
    NTSTATUS name_error = STATUS_SUCCESS;
    if (!read_atom_name(name_va, byte_len, name, name_error)) return name_error;
    std::string key = lower_atom_key(name);
    if (key.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    std::lock_guard<std::mutex> lk(g_atom_mu);
    auto it = g_atom_by_name.find(key);
    if (it == g_atom_by_name.end()) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (out_atom) {
        if (!writable_user_buffer(out_atom, sizeof(*out_atom))) return STATUS_ACCESS_VIOLATION;
        *out_atom = it->second;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPowerInformation(TrapFrame& tf) {
    ULONG level = static_cast<ULONG>(arg_at(tf, 0));
    const auto* in = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    ULONG in_len = static_cast<ULONG>(arg_at(tf, 2));
    auto* out = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG out_len = static_cast<ULONG>(arg_at(tf, 4));
    if (level == 58) { // PowerSettingNotificationName
        if (!in || in_len < 16 || !out || out_len < sizeof(uint64_t))
            return STATUS_INVALID_PARAMETER;
        if (!readable_user_buffer(in, 16) || !writable_user_buffer(out, sizeof(uint64_t)))
            return STATUS_ACCESS_VIOLATION;
        std::string guid_key(reinterpret_cast<const char*>(in), 16);
        static std::mutex s_power_wnf_mu;
        static std::unordered_map<std::string, uint64_t> s_power_wnf_names;
        uint64_t wnf_name = 0;
        {
            std::lock_guard lk(s_power_wnf_mu);
            auto it = s_power_wnf_names.find(guid_key);
            if (it == s_power_wnf_names.end()) {
                wnf_name = create_kernel_temp_wnf_state();
                s_power_wnf_names.emplace(std::move(guid_key), wnf_name);
            } else {
                wnf_name = it->second;
            }
        }
        std::memcpy(out, &wnf_name, sizeof(wnf_name));
        return STATUS_SUCCESS;
    }
    if (out && out_len > 0) {
        if (!writable_user_buffer(out, out_len)) return STATUS_ACCESS_VIOLATION;
        std::memset(out, 0, out_len);
    }
    if (level == 4 && out && out_len >= 76) {
        out[0] = 1; // PowerButtonPresent
        out[7] = 1; // SystemS5
        out[10] = 1; // FullWake
    } else if (level == 5 && out && out_len >= 32) {
        out[0] = 1; // AcOnLine
    } else if (level == 11 && out && out_len >= 24) {
        ULONG cnt = out_len / 24;
        for (ULONG i = 0; i < cnt; ++i) {
            uint32_t rec[6] = {i, 2400, 2400, 2400, 1, 0};
            std::memcpy(out + i * 24, rec, 24);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteAtom(TrapFrame& tf) {
    const uint16_t atom = static_cast<uint16_t>(arg_at(tf, 0));
    if (atom == 0) return STATUS_INVALID_HANDLE;
    if (atom < 0xC000u) return STATUS_SUCCESS; // integer atoms are not table entries
    std::lock_guard<std::mutex> lk(g_atom_mu);
    auto id_it = g_atom_by_id.find(atom);
    auto ref_it = g_atom_refs.find(atom);
    if (id_it == g_atom_by_id.end() || ref_it == g_atom_refs.end())
        return STATUS_INVALID_HANDLE;
    if (ref_it->second > 1) {
        --ref_it->second;
        return STATUS_SUCCESS;
    }
    const std::string key = lower_atom_key(id_it->second);
    auto name_it = g_atom_by_name.find(key);
    if (name_it != g_atom_by_name.end() && name_it->second == atom)
        g_atom_by_name.erase(name_it);
    g_atom_refs.erase(ref_it);
    g_atom_by_id.erase(id_it);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateUuids(TrapFrame& tf) {
    auto* time_out = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    auto* range_out = reinterpret_cast<uint32_t*>(arg_at(tf, 1));
    auto* seq_out = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    auto* seed_out = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    if (!time_out || !range_out || !seq_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(time_out, sizeof(*time_out)) ||
        !writable_user_buffer(range_out, sizeof(*range_out)) ||
        !writable_user_buffer(seq_out, sizeof(*seq_out)))
        return STATUS_ACCESS_VIOLATION;
    if (seed_out && !writable_user_buffer(seed_out, 6)) return STATUS_ACCESS_VIOLATION;
    static std::atomic<uint64_t> s_uuid_time{0x01DB400000000000ULL};
    static std::atomic<uint32_t> s_uuid_seq{1};
    constexpr uint32_t kRange = 10000;
    *time_out = s_uuid_time.fetch_add(kRange);
    *range_out = kRange;
    *seq_out = s_uuid_seq.fetch_add(1) & 0x3FFFu;
    if (seed_out) {
        static const uint8_t kSeed[6] = {0x02, 0x57, 0x44, 0x31, 0x31, 0x01};
        std::memcpy(seed_out, kSeed, 6);
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtAddAtom, 0x0047, sys_NtAddAtom);
REGISTER_NT_SYSCALL(NtAddAtomEx, 0x0069, sys_NtAddAtomEx);
REGISTER_NT_SYSCALL(NtDeleteAtom, 0x00D8, sys_NtDeleteAtom);
REGISTER_NT_SYSCALL(NtFindAtom, 0x00E6, sys_NtFindAtom);
REGISTER_NT_SYSCALL(NtTraceControl, 0x01D6, sys_NtTraceControl);
REGISTER_NT_SYSCALL(NtQueryDebugFilterState, 0x014C, sys_NtQueryDebugFilterState);
REGISTER_NT_SYSCALL(NtSetSystemInformation, 0x01BC, sys_NtSetSystemInformation);
REGISTER_NT_SYSCALL(NtApphelpCacheControl, 0x004C, sys_NtApphelpCacheControl);
REGISTER_NT_SYSCALL(NtTraceEvent, 0x005E, sys_NtTraceEvent);
REGISTER_NT_SYSCALL(NtPowerInformation, 0x005F, sys_NtPowerInformation);
REGISTER_NT_SYSCALL(NtGetMUIRegistryInfo, 0x00FF, sys_NtGetMUIRegistryInfo);
REGISTER_NT_SYSCALL(NtGetNlsSectionPtr, 0x0102, sys_NtGetNlsSectionPtr);
REGISTER_NT_SYSCALL(NtInitializeNlsFiles, 0x0108, sys_NtInitializeNlsFiles);
REGISTER_NT_SYSCALL(NtIsUILanguageComitted, 0x010C, sys_NtIsUILanguageComitted);
REGISTER_NT_SYSCALL(NtManageHotPatch, 0xFFFF, sys_NtManageHotPatch);
REGISTER_NT_SYSCALL(NtQueryDefaultLocale, 0x0015, sys_NtQueryDefaultLocale);
REGISTER_NT_SYSCALL(NtQueryInstallUILanguage, 0x015C, sys_NtQueryInstallUILanguage);
REGISTER_NT_SYSCALL(NtQueryLicenseValue, 0x0160, sys_NtQueryLicenseValue);
REGISTER_NT_SYSCALL(NtQuerySystemInformationEx, 0x016E, sys_NtQuerySystemInformationEx);
REGISTER_NT_SYSCALL(NtAllocateUuids, 0xFFFF, sys_NtAllocateUuids);
}

void link_syscalls_system() {}

std::string lookup_global_atom(uint16_t atom) {
    std::lock_guard<std::mutex> lk(g_atom_mu);
    auto it = g_atom_by_id.find(atom);
    if (it == g_atom_by_id.end()) return {};
    return lower_atom_key(it->second);
}

uint16_t add_global_atom(const std::string& name) {
    std::string key = lower_atom_key(name);
    if (key.empty()) return 0;
    std::lock_guard<std::mutex> lk(g_atom_mu);
    auto it = g_atom_by_name.find(key);
    if (it != g_atom_by_name.end()) {
        ++g_atom_refs[it->second];
        return it->second;
    }
    uint16_t id = g_next_atom++;
    if (g_next_atom == 0xFFFFu) g_next_atom = 0xC100u;
    g_atom_by_name[key] = id;
    g_atom_by_id[id] = name;
    g_atom_refs[id] = 1;
    return id;
}
}
