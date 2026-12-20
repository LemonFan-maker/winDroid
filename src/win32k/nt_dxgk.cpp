#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace ntkernel {
namespace {
struct D3dkmtLuid {
    uint32_t low_part;
    int32_t high_part;
};

struct D3dkmtAdapterInfo {
    uint32_t adapter;
    D3dkmtLuid luid;
    uint32_t source_count;
    uint32_t precise_present_regions;
};

struct D3dkmtEnumAdapters2 {
    uint32_t count;
    D3dkmtAdapterInfo *adapters;
};

struct D3dkmtEnumAdapters3 {
    uint64_t filter;
    uint32_t count;
    D3dkmtAdapterInfo *adapters;
};

struct D3dkmtOpenAdapterFromLuid {
    D3dkmtLuid luid;
    uint32_t adapter;
};

struct D3dkmtCloseAdapter {
    uint32_t adapter;
};

struct D3dkmtQueryAdapterInfo {
    uint32_t adapter;
    uint32_t type;
    void *data;
    uint32_t data_size;
};

struct D3dkmtAdapterType {
    uint32_t value;
};

struct D3dkmtSegmentSizeInfo {
    uint64_t dedicated_video_memory_size;
    uint64_t dedicated_system_memory_size;
    uint64_t shared_system_memory_size;
};

struct D3dkmtPhysicalAdapterCount {
    uint32_t count;
};

struct D3dkmtDeviceIds {
    uint32_t vendor_id;
    uint32_t device_id;
    uint32_t subvendor_id;
    uint32_t subsystem_id;
    uint32_t revision_id;
    uint32_t bus_type;
};

struct D3dkmtQueryDeviceIds {
    uint32_t physical_adapter_index;
    D3dkmtDeviceIds device_ids;
};

struct D3dkmtUmdFilenameInfo {
    uint32_t version;
    uint16_t filename[260];
};

struct D3dkmtDriverDescription {
    uint16_t text[4096];
};

struct D3dkmtWddm12Caps {
    uint32_t graphics_preemption_granularity;
    uint32_t compute_preemption_granularity;
    uint32_t value;
};

struct D3dkmtUmdDriverVersion {
    int64_t driver_version;
};

struct D3dkmtDriverVersionRender {
    uint32_t version;
};

struct D3dkmtAdapterUniqueGuid {
    uint16_t text[40];
};

struct D3dddiQueryRegistryInfo {
    uint32_t query_type;
    uint32_t query_flags;
    uint16_t value_name[260];
    uint32_t value_type;
    uint32_t physical_adapter_index;
    uint32_t output_value_size;
    uint32_t status;
    uint64_t output;
};

static_assert(sizeof(D3dkmtLuid) == 8);
static_assert(sizeof(D3dkmtAdapterInfo) == 20);
static_assert(sizeof(D3dkmtEnumAdapters2) == 16);
static_assert(offsetof(D3dkmtEnumAdapters2, adapters) == 8);
static_assert(sizeof(D3dkmtEnumAdapters3) == 24);
static_assert(offsetof(D3dkmtEnumAdapters3, count) == 8);
static_assert(offsetof(D3dkmtEnumAdapters3, adapters) == 16);
static_assert(sizeof(D3dkmtOpenAdapterFromLuid) == 12);
static_assert(offsetof(D3dkmtOpenAdapterFromLuid, adapter) == 8);
static_assert(sizeof(D3dkmtCloseAdapter) == 4);
static_assert(alignof(D3dkmtCloseAdapter) == 4);
static_assert(sizeof(D3dkmtQueryAdapterInfo) == 24);
static_assert(offsetof(D3dkmtQueryAdapterInfo, data) == 8);
static_assert(offsetof(D3dkmtQueryAdapterInfo, data_size) == 16);
static_assert(sizeof(D3dkmtAdapterType) == 4);
static_assert(sizeof(D3dkmtSegmentSizeInfo) == 24);
static_assert(alignof(D3dkmtSegmentSizeInfo) == 8);
static_assert(offsetof(D3dkmtSegmentSizeInfo, dedicated_video_memory_size) == 0);
static_assert(offsetof(D3dkmtSegmentSizeInfo, dedicated_system_memory_size) == 8);
static_assert(offsetof(D3dkmtSegmentSizeInfo, shared_system_memory_size) == 16);
static_assert(sizeof(D3dkmtPhysicalAdapterCount) == 4);
static_assert(alignof(D3dkmtPhysicalAdapterCount) == 4);
static_assert(sizeof(D3dkmtDeviceIds) == 24);
static_assert(alignof(D3dkmtDeviceIds) == 4);
static_assert(offsetof(D3dkmtDeviceIds, vendor_id) == 0);
static_assert(offsetof(D3dkmtDeviceIds, device_id) == 4);
static_assert(offsetof(D3dkmtDeviceIds, subvendor_id) == 8);
static_assert(offsetof(D3dkmtDeviceIds, subsystem_id) == 12);
static_assert(offsetof(D3dkmtDeviceIds, revision_id) == 16);
static_assert(offsetof(D3dkmtDeviceIds, bus_type) == 20);
static_assert(sizeof(D3dkmtQueryDeviceIds) == 28);
static_assert(alignof(D3dkmtQueryDeviceIds) == 4);
static_assert(offsetof(D3dkmtQueryDeviceIds, physical_adapter_index) == 0);
static_assert(offsetof(D3dkmtQueryDeviceIds, device_ids) == 4);
static_assert(sizeof(D3dkmtUmdFilenameInfo) == 524);
static_assert(offsetof(D3dkmtUmdFilenameInfo, filename) == 4);
static_assert(sizeof(D3dkmtDriverDescription) == 8192);
static_assert(sizeof(D3dkmtWddm12Caps) == 12);
static_assert(alignof(D3dkmtWddm12Caps) == 4);
static_assert(offsetof(D3dkmtWddm12Caps, graphics_preemption_granularity) == 0);
static_assert(offsetof(D3dkmtWddm12Caps, compute_preemption_granularity) == 4);
static_assert(offsetof(D3dkmtWddm12Caps, value) == 8);
static_assert(sizeof(D3dkmtUmdDriverVersion) == 8);
static_assert(alignof(D3dkmtUmdDriverVersion) == 8);
static_assert(offsetof(D3dkmtUmdDriverVersion, driver_version) == 0);
static_assert(sizeof(D3dkmtDriverVersionRender) == 4);
static_assert(alignof(D3dkmtDriverVersionRender) == 4);
static_assert(offsetof(D3dkmtDriverVersionRender, version) == 0);
static_assert(sizeof(D3dkmtAdapterUniqueGuid) == 80);
static_assert(alignof(D3dkmtAdapterUniqueGuid) == 2);
static_assert(offsetof(D3dkmtAdapterUniqueGuid, text) == 0);
static_assert(sizeof(D3dddiQueryRegistryInfo) == 552);
static_assert(alignof(D3dddiQueryRegistryInfo) == 8);
static_assert(offsetof(D3dddiQueryRegistryInfo, query_type) == 0);
static_assert(offsetof(D3dddiQueryRegistryInfo, query_flags) == 4);
static_assert(offsetof(D3dddiQueryRegistryInfo, value_name) == 8);
static_assert(offsetof(D3dddiQueryRegistryInfo, value_type) == 528);
static_assert(offsetof(D3dddiQueryRegistryInfo, physical_adapter_index) == 532);
static_assert(offsetof(D3dddiQueryRegistryInfo, output_value_size) == 536);
static_assert(offsetof(D3dddiQueryRegistryInfo, status) == 540);
static_assert(offsetof(D3dddiQueryRegistryInfo, output) == 544);

constexpr uint32_t kWarpAdapter = 0x1001u;
constexpr D3dkmtLuid kWarpLuid{0x57415250u, 1};
constexpr uint64_t kEnumAdapterFilters = 0xf;
constexpr uint32_t kQueryUmdDriverName = 1;
constexpr uint32_t kQuerySegmentSize = 3;
constexpr uint32_t kQueryDriverVersion = 13;
constexpr uint32_t kQueryAdapterType = 15;
constexpr uint32_t kQueryWddm12Caps = 17;
constexpr uint32_t kQueryUmdDriverVersion = 18;
constexpr uint32_t kQueryPhysicalAdapterCount = 30;
constexpr uint32_t kQueryPhysicalAdapterDeviceIds = 31;
constexpr uint32_t kQueryRegistry = 48;
constexpr uint32_t kQueryDriverVersionRender = 56;
constexpr uint32_t kQueryAdapterUniqueGuid = 60;
constexpr uint32_t kQueryNodePerfData = 61;
constexpr uint32_t kQueryAdapterPerfData = 62;
constexpr uint32_t kQueryDriverDescription = 65;
constexpr uint32_t kQueryDriverDescriptionRender = 66;
constexpr uint32_t kUmdDx12 = 3;

D3dkmtAdapterInfo warp_adapter_info() {
    return {kWarpAdapter, kWarpLuid, 0, 0};
}

bool valid_adapter_buffer(D3dkmtAdapterInfo *adapters) {
    return adapters && writable_user_buffer(adapters, sizeof(D3dkmtAdapterInfo));
}

NTSTATUS enumerate_adapter(D3dkmtEnumAdapters2 &request) {
    if (!request.adapters) {
        request.count = 1;
        return STATUS_SUCCESS;
    }
    if (request.count < 1)
        return STATUS_BUFFER_TOO_SMALL;
    if (!valid_adapter_buffer(request.adapters))
        return STATUS_ACCESS_VIOLATION;
    const auto info = warp_adapter_info();
    std::memcpy(request.adapters, &info, sizeof(info));
    request.count = 1;
    return STATUS_SUCCESS;
}

NTSTATUS enumerate_adapter(D3dkmtEnumAdapters3 &request) {
    if (request.filter & ~kEnumAdapterFilters)
        return STATUS_INVALID_PARAMETER;
    if (!request.adapters) {
        request.count = 1;
        return STATUS_SUCCESS;
    }
    if (request.count < 1)
        return STATUS_BUFFER_TOO_SMALL;
    if (!valid_adapter_buffer(request.adapters))
        return STATUS_ACCESS_VIOLATION;
    const auto info = warp_adapter_info();
    std::memcpy(request.adapters, &info, sizeof(info));
    request.count = 1;
    return STATUS_SUCCESS;
}

void write_utf16(uint16_t *output, size_t capacity, const char *text) {
    size_t i = 0;
    for (; i + 1 < capacity && text[i]; ++i)
        output[i] = static_cast<uint16_t>(static_cast<unsigned char>(text[i]));
    output[i] = 0;
}

void log_query_registry(const D3dkmtQueryAdapterInfo &request) {
    if (request.data_size < sizeof(D3dddiQueryRegistryInfo) ||
        !readable_user_buffer(request.data, sizeof(D3dddiQueryRegistryInfo))) {
        std::fprintf(stderr,
            "[DXGK] unsupported adapter query type=%u: driver installation/registry unavailable; size=%u unreadable or truncated\n",
            request.type, request.data_size);
        return;
    }
    D3dddiQueryRegistryInfo info{};
    std::memcpy(&info, request.data, sizeof(info));
    char name[64];
    size_t i = 0;
    for (; i + 1 < sizeof(name) && i < 260 && info.value_name[i]; ++i) {
        const uint16_t ch = info.value_name[i];
        name[i] = ch >= 0x20 && ch <= 0x7e ? static_cast<char>(ch) : '?';
    }
    name[i] = 0;
    std::fprintf(stderr,
        "[DXGK] unsupported adapter query type=%u: driver installation/registry unavailable; query_type=%u flags=0x%x value_type=%u physical_adapter_index=%u output_value_size=%u status=0x%08x name=\"%s\"\n",
        request.type, info.query_type, info.query_flags, info.value_type,
        info.physical_adapter_index, info.output_value_size, info.status,
        name);
}

NTSTATUS query_adapter_info(D3dkmtQueryAdapterInfo &request) {
    if (request.adapter != kWarpAdapter)
        return STATUS_INVALID_HANDLE;
    if (!request.data)
        return STATUS_INVALID_PARAMETER;

    size_t required = 0;
    const char *unsupported = nullptr;
    switch (request.type) {
    case kQueryUmdDriverName:
        required = sizeof(D3dkmtUmdFilenameInfo);
        break;
    case kQuerySegmentSize:
        required = sizeof(D3dkmtSegmentSizeInfo);
        break;
    case kQueryDriverVersion:
        required = sizeof(D3dkmtDriverVersionRender);
        break;
    case kQueryAdapterType:
        required = sizeof(D3dkmtAdapterType);
        break;
    case kQueryPhysicalAdapterCount:
        required = sizeof(D3dkmtPhysicalAdapterCount);
        break;
    case kQueryPhysicalAdapterDeviceIds:
        required = sizeof(D3dkmtQueryDeviceIds);
        break;
    case kQueryDriverDescription:
    case kQueryDriverDescriptionRender:
        required = sizeof(D3dkmtDriverDescription);
        break;
    case kQueryWddm12Caps:
        required = sizeof(D3dkmtWddm12Caps);
        break;
    case kQueryUmdDriverVersion:
        required = sizeof(D3dkmtUmdDriverVersion);
        break;
    case kQueryDriverVersionRender:
        required = sizeof(D3dkmtDriverVersionRender);
        break;
    case kQueryAdapterUniqueGuid:
        required = sizeof(D3dkmtAdapterUniqueGuid);
        break;
    case kQueryRegistry:
        unsupported = "driver installation keys, driver-store and KMD image paths unavailable";
        break;
    case kQueryNodePerfData:
        unsupported = "per-node GPU frequency, voltage and transition telemetry unavailable";
        break;
    case kQueryAdapterPerfData:
        unsupported = "GPU memory, PCIe, fan, power and temperature telemetry unavailable";
        break;
    default:
        unsupported = "query class unavailable";
        break;
    }
    if (unsupported) {
        if (request.type == kQueryRegistry) {
            log_query_registry(request);
        } else {
            std::fprintf(stderr, "[DXGK] unsupported adapter query type=%u: %s\n",
                request.type, unsupported);
        }
        return STATUS_INVALID_INFO_CLASS;
    }
    if (request.data_size < required)
        return STATUS_BUFFER_TOO_SMALL;
    if (!readable_user_buffer(request.data, request.data_size) ||
        !writable_user_buffer(request.data, request.data_size))
        return STATUS_ACCESS_VIOLATION;

    if (request.type == kQueryUmdDriverName) {
        D3dkmtUmdFilenameInfo info{};
        std::memcpy(&info.version, request.data, sizeof(info.version));
        if (info.version > kUmdDx12) {
            std::fprintf(stderr, "[DXGK] UMD driver name version=%u invalid\n",
                info.version);
            return STATUS_INVALID_PARAMETER;
        }
        write_utf16(info.filename, 260, "C:\\Windows\\System32\\d3d10warp.dll");
        std::memcpy(request.data, &info, sizeof(info));
    } else if (request.type == kQuerySegmentSize) {
        // This adapter exposes no VidMm memory or aperture segments.
        const D3dkmtSegmentSizeInfo sizes{};
        std::memcpy(request.data, &sizes, sizeof(sizes));
    } else if (request.type == kQueryAdapterType) {
        const D3dkmtAdapterType type{0x5};
        std::memcpy(request.data, &type, sizeof(type));
    } else if (request.type == kQueryPhysicalAdapterCount) {
        const D3dkmtPhysicalAdapterCount count{1};
        std::memcpy(request.data, &count, sizeof(count));
    } else if (request.type == kQueryPhysicalAdapterDeviceIds) {
        D3dkmtQueryDeviceIds info{};
        std::memcpy(&info.physical_adapter_index, request.data,
            sizeof(info.physical_adapter_index));
        if (info.physical_adapter_index != 0)
            return STATUS_INVALID_PARAMETER;
        info.device_ids = {0x1414, 0x008c, 0, 0, 0, 0};
        std::memcpy(request.data, &info, sizeof(info));
    } else if (request.type == kQueryWddm12Caps) {
        const D3dkmtWddm12Caps caps{};
        std::memcpy(request.data, &caps, sizeof(caps));
    } else if (request.type == kQueryUmdDriverVersion) {
        const D3dkmtUmdDriverVersion version{
            static_cast<int64_t>(UINT64_C(10) << 48)};
        std::memcpy(request.data, &version, sizeof(version));
    } else if (request.type == kQueryDriverVersion ||
        request.type == kQueryDriverVersionRender) {
        const D3dkmtDriverVersionRender version{3100};
        std::memcpy(request.data, &version, sizeof(version));
    } else if (request.type == kQueryAdapterUniqueGuid) {
        D3dkmtAdapterUniqueGuid guid{};
        write_utf16(guid.text, 40, "{57415250-0001-0000-0000-000000000000}");
        std::memcpy(request.data, &guid, sizeof(guid));
    } else {
        D3dkmtDriverDescription description{};
        write_utf16(description.text, 4096, "Microsoft Basic Render Driver");
        std::memcpy(request.data, &description, sizeof(description));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDxgkEnumAdapters3(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtEnumAdapters3 *>(arg_at(tf, 0));
    if (!user_request ||
        !readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtEnumAdapters3 request{};
    std::memcpy(&request, user_request, sizeof(request));
    NTSTATUS status = enumerate_adapter(request);
    if (status == STATUS_SUCCESS)
        std::memcpy(user_request, &request, sizeof(request));
    return status;
}

NTSTATUS sys_NtGdiDdDDIEnumAdapters2(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtEnumAdapters2 *>(arg_at(tf, 0));
    if (!user_request ||
        !readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtEnumAdapters2 request{};
    std::memcpy(&request, user_request, sizeof(request));
    NTSTATUS status = enumerate_adapter(request);
    if (status == STATUS_SUCCESS)
        std::memcpy(user_request, &request, sizeof(request));
    return status;
}

NTSTATUS sys_NtGdiDdDDIOpenAdapterFromLuid(TrapFrame &tf) {
    auto *user_request =
        reinterpret_cast<D3dkmtOpenAdapterFromLuid *>(arg_at(tf, 0));
    if (!user_request ||
        !readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtOpenAdapterFromLuid request{};
    std::memcpy(&request, user_request, sizeof(request));
    if (request.luid.low_part != kWarpLuid.low_part ||
        request.luid.high_part != kWarpLuid.high_part)
        return STATUS_INVALID_PARAMETER;
    request.adapter = kWarpAdapter;
    std::memcpy(user_request, &request, sizeof(request));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDICloseAdapter(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtCloseAdapter *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCloseAdapter request{};
    std::memcpy(&request, user_request, sizeof(request));
    if (request.adapter != kWarpAdapter)
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIQueryAdapterInfo(TrapFrame &tf) {
    auto *user_request =
        reinterpret_cast<D3dkmtQueryAdapterInfo *>(arg_at(tf, 0));
    if (!user_request ||
        !readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtQueryAdapterInfo request{};
    std::memcpy(&request, user_request, sizeof(request));
    NTSTATUS status = query_adapter_info(request);
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] QueryAdapterInfo adapter=0x%x type=%u size=%u status=0x%08x\n",
            request.adapter, request.type, request.data_size,
            static_cast<uint32_t>(status));
    return status;
}
}

REGISTER_NT_SYSCALL(NtDxgkEnumAdapters3, 0xFFFF, sys_NtDxgkEnumAdapters3);
REGISTER_NT_SYSCALL(NtGdiDdDDIEnumAdapters2, 0xFFFF,
    sys_NtGdiDdDDIEnumAdapters2);
REGISTER_NT_SYSCALL(NtGdiDdDDIOpenAdapterFromLuid, 0xFFFF,
    sys_NtGdiDdDDIOpenAdapterFromLuid);
REGISTER_NT_SYSCALL(NtGdiDdDDIQueryAdapterInfo, 0xFFFF,
    sys_NtGdiDdDDIQueryAdapterInfo);
REGISTER_NT_SYSCALL(NtGdiDdDDICloseAdapter, 0xFFFF,
    sys_NtGdiDdDDICloseAdapter);

void link_syscalls_win32k_dxgk() {}
}
