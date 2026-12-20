#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>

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

struct D3dkmtCreateDevice {
    uint64_t adapter;
    uint32_t flags;
    uint32_t device;
    void *command_buffer;
    uint32_t command_buffer_size;
    uint32_t pad0;
    void *allocation_list;
    uint32_t allocation_list_size;
    uint32_t pad1;
    void *patch_location_list;
    uint32_t patch_location_size;
    uint32_t pad2;
};

struct D3dkmtDestroyDevice {
    uint32_t device;
};

struct D3dkmtEscape {
    uint32_t adapter;
    uint32_t device;
    uint32_t type;
    uint32_t flags;
    void *private_driver_data;
    uint32_t private_driver_data_size;
    uint32_t context;
};

struct D3dkmtCreateContext {
    uint32_t device;
    uint32_t node_ordinal;
    uint32_t engine_affinity;
    uint32_t flags;
    void *private_driver_data;
    uint32_t private_driver_size;
    uint32_t client_hint;
    uint32_t context;
    uint32_t pad0;
    void *command_buffer;
    uint32_t command_buffer_size;
    uint32_t pad1;
    void *allocation_list;
    uint32_t allocation_list_size;
    uint32_t pad2;
    void *patch_location_list;
    uint32_t patch_location_size;
    uint32_t pad3;
    uint64_t command_buffer_va;
};

struct D3dkmtDestroyContext {
    uint32_t context;
};

struct D3dkmtCreateAllocation {
    uint32_t device;
    uint32_t resource;
    uint32_t global_share;
    uint32_t pad0;
    const void *private_runtime_data;
    uint32_t private_runtime_size;
    uint32_t pad1;
    const void *private_driver_data;
    uint32_t private_driver_size;
    uint32_t num_allocations;
    uint8_t *allocation_info;
    uint32_t flags;
    uint32_t pad2;
    void *private_runtime_handle;
};

struct D3dddiAllocationInfo {
    uint32_t allocation;
    uint32_t pad0;
    const void *system_mem;
    void *private_driver_data;
    uint32_t private_driver_size;
    uint32_t vidpn_source_id;
    uint32_t flags;
    uint32_t pad1;
};

struct D3dkmtDestroyAllocation {
    uint32_t device;
    uint32_t resource;
    const uint32_t *allocation_list;
    uint32_t allocation_count;
    uint32_t pad0;
};

struct D3dkmtDestroyAllocation2 {
    uint32_t device;
    uint32_t resource;
    const uint32_t *allocation_list;
    uint32_t allocation_count;
    uint32_t flags;
};

struct D3dkmtLock {
    uint32_t device;
    uint32_t allocation;
    uint32_t private_driver_data;
    uint32_t num_pages;
    const uint32_t *pages;
    void *data;
    uint32_t flags;
    uint32_t pad0;
    uint64_t gpu_va;
};

struct D3dkmtUnlock {
    uint32_t device;
    uint32_t num_allocations;
    const uint32_t *allocations;
};

struct D3dkmtGetDeviceState {
    uint32_t device;
    uint32_t state_type;
    uint32_t state_value;
    uint32_t pad0;
    uint64_t extra;
    uint64_t extra2;
};

struct D3dkmtRender {
    uint32_t context;
    uint32_t command_offset;
    uint32_t command_length;
    uint32_t allocation_count;
    uint32_t patch_location_count;
    uint32_t pad0;
    void *new_command_buffer;
    uint32_t new_command_buffer_size;
    uint32_t pad1;
    void *new_allocation_list;
    uint32_t new_allocation_list_size;
    uint32_t pad2;
    void *new_patch_location_list;
    uint32_t new_patch_location_size;
    uint32_t flags;
    uint64_t present_history_token;
    uint32_t broadcast_context_count;
    uint32_t broadcast_context[64];
    uint32_t queued_buffer_count;
    uint64_t new_command_buffer_va;
    void *private_driver_data;
    uint32_t private_driver_size;
    uint32_t pad3;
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
static_assert(sizeof(D3dkmtCreateDevice) == 64);
static_assert(offsetof(D3dkmtCreateDevice, flags) == 8);
static_assert(offsetof(D3dkmtCreateDevice, device) == 12);
static_assert(offsetof(D3dkmtCreateDevice, command_buffer) == 16);
static_assert(offsetof(D3dkmtCreateDevice, command_buffer_size) == 24);
static_assert(offsetof(D3dkmtCreateDevice, allocation_list) == 32);
static_assert(offsetof(D3dkmtCreateDevice, allocation_list_size) == 40);
static_assert(offsetof(D3dkmtCreateDevice, patch_location_list) == 48);
static_assert(offsetof(D3dkmtCreateDevice, patch_location_size) == 56);
static_assert(sizeof(D3dkmtDestroyDevice) == 4);
static_assert(sizeof(D3dkmtEscape) == 32);
static_assert(offsetof(D3dkmtEscape, private_driver_data) == 16);
static_assert(offsetof(D3dkmtEscape, private_driver_data_size) == 24);
static_assert(offsetof(D3dkmtEscape, context) == 28);
static_assert(sizeof(D3dkmtCreateContext) == 96);
static_assert(offsetof(D3dkmtCreateContext, context) == 32);
static_assert(offsetof(D3dkmtCreateContext, command_buffer) == 40);
static_assert(offsetof(D3dkmtCreateContext, allocation_list) == 56);
static_assert(offsetof(D3dkmtCreateContext, patch_location_list) == 72);
static_assert(offsetof(D3dkmtCreateContext, command_buffer_va) == 88);
static_assert(sizeof(D3dkmtDestroyContext) == 4);
static_assert(sizeof(D3dkmtCreateAllocation) == 72);
static_assert(offsetof(D3dkmtCreateAllocation, resource) == 4);
static_assert(offsetof(D3dkmtCreateAllocation, global_share) == 8);
static_assert(offsetof(D3dkmtCreateAllocation, num_allocations) == 44);
static_assert(offsetof(D3dkmtCreateAllocation, allocation_info) == 48);
static_assert(offsetof(D3dkmtCreateAllocation, flags) == 56);
static_assert(sizeof(D3dddiAllocationInfo) == 40);
static_assert(sizeof(D3dkmtDestroyAllocation) == 24);
static_assert(sizeof(D3dkmtDestroyAllocation2) == 24);
static_assert(sizeof(D3dkmtLock) == 48);
static_assert(offsetof(D3dkmtLock, data) == 24);
static_assert(offsetof(D3dkmtLock, flags) == 32);
static_assert(offsetof(D3dkmtLock, gpu_va) == 40);
static_assert(sizeof(D3dkmtUnlock) == 16);
static_assert(offsetof(D3dkmtGetDeviceState, state_value) == 8);
static_assert(sizeof(D3dkmtRender) == 368);
static_assert(offsetof(D3dkmtRender, new_command_buffer) == 24);
static_assert(offsetof(D3dkmtRender, new_allocation_list) == 40);
static_assert(offsetof(D3dkmtRender, new_patch_location_list) == 56);
static_assert(offsetof(D3dkmtRender, flags) == 68);
static_assert(offsetof(D3dkmtRender, present_history_token) == 72);
static_assert(offsetof(D3dkmtRender, queued_buffer_count) == 340);
static_assert(offsetof(D3dkmtRender, new_command_buffer_va) == 344);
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
    case 11u: // KMTQAITYPE_CHECKDRIVERUPDATESTATUS
        required = 4;
        break;
    case 27u: // KMTQAITYPE_XBOX
        required = 4;
        break;
    case 22u: // KMTQAITYPE_WDDM_1_3_CAPS
        required = 4;
        break;
    case 68u: // temp discovery probe
        required = 1;
        break;
    case 76u: // temp discovery probe
        required = 4;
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
        const D3dkmtAdapterType type{0x105};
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
        info.device_ids = {0x1414, 0x008c, 0, 0, 0, 3};
        std::memcpy(request.data, &info, sizeof(info));
    } else if (request.type == kQueryWddm12Caps) {
        const D3dkmtWddm12Caps caps{500, 500, 0x34};
        std::memcpy(request.data, &caps, sizeof(caps));
    } else if (request.type == kQueryUmdDriverVersion) {
        const D3dkmtUmdDriverVersion version{
            static_cast<int64_t>(UINT64_C(0x000a000065f40001))};
        std::memcpy(request.data, &version, sizeof(version));
    } else if (request.type == kQueryDriverVersion ||
        request.type == kQueryDriverVersionRender) {
        const D3dkmtDriverVersionRender version{3200};
        std::memcpy(request.data, &version, sizeof(version));
    } else if (request.type == 11u) { // KMTQAITYPE_CHECKDRIVERUPDATESTATUS
        const uint32_t updated = 0;
        std::memcpy(request.data, &updated, sizeof(updated));
    } else if (request.type == 27u) { // KMTQAITYPE_XBOX
        const uint32_t is_xbox = 0;
        std::memcpy(request.data, &is_xbox, sizeof(is_xbox));
    } else if (request.type == 22u) { // KMTQAITYPE_WDDM_1_3_CAPS
        const uint32_t caps = 0x20u;
        std::memcpy(request.data, &caps, sizeof(caps));
    } else if (request.type == 68u) { // KMTQAITYPE_PARAVIRTUALIZATION_RENDER
        const uint8_t val = 0;
        std::memcpy(request.data, &val, sizeof(val));
    } else if (request.type == 76u) { // KMTQAITYPE_CROSSADAPTERRESOURCE_SUPPORT
        const uint32_t val = 2u;
        std::memcpy(request.data, &val, sizeof(val));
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

struct D3dkmtDeviceSlot {
    uint32_t handle = 0;
    uint64_t cmd_base = 0;
    size_t cmd_size = 0;
    uint64_t alloc_base = 0;
    size_t alloc_size = 0;
    uint64_t patch_base = 0;
    size_t patch_size = 0;
};

std::mutex g_dxgk_mu;
uint32_t g_next_device = 0x2001u;
std::vector<D3dkmtDeviceSlot> g_devices;

NTSTATUS sys_NtGdiDdDDICreateDevice(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtCreateDevice *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreateDevice request{};
    std::memcpy(&request, user_request, sizeof(request));
    if (static_cast<uint32_t>(request.adapter & 0xffffffffu) != kWarpAdapter)
        return STATUS_INVALID_HANDLE;

    auto &vm = VirtualMemoryManager::instance();
    constexpr ULONG kCommitReserve = 0x3000u;
    constexpr ULONG kReadWrite = 0x04u;
    uint64_t cmd_base = 0, alloc_base = 0, patch_base = 0;
    size_t cmd_size = 0x10000, alloc_size = 0x2000, patch_size = 0x2000;
    NTSTATUS st = vm.allocate(cmd_base, cmd_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) return st;
    st = vm.allocate(alloc_base, alloc_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) {
        size_t sz = 0;
        vm.free(cmd_base, sz, 0x8000u);
        return st;
    }
    st = vm.allocate(patch_base, patch_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) {
        size_t sz = 0;
        vm.free(alloc_base, sz, 0x8000u);
        sz = 0;
        vm.free(cmd_base, sz, 0x8000u);
        return st;
    }

    uint32_t handle = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        handle = g_next_device++;
        g_devices.push_back({handle, cmd_base, cmd_size, alloc_base, alloc_size, patch_base, patch_size});
    }
    request.device = handle;
    request.command_buffer = reinterpret_cast<void *>(cmd_base);
    request.command_buffer_size = static_cast<uint32_t>(cmd_size);
    request.allocation_list = reinterpret_cast<void *>(alloc_base);
    request.allocation_list_size = 64u;
    request.patch_location_list = reinterpret_cast<void *>(patch_base);
    request.patch_location_size = 64u;
    std::memcpy(user_request, &request, sizeof(request));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[DXGK] CreateDevice adapter=0x%x flags=0x%x -> device=0x%x\n",
            static_cast<uint32_t>(request.adapter & 0xffffffffu), request.flags, handle);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyDevice(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtDestroyDevice *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtDestroyDevice request{};
    std::memcpy(&request, user_request, sizeof(request));
    D3dkmtDeviceSlot slot{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (auto it = g_devices.begin(); it != g_devices.end(); ++it) {
            if (it->handle == request.device) {
                slot = *it;
                g_devices.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
        return STATUS_INVALID_HANDLE;
    auto &vm = VirtualMemoryManager::instance();
    size_t sz = 0;
    if (slot.cmd_base) vm.free(slot.cmd_base, sz, 0x8000u);
    sz = 0;
    if (slot.alloc_base) vm.free(slot.alloc_base, sz, 0x8000u);
    sz = 0;
    if (slot.patch_base) vm.free(slot.patch_base, sz, 0x8000u);
    return STATUS_SUCCESS;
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
REGISTER_NT_SYSCALL(NtGdiDdDDICreateDevice, 0xFFFF,
    sys_NtGdiDdDDICreateDevice);
NTSTATUS sys_NtGdiDdDDIEscape(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtEscape *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtEscape req{};
    std::memcpy(&req, user_request, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] Escape adapter=0x%x device=0x%x type=%u flags=0x%x size=%u ctx=0x%x\n",
            req.adapter, req.device, req.type, req.flags,
            req.private_driver_data_size, req.context);
    return STATUS_SUCCESS;
}

uint32_t g_next_context = 0x3001u;
std::vector<D3dkmtDeviceSlot> g_contexts;

NTSTATUS sys_NtGdiDdDDICreateContext(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtCreateContext *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreateContext req{};
    std::memcpy(&req, user_request, sizeof(req));
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                ok = true;
                break;
            }
        }
        if (!ok) return STATUS_INVALID_HANDLE;
    }

    auto &vm = VirtualMemoryManager::instance();
    constexpr ULONG kCommitReserve = 0x3000u;
    constexpr ULONG kReadWrite = 0x04u;
    uint64_t cmd_base = 0, alloc_base = 0, patch_base = 0;
    size_t cmd_size = 0x10000, alloc_size = 0x2000, patch_size = 0x2000;
    NTSTATUS st = vm.allocate(cmd_base, cmd_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) return st;
    st = vm.allocate(alloc_base, alloc_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) {
        size_t sz = 0;
        vm.free(cmd_base, sz, 0x8000u);
        return st;
    }
    st = vm.allocate(patch_base, patch_size, kCommitReserve, kReadWrite);
    if (st != STATUS_SUCCESS) {
        size_t sz = 0;
        vm.free(alloc_base, sz, 0x8000u);
        sz = 0;
        vm.free(cmd_base, sz, 0x8000u);
        return st;
    }
    uint32_t handle = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        handle = g_next_context++;
        g_contexts.push_back({handle, cmd_base, cmd_size, alloc_base, alloc_size, patch_base, patch_size});
    }
    req.context = handle;
    req.command_buffer = reinterpret_cast<void *>(cmd_base);
    req.command_buffer_size = static_cast<uint32_t>(cmd_size);
    req.allocation_list = reinterpret_cast<void *>(alloc_base);
    req.allocation_list_size = 64u;
    req.patch_location_list = reinterpret_cast<void *>(patch_base);
    req.patch_location_size = 64u;
    req.command_buffer_va = cmd_base;
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[DXGK] CreateContext device=0x%x node=%u -> ctx=0x%x\n",
            req.device, req.node_ordinal, handle);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyContext(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtDestroyContext *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtDestroyContext req{};
    std::memcpy(&req, user_request, sizeof(req));
    D3dkmtDeviceSlot slot{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (auto it = g_contexts.begin(); it != g_contexts.end(); ++it) {
            if (it->handle == req.context) {
                slot = *it;
                g_contexts.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found) return STATUS_INVALID_HANDLE;
    auto &vm = VirtualMemoryManager::instance();
    size_t sz = 0;
    if (slot.cmd_base) vm.free(slot.cmd_base, sz, 0x8000u);
    sz = 0;
    if (slot.alloc_base) vm.free(slot.alloc_base, sz, 0x8000u);
    sz = 0;
    if (slot.patch_base) vm.free(slot.patch_base, sz, 0x8000u);
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyDevice, 0xFFFF,
    sys_NtGdiDdDDIDestroyDevice);
REGISTER_NT_SYSCALL(NtGdiDdDDIEscape, 0xFFFF,
    sys_NtGdiDdDDIEscape);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateContext, 0xFFFF,
    sys_NtGdiDdDDICreateContext);
struct D3dkmtAllocationSlot {
    uint32_t handle = 0;
    uint64_t data_va = 0;
    size_t data_size = 0;
    bool owned = false;
};

uint32_t g_next_resource = 0x4001u;
uint32_t g_next_allocation = 0x5001u;
std::vector<D3dkmtAllocationSlot> g_allocations;

NTSTATUS sys_NtGdiDdDDICreateAllocation(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtCreateAllocation *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreateAllocation req{};
    std::memcpy(&req, user_request, sizeof(req));
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                ok = true;
                break;
            }
        }
        if (!ok) return STATUS_INVALID_HANDLE;
    }
    constexpr uint32_t kCreateResource = 0x1u;
    constexpr uint32_t kCreateShared = 0x2u;
    constexpr uint32_t kStandardAllocation = 0x10000u;
    const size_t stride = (req.flags & kStandardAllocation) ? 56u : sizeof(D3dddiAllocationInfo);
    if (req.num_allocations > 0) {
        if (!req.allocation_info ||
            !readable_user_buffer(req.allocation_info, req.num_allocations * stride) ||
            !writable_user_buffer(req.allocation_info, req.num_allocations * stride))
            return STATUS_ACCESS_VIOLATION;
    }
    std::lock_guard<std::mutex> lock(g_dxgk_mu);
    if ((req.flags & kCreateResource) && req.resource == 0)
        req.resource = g_next_resource++;
    if ((req.flags & kCreateShared) && req.global_share == 0)
        req.global_share = g_next_resource++;
    for (uint32_t i = 0; i < req.num_allocations; ++i) {
        const uint32_t alloc = g_next_allocation++;
        uint64_t sys_mem = 0;
        std::memcpy(&sys_mem, req.allocation_info + i * stride + 8, sizeof(sys_mem));
        std::memcpy(req.allocation_info + i * stride, &alloc, sizeof(alloc));
        bool owned = false;
        size_t alloc_bytes = 0;
        if (sys_mem == 0) {
            alloc_bytes = 0x100000;
            uint64_t base = 0;
            if (VirtualMemoryManager::instance().allocate(base, alloc_bytes, 0x3000u, 0x04u) == STATUS_SUCCESS) {
                sys_mem = base;
                owned = true;
            }
        }
        g_allocations.push_back({alloc, sys_mem, alloc_bytes, owned});
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr,
                "[DXGK]   alloc[%u] handle=0x%x va=0x%llx owned=%d\n",
                i, alloc, static_cast<unsigned long long>(sys_mem), owned ? 1 : 0);
    }
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] CreateAllocation device=0x%x flags=0x%x num=%u -> res=0x%x\n",
            req.device, req.flags, req.num_allocations, req.resource);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDILock(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtLock *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtLock req{};
    std::memcpy(&req, user_request, sizeof(req));
    uint64_t data_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (const auto &a : g_allocations) {
            if (a.handle == req.allocation) {
                data_va = a.data_va;
                break;
            }
        }
    }
    if (!data_va)
        return STATUS_INVALID_HANDLE;
    req.data = reinterpret_cast<void *>(data_va);
    req.gpu_va = data_va;
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[DXGK] Lock alloc=0x%x -> 0x%llx\n",
            req.allocation, static_cast<unsigned long long>(data_va));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIUnlock(TrapFrame & /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIGetDeviceState(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtGetDeviceState *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, 12) ||
        !writable_user_buffer(user_request, 12))
        return STATUS_ACCESS_VIOLATION;
    uint32_t state_type = 0;
    std::memcpy(&state_type, reinterpret_cast<const uint8_t *>(user_request) + 4, 4);
    if (state_type == 1u) { // D3DKMT_DEVICESTATE_EXECUTION -> ACTIVE
        const uint32_t active = 1u;
        std::memcpy(reinterpret_cast<uint8_t *>(user_request) + 8, &active, 4);
    } else {
        const uint32_t zero = 0u;
        std::memcpy(reinterpret_cast<uint8_t *>(user_request) + 8, &zero, 4);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyAllocation(TrapFrame & /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyAllocation2(TrapFrame & /*tf*/) {
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyContext, 0xFFFF,
    sys_NtGdiDdDDIDestroyContext);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateAllocation, 0xFFFF,
    sys_NtGdiDdDDICreateAllocation);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyAllocation, 0xFFFF,
    sys_NtGdiDdDDIDestroyAllocation);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyAllocation2, 0xFFFF,
    sys_NtGdiDdDDIDestroyAllocation2);
REGISTER_NT_SYSCALL(NtGdiDdDDILock, 0xFFFF,
    sys_NtGdiDdDDILock);
REGISTER_NT_SYSCALL(NtGdiDdDDIUnlock, 0xFFFF,
    sys_NtGdiDdDDIUnlock);
NTSTATUS sys_NtGdiDdDDIRender(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtRender *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtRender req{};
    std::memcpy(&req, user_request, sizeof(req));
    D3dkmtDeviceSlot slot{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (const auto &c : g_contexts) {
            if (c.handle == req.context) {
                slot = c;
                found = true;
                break;
            }
        }
    }
    if (!found)
        return STATUS_INVALID_HANDLE;
    req.new_command_buffer = reinterpret_cast<void *>(slot.cmd_base);
    req.new_command_buffer_size = static_cast<uint32_t>(slot.cmd_size);
    req.new_allocation_list = reinterpret_cast<void *>(slot.alloc_base);
    req.new_allocation_list_size = 64u;
    req.new_patch_location_list = reinterpret_cast<void *>(slot.patch_base);
    req.new_patch_location_size = 64u;
    req.queued_buffer_count = 0u;
    req.new_command_buffer_va = slot.cmd_base;
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[DXGK] Render ctx=0x%x off=%u cmd_len=%u allocs=%u patches=%u flags=0x%x pdd=%u\n",
            req.context, req.command_offset, req.command_length,
            req.allocation_count, req.patch_location_count, req.flags,
            req.private_driver_size);
        if (req.command_length > 0 && req.command_length <= 64 &&
            readable_user_buffer(reinterpret_cast<const void *>(slot.cmd_base + req.command_offset), req.command_length)) {
            const auto *b = reinterpret_cast<const uint8_t *>(slot.cmd_base + req.command_offset);
            std::fprintf(stderr, "[DXGK]   cmd:");
            for (uint32_t i = 0; i < req.command_length; ++i)
                std::fprintf(stderr, " %02x", b[i]);
            std::fprintf(stderr, "\n");
        }
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDIGetDeviceState, 0xFFFF,
    sys_NtGdiDdDDIGetDeviceState);
REGISTER_NT_SYSCALL(NtGdiDdDDIRender, 0xFFFF,
    sys_NtGdiDdDDIRender);

void link_syscalls_win32k_dxgk() {}
}
