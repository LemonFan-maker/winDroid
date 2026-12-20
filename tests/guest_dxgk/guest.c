#include "../guest_service_syscalls/guest.h"

#include <stddef.h>

struct Luid {
    U low_part;
    int32_t high_part;
};

struct AdapterInfo {
    U adapter;
    struct Luid luid;
    U source_count;
    U precise_present_regions;
};

struct EnumAdapters2 {
    U count;
    struct AdapterInfo *adapters;
};

struct EnumAdapters3 {
    uint64_t filter;
    U count;
    struct AdapterInfo *adapters;
};

struct OpenAdapterFromLuid {
    struct Luid luid;
    U adapter;
};

struct QueryAdapterInfo {
    U adapter;
    U type;
    void *data;
    U data_size;
};

struct DeviceIds {
    U vendor_id;
    U device_id;
    U subvendor_id;
    U subsystem_id;
    U revision_id;
    U bus_type;
};

struct QueryDeviceIds {
    U physical_adapter_index;
    struct DeviceIds device_ids;
};

struct PhysicalAdapterCount {
    U count;
};

struct CloseAdapter {
    U adapter;
};

struct IsFeatureEnabledResult {
    uint16_t version;
    uint16_t value;
};

struct IsFeatureEnabled {
    U adapter;
    U feature_id;
    struct IsFeatureEnabledResult result;
};

struct AdapterType {
    U value;
};

struct SegmentSizeInfo {
    uint64_t dedicated_video_memory_size;
    uint64_t dedicated_system_memory_size;
    uint64_t shared_system_memory_size;
};

struct Wddm12Caps {
    U graphics_preemption_granularity;
    U compute_preemption_granularity;
    U value;
};

struct UmdDriverVersion {
    int64_t driver_version;
};

struct DriverVersion {
    U version;
};

struct QueryRegistryInfo {
    U query_type;
    U query_flags;
    uint16_t value_name[260];
    U value_type;
    U physical_adapter_index;
    U output_value_size;
    U status;
    union {
        U output_dword;
        uint64_t output_qword;
        uint16_t output_string[1];
        uint8_t output_binary[1];
    };
};

struct AdapterUniqueGuid {
    uint16_t text[40];
};

struct NodePerfData {
    U node_ordinal;
    U physical_adapter_index;
    uint64_t frequency;
    uint64_t max_frequency;
    uint64_t max_frequency_oc;
    U voltage;
    U voltage_max;
    U voltage_max_oc;
    uint64_t max_transition_latency;
};

struct AdapterPerfData {
    U physical_adapter_index;
    uint64_t memory_frequency;
    uint64_t max_memory_frequency;
    uint64_t max_memory_frequency_oc;
    uint64_t memory_bandwidth;
    uint64_t pcie_bandwidth;
    U fan_rpm;
    U power;
    U temperature;
    uint8_t power_state_override;
};

struct UmdFilenameInfo {
    U version;
    uint16_t filename[260];
};

struct DriverDescription {
    uint16_t text[4096];
};

enum {
    KMTQAITYPE_UMDRIVERNAME = 1,
    KMTQAITYPE_GETSEGMENTSIZE = 3,
    KMTQAITYPE_DRIVERVERSION = 13,
    KMTQAITYPE_ADAPTERTYPE = 15,
    KMTQAITYPE_WDDM_1_2_CAPS = 17,
    KMTQAITYPE_UMD_DRIVER_VERSION = 18,
    KMTQAITYPE_PHYSICALADAPTERCOUNT = 30,
    KMTQAITYPE_PHYSICALADAPTERDEVICEIDS = 31,
    KMTQAITYPE_DRIVERCAPS_EXT = 32,
    KMTQAITYPE_OUTPUTDUPLCONTEXTSCOUNT = 16,
    KMTQAITYPE_DRIVER_DESCRIPTION = 65,
    KMTQAITYPE_QUERYREGISTRY = 48,
    KMTQAITYPE_DRIVERVERSION_RENDER = 56,
    KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID = 60,
    KMTQAITYPE_NODEPERFDATA = 61,
    KMTQAITYPE_ADAPTERPERFDATA = 62,
    KMTQAITYPE_DRIVER_DESCRIPTION_RENDER = 66,
    PAGE_READONLY = 0x02,
    KMTUMDVERSION_DX9 = 0,
    KMTUMDVERSION_DX10 = 1,
    KMTUMDVERSION_DX11 = 2,
    KMTUMDVERSION_DX12 = 3,
    KMTUMDVERSION_DX12_WSA32 = 4,
    KMTUMDVERSION_DX12_WSA64 = 5,
    NUM_KMTUMDVERSIONS = 6,
    D3DDDI_QUERYREGISTRY_SERVICEKEY = 0,
    D3DDDI_QUERYREGISTRY_ADAPTERKEY = 1,
    D3DDDI_QUERYREGISTRY_DRIVERSTOREPATH = 2,
    D3DDDI_QUERYREGISTRY_DRIVERIMAGEPATH = 3,
    D3DDDI_QUERYREGISTRY_MAX = 4
};

NT(NtDxgkEnumAdapters3, 0xffff, struct EnumAdapters3 *)
NT(NtGdiDdDDIEnumAdapters2, 0xffff, struct EnumAdapters2 *)
NT(NtGdiDdDDIOpenAdapterFromLuid, 0xffff, struct OpenAdapterFromLuid *)
NT(NtGdiDdDDIQueryAdapterInfo, 0xffff, struct QueryAdapterInfo *)
NT(NtGdiDdDDICloseAdapter, 0xffff, struct CloseAdapter *)
NT(NtDxgkGetProperties, 0xffff, void *)
NT(NtDxgkIsFeatureEnabled, 0xffff, struct IsFeatureEnabled *)
NT(NtAllocateVirtualMemory, 0x18, H, void **, H, H *, U, U)
NT(NtFreeVirtualMemory, 0x1e, H, void **, H *, U)

_Static_assert(sizeof(struct Luid) == 8, "LUID layout");
_Static_assert(sizeof(struct AdapterInfo) == 20, "adapter info layout");
_Static_assert(sizeof(struct EnumAdapters2) == 16, "adapter enum2 layout");
_Static_assert(offsetof(struct EnumAdapters2, adapters) == 8,
    "adapter enum2 array offset");
_Static_assert(sizeof(struct EnumAdapters3) == 24, "adapter enum3 layout");
_Static_assert(offsetof(struct EnumAdapters3, count) == 8,
    "adapter enum3 count offset");
_Static_assert(offsetof(struct EnumAdapters3, adapters) == 16,
    "adapter enum3 array offset");
_Static_assert(sizeof(struct OpenAdapterFromLuid) == 12, "adapter LUID layout");
_Static_assert(offsetof(struct OpenAdapterFromLuid, adapter) == 8,
    "adapter handle offset");
_Static_assert(sizeof(struct QueryAdapterInfo) == 24, "adapter query layout");
_Static_assert(offsetof(struct QueryAdapterInfo, data) == 8,
    "adapter query data offset");
_Static_assert(offsetof(struct QueryAdapterInfo, data_size) == 16,
    "adapter query data size offset");
_Static_assert(sizeof(struct AdapterType) == 4, "adapter type layout");
_Static_assert(sizeof(struct DeviceIds) == 24, "device IDs layout");
_Static_assert(offsetof(struct DeviceIds, device_id) == 4, "device ID offset");
_Static_assert(offsetof(struct DeviceIds, bus_type) == 20, "bus type offset");
_Static_assert(sizeof(struct QueryDeviceIds) == 28, "query device IDs layout");
_Static_assert(offsetof(struct QueryDeviceIds, device_ids) == 4,
    "query device IDs offset");
_Static_assert(sizeof(struct PhysicalAdapterCount) == 4,
    "physical adapter count layout");
_Static_assert(sizeof(struct CloseAdapter) == 4, "close adapter layout");
_Static_assert(sizeof(struct IsFeatureEnabledResult) == 4,
    "feature enabled result layout");
_Static_assert(offsetof(struct IsFeatureEnabledResult, version) == 0,
    "feature enabled version offset");
_Static_assert(offsetof(struct IsFeatureEnabledResult, value) == 2,
    "feature enabled value offset");
_Static_assert(sizeof(struct IsFeatureEnabled) == 12,
    "feature enabled request layout");
_Static_assert(_Alignof(struct IsFeatureEnabled) == 4,
    "feature enabled request alignment");
_Static_assert(offsetof(struct IsFeatureEnabled, adapter) == 0,
    "feature enabled adapter offset");
_Static_assert(offsetof(struct IsFeatureEnabled, feature_id) == 4,
    "feature enabled id offset");
_Static_assert(offsetof(struct IsFeatureEnabled, result) == 8,
    "feature enabled result offset");
_Static_assert(sizeof(struct UmdFilenameInfo) == 524, "UMD filename layout");
_Static_assert(offsetof(struct UmdFilenameInfo, filename) == 4,
    "UMD filename offset");
_Static_assert(sizeof(struct DriverDescription) == 8192,
    "driver description layout");
_Static_assert(sizeof(struct SegmentSizeInfo) == 24, "segment size layout");
_Static_assert(_Alignof(struct SegmentSizeInfo) == 8, "segment size alignment");
_Static_assert(offsetof(struct SegmentSizeInfo, dedicated_system_memory_size) == 8,
    "dedicated system memory size offset");
_Static_assert(offsetof(struct SegmentSizeInfo, shared_system_memory_size) == 16,
    "shared system memory size offset");
_Static_assert(sizeof(struct Wddm12Caps) == 12, "WDDM 1.2 caps layout");
_Static_assert(offsetof(struct Wddm12Caps, value) == 8, "WDDM 1.2 caps bits offset");
_Static_assert(sizeof(struct UmdDriverVersion) == 8, "UMD version layout");
_Static_assert(_Alignof(struct UmdDriverVersion) == 8, "UMD version alignment");
_Static_assert(sizeof(struct DriverVersion) == 4, "driver version layout");
_Static_assert(offsetof(struct DriverVersion, version) == 0,
    "driver version offset");
_Static_assert(sizeof(struct QueryRegistryInfo) == 552, "registry query layout");
_Static_assert(_Alignof(struct QueryRegistryInfo) == 8, "registry query alignment");
_Static_assert(offsetof(struct QueryRegistryInfo, query_type) == 0,
    "registry query type offset");
_Static_assert(offsetof(struct QueryRegistryInfo, query_flags) == 4,
    "registry query flags offset");
_Static_assert(offsetof(struct QueryRegistryInfo, value_name) == 8,
    "registry value name offset");
_Static_assert(offsetof(struct QueryRegistryInfo, value_type) == 528,
    "registry value type offset");
_Static_assert(offsetof(struct QueryRegistryInfo, physical_adapter_index) == 532,
    "registry adapter index offset");
_Static_assert(offsetof(struct QueryRegistryInfo, output_value_size) == 536,
    "registry output size offset");
_Static_assert(offsetof(struct QueryRegistryInfo, status) == 540,
    "registry status offset");
_Static_assert(offsetof(struct QueryRegistryInfo, output_qword) == 544,
    "registry output offset");
_Static_assert(sizeof(struct AdapterUniqueGuid) == 80, "adapter unique GUID layout");
_Static_assert(_Alignof(struct AdapterUniqueGuid) == 2,
    "adapter unique GUID alignment");
_Static_assert(offsetof(struct AdapterUniqueGuid, text) == 0,
    "adapter unique GUID offset");
_Static_assert(sizeof(struct NodePerfData) == 56, "node performance layout");
_Static_assert(_Alignof(struct NodePerfData) == 8, "node performance alignment");
_Static_assert(offsetof(struct NodePerfData, node_ordinal) == 0,
    "node ordinal offset");
_Static_assert(offsetof(struct NodePerfData, physical_adapter_index) == 4,
    "node physical adapter index offset");
_Static_assert(offsetof(struct NodePerfData, frequency) == 8,
    "node frequency offset");
_Static_assert(offsetof(struct NodePerfData, max_frequency) == 16,
    "node maximum frequency offset");
_Static_assert(offsetof(struct NodePerfData, max_frequency_oc) == 24,
    "node overclock frequency offset");
_Static_assert(offsetof(struct NodePerfData, voltage) == 32, "node voltage offset");
_Static_assert(offsetof(struct NodePerfData, voltage_max) == 36,
    "node maximum voltage offset");
_Static_assert(offsetof(struct NodePerfData, voltage_max_oc) == 40,
    "node overclock voltage offset");
_Static_assert(offsetof(struct NodePerfData, max_transition_latency) == 48,
    "node transition latency offset");
_Static_assert(sizeof(struct AdapterPerfData) == 64, "adapter performance layout");
_Static_assert(_Alignof(struct AdapterPerfData) == 8,
    "adapter performance alignment");
_Static_assert(offsetof(struct AdapterPerfData, physical_adapter_index) == 0,
    "adapter performance index offset");
_Static_assert(offsetof(struct AdapterPerfData, memory_frequency) == 8,
    "adapter memory frequency offset");
_Static_assert(offsetof(struct AdapterPerfData, max_memory_frequency) == 16,
    "adapter maximum memory frequency offset");
_Static_assert(offsetof(struct AdapterPerfData, max_memory_frequency_oc) == 24,
    "adapter overclock memory frequency offset");
_Static_assert(offsetof(struct AdapterPerfData, memory_bandwidth) == 32,
    "adapter memory bandwidth offset");
_Static_assert(offsetof(struct AdapterPerfData, pcie_bandwidth) == 40,
    "adapter PCIe bandwidth offset");
_Static_assert(offsetof(struct AdapterPerfData, fan_rpm) == 48,
    "adapter fan speed offset");
_Static_assert(offsetof(struct AdapterPerfData, power) == 52,
    "adapter power offset");
_Static_assert(offsetof(struct AdapterPerfData, temperature) == 56,
    "adapter temperature offset");
_Static_assert(offsetof(struct AdapterPerfData, power_state_override) == 60,
    "adapter power state offset");

static int wide_eq_ascii(const uint16_t *wide, const char *ascii) {
    U i = 0;
    while (ascii[i]) {
        if (wide[i] != (uint8_t)ascii[i])
            return 0;
        ++i;
    }
    return wide[i] == 0;
}

static void check_rejected_query(struct QueryAdapterInfo *query, U status,
    const void *buffer, const void *expected, U size) {
    const struct QueryAdapterInfo before = *query;
    CHECK(NtGdiDdDDIQueryAdapterInfo(query) == status);
    CHECK(query->adapter == before.adapter);
    CHECK(query->type == before.type);
    CHECK(query->data == before.data);
    CHECK(query->data_size == before.data_size);
    const uint8_t *actual_bytes = buffer;
    const uint8_t *expected_bytes = expected;
    for (U i = 0; i < size; ++i)
        CHECK(actual_bytes[i] == expected_bytes[i]);
}

static void set_wide_ascii(uint16_t *wide, U capacity, const char *ascii) {
    U i = 0;
    for (; i + 1 < capacity && ascii[i]; ++i)
        wide[i] = (uint8_t)ascii[i];
    wide[i] = 0;
}

static void check_registry_layout(U adapter, U query_type, U value_type,
    const char *name, int sentinel) {
    struct {
        struct QueryRegistryInfo info;
        uint8_t tail[16];
    } buffer;
    for (U i = 0; i < sizeof(buffer); ++i)
        ((uint8_t *)&buffer)[i] = sentinel ? (uint8_t)(i * 7 + 0x31) : 0;
    buffer.info.query_type = query_type;
    buffer.info.query_flags = 0;
    set_wide_ascii(buffer.info.value_name, 260, name);
    buffer.info.value_type = value_type;
    buffer.info.physical_adapter_index = 0;
    buffer.info.output_value_size = 0;
    buffer.info.status = 0;
    CHECK(wide_eq_ascii(buffer.info.value_name, name));
    uint8_t before[sizeof(buffer)];
    for (U i = 0; i < sizeof(buffer); ++i)
        before[i] = ((const uint8_t *)&buffer)[i];
    struct QueryAdapterInfo query = {adapter, KMTQAITYPE_QUERYREGISTRY,
        &buffer.info, sizeof(buffer.info)};
    check_rejected_query(&query, 0xc0000003u, &buffer, before, sizeof(buffer));
}

static void check_is_feature_enabled(U adapter, U feature_id, U expected_status,
    int clear_result) {
    struct {
        struct IsFeatureEnabled request;
        uint8_t tail[16];
    } buffer;
    uint8_t before[sizeof(buffer)];
    for (U i = 0; i < sizeof(buffer); ++i)
        ((uint8_t *)&buffer)[i] = (uint8_t)(i * 7 + 0x31);
    buffer.request.adapter = adapter;
    buffer.request.feature_id = feature_id;
    for (U i = 0; i < sizeof(buffer); ++i)
        before[i] = ((const uint8_t *)&buffer)[i];
    CHECK(NtDxgkIsFeatureEnabled(&buffer.request) == expected_status);
    for (U i = 0; i < sizeof(buffer); ++i) {
        const U value = ((const uint8_t *)&buffer)[i];
        if (clear_result && i >= 8 && i < 12)
            CHECK(value == 0);
        else
            CHECK(value == before[i]);
    }
}

void Entry(void) {
    struct EnumAdapters3 enum3 = {0, 0, 0};
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0);
    CHECK(enum3.count == 1);

    struct AdapterInfo adapters3[1] = {0};
    enum3.count = 1;
    enum3.adapters = adapters3;
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0);
    CHECK(enum3.count == 1 && adapters3[0].adapter != 0);
    CHECK(adapters3[0].source_count == 0);
    CHECK(adapters3[0].precise_present_regions == 0);
    for (uint64_t filter = 1; filter <= 15; ++filter) {
        enum3.filter = filter;
        enum3.count = 1;
        CHECK(NtDxgkEnumAdapters3(&enum3) == 0);
        CHECK(enum3.count == 1 && adapters3[0].adapter != 0);
    }
    enum3.filter = 16;
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0xc000000du);
    enum3.filter = UINT64_C(1) << 63;
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0xc000000du);
    enum3.filter = 0;
    enum3.count = 0;
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0xc0000023u);

    struct EnumAdapters2 enum2 = {0, 0};
    CHECK(NtGdiDdDDIEnumAdapters2(&enum2) == 0);
    CHECK(enum2.count == 1);

    struct AdapterInfo adapters2[1] = {0};
    enum2.count = 1;
    enum2.adapters = adapters2;
    CHECK(NtGdiDdDDIEnumAdapters2(&enum2) == 0);
    CHECK(enum2.count == 1 && adapters2[0].adapter != 0);
    CHECK(adapters2[0].luid.low_part == adapters3[0].luid.low_part);
    CHECK(adapters2[0].luid.high_part == adapters3[0].luid.high_part);
    CHECK(adapters2[0].source_count == 0);
    CHECK(adapters2[0].precise_present_regions == 0);
    enum2.count = 0;
    CHECK(NtGdiDdDDIEnumAdapters2(&enum2) == 0xc0000023u);

    struct OpenAdapterFromLuid open = {adapters3[0].luid, 0};
    CHECK(NtGdiDdDDIOpenAdapterFromLuid(&open) == 0);
    CHECK(open.adapter != 0);
    struct OpenAdapterFromLuid missing = {{0, 0}, 0};
    CHECK(NtGdiDdDDIOpenAdapterFromLuid(&missing) == 0xc000000du);

    struct AdapterType adapter_type = {0};
    struct QueryAdapterInfo query = {open.adapter, KMTQAITYPE_ADAPTERTYPE,
        &adapter_type, sizeof(adapter_type)};
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(adapter_type.value == 0x105);
    query.data_size = sizeof(adapter_type) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(adapter_type);
    query.type = 14;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
    query.type = KMTQAITYPE_OUTPUTDUPLCONTEXTSCOUNT;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
    void *readonly_page = 0;
    H readonly_size = 12288;
    CHECK(NtAllocateVirtualMemory((H)-1, &readonly_page, 0, &readonly_size,
        0x3000, PAGE_READONLY) == 0);
    struct {
        struct SegmentSizeInfo info;
        uint64_t tail;
    } segments = {{UINT64_MAX, UINT64_MAX, UINT64_MAX}, UINT64_C(0xdeadbeefdeadbeef)};
    query.type = KMTQAITYPE_GETSEGMENTSIZE;
    query.data = &segments.info;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(segments.info) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(segments.info.dedicated_video_memory_size == UINT64_MAX);
    CHECK(segments.info.dedicated_system_memory_size == UINT64_MAX);
    CHECK(segments.info.shared_system_memory_size == UINT64_MAX);
    query.data_size = sizeof(segments.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(segments.info.dedicated_video_memory_size == 0);
    CHECK(segments.info.dedicated_system_memory_size == 0);
    CHECK(segments.info.shared_system_memory_size == 0);
    CHECK(segments.tail == UINT64_C(0xdeadbeefdeadbeef));
    segments.info.dedicated_video_memory_size = UINT64_MAX;
    segments.info.dedicated_system_memory_size = UINT64_MAX;
    segments.info.shared_system_memory_size = UINT64_MAX;
    query.data_size = sizeof(segments);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(segments.info.dedicated_video_memory_size == 0);
    CHECK(segments.info.dedicated_system_memory_size == 0);
    CHECK(segments.info.shared_system_memory_size == 0);
    CHECK(segments.tail == UINT64_C(0xdeadbeefdeadbeef));
    query.data_size = sizeof(segments.info);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = 0xdead;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = (void *)(uintptr_t)1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);
    query.data = readonly_page;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);

    struct PhysicalAdapterCount physical_count = {0};
    query.type = KMTQAITYPE_PHYSICALADAPTERCOUNT;
    query.data = &physical_count;
    query.data_size = sizeof(physical_count);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(physical_count.count == 1);
    struct {
        struct PhysicalAdapterCount info;
        U tail;
    } count_buffer = {{0}, 0xdeadbeefu};
    query.data = &count_buffer;
    query.data_size = sizeof(count_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(count_buffer.info.count == 1);
    CHECK(count_buffer.tail == 0xdeadbeefu);
    query.data = &physical_count;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(physical_count) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(physical_count);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = 0xdead;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = (void *)(uintptr_t)1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);
    query.data = readonly_page;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);

    struct QueryDeviceIds device_ids = {0};
    query.type = KMTQAITYPE_PHYSICALADAPTERDEVICEIDS;
    query.data = &device_ids;
    query.data_size = sizeof(device_ids);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(device_ids.device_ids.vendor_id == 0x1414u);
    CHECK(device_ids.device_ids.device_id == 0x008cu);
    CHECK(device_ids.physical_adapter_index == 0);
    CHECK(device_ids.device_ids.subvendor_id == 0);
    CHECK(device_ids.device_ids.subsystem_id == 0);
    CHECK(device_ids.device_ids.revision_id == 0);
    CHECK(device_ids.device_ids.bus_type == 3);
    struct {
        struct QueryDeviceIds info;
        U tail;
    } ids_buffer = {{0}, 0xdeadbeefu};
    query.data = &ids_buffer;
    query.data_size = sizeof(ids_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(ids_buffer.info.physical_adapter_index == 0);
    CHECK(ids_buffer.info.device_ids.vendor_id == 0x1414u);
    CHECK(ids_buffer.info.device_ids.device_id == 0x008cu);
    CHECK(ids_buffer.tail == 0xdeadbeefu);
    query.data = &device_ids;
    query.data_size = sizeof(device_ids);
    device_ids.physical_adapter_index = 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    device_ids.physical_adapter_index = UINT32_MAX;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    device_ids.physical_adapter_index = 0;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(device_ids) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(device_ids);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = 0xdead;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = (void *)(uintptr_t)1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);
    query.data = readonly_page;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);
    query.data = &device_ids;
    query.type = KMTQAITYPE_DRIVERCAPS_EXT;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);

    static struct UmdFilenameInfo umd;
    query.type = KMTQAITYPE_UMDRIVERNAME;
    query.data = &umd;
    query.data_size = sizeof(umd);
    for (U version = KMTUMDVERSION_DX9; version <= KMTUMDVERSION_DX12;
        ++version) {
        umd.version = version;
        CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
        CHECK(umd.version == version);
        CHECK(wide_eq_ascii(umd.filename, "C:\\Windows\\System32\\d3d10warp.dll"));
    }
    const U invalid_versions[] = {KMTUMDVERSION_DX12_WSA32,
        KMTUMDVERSION_DX12_WSA64, NUM_KMTUMDVERSIONS,
        NUM_KMTUMDVERSIONS + 1, UINT32_MAX};
    for (U i = 0; i < sizeof(invalid_versions) / sizeof(U); ++i) {
        struct {
            struct UmdFilenameInfo info;
            U tail;
        } invalid;
        invalid.info.version = invalid_versions[i];
        for (U k = 0; k < 260; ++k)
            invalid.info.filename[k] = 0xffff;
        invalid.tail = 0xdeadbeefu;
        uint8_t invalid_before[sizeof(invalid)];
        for (U k = 0; k < sizeof(invalid); ++k)
            invalid_before[k] = ((const uint8_t *)&invalid)[k];
        struct QueryAdapterInfo rejected = {open.adapter,
            KMTQAITYPE_UMDRIVERNAME, &invalid.info, sizeof(invalid.info)};
        check_rejected_query(&rejected, 0xc000000du, &invalid, invalid_before,
            sizeof(invalid));
    }
    const U umd_rejected_versions[] = {KMTUMDVERSION_DX9,
        KMTUMDVERSION_DX12_WSA32};
    for (U i = 0; i < sizeof(umd_rejected_versions) / sizeof(U); ++i) {
        struct {
            struct UmdFilenameInfo info;
            U tail;
        } umd_rejected;
        umd_rejected.info.version = umd_rejected_versions[i];
        for (U k = 0; k < 260; ++k)
            umd_rejected.info.filename[k] = 0xffff;
        umd_rejected.tail = 0xdeadbeefu;
        uint8_t umd_before[sizeof(umd_rejected)];
        for (U k = 0; k < sizeof(umd_rejected); ++k)
            umd_before[k] = ((const uint8_t *)&umd_rejected)[k];
        const struct {
            U adapter;
            void *data;
            U size;
            U status;
        } cases[] = {
            {open.adapter, &umd_rejected.info, 0, 0xc0000023u},
            {open.adapter, &umd_rejected.info,
                sizeof(umd_rejected.info) - 1, 0xc0000023u},
            {0, &umd_rejected.info, sizeof(umd_rejected.info), 0xc0000008u},
            {0xdead, &umd_rejected.info, sizeof(umd_rejected.info),
                0xc0000008u},
            {open.adapter, 0, sizeof(umd_rejected.info), 0xc000000du},
            {open.adapter, (void *)(uintptr_t)1, sizeof(umd_rejected.info),
                0xc0000005u},
            {open.adapter, readonly_page, 0, 0xc0000023u},
            {open.adapter, readonly_page,
                sizeof(umd_rejected.info) - 1, 0xc0000023u},
            {open.adapter, readonly_page, sizeof(umd_rejected.info),
                0xc0000005u},
            {open.adapter, readonly_page, sizeof(umd_rejected.info) + 8,
                0xc0000005u}
        };
        for (U j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
            struct QueryAdapterInfo rejected = {cases[j].adapter,
                KMTQAITYPE_UMDRIVERNAME, cases[j].data, cases[j].size};
            check_rejected_query(&rejected, cases[j].status, &umd_rejected,
                umd_before, sizeof(umd_rejected));
            const uint8_t *readonly_bytes = readonly_page;
            for (U k = 0; k < sizeof(umd_rejected); ++k)
                CHECK(readonly_bytes[k] == 0);
        }
        if (umd_rejected_versions[i] == KMTUMDVERSION_DX12_WSA32) {
            struct QueryAdapterInfo rejected = {open.adapter,
                KMTQAITYPE_UMDRIVERNAME, &umd_rejected.info,
                sizeof(umd_rejected.info)};
            check_rejected_query(&rejected, 0xc000000du, &umd_rejected,
                umd_before, sizeof(umd_rejected));
        }
    }

    static struct DriverDescription description;
    query.type = KMTQAITYPE_DRIVER_DESCRIPTION;
    query.data = &description;
    query.data_size = sizeof(description);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(description.text, "Microsoft Basic Render Driver"));
    static struct {
        struct DriverDescription info;
        U tail;
    } render_description;
    for (U i = 0; i < 4096; ++i)
        render_description.info.text[i] = 0xffff;
    render_description.tail = 0xdeadbeefu;
    query.type = KMTQAITYPE_DRIVER_DESCRIPTION_RENDER;
    query.data = &render_description.info;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(render_description.info) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    for (U i = 0; i < 4096; ++i)
        CHECK(render_description.info.text[i] == 0xffff);
    query.data_size = sizeof(render_description.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(render_description.info.text, "Microsoft Basic Render Driver"));
    CHECK(render_description.info.text[4095] == 0);
    CHECK(render_description.tail == 0xdeadbeefu);
    for (U i = 0; i < 4096; ++i)
        render_description.info.text[i] = 0xffff;
    query.data_size = sizeof(render_description);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(render_description.info.text, "Microsoft Basic Render Driver"));
    CHECK(render_description.info.text[4095] == 0);
    CHECK(render_description.tail == 0xdeadbeefu);
    query.data_size = sizeof(render_description.info);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = 0xdead;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = (void *)(uintptr_t)1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);
    query.data = readonly_page;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000005u);

    struct Wddm12Caps wddm_caps = {UINT32_MAX, UINT32_MAX, UINT32_MAX};
    query.type = KMTQAITYPE_WDDM_1_2_CAPS;
    query.data = &wddm_caps;
    query.data_size = sizeof(wddm_caps);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm_caps.graphics_preemption_granularity == 500u);
    CHECK(wddm_caps.compute_preemption_granularity == 500u);
    CHECK(wddm_caps.value == 0x34u);
    struct {
        struct Wddm12Caps info;
        U tail;
    } wddm_caps_buffer = {{UINT32_MAX, UINT32_MAX, UINT32_MAX}, 0xdeadbeefu};
    query.data = &wddm_caps_buffer;
    query.data_size = sizeof(wddm_caps_buffer.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm_caps_buffer.info.graphics_preemption_granularity == 500u);
    CHECK(wddm_caps_buffer.info.compute_preemption_granularity == 500u);
    CHECK(wddm_caps_buffer.info.value == 0x34u);
    CHECK(wddm_caps_buffer.tail == 0xdeadbeefu);
    wddm_caps_buffer.info.graphics_preemption_granularity = UINT32_MAX;
    wddm_caps_buffer.info.compute_preemption_granularity = UINT32_MAX;
    wddm_caps_buffer.info.value = UINT32_MAX;
    query.data_size = sizeof(wddm_caps_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm_caps_buffer.info.graphics_preemption_granularity == 500u);
    CHECK(wddm_caps_buffer.info.compute_preemption_granularity == 500u);
    CHECK(wddm_caps_buffer.info.value == 0x34u);
    CHECK(wddm_caps_buffer.tail == 0xdeadbeefu);

    struct UmdDriverVersion umd_version = {-1};
    query.type = KMTQAITYPE_UMD_DRIVER_VERSION;
    query.data = &umd_version;
    query.data_size = sizeof(umd_version);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(umd_version.driver_version == (int64_t)UINT64_C(0x000a000065f40001));
    struct {
        struct UmdDriverVersion info;
        uint64_t tail;
    } umd_version_buffer = {{-1}, UINT64_C(0xdeadbeefdeadbeef)};
    query.data = &umd_version_buffer;
    query.data_size = sizeof(umd_version_buffer.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(umd_version_buffer.info.driver_version ==
        (int64_t)UINT64_C(0x000a000065f40001));
    CHECK(umd_version_buffer.tail == UINT64_C(0xdeadbeefdeadbeef));
    umd_version_buffer.info.driver_version = -1;
    query.data_size = sizeof(umd_version_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(umd_version_buffer.info.driver_version ==
        (int64_t)UINT64_C(0x000a000065f40001));
    CHECK(umd_version_buffer.tail == UINT64_C(0xdeadbeefdeadbeef));

    U render_version = 0xdeadbeefu;
    query.type = KMTQAITYPE_DRIVERVERSION_RENDER;
    query.data = &render_version;
    query.data_size = sizeof(render_version);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(render_version == 3200u);
    struct {
        U info;
        U tail;
    } render_version_buffer = {0xdeadbeefu, 0xdeadbeefu};
    query.data = &render_version_buffer;
    query.data_size = sizeof(render_version_buffer.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(render_version_buffer.info == 3200u);
    CHECK(render_version_buffer.tail == 0xdeadbeefu);
    render_version_buffer.info = 0xdeadbeefu;
    query.data_size = sizeof(render_version_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(render_version_buffer.info == 3200u);
    CHECK(render_version_buffer.tail == 0xdeadbeefu);

    struct DriverVersion driver_version = {0xdeadbeefu};
    query.type = KMTQAITYPE_DRIVERVERSION;
    query.data = &driver_version;
    query.data_size = sizeof(driver_version);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(driver_version.version == 3200u);
    struct {
        struct DriverVersion info;
        U tail;
    } driver_version_buffer = {{0xdeadbeefu}, 0xdeadbeefu};
    query.data = &driver_version_buffer;
    query.data_size = sizeof(driver_version_buffer.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(driver_version_buffer.info.version == 3200u);
    CHECK(driver_version_buffer.tail == 0xdeadbeefu);
    driver_version_buffer.info.version = 0xdeadbeefu;
    query.data_size = sizeof(driver_version_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(driver_version_buffer.info.version == 3200u);
    CHECK(driver_version_buffer.tail == 0xdeadbeefu);

    struct AdapterUniqueGuid unique_guid;
    for (U i = 0; i < 40; ++i)
        unique_guid.text[i] = 0xffff;
    query.type = KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID;
    query.data = &unique_guid;
    query.data_size = sizeof(unique_guid);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(unique_guid.text,
        "{57415250-0001-0000-0000-000000000000}"));
    CHECK(unique_guid.text[38] == 0);
    CHECK(unique_guid.text[39] == 0);
    struct {
        struct AdapterUniqueGuid info;
        uint16_t tail;
    } unique_guid_buffer;
    for (U i = 0; i < 40; ++i)
        unique_guid_buffer.info.text[i] = 0xffff;
    unique_guid_buffer.tail = 0xdead;
    query.data = &unique_guid_buffer;
    query.data_size = sizeof(unique_guid_buffer.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(unique_guid_buffer.info.text,
        "{57415250-0001-0000-0000-000000000000}"));
    CHECK(unique_guid_buffer.info.text[38] == 0);
    CHECK(unique_guid_buffer.info.text[39] == 0);
    CHECK(unique_guid_buffer.tail == 0xdead);
    for (U i = 0; i < 40; ++i)
        unique_guid_buffer.info.text[i] = 0xffff;
    query.data_size = sizeof(unique_guid_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wide_eq_ascii(unique_guid_buffer.info.text,
        "{57415250-0001-0000-0000-000000000000}"));
    CHECK(unique_guid_buffer.info.text[38] == 0);
    CHECK(unique_guid_buffer.info.text[39] == 0);
    CHECK(unique_guid_buffer.tail == 0xdead);

    const struct {
        U type;
        U size;
    } supported_queries[] = {
        {KMTQAITYPE_DRIVERVERSION, sizeof(struct DriverVersion)},
        {KMTQAITYPE_WDDM_1_2_CAPS, sizeof(struct Wddm12Caps)},
        {KMTQAITYPE_UMD_DRIVER_VERSION, sizeof(struct UmdDriverVersion)},
        {KMTQAITYPE_DRIVERVERSION_RENDER, sizeof(U)},
        {KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID, sizeof(struct AdapterUniqueGuid)}
    };
    uint64_t supported_buffer[(sizeof(struct AdapterUniqueGuid) + 24) / 8];
    uint64_t supported_before[sizeof(supported_buffer) / 8];
    const U supported_buffer_size = sizeof(supported_buffer);
    for (U i = 0; i < sizeof(supported_buffer) / 8; ++i) {
        supported_buffer[i] = UINT64_C(0xdeadbeefdeadbeef);
        supported_before[i] = supported_buffer[i];
    }
    for (U i = 0; i < sizeof(supported_queries) / sizeof(supported_queries[0]);
        ++i) {
        const U size = supported_queries[i].size;
        void *data = supported_buffer + 1;
        const struct {
            U adapter;
            void *data;
            U size;
            U status;
        } rejected_cases[] = {
            {open.adapter, data, 0, 0xc0000023u},
            {open.adapter, data, size - 1, 0xc0000023u},
            {0, data, size, 0xc0000008u},
            {0xdead, data, size, 0xc0000008u},
            {open.adapter, 0, size, 0xc000000du},
            {open.adapter, (void *)(uintptr_t)1, size, 0xc0000005u},
            {open.adapter, readonly_page, 0, 0xc0000023u},
            {open.adapter, readonly_page, size - 1, 0xc0000023u},
            {open.adapter, readonly_page, size, 0xc0000005u},
            {open.adapter, readonly_page, size + 8, 0xc0000005u}
        };
        for (U j = 0; j < sizeof(rejected_cases) / sizeof(rejected_cases[0]); ++j) {
            struct QueryAdapterInfo rejected = {rejected_cases[j].adapter,
                supported_queries[i].type, rejected_cases[j].data,
                rejected_cases[j].size};
            check_rejected_query(&rejected, rejected_cases[j].status,
                supported_buffer, supported_before, supported_buffer_size);
            const uint8_t *readonly_bytes = readonly_page;
            for (U k = 0; k < supported_buffer_size; ++k)
                CHECK(readonly_bytes[k] == 0);
        }
    }

    const struct {
        U type;
        U size;
    } unsupported_queries[] = {
        {KMTQAITYPE_QUERYREGISTRY, sizeof(struct QueryRegistryInfo)},
        {KMTQAITYPE_NODEPERFDATA, sizeof(struct NodePerfData)},
        {KMTQAITYPE_ADAPTERPERFDATA, sizeof(struct AdapterPerfData)}
    };
    uint64_t unsupported_buffer[(sizeof(struct QueryRegistryInfo) + 24) / 8];
    uint64_t unsupported_before[sizeof(unsupported_buffer) / 8];
    const U unsupported_buffer_size = sizeof(unsupported_buffer);
    for (U i = 0; i < sizeof(unsupported_buffer) / 8; ++i) {
        unsupported_buffer[i] = UINT64_C(0xdeadbeefdeadbeef);
        unsupported_before[i] = unsupported_buffer[i];
    }
    for (U i = 0; i < sizeof(unsupported_queries) / sizeof(unsupported_queries[0]);
        ++i) {
        const U size = unsupported_queries[i].size;
        void *data = unsupported_buffer + 1;
        const struct {
            U adapter;
            void *data;
            U size;
            U status;
        } rejected_cases[] = {
            {open.adapter, data, 0, 0xc0000003u},
            {open.adapter, data, size - 1, 0xc0000003u},
            {open.adapter, data, size, 0xc0000003u},
            {open.adapter, data, size + 8, 0xc0000003u},
            {0, data, size, 0xc0000008u},
            {0xdead, data, size, 0xc0000008u},
            {open.adapter, 0, size, 0xc000000du},
            {open.adapter, (void *)(uintptr_t)1, size, 0xc0000003u},
            {open.adapter, readonly_page, 0, 0xc0000003u},
            {open.adapter, readonly_page, size - 1, 0xc0000003u},
            {open.adapter, readonly_page, size, 0xc0000003u},
            {open.adapter, readonly_page, size + 8, 0xc0000003u}
        };
        for (U j = 0; j < sizeof(rejected_cases) / sizeof(rejected_cases[0]); ++j) {
            struct QueryAdapterInfo rejected = {rejected_cases[j].adapter,
                unsupported_queries[i].type, rejected_cases[j].data,
                rejected_cases[j].size};
            check_rejected_query(&rejected, rejected_cases[j].status,
                unsupported_buffer, unsupported_before, unsupported_buffer_size);
            const uint8_t *readonly_bytes = readonly_page;
            for (U k = 0; k < unsupported_buffer_size; ++k)
                CHECK(readonly_bytes[k] == 0);
        }
    }

    struct QueryRegistryInfo registry;
    registry.query_flags = 0;
    registry.value_name[0] = 'x';
    registry.value_type = 0;
    registry.physical_adapter_index = 0;
    registry.output_value_size = 0xdeadbeefu;
    registry.status = 0xdeadbeefu;
    registry.output_qword = UINT64_C(0xdeadbeefdeadbeef);
    uint8_t registry_before[sizeof(registry)];
    const U registry_types[] = {D3DDDI_QUERYREGISTRY_SERVICEKEY,
        D3DDDI_QUERYREGISTRY_ADAPTERKEY, D3DDDI_QUERYREGISTRY_DRIVERSTOREPATH,
        D3DDDI_QUERYREGISTRY_DRIVERIMAGEPATH, D3DDDI_QUERYREGISTRY_MAX, UINT32_MAX};
    const U perf_indices[] = {0, 1, UINT32_MAX};
    query.adapter = open.adapter;
    query.type = KMTQAITYPE_QUERYREGISTRY;
    query.data = &registry;
    query.data_size = sizeof(registry);
    for (U i = 0; i < sizeof(registry_types) / sizeof(U); ++i) {
        registry.query_type = registry_types[i];
        registry.value_type = registry.query_type <= D3DDDI_QUERYREGISTRY_ADAPTERKEY
            ? 1 : 0;
        for (U j = 0; j < sizeof(perf_indices) / sizeof(U); ++j) {
            registry.physical_adapter_index = perf_indices[j];
            for (U k = 0; k < sizeof(registry); ++k)
                registry_before[k] = ((const uint8_t *)&registry)[k];
            check_rejected_query(&query, 0xc0000003u, &registry, registry_before,
                sizeof(registry));
        }
    }
    const char *registry_observed_names[] = {"DXCoreAttributes", "DXAttributes"};
    for (U i = 0; i < sizeof(registry_observed_names) /
        sizeof(registry_observed_names[0]); ++i) {
        for (U sentinel = 0; sentinel < 2; ++sentinel) {
            check_registry_layout(open.adapter, D3DDDI_QUERYREGISTRY_ADAPTERKEY,
                7, registry_observed_names[i], sentinel);
        }
    }
    for (U sentinel = 0; sentinel < 2; ++sentinel) {
        check_registry_layout(open.adapter, D3DDDI_QUERYREGISTRY_SERVICEKEY, 1,
            "DXCoreAttributes", sentinel);
    }

    struct NodePerfData node_perf;
    struct AdapterPerfData adapter_perf;
    uint8_t node_before[sizeof(node_perf)];
    uint8_t adapter_before[sizeof(adapter_perf)];
    for (U i = 0; i < sizeof(node_perf); ++i)
        ((uint8_t *)&node_perf)[i] = 0xa5;
    for (U i = 0; i < sizeof(adapter_perf); ++i)
        ((uint8_t *)&adapter_perf)[i] = 0xa5;
    for (U i = 0; i < sizeof(perf_indices) / sizeof(U); ++i) {
        node_perf.physical_adapter_index = perf_indices[i];
        query.type = KMTQAITYPE_NODEPERFDATA;
        query.data = &node_perf;
        query.data_size = sizeof(node_perf);
        for (U j = 0; j < sizeof(perf_indices) / sizeof(U); ++j) {
            node_perf.node_ordinal = perf_indices[j];
            for (U k = 0; k < sizeof(node_perf); ++k)
                node_before[k] = ((const uint8_t *)&node_perf)[k];
            check_rejected_query(&query, 0xc0000003u, &node_perf, node_before,
                sizeof(node_perf));
        }
        adapter_perf.physical_adapter_index = perf_indices[i];
        query.type = KMTQAITYPE_ADAPTERPERFDATA;
        query.data = &adapter_perf;
        query.data_size = sizeof(adapter_perf);
        for (U k = 0; k < sizeof(adapter_perf); ++k)
            adapter_before[k] = ((const uint8_t *)&adapter_perf)[k];
        check_rejected_query(&query, 0xc0000003u, &adapter_perf, adapter_before,
            sizeof(adapter_perf));
    }
    query.type = UINT32_MAX;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
    query.type = KMTQAITYPE_ADAPTERTYPE;
    query.adapter = 0;
    query.data = &adapter_type;
    query.data_size = sizeof(adapter_type);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);

    struct CloseAdapter close_adapter = {open.adapter};
    CHECK(NtGdiDdDDICloseAdapter(&close_adapter) == 0);
    close_adapter.adapter = 0;
    CHECK(NtGdiDdDDICloseAdapter(&close_adapter) == 0xc000000du);
    close_adapter.adapter = 0xdead;
    CHECK(NtGdiDdDDICloseAdapter(&close_adapter) == 0xc000000du);
    CHECK(NtGdiDdDDICloseAdapter((struct CloseAdapter *)readonly_page) ==
        0xc000000du);
    CHECK(NtGdiDdDDICloseAdapter(0) == 0xc000000du);
    CHECK(NtGdiDdDDICloseAdapter((struct CloseAdapter *)(uintptr_t)1) ==
        0xc0000005u);
    CHECK(NtGdiDdDDIQueryAdapterInfo((struct QueryAdapterInfo *)(uintptr_t)1) ==
        0xc0000005u);
    CHECK(NtGdiDdDDIQueryAdapterInfo(0) == 0xc0000005u);
    CHECK(NtDxgkGetProperties(0) == 0xc0000002u);

    const U feature_adapters[] = {0, 0x1001u};
    const U feature_ids[] = {0, 1, 0x0fffffffu, 0x10000000u, 0x10000001u,
        0x20000005u, 0x30000007u, 0x40000000u, 0xffffffffu};
    for (U i = 0; i < sizeof(feature_adapters) / sizeof(U); ++i) {
        for (U j = 0; j < sizeof(feature_ids) / sizeof(U); ++j)
            check_is_feature_enabled(feature_adapters[i], feature_ids[j], 0, 1);
    }
    check_is_feature_enabled(0xdeadbeefu, 1, 0xc000000du, 0);
    CHECK(NtDxgkIsFeatureEnabled(0) == 0xc0000005u);
    CHECK(NtDxgkIsFeatureEnabled((struct IsFeatureEnabled *)(uintptr_t)1) ==
        0xc0000005u);
    const uint8_t *readonly_bytes = readonly_page;
    for (U i = 0; i < 12; ++i)
        CHECK(readonly_bytes[i] == 0);
    CHECK(NtDxgkIsFeatureEnabled((struct IsFeatureEnabled *)readonly_page) ==
        0xc0000005u);
    for (U i = 0; i < 12; ++i)
        CHECK(readonly_bytes[i] == 0);

    readonly_size = 0;
    CHECK(NtFreeVirtualMemory((H)-1, &readonly_page, &readonly_size, 0x8000) == 0);
    PASS("DXGK software adapter enumeration, query and close");
}
