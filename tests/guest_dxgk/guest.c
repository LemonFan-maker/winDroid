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

struct AdapterRegistryInfo {
    uint16_t adapter_string[260];
    uint16_t bios_string[260];
    uint16_t dac_type[260];
    uint16_t chip_type[260];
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
    NUM_KMTUMDVERSIONS = 6
};

NT(NtDxgkEnumAdapters3, 0xffff, struct EnumAdapters3 *)
NT(NtGdiDdDDIEnumAdapters2, 0xffff, struct EnumAdapters2 *)
NT(NtGdiDdDDIOpenAdapterFromLuid, 0xffff, struct OpenAdapterFromLuid *)
NT(NtGdiDdDDIQueryAdapterInfo, 0xffff, struct QueryAdapterInfo *)
NT(NtGdiDdDDICloseAdapter, 0xffff, struct CloseAdapter *)
NT(NtDxgkGetProperties, 0xffff, void *)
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
_Static_assert(sizeof(struct QueryRegistryInfo) == 552, "registry query layout");
_Static_assert(offsetof(struct QueryRegistryInfo, value_name) == 8,
    "registry value name offset");
_Static_assert(offsetof(struct QueryRegistryInfo, physical_adapter_index) == 532,
    "registry adapter index offset");
_Static_assert(offsetof(struct QueryRegistryInfo, output_qword) == 544,
    "registry output offset");
_Static_assert(sizeof(struct AdapterRegistryInfo) == 2080,
    "adapter registry layout");
_Static_assert(sizeof(struct AdapterUniqueGuid) == 80, "adapter unique GUID layout");
_Static_assert(sizeof(struct NodePerfData) == 56, "node performance layout");
_Static_assert(offsetof(struct NodePerfData, physical_adapter_index) == 4,
    "node physical adapter index offset");
_Static_assert(offsetof(struct NodePerfData, frequency) == 8,
    "node frequency offset");
_Static_assert(offsetof(struct NodePerfData, max_transition_latency) == 48,
    "node transition latency offset");
_Static_assert(sizeof(struct AdapterPerfData) == 64, "adapter performance layout");
_Static_assert(offsetof(struct AdapterPerfData, memory_frequency) == 8,
    "adapter memory frequency offset");
_Static_assert(offsetof(struct AdapterPerfData, fan_rpm) == 48,
    "adapter fan speed offset");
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
    CHECK(adapter_type.value == 0x5);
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
    CHECK(device_ids.device_ids.bus_type == 0);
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
    for (U version = KMTUMDVERSION_DX10; version <= KMTUMDVERSION_DX12;
        ++version) {
        umd.version = version;
        CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
        CHECK(umd.version == version);
        CHECK(wide_eq_ascii(umd.filename, "C:\\Windows\\System32\\d3d10warp.dll"));
    }
    const U unsupported_versions[] = {KMTUMDVERSION_DX9, KMTUMDVERSION_DX12_WSA32,
        KMTUMDVERSION_DX12_WSA64};
    for (U i = 0; i < sizeof(unsupported_versions) / sizeof(U); ++i) {
        umd.version = unsupported_versions[i];
        CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc00000bbu);
    }
    umd.version = NUM_KMTUMDVERSIONS;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);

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

    const struct {
        U type;
        U size;
    } unsupported_queries[] = {
        {KMTQAITYPE_WDDM_1_2_CAPS, sizeof(struct Wddm12Caps)},
        {KMTQAITYPE_UMD_DRIVER_VERSION, sizeof(struct UmdDriverVersion)},
        {KMTQAITYPE_QUERYREGISTRY, sizeof(struct QueryRegistryInfo)},
        {KMTQAITYPE_QUERYREGISTRY, sizeof(struct AdapterRegistryInfo)},
        {KMTQAITYPE_DRIVERVERSION_RENDER, sizeof(U)},
        {KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID, sizeof(struct AdapterUniqueGuid)},
        {KMTQAITYPE_NODEPERFDATA, sizeof(struct NodePerfData)},
        {KMTQAITYPE_ADAPTERPERFDATA, sizeof(struct AdapterPerfData)}
    };
    uint64_t unsupported_buffer[262];
    for (U i = 0; i < sizeof(unsupported_buffer) / sizeof(uint64_t); ++i)
        unsupported_buffer[i] = UINT64_C(0xdeadbeefdeadbeef);
    query.data = unsupported_buffer;
    for (U i = 0; i < sizeof(unsupported_queries) / sizeof(unsupported_queries[0]);
        ++i) {
        query.type = unsupported_queries[i].type;
        const U sizes[] = {0, unsupported_queries[i].size - 1,
            unsupported_queries[i].size, unsupported_queries[i].size + 8};
        for (U j = 0; j < sizeof(sizes) / sizeof(U); ++j) {
            query.data_size = sizes[j];
            CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
            for (U k = 0; k < sizeof(unsupported_buffer) / sizeof(uint64_t); ++k)
                CHECK(unsupported_buffer[k] == UINT64_C(0xdeadbeefdeadbeef));
        }
    }
    struct NodePerfData node_perf = {0};
    struct AdapterPerfData adapter_perf = {0};
    const U perf_indices[] = {0, 1, UINT32_MAX};
    for (U i = 0; i < sizeof(perf_indices) / sizeof(U); ++i) {
        node_perf.node_ordinal = perf_indices[i];
        node_perf.physical_adapter_index = perf_indices[i];
        query.type = KMTQAITYPE_NODEPERFDATA;
        query.data = &node_perf;
        query.data_size = sizeof(node_perf);
        CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
        CHECK(node_perf.node_ordinal == perf_indices[i]);
        CHECK(node_perf.physical_adapter_index == perf_indices[i]);
        adapter_perf.physical_adapter_index = perf_indices[i];
        query.type = KMTQAITYPE_ADAPTERPERFDATA;
        query.data = &adapter_perf;
        query.data_size = sizeof(adapter_perf);
        CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
        CHECK(adapter_perf.physical_adapter_index == perf_indices[i]);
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
    readonly_size = 0;
    CHECK(NtFreeVirtualMemory((H)-1, &readonly_page, &readonly_size, 0x8000) == 0);
    PASS("DXGK software adapter enumeration, query and close");
}
