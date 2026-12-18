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

struct UmdFilenameInfo {
    U version;
    uint16_t filename[260];
};

struct DriverDescription {
    uint16_t text[4096];
};

enum {
    KMTQAITYPE_UMDRIVERNAME = 1,
    KMTQAITYPE_ADAPTERTYPE = 15,
    KMTQAITYPE_PHYSICALADAPTERCOUNT = 30,
    KMTQAITYPE_PHYSICALADAPTERDEVICEIDS = 31,
    KMTQAITYPE_DRIVERCAPS_EXT = 32,
    KMTQAITYPE_OUTPUTDUPLCONTEXTSCOUNT = 16,
    KMTQAITYPE_DRIVER_DESCRIPTION = 65,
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
    H readonly_size = 4096;
    CHECK(NtAllocateVirtualMemory((H)-1, &readonly_page, 0, &readonly_size,
        0x3000, 0x02) == 0);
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
    query.type = 66;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000003u);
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
