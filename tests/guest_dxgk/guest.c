#include "../guest_service_syscalls/guest.h"

#include <stddef.h>

NT(NtCreateThreadEx, 0x00c9, H *, U, H, H, H, H, U, U, U, U, H)
NT(NtTerminateThread, 0x0053, H, U)
NT(NtWaitForSingleObject, 0x0004, H, U, const int64_t *)
NT(NtDelayExecution, 0x0034, U, const int64_t *)
NT(NtYieldExecution, 0x0046)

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

struct Wddm30Caps {
    union {
        struct {
            U hw_flip_queue_support_state : 2;
            U hw_flip_queue_enabled : 1;
            U displayable_supported : 1;
            U reserved : 28;
        };
        U value;
    };
};

#pragma pack(push, 1)
struct NodeMetadata {
    U node_ordinal_and_adapter_index;
    int32_t engine_type;
    uint16_t friendly_name[32];
    U flags;
    uint8_t gpu_mmu_supported;
    uint8_t io_mmu_supported;
};
#pragma pack(pop)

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

struct Wddm13Caps {
    union {
        struct {
            U support_miracast : 1;
            U is_hybrid_integrated_gpu : 1;
            U is_hybrid_discrete_gpu : 1;
            U support_power_management_pstates : 1;
            U support_virtual_modes : 1;
            U support_cross_adapter_resource : 1;
            U reserved : 26;
        };
        U value;
    };
};

struct Xbox {
    int32_t is_xbox;
};

struct Paravirtualization {
    uint8_t secure_container;
};

struct CrossAdapterResourceSupport {
    U support_tier;
};

struct CreateDevice {
    uint64_t adapter;
    U flags;
    U device;
    void *command_buffer;
    U command_buffer_size;
    U pad0;
    void *allocation_list;
    U allocation_list_size;
    U pad1;
    void *patch_location_list;
    U patch_location_size;
    U pad2;
};

struct DestroyDevice {
    U device;
};

struct Escape {
    U adapter;
    U device;
    U type;
    U flags;
    void *private_driver_data;
    U private_driver_data_size;
    U context;
};

struct CreateContext {
    U device;
    U node_ordinal;
    U engine_affinity;
    U flags;
    void *private_driver_data;
    U private_driver_size;
    U client_hint;
    U context;
    U pad0;
    void *command_buffer;
    U command_buffer_size;
    U pad1;
    void *allocation_list;
    U allocation_list_size;
    U pad2;
    void *patch_location_list;
    U patch_location_size;
    U pad3;
    uint64_t command_buffer_va;
};

struct DestroyContext {
    U context;
};

struct AllocationInfo {
    U allocation;
    U pad0;
    const void *system_mem;
    void *private_driver_data;
    U private_driver_size;
    U vidpn_source_id;
    U flags;
    U pad1;
};

struct CreateAllocation {
    U device;
    U resource;
    U global_share;
    U pad0;
    const void *private_runtime_data;
    U private_runtime_size;
    U pad1;
    const void *private_driver_data;
    U private_driver_size;
    U num_allocations;
    struct AllocationInfo *allocation_info;
    U flags;
    U pad2;
    void *private_runtime_handle;
};

struct DestroyAllocation {
    U device;
    U resource;
    const U *allocation_list;
    U allocation_count;
    U pad0;
};

struct DestroyAllocation2 {
    U device;
    U resource;
    const U *allocation_list;
    U allocation_count;
    U flags;
};

struct SynchronizationObjectInfo2 {
    U type;
    U flags;
    union {
        struct {
            int32_t initial_state;
        } mutex;
        struct {
            U max_count;
            U initial_count;
        } semaphore;
        struct {
            uint64_t fence_value;
        } fence;
        struct {
            U reserved[16];
        } reserved;
    } u;
    U shared_handle;
};

struct CreateSynchronizationObject {
    U device;
    U pad0;
    struct SynchronizationObjectInfo2 info;
    U sync_object;
};

struct DestroySynchronizationObject {
    U sync_object;
};

struct ConfigureSharedResource {
    U device;
    U resource;
    uint8_t is_dwm;
    uint8_t pad0[7];
    void *process;
    uint8_t allow_access;
    uint8_t pad1[7];
};

struct Lock {
    U device;
    U allocation;
    U private_driver_data;
    U num_pages;
    const U *pages;
    void *data;
    U flags;
    U pad0;
    uint64_t gpu_va;
};

struct Unlock {
    U device;
    U num_allocations;
    const U *allocations;
};

struct GetDeviceState {
    U device;
    U state_type;
    union {
        U state_value;
        uint64_t align;
        uint8_t raw[48];
    } state;
};

struct PresentRect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

struct PresentHistoryToken {
    U model;
    U token_size;
    uint64_t composition_binding_id;
    uint8_t token[1064];
};

// Current public D3DKMT_FLIPMODEL_PRESENTHISTORYTOKEN layout (WDK).
struct FlipModelPht {
    uint64_t fence_value;
    uint64_t logical_surface;
    uint64_t dxg_context;
    U vidpn_source_id;
    U swap_chain_index;
    uint64_t present_limit_semaphore_id;
    U flip_interval;
    U flags;
    int64_t comp_surf;
    uint8_t comp_surf_luid[8];
    uint64_t confirmation_cookie;
    uint64_t composition_sync_key;
    struct PresentRect scroll_rect;
    int32_t scroll_offset_x;
    int32_t scroll_offset_y;
    U present_count;
    float reveal_color[4];
    U rotation;
    _Alignas(8) uint8_t payload[584];
    U ink_cookie;
    struct PresentRect source_rect;
    U dest_width;
    U dest_height;
    struct PresentRect target_rect;
    float transform[6];
    U custom_duration;
    U custom_duration_flip_interval;
    U plane_index;
    U color_space;
    U dirty_num_rects;
    struct PresentRect dirty_rects[16];
};

struct LargeString {
    U length;
    U maximum_length;
    const void *buffer;
};

struct WndClassEx {
    U cb_size;
    U style;
    H wnd_proc;
    int32_t cls_extra;
    int32_t wnd_extra;
    H instance;
    H icon;
    H cursor;
    H brush;
    H menu_name;
    H class_name;
    H icon_sm;
};

struct Present {
    union {
        U device;
        U context;
    };
    uint64_t window;
    U vidpn_source_id;
    U source;
    U destination;
    U color;
    struct PresentRect dst_rect;
    struct PresentRect src_rect;
    U sub_rect_cnt;
    const struct PresentRect *src_sub_rects;
    U present_count;
    U flip_interval;
    U flags;
    U broadcast_context_count;
    U broadcast_context[64];
    uint64_t present_limit_semaphore;
    struct PresentHistoryToken present_history_token;
    const void *present_regions;
    union {
        U adapter;
        U indirect_context;
    };
    U duration;
    const U *broadcast_src_allocation;
    const U *broadcast_dst_allocation;
    U private_driver_size;
    const void *private_driver_data;
    uint8_t optimize_for_composition;
};

struct Render {
    U context;
    U command_offset;
    U command_length;
    U allocation_count;
    U patch_location_count;
    U pad0;
    void *new_command_buffer;
    U new_command_buffer_size;
    U pad1;
    void *new_allocation_list;
    U new_allocation_list_size;
    U pad2;
    void *new_patch_location_list;
    U new_patch_location_size;
    U flags;
    uint64_t present_history_token;
    U broadcast_context_count;
    U broadcast_context[64];
    U queued_buffer_count;
    uint64_t new_command_buffer_va;
    void *private_driver_data;
    U private_driver_size;
    U pad3;
};

enum {
    KMTQAITYPE_UMDRIVERPRIVATE = 0,
    KMTQAITYPE_UMDRIVERNAME = 1,
    KMTQAITYPE_GETSEGMENTSIZE = 3,
    KMTQAITYPE_DRIVERVERSION = 13,
    KMTQAITYPE_ADAPTERTYPE = 15,
    KMTQAITYPE_WDDM_1_2_CAPS = 17,
    KMTQAITYPE_UMD_DRIVER_VERSION = 18,
    KMTQAITYPE_NODEMETADATA = 25,
    KMTQAITYPE_PHYSICALADAPTERCOUNT = 30,
    KMTQAITYPE_PHYSICALADAPTERDEVICEIDS = 31,
    KMTQAITYPE_DRIVERCAPS_EXT = 32,
    KMTQAITYPE_OUTPUTDUPLCONTEXTSCOUNT = 16,
    KMTQAITYPE_DRIVER_DESCRIPTION = 65,
    KMTQAITYPE_CHECKDRIVERUPDATESTATUS = 11,
    KMTQAITYPE_WDDM_1_3_CAPS = 22,
    KMTQAITYPE_XBOX = 27,
    KMTQAITYPE_PARAVIRTUALIZATION_RENDER = 68,
    KMTQAITYPE_CROSSADAPTERRESOURCE_SUPPORT = 76,
    KMTQAITYPE_QUERYREGISTRY = 48,
    KMTQAITYPE_DRIVERVERSION_RENDER = 56,
    KMTQAITYPE_ADAPTERTYPE_RENDER = 57,
    KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID = 60,
    KMTQAITYPE_NODEPERFDATA = 61,
    KMTQAITYPE_ADAPTERPERFDATA = 62,
    KMTQAITYPE_DRIVER_DESCRIPTION_RENDER = 66,
    KMTQAITYPE_WDDM_3_0_CAPS = 77,
    DXGK_ENGINE_TYPE_3D = 1,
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
    D3DDDI_QUERYREGISTRY_MAX = 4,
    D3DKMT_CREATEALLOCATION_CREATE_RESOURCE = 0x1,
    D3DKMT_CREATEALLOCATION_CREATE_SHARED = 0x2,
    D3DKMT_CREATEALLOCATION_NT_SECURITY_SHARING = 0x40,
    D3DDDI_SYNC_TYPE_MUTEX = 1,
    D3DDDI_SYNC_TYPE_SEMAPHORE = 2,
    D3DDDI_SYNC_TYPE_FENCE = 3,
    D3DDDI_SYNC_FLAG_SHARED = 0x1,
    D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING = 0x2,
    D3DDDI_SYNC_FLAG_CROSS_ADAPTER = 0x4,
    D3DDDI_SYNC_FLAG_TOP_OF_PIPELINE = 0x8,
    D3DDDI_SYNC_FLAG_NO_SIGNAL = 0x10,
    D3DDDI_SYNC_FLAG_NO_WAIT = 0x20,
    D3DDDI_SYNC_FLAG_NO_SIGNAL_MAX_VALUE_ON_TDR = 0x40,
    D3DDDI_SYNC_FLAG_NO_GPU_ACCESS = 0x80,
    D3DDDI_SYNC_FLAG_SIGNAL_BY_KMD = 0x100,
    D3DDDI_SYNC_FLAG_UNUSED = 0x200,
    D3DDDI_SYNC_FLAG_UNWAIT_CPU_WAITERS_ONLY_ON_DESTROY = 0x400,
    D3DDDI_SYNC_FLAG_RESERVED0 = 0x80000000,
    D3DDDI_ALLOCATIONINFO_PRIMARY = 0x1,
    D3DDDIFMT_A8R8G8B8 = 21,
    D3DKMT_PRESENT_BLT = 0x1,
    D3DKMT_PRESENT_COLORFILL = 0x2,
    D3DKMT_PRESENT_FLIP = 0x4,
    D3DKMT_PRESENT_DSTRECTVALID = 0x40,
    D3DKMT_PRESENT_SRCRECTVALID = 0x80,
    D3DKMT_PRESENT_RESTRICTVIDPNSOURCE = 0x100,
    D3DKMT_PRESENT_PRESENTCOUNTVALID = 0x1000,
    D3DKMT_PRESENT_ROTATE = 0x2000,
    D3DKMT_PRESENT_REDIRECTEDFLIP = 0x8000,
    D3DKMT_DEVICESTATE_EXECUTION = 1,
    D3DKMT_DEVICESTATE_PRESENT = 2,
    D3DKMT_DEVICESTATE_RESET = 3,
    D3DKMT_DEVICESTATE_PRESENT_DWM = 4,
    D3DKMT_DEVICESTATE_PAGE_FAULT = 5,
    D3DKMT_DEVICESTATE_PRESENT_QUEUE = 6,
    D3DKMT_DEVICEEXECUTION_ACTIVE = 1,
    D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_NONE = 0,
    D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_COPY = 1,
    D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_TEXTURE = 2,
    D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_SCANOUT = 3
};

NT(NtDxgkEnumAdapters3, 0xffff, struct EnumAdapters3 *)
NT(NtGdiDdDDIEnumAdapters2, 0xffff, struct EnumAdapters2 *)
NT(NtGdiDdDDIOpenAdapterFromLuid, 0xffff, struct OpenAdapterFromLuid *)
NT(NtGdiDdDDIQueryAdapterInfo, 0xffff, struct QueryAdapterInfo *)
NT(NtGdiDdDDICloseAdapter, 0xffff, struct CloseAdapter *)
NT(NtDxgkGetProperties, 0xffff, void *)
NT(NtDxgkIsFeatureEnabled, 0xffff, struct IsFeatureEnabled *)
NT(NtGdiDdDDICreateDevice, 0xffff, struct CreateDevice *)
NT(NtGdiDdDDIDestroyDevice, 0xffff, struct DestroyDevice *)
NT(NtGdiDdDDICreateContext, 0xffff, struct CreateContext *)
NT(NtGdiDdDDIDestroyContext, 0xffff, struct DestroyContext *)
NT(NtGdiDdDDICreateAllocation, 0xffff, struct CreateAllocation *)
NT(NtGdiDdDDIPresent, 0xffff, struct Present *)
NT(NtCreateCompositionSurfaceHandle, 0xffff, H, U, H *)
NT(NtNotifyPresentToCompositionSurface, 0xffff, H, const uint64_t *)
NT(NtGdiDdDDICreatePagingQueue, 0xffff, void *)
NT(NtGdiDdDDIDestroyPagingQueue, 0xffff, const void *)
NT(NtGdiDdDDICreateContextVirtual, 0xffff, void *)
NT(NtGdiDdDDISignalSynchronizationObjectFromGpu2, 0xffff, const void *)
NT(NtGdiDdDDISignalSynchronizationObjectFromCpu, 0xffff, const void *)
NT(NtGdiDdDDIWaitForSynchronizationObjectFromCpu, 0xffff, const void *)
NT(NtGdiDdDDIDestroyAllocation, 0xffff, struct DestroyAllocation *)
NT(NtGdiDdDDIDestroyAllocation2, 0xffff, struct DestroyAllocation2 *)
NT(NtGdiDdDDILock, 0xffff, struct Lock *)
NT(NtGdiDdDDIUnlock, 0xffff, struct Unlock *)
NT(NtGdiDdDDIGetDeviceState, 0xffff, struct GetDeviceState *)
NT(NtGdiDdDDIRender, 0xffff, struct Render *)
NT(NtGdiDdDDIEscape, 0xffff, struct Escape *)
NT(NtGdiDdDDIConfigureSharedResource, 0xffff, struct ConfigureSharedResource *)
NT(NtGdiDdDDICreateSynchronizationObject, 0xffff, struct CreateSynchronizationObject *)
NT(NtGdiDdDDIDestroySynchronizationObject, 0xffff, struct DestroySynchronizationObject *)
NT(NtGdiDdDDIShareObjects, 0xffff, U, const U *, const void *, U, H *)
NT(NtUserRegisterClassExWOW, 0xffff, struct WndClassEx *, U, U, U, U, U)
NT(NtUserCreateWindowEx, 0xffff, U, U, U, U, U, int32_t, int32_t, int32_t, int32_t, H, H, H, H)
NT(NtUserShowWindow, 0xffff, H, int32_t)
NT(NtUserDestroyWindow, 0xffff, H)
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
_Static_assert(sizeof(struct Wddm30Caps) == 4, "WDDM 3.0 caps layout");
_Static_assert(_Alignof(struct Wddm30Caps) == 4, "WDDM 3.0 caps alignment");
_Static_assert(sizeof(struct NodeMetadata) == 78, "node metadata layout");
_Static_assert(_Alignof(struct NodeMetadata) == 1, "node metadata alignment");
_Static_assert(offsetof(struct NodeMetadata,
    node_ordinal_and_adapter_index) == 0, "node metadata index offset");
_Static_assert(offsetof(struct NodeMetadata, engine_type) == 4,
    "node metadata engine offset");
_Static_assert(offsetof(struct NodeMetadata, friendly_name) == 8,
    "node metadata friendly name offset");
_Static_assert(offsetof(struct NodeMetadata, flags) == 72,
    "node metadata flags offset");
_Static_assert(offsetof(struct NodeMetadata, gpu_mmu_supported) == 76,
    "node metadata GPU MMU offset");
_Static_assert(offsetof(struct NodeMetadata, io_mmu_supported) == 77,
    "node metadata IO MMU offset");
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
_Static_assert(sizeof(struct Wddm13Caps) == 4, "WDDM 1.3 caps layout");
_Static_assert(_Alignof(struct Wddm13Caps) == 4, "WDDM 1.3 caps alignment");
_Static_assert(sizeof(struct Xbox) == 4, "XBOX layout");
_Static_assert(_Alignof(struct Xbox) == 4, "XBOX alignment");
_Static_assert(sizeof(struct Paravirtualization) == 1,
    "paravirtualization layout");
_Static_assert(_Alignof(struct Paravirtualization) == 1,
    "paravirtualization alignment");
_Static_assert(sizeof(struct CrossAdapterResourceSupport) == 4,
    "cross adapter support layout");
_Static_assert(_Alignof(struct CrossAdapterResourceSupport) == 4,
    "cross adapter support alignment");
_Static_assert(sizeof(struct CreateDevice) == 64, "create device layout");
_Static_assert(_Alignof(struct CreateDevice) == 8, "create device alignment");
_Static_assert(offsetof(struct CreateDevice, flags) == 8,
    "create device flags offset");
_Static_assert(offsetof(struct CreateDevice, device) == 12,
    "create device handle offset");
_Static_assert(offsetof(struct CreateDevice, command_buffer) == 16,
    "create device command buffer offset");
_Static_assert(offsetof(struct CreateDevice, command_buffer_size) == 24,
    "create device command buffer size offset");
_Static_assert(offsetof(struct CreateDevice, allocation_list) == 32,
    "create device allocation list offset");
_Static_assert(offsetof(struct CreateDevice, allocation_list_size) == 40,
    "create device allocation list size offset");
_Static_assert(offsetof(struct CreateDevice, patch_location_list) == 48,
    "create device patch location list offset");
_Static_assert(offsetof(struct CreateDevice, patch_location_size) == 56,
    "create device patch location size offset");
_Static_assert(sizeof(struct DestroyDevice) == 4, "destroy device layout");
_Static_assert(_Alignof(struct DestroyDevice) == 4, "destroy device alignment");
_Static_assert(sizeof(struct Escape) == 32, "escape layout");
_Static_assert(_Alignof(struct Escape) == 8, "escape alignment");
_Static_assert(offsetof(struct Escape, private_driver_data) == 16,
    "escape private data offset");
_Static_assert(offsetof(struct Escape, private_driver_data_size) == 24,
    "escape private data size offset");
_Static_assert(offsetof(struct Escape, context) == 28,
    "escape context offset");
_Static_assert(sizeof(struct CreateContext) == 96, "create context layout");
_Static_assert(_Alignof(struct CreateContext) == 8,
    "create context alignment");
_Static_assert(offsetof(struct CreateContext, flags) == 12,
    "create context flags offset");
_Static_assert(offsetof(struct CreateContext, private_driver_data) == 16,
    "create context private data offset");
_Static_assert(offsetof(struct CreateContext, context) == 32,
    "create context handle offset");
_Static_assert(offsetof(struct CreateContext, command_buffer) == 40,
    "create context command buffer offset");
_Static_assert(offsetof(struct CreateContext, command_buffer_size) == 48,
    "create context command buffer size offset");
_Static_assert(offsetof(struct CreateContext, allocation_list) == 56,
    "create context allocation list offset");
_Static_assert(offsetof(struct CreateContext, patch_location_list) == 72,
    "create context patch location list offset");
_Static_assert(offsetof(struct CreateContext, command_buffer_va) == 88,
    "create context command buffer VA offset");
_Static_assert(sizeof(struct DestroyContext) == 4, "destroy context layout");
_Static_assert(_Alignof(struct DestroyContext) == 4,
    "destroy context alignment");
_Static_assert(sizeof(struct AllocationInfo) == 40,
    "allocation info layout");
_Static_assert(_Alignof(struct AllocationInfo) == 8,
    "allocation info alignment");
_Static_assert(offsetof(struct AllocationInfo, allocation) == 0,
    "allocation handle offset");
_Static_assert(offsetof(struct AllocationInfo, system_mem) == 8,
    "allocation system memory offset");
_Static_assert(offsetof(struct AllocationInfo, vidpn_source_id) == 28,
    "allocation vidpn source offset");
_Static_assert(offsetof(struct AllocationInfo, flags) == 32,
    "allocation flags offset");
_Static_assert(sizeof(struct CreateAllocation) == 72,
    "create allocation layout");
_Static_assert(_Alignof(struct CreateAllocation) == 8,
    "create allocation alignment");
_Static_assert(offsetof(struct CreateAllocation, resource) == 4,
    "create allocation resource offset");
_Static_assert(offsetof(struct CreateAllocation, global_share) == 8,
    "create allocation shared offset");
_Static_assert(offsetof(struct CreateAllocation, private_runtime_data) == 16,
    "create allocation runtime data offset");
_Static_assert(offsetof(struct CreateAllocation, private_driver_data) == 32,
    "create allocation driver data offset");
_Static_assert(offsetof(struct CreateAllocation, num_allocations) == 44,
    "create allocation count offset");
_Static_assert(offsetof(struct CreateAllocation, allocation_info) == 48,
    "create allocation info offset");
_Static_assert(offsetof(struct CreateAllocation, flags) == 56,
    "create allocation flags offset");
_Static_assert(offsetof(struct CreateAllocation, private_runtime_handle) == 64,
    "create allocation runtime handle offset");
_Static_assert(sizeof(struct DestroyAllocation) == 24,
    "destroy allocation layout");
_Static_assert(_Alignof(struct DestroyAllocation) == 8,
    "destroy allocation alignment");
_Static_assert(offsetof(struct DestroyAllocation, resource) == 4,
    "destroy allocation resource offset");
_Static_assert(offsetof(struct DestroyAllocation, allocation_list) == 8,
    "destroy allocation list offset");
_Static_assert(offsetof(struct DestroyAllocation, allocation_count) == 16,
    "destroy allocation count offset");
_Static_assert(sizeof(struct DestroyAllocation2) == 24,
    "destroy allocation2 layout");
_Static_assert(_Alignof(struct DestroyAllocation2) == 8,
    "destroy allocation2 alignment");
_Static_assert(offsetof(struct DestroyAllocation2, allocation_list) == 8,
    "destroy allocation2 list offset");
_Static_assert(offsetof(struct DestroyAllocation2, allocation_count) == 16,
    "destroy allocation2 count offset");
_Static_assert(offsetof(struct DestroyAllocation2, flags) == 20,
    "destroy allocation2 flags offset");
_Static_assert(sizeof(struct SynchronizationObjectInfo2) == 80,
    "sync info2 layout");
_Static_assert(offsetof(struct SynchronizationObjectInfo2, flags) == 4,
    "sync info2 flags offset");
_Static_assert(offsetof(struct SynchronizationObjectInfo2, u) == 8,
    "sync info2 union offset");
_Static_assert(offsetof(struct SynchronizationObjectInfo2, shared_handle) == 72,
    "sync info2 shared handle offset");
_Static_assert(sizeof(struct CreateSynchronizationObject) == 96,
    "create sync object layout");
_Static_assert(offsetof(struct CreateSynchronizationObject, device) == 0,
    "create sync device offset");
_Static_assert(offsetof(struct CreateSynchronizationObject, info) == 8,
    "create sync info offset");
_Static_assert(offsetof(struct CreateSynchronizationObject, sync_object) == 88,
    "create sync output offset");
_Static_assert(sizeof(struct DestroySynchronizationObject) == 4,
    "destroy sync object layout");
_Static_assert(sizeof(struct ConfigureSharedResource) == 32,
    "configure shared resource layout");
_Static_assert(offsetof(struct ConfigureSharedResource, resource) == 4,
    "configure shared resource resource offset");
_Static_assert(offsetof(struct ConfigureSharedResource, is_dwm) == 8,
    "configure shared resource dwm offset");
_Static_assert(offsetof(struct ConfigureSharedResource, process) == 16,
    "configure shared resource process offset");
_Static_assert(offsetof(struct ConfigureSharedResource, allow_access) == 24,
    "configure shared resource allow access offset");
_Static_assert(sizeof(struct Lock) == 48, "lock layout");
_Static_assert(_Alignof(struct Lock) == 8, "lock alignment");
_Static_assert(offsetof(struct Lock, allocation) == 4, "lock allocation offset");
_Static_assert(offsetof(struct Lock, data) == 24, "lock data offset");
_Static_assert(offsetof(struct Lock, flags) == 32, "lock flags offset");
_Static_assert(offsetof(struct Lock, gpu_va) == 40, "lock GPU VA offset");
_Static_assert(sizeof(struct Unlock) == 16, "unlock layout");
_Static_assert(_Alignof(struct Unlock) == 8, "unlock alignment");
_Static_assert(offsetof(struct Unlock, allocations) == 8,
    "unlock allocations offset");
_Static_assert(sizeof(struct GetDeviceState) == 56, "get device state layout");
_Static_assert(_Alignof(struct GetDeviceState) == 8,
    "get device state alignment");
_Static_assert(offsetof(struct GetDeviceState, state_type) == 4,
    "get device state type offset");
_Static_assert(offsetof(struct GetDeviceState, state) == 8,
    "get device state union offset");
_Static_assert(offsetof(struct GetDeviceState, state.state_value) == 8,
    "get device state value offset");
_Static_assert(sizeof(((struct GetDeviceState *)0)->state.raw) == 48,
    "get device state union size");
_Static_assert(sizeof(struct PresentRect) == 16, "present rect layout");
_Static_assert(sizeof(struct PresentHistoryToken) == 1080,
    "present history token layout");
_Static_assert(offsetof(struct PresentHistoryToken, composition_binding_id) == 8,
    "present history binding offset");
_Static_assert(offsetof(struct PresentHistoryToken, token) == 16,
    "present history token union offset");
_Static_assert(sizeof(struct FlipModelPht) == 1056,
    "flip model token layout");
_Static_assert(_Alignof(struct FlipModelPht) == 8,
    "flip model token alignment");
_Static_assert(offsetof(struct FlipModelPht, scroll_rect) == 80,
    "flip model scroll rect offset");
_Static_assert(offsetof(struct FlipModelPht, present_count) == 104,
    "flip model present count offset");
_Static_assert(offsetof(struct FlipModelPht, reveal_color) == 108,
    "flip model reveal color offset");
_Static_assert(offsetof(struct FlipModelPht, rotation) == 124,
    "flip model rotation offset");
_Static_assert(offsetof(struct FlipModelPht, payload) == 128,
    "flip model payload offset");
_Static_assert(offsetof(struct FlipModelPht, ink_cookie) == 712,
    "flip model ink cookie offset");
_Static_assert(offsetof(struct FlipModelPht, source_rect) == 716,
    "flip model source rect offset");
_Static_assert(offsetof(struct FlipModelPht, dest_width) == 732,
    "flip model dest width offset");
_Static_assert(offsetof(struct FlipModelPht, dest_height) == 736,
    "flip model dest height offset");
_Static_assert(offsetof(struct FlipModelPht, target_rect) == 740,
    "flip model target rect offset");
_Static_assert(offsetof(struct FlipModelPht, transform) == 756,
    "flip model transform offset");
_Static_assert(offsetof(struct FlipModelPht, color_space) == 792,
    "flip model color space offset");
_Static_assert(offsetof(struct FlipModelPht, dirty_num_rects) == 796,
    "flip model dirty count offset");
_Static_assert(offsetof(struct FlipModelPht, dirty_rects) == 800,
    "flip model dirty rects offset");
_Static_assert(sizeof(struct Present) == 1496, "present layout");
_Static_assert(_Alignof(struct Present) == 8, "present alignment");
_Static_assert(offsetof(struct Present, window) == 8, "present window offset");
_Static_assert(offsetof(struct Present, vidpn_source_id) == 16,
    "present vidpn source offset");
_Static_assert(offsetof(struct Present, source) == 20, "present source offset");
_Static_assert(offsetof(struct Present, destination) == 24,
    "present destination offset");
_Static_assert(offsetof(struct Present, color) == 28, "present color offset");
_Static_assert(offsetof(struct Present, dst_rect) == 32,
    "present dst rect offset");
_Static_assert(offsetof(struct Present, src_rect) == 48,
    "present src rect offset");
_Static_assert(offsetof(struct Present, sub_rect_cnt) == 64,
    "present sub rect count offset");
_Static_assert(offsetof(struct Present, src_sub_rects) == 72,
    "present sub rects offset");
_Static_assert(offsetof(struct Present, present_count) == 80,
    "present count offset");
_Static_assert(offsetof(struct Present, flip_interval) == 84,
    "present flip interval offset");
_Static_assert(offsetof(struct Present, flags) == 88,
    "present flags offset");
_Static_assert(offsetof(struct Present, broadcast_context_count) == 92,
    "present broadcast count offset");
_Static_assert(offsetof(struct Present, broadcast_context) == 96,
    "present broadcast contexts offset");
_Static_assert(offsetof(struct Present, present_limit_semaphore) == 352,
    "present limit semaphore offset");
_Static_assert(offsetof(struct Present, present_history_token) == 360,
    "present history token offset");
_Static_assert(offsetof(struct Present, present_regions) == 1440,
    "present regions offset");
_Static_assert(offsetof(struct Present, duration) == 1452,
    "present duration offset");
_Static_assert(offsetof(struct Present, broadcast_src_allocation) == 1456,
    "present broadcast src allocation offset");
_Static_assert(offsetof(struct Present, broadcast_dst_allocation) == 1464,
    "present broadcast dst allocation offset");
_Static_assert(offsetof(struct Present, private_driver_size) == 1472,
    "present private data size offset");
_Static_assert(offsetof(struct Present, private_driver_data) == 1480,
    "present private data offset");
_Static_assert(offsetof(struct Present, optimize_for_composition) == 1488,
    "present optimize for composition offset");
_Static_assert(sizeof(struct Render) == 368, "render layout");
_Static_assert(_Alignof(struct Render) == 8, "render alignment");
_Static_assert(offsetof(struct Render, command_offset) == 4,
    "render command offset");
_Static_assert(offsetof(struct Render, new_command_buffer) == 24,
    "render command buffer offset");
_Static_assert(offsetof(struct Render, new_command_buffer_size) == 32,
    "render command buffer size offset");
_Static_assert(offsetof(struct Render, new_allocation_list) == 40,
    "render allocation list offset");
_Static_assert(offsetof(struct Render, new_allocation_list_size) == 48,
    "render allocation list size offset");
_Static_assert(offsetof(struct Render, new_patch_location_list) == 56,
    "render patch location list offset");
_Static_assert(offsetof(struct Render, new_patch_location_size) == 64,
    "render patch location size offset");
_Static_assert(offsetof(struct Render, flags) == 68, "render flags offset");
_Static_assert(offsetof(struct Render, present_history_token) == 72,
    "render present history offset");
_Static_assert(offsetof(struct Render, broadcast_context_count) == 80,
    "render broadcast count offset");
_Static_assert(offsetof(struct Render, broadcast_context) == 84,
    "render broadcast contexts offset");
_Static_assert(offsetof(struct Render, queued_buffer_count) == 340,
    "render queued buffer count offset");
_Static_assert(offsetof(struct Render, new_command_buffer_va) == 344,
    "render command buffer VA offset");
_Static_assert(offsetof(struct Render, private_driver_data) == 352,
    "render private data offset");
_Static_assert(offsetof(struct Render, private_driver_size) == 360,
    "render private data size offset");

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

static void check_bytes_preserved(const void *current, const void *before,
    U size) {
    const uint8_t *actual = current;
    const uint8_t *expected = before;
    for (U i = 0; i < size; ++i)
        CHECK(actual[i] == expected[i]);
}

#define CHECK_REJECTED(expr, expected, object) do { \
    uint8_t before_[sizeof(object)]; \
    for (U i_ = 0; i_ < sizeof(object); ++i_) \
        before_[i_] = ((const uint8_t *)&(object))[i_]; \
    CHECK((expr) == (expected)); \
    check_bytes_preserved(&(object), before_, sizeof(object)); \
} while (0)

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
    check_rejected_query(&query, 0xc0000034u, &buffer, before, sizeof(buffer));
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

static U destroy_request_flags(int v2, U device, U resource, const U *list,
    U count, U flags) {
    if (v2) {
        struct DestroyAllocation2 req = {device, resource, list, count, flags};
        return NtGdiDdDDIDestroyAllocation2(&req);
    }
    struct DestroyAllocation req = {device, resource, list, count, 0};
    return NtGdiDdDDIDestroyAllocation(&req);
}

static U destroy_request(int v2, U device, U resource, const U *list, U count) {
    return destroy_request_flags(v2, device, resource, list, count, 0);
}

static U create_resource_allocation(U device, U count,
    struct AllocationInfo *infos) {
    struct CreateAllocation req = {0};
    req.device = device;
    req.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    req.num_allocations = count;
    req.allocation_info = infos;
    CHECK(NtGdiDdDDICreateAllocation(&req) == 0);
    CHECK(req.resource != 0);
    for (U i = 0; i < count; ++i) {
        CHECK(infos[i].allocation != 0);
        for (U j = 0; j < i; ++j)
            CHECK(infos[i].allocation != infos[j].allocation);
    }
    return req.resource;
}

static void check_allocation_valid(U device, U handle) {
    struct Lock lock = {0};
    lock.device = device;
    lock.allocation = handle;
    lock.data = (void *)(uintptr_t)0xdeadbeef;
    lock.gpu_va = UINT64_C(0xdeadbeefdeadbeef);
    CHECK(NtGdiDdDDILock(&lock) == 0);
    CHECK(lock.data != 0);
    CHECK(lock.data != (void *)(uintptr_t)0xdeadbeef);
    CHECK(lock.gpu_va == (uint64_t)(uintptr_t)lock.data);
}

static void check_allocation_invalid(U device, U handle) {
    struct Lock lock = {0};
    lock.device = device;
    lock.allocation = handle;
    lock.data = (void *)(uintptr_t)0xdeadbeef;
    lock.gpu_va = UINT64_C(0xdeadbeefdeadbeef);
    CHECK(NtGdiDdDDILock(&lock) == 0xc0000008u);
    CHECK(lock.data == (void *)(uintptr_t)0xdeadbeef);
    CHECK(lock.gpu_va == UINT64_C(0xdeadbeefdeadbeef));
}

static void check_destroy_errors(int v2, U device, void *readonly_page) {
    if (v2) {
        CHECK(NtGdiDdDDIDestroyAllocation2(0) == 0xc000000du);
        CHECK(NtGdiDdDDIDestroyAllocation2(
            (struct DestroyAllocation2 *)(uintptr_t)1) == 0xc0000005u);
        CHECK(NtGdiDdDDIDestroyAllocation2(
            (struct DestroyAllocation2 *)readonly_page) == 0xc000000du);
    } else {
        CHECK(NtGdiDdDDIDestroyAllocation(0) == 0xc000000du);
        CHECK(NtGdiDdDDIDestroyAllocation(
            (struct DestroyAllocation *)(uintptr_t)1) == 0xc0000005u);
        CHECK(NtGdiDdDDIDestroyAllocation(
            (struct DestroyAllocation *)readonly_page) == 0xc000000du);
    }
    CHECK(destroy_request(v2, device, 0, 0, 0) == 0xc000000du);
    CHECK(destroy_request(v2, device, 0, (const U *)(uintptr_t)1, 0) ==
        0xc000000du);
    CHECK(destroy_request(v2, device, 0, 0, 1) == 0xc0000005u);
    CHECK(destroy_request(v2, device, 0, (const U *)(uintptr_t)1, 1) ==
        0xc0000005u);
}

static void check_destroy_functional(int v2, U device) {
    uint8_t external[16];
    for (U i = 0; i < sizeof(external); ++i)
        external[i] = (uint8_t)(0x30 + i);
    struct AllocationInfo infos[2] = {0};
    infos[1].system_mem = external;
    U resource = create_resource_allocation(device, 2, infos);
    U h0 = infos[0].allocation;
    U h1 = infos[1].allocation;
    check_allocation_valid(device, h0);
    struct Lock external_lock = {0};
    external_lock.device = device;
    external_lock.allocation = h1;
    CHECK(NtGdiDdDDILock(&external_lock) == 0);
    CHECK(external_lock.data == external);
    CHECK(external_lock.gpu_va == (uint64_t)(uintptr_t)external);
    for (U i = 0; i < sizeof(external); ++i)
        CHECK(external[i] == (uint8_t)(0x30 + i));
    struct AllocationInfo other_infos[1] = {0};
    U other_resource = create_resource_allocation(device, 1, other_infos);
    U other_h = other_infos[0].allocation;
    CHECK(other_resource != resource);
    check_allocation_valid(device, other_h);
    CHECK(destroy_request(v2, device, 0, 0, 0) == 0xc000000du);
    check_allocation_valid(device, h0);
    CHECK(destroy_request(v2, device, resource, 0, 0) == 0);
    check_allocation_invalid(device, h0);
    check_allocation_invalid(device, h1);
    check_allocation_valid(device, other_h);
    CHECK(destroy_request(v2, device, other_resource, 0, 0) == 0);
    check_allocation_invalid(device, other_h);

    struct AllocationInfo list_infos[2] = {0};
    U list_resource = create_resource_allocation(device, 2, list_infos);
    CHECK(list_resource != resource && list_resource != other_resource);
    U list_h0 = list_infos[0].allocation;
    U list_h1 = list_infos[1].allocation;
    check_allocation_valid(device, list_h0);
    check_allocation_valid(device, list_h1);
    U list[1] = {list_h0};
    CHECK(destroy_request(v2, device, 0, list, 1) == 0);
    check_allocation_invalid(device, list_h0);
    check_allocation_valid(device, list_h1);
    list[0] = list_h1;
    CHECK(destroy_request(v2, device, 0, list, 1) == 0);
    check_allocation_invalid(device, list_h1);
    CHECK(destroy_request(v2, device, list_resource, 0, 0) == 0);
    CHECK(destroy_request(v2, device, list_resource, 0, 0) == 0xc0000008u);

    struct CreateAllocation empty_req = {0};
    empty_req.device = device;
    empty_req.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    CHECK(NtGdiDdDDICreateAllocation(&empty_req) == 0);
    CHECK(empty_req.resource != 0);
    U empty_resource = empty_req.resource;
    CHECK(destroy_request(v2, device, empty_resource, 0, 0) == 0);
    CHECK(destroy_request(v2, device, empty_resource, 0, 0) == 0xc0000008u);
}

static void check_destroy_validation(U device, U adapter) {
    struct AllocationInfo infos[2] = {0};
    U resource = create_resource_allocation(device, 2, infos);
    U h0 = infos[0].allocation;
    U h1 = infos[1].allocation;
    check_allocation_valid(device, h0);
    check_allocation_valid(device, h1);

    // Null/access/empty-parameter checks precede device validation.
    for (int v2 = 0; v2 <= 1; ++v2) {
        CHECK(destroy_request(v2, 0, 0, 0, 0) == 0xc000000du);
        CHECK(destroy_request(v2, 0, 0, (const U *)(uintptr_t)1, 1) ==
            0xc0000005u);
        CHECK(destroy_request(v2, 0, resource, 0, 0) == 0xc0000008u);
        CHECK(destroy_request(v2, 0xdead, resource, 0, 0) == 0xc0000008u);
        CHECK(destroy_request(v2, 0, 0, &h0, 1) == 0xc0000008u);
        CHECK(destroy_request(v2, 0xdead, 0, &h0, 1) == 0xc0000008u);
    }
    CHECK(destroy_request_flags(1, 0, resource, 0, 0, 0x1u) == 0xc0000008u);
    CHECK(destroy_request_flags(1, 0, resource, 0, 0, 0x4u) == 0xc000000du);
    CHECK(destroy_request_flags(1, 0, resource, 0, 0, 0x80000000u) ==
        0xc000000du);
    check_allocation_valid(device, h0);
    check_allocation_valid(device, h1);

    const U bad_flags[] = {0x4u, 0x8u, 0x7ffffffcu, 0xffffffffu, 0x80000000u,
        0x80000004u};
    for (U i = 0; i < sizeof(bad_flags) / sizeof(U); ++i) {
        CHECK(destroy_request_flags(1, device, resource, 0, 0,
            bad_flags[i]) == 0xc000000du);
        CHECK(destroy_request_flags(1, device, 0, &h0, 1,
            bad_flags[i]) == 0xc000000du);
        check_allocation_valid(device, h0);
        check_allocation_valid(device, h1);
    }

    CHECK(destroy_request(0, device, 0xdeadbeefu, 0, 0) == 0xc0000008u);
    CHECK(destroy_request(1, device, 0xdeadbeefu, 0, 0) == 0xc0000008u);
    check_allocation_valid(device, h0);
    check_allocation_valid(device, h1);

    const U unknown = 0xdeadbeefu;
    U list[2];
    for (int v2 = 0; v2 <= 1; ++v2) {
        list[0] = h0;
        list[1] = unknown;
        CHECK(destroy_request(v2, device, 0, list, 2) == 0xc0000008u);
        check_allocation_valid(device, h0);
        check_allocation_valid(device, h1);
        list[0] = unknown;
        list[1] = h1;
        CHECK(destroy_request(v2, device, 0, list, 2) == 0xc0000008u);
        check_allocation_valid(device, h0);
        check_allocation_valid(device, h1);
    }

    struct CreateDevice create_other = {0};
    create_other.adapter = adapter;
    CHECK(NtGdiDdDDICreateDevice(&create_other) == 0);
    CHECK(create_other.device != 0 && create_other.device != device);
    U other_device = create_other.device;
    struct AllocationInfo other_infos[2] = {0};
    U other_resource = create_resource_allocation(other_device, 2,
        other_infos);
    U other_h0 = other_infos[0].allocation;
    U other_h1 = other_infos[1].allocation;
    check_allocation_valid(other_device, other_h0);
    check_allocation_valid(other_device, other_h1);
    CHECK(destroy_request(0, device, other_resource, 0, 0) == 0xc0000008u);
    CHECK(destroy_request(1, device, other_resource, 0, 0) == 0xc0000008u);
    CHECK(destroy_request(0, device, 0, &other_h0, 1) == 0xc0000008u);
    CHECK(destroy_request(1, device, 0, &other_h0, 1) == 0xc0000008u);
    struct CreateAllocation empty_other_req = {0};
    empty_other_req.device = device;
    empty_other_req.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    CHECK(NtGdiDdDDICreateAllocation(&empty_other_req) == 0);
    U empty_resource = empty_other_req.resource;
    CHECK(destroy_request(0, other_device, empty_resource, 0, 0) ==
        0xc0000008u);
    CHECK(destroy_request(1, other_device, empty_resource, 0, 0) ==
        0xc0000008u);
    CHECK(destroy_request(1, device, empty_resource, 0, 0) == 0);
    CHECK(destroy_request(1, device, empty_resource, 0, 0) == 0xc0000008u);
    U cross_list[2] = {h0, other_h0};
    CHECK(destroy_request(0, device, 0, cross_list, 2) == 0xc0000008u);
    CHECK(destroy_request(1, device, 0, cross_list, 2) == 0xc0000008u);
    check_allocation_valid(device, h0);
    check_allocation_valid(device, h1);
    check_allocation_valid(other_device, other_h0);
    check_allocation_valid(other_device, other_h1);
    CHECK(destroy_request(0, other_device, resource, 0, 0) == 0xc0000008u);
    CHECK(destroy_request(1, other_device, 0, &h1, 1) == 0xc0000008u);
    check_allocation_valid(device, h0);
    check_allocation_valid(device, h1);
    check_allocation_valid(other_device, other_h0);
    check_allocation_valid(other_device, other_h1);

    struct AllocationInfo flags_infos[2] = {0};
    U flags_resource = create_resource_allocation(device, 2, flags_infos);
    CHECK(destroy_request_flags(1, device, flags_resource, 0, 0, 0x1u) == 0);
    check_allocation_invalid(device, flags_infos[0].allocation);
    check_allocation_invalid(device, flags_infos[1].allocation);
    struct AllocationInfo flags_list_infos[2] = {0};
    U flags_list_resource = create_resource_allocation(device, 2,
        flags_list_infos);
    U flags_list[1] = {flags_list_infos[0].allocation};
    CHECK(destroy_request_flags(1, device, 0, flags_list, 1, 0x2u) == 0);
    check_allocation_invalid(device, flags_list_infos[0].allocation);
    check_allocation_valid(device, flags_list_infos[1].allocation);
    CHECK(destroy_request_flags(1, device, flags_list_resource, 0, 0,
        0x3u) == 0);
    check_allocation_invalid(device, flags_list_infos[1].allocation);

    for (int v2 = 0; v2 <= 1; ++v2) {
        struct AllocationInfo normal_infos[2] = {0};
        U normal_resource = create_resource_allocation(device, 2,
            normal_infos);
        U normal_list[1] = {normal_infos[0].allocation};
        CHECK(destroy_request(v2, device, 0, normal_list, 1) == 0);
        check_allocation_invalid(device, normal_infos[0].allocation);
        check_allocation_valid(device, normal_infos[1].allocation);
        CHECK(destroy_request(v2, device, normal_resource, 0, 0) == 0);
        check_allocation_invalid(device, normal_infos[1].allocation);
    }

    CHECK(destroy_request(1, device, resource, 0, 0) == 0);
    check_allocation_invalid(device, h0);
    check_allocation_invalid(device, h1);
    CHECK(destroy_request(1, other_device, other_resource, 0, 0) == 0);
    check_allocation_invalid(other_device, other_h0);
    check_allocation_invalid(other_device, other_h1);
    struct DestroyDevice destroy_other = {other_device};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_other) == 0);
}

static U g_present_race_context;
static U g_present_race_source;
static U g_present_race_in_call;
static U g_present_race_stop;
static U g_present_race_calls;
static U g_present_race_bad_status;
static U g_present_race_invalid;

static void present_race_worker(void *argument) {
    (void)argument;
    while (!__atomic_load_n(&g_present_race_stop, __ATOMIC_ACQUIRE)) {
        U source = __atomic_load_n(&g_present_race_source, __ATOMIC_ACQUIRE);
        if (!source) {
            NtYieldExecution();
            continue;
        }
        static struct Present req;
        req.context = __atomic_load_n(&g_present_race_context, __ATOMIC_ACQUIRE);
        req.source = source;
        req.src_rect.left = 0;
        req.src_rect.top = 0;
        req.src_rect.right = 16;
        req.src_rect.bottom = 16;
        req.dst_rect = req.src_rect;
        req.present_count = 1;
        req.flip_interval = 1;
        req.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID |
            D3DKMT_PRESENT_DSTRECTVALID;
        __atomic_store_n(&g_present_race_in_call, 1, __ATOMIC_RELEASE);
        U status = NtGdiDdDDIPresent(&req);
        __atomic_store_n(&g_present_race_in_call, 0, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_present_race_calls, 1, __ATOMIC_RELAXED);
        if (status == 0xc0000008u)
            __atomic_store_n(&g_present_race_invalid, 1, __ATOMIC_RELEASE);
        else if (status != 0)
            __atomic_store_n(&g_present_race_bad_status, status, __ATOMIC_RELAXED);
    }
    NtTerminateThread((H)-2, 0);
}

static U wait_present_flag(U *flag, U expected) {
    for (U i = 0; i < 5000; ++i) {
        if (__atomic_load_n(flag, __ATOMIC_ACQUIRE) == expected)
            return 1;
        const int64_t pause = -10000;
        NtDelayExecution(0, &pause);
    }
    return 0;
}

static void check_present_destroy_race(U device, U context) {
    __atomic_store_n(&g_present_race_context, context, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_source, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_in_call, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_stop, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_calls, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_bad_status, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_invalid, 0, __ATOMIC_RELEASE);
    struct AllocationInfo info = {0};
    info.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
    U resource = create_resource_allocation(device, 1, &info);
    U allocation = info.allocation;
    struct Lock lock = {0};
    lock.device = device;
    lock.allocation = allocation;
    CHECK(NtGdiDdDDILock(&lock) == 0);
    CHECK(lock.data != 0);
    U *pixels = lock.data;
    for (U i = 0; i < 1280u * 720u; ++i)
        pixels[i] = 0xFF336699u;
    H thread = 0;
    CHECK(NtCreateThreadEx(&thread, 0x1fffff, 0, (H)-1,
        (H)present_race_worker, 0, 0, 0, 0, 0, 0) == 0);
    CHECK(thread != 0);
    for (U i = 0; i < 6; ++i) {
        __atomic_store_n(&g_present_race_source, allocation, __ATOMIC_RELEASE);
        __atomic_store_n(&g_present_race_invalid, 0, __ATOMIC_RELEASE);
        CHECK(wait_present_flag(&g_present_race_in_call, 1));
        CHECK(destroy_request(0, device, resource, 0, 0) == 0);
        CHECK(wait_present_flag(&g_present_race_invalid, 1));
        __atomic_store_n(&g_present_race_source, 0, __ATOMIC_RELEASE);
        CHECK(wait_present_flag(&g_present_race_in_call, 0));
        check_allocation_invalid(device, allocation);
        if (i + 1 < 6) {
            struct AllocationInfo next = {0};
            next.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
            resource = create_resource_allocation(device, 1, &next);
            allocation = next.allocation;
            lock.allocation = allocation;
            lock.data = 0;
            lock.gpu_va = 0;
            CHECK(NtGdiDdDDILock(&lock) == 0);
            CHECK(lock.data != 0);
            pixels = lock.data;
            for (U j = 0; j < 1280u * 720u; ++j)
                pixels[j] = 0xFF669933u;
        }
    }
    __atomic_store_n(&g_present_race_stop, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_present_race_source, 0, __ATOMIC_RELEASE);
    CHECK(NtWaitForSingleObject(thread, 0, 0) == 0);
    CHECK(__atomic_load_n(&g_present_race_in_call, __ATOMIC_ACQUIRE) == 0);
    CHECK(__atomic_load_n(&g_present_race_calls, __ATOMIC_ACQUIRE) != 0);
    CHECK(__atomic_load_n(&g_present_race_bad_status, __ATOMIC_ACQUIRE) == 0);
    CHECK(NtClose(thread) == 0);
}

static const uint16_t g_present_class[] = {
    0x53, 0x77, 0x61, 0x70, 0x50, 0x72, 0x65, 0x73, 0x65, 0x6e, 0x74, 0
};

static H create_present_window(int32_t x, int32_t y, int32_t w, int32_t h) {
    static int registered;
    if (!registered) {
        struct WndClassEx wc = {0};
        wc.cb_size = sizeof(wc);
        wc.class_name = (H)g_present_class;
        CHECK(NtUserRegisterClassExWOW(&wc, 0, 0, 0, 0, 0) != 0);
        registered = 1;
    }
    static const char class_name[] = "SwapPresent";
    struct LargeString cls = {sizeof(class_name) - 1,
        0x80000000u | sizeof(class_name), class_name};
    H hwnd = NtUserCreateWindowEx(0, (H)&cls, 0, 0, 0x90000000u,
        x, y, w, h, 0, 0, 0, 0);
    CHECK(hwnd != 0);
    NtUserShowWindow(hwnd, 5);
    return hwnd;
}

static void check_windowed_present(U adapter, U device, U context,
    U primary_alloc, U *primary_pixels) {
    H win_blt = create_present_window(700, 24, 64, 64);
    H win_fill = create_present_window(800, 24, 32, 32);
    H win_np = create_present_window(900, 24, 48, 48);

    for (U y = 0; y < 64; ++y) {
        for (U x = 0; x < 64; ++x) {
            U color;
            if (y < 32)
                color = x < 32 ? 0xFF112233u : 0xFF445566u;
            else
                color = x < 32 ? 0xFF778899u : 0xFFAABBCCu;
            primary_pixels[y * 1280u + x] = color;
        }
    }

    static struct Present wp;
    wp.context = context;
    wp.window = win_blt;
    wp.source = primary_alloc;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 64;
    wp.src_rect.bottom = 64;
    wp.present_count = 1;
    wp.flip_interval = 1;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID |
        D3DKMT_PRESENT_PRESENTCOUNTVALID | D3DKMT_PRESENT_ROTATE;
    wp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&wp) == 0);
    CHECK(wp.window == win_blt);
    CHECK(wp.source == primary_alloc);
    CHECK(wp.optimize_for_composition == 0);

    wp.window = win_fill;
    wp.source = 0;
    wp.color = 0xFF3366CCu;
    wp.present_count = 2;
    wp.flags = D3DKMT_PRESENT_COLORFILL;
    wp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&wp) == 0);
    CHECK(wp.optimize_for_composition == 0);

    wp.window = 1;
    wp.source = primary_alloc;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 64;
    wp.src_rect.bottom = 64;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000008u);
    wp.window = 0xdead;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000008u);

    H dead_win = create_present_window(980, 24, 16, 16);
    CHECK(NtUserDestroyWindow(dead_win) != 0);
    wp.window = dead_win;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000008u);
    wp.window = win_blt;

    wp.flags = D3DKMT_PRESENT_FLIP | D3DKMT_PRESENT_SRCRECTVALID;
    wp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    CHECK(wp.optimize_for_composition == 0x7f);
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID |
        D3DKMT_PRESENT_DSTRECTVALID;
    wp.dst_rect.left = 0;
    wp.dst_rect.top = 0;
    wp.dst_rect.right = 10;
    wp.dst_rect.bottom = 10;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_COLORFILL;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.flags = 0;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.flags = D3DKMT_PRESENT_BLT | 0x200u;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.vidpn_source_id = 1;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID |
        D3DKMT_PRESENT_RESTRICTVIDPNSOURCE;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.vidpn_source_id = 0;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.flip_interval = 6;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.flip_interval = 1;
    wp.src_rect.left = -1;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.left = 0;
    wp.src_rect.right = 1281;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.right = 0;
    wp.src_rect.bottom = 10;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.right = 64;
    wp.src_rect.bottom = 64;
    wp.source = 0;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000008u);
    wp.source = primary_alloc;

    wp.window = win_fill;
    wp.flags = D3DKMT_PRESENT_COLORFILL;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.source = 0;
    wp.sub_rect_cnt = 1;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    wp.sub_rect_cnt = 0;
    wp.flags = D3DKMT_PRESENT_COLORFILL | D3DKMT_PRESENT_DSTRECTVALID;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    wp.window = win_blt;

    struct AllocationInfo np_info = {0};
    U np_res = create_resource_allocation(device, 1, &np_info);
    U np_alloc = np_info.allocation;
    struct Lock np_lock = {0};
    np_lock.device = device;
    np_lock.allocation = np_alloc;
    CHECK(NtGdiDdDDILock(&np_lock) == 0);
    CHECK(np_lock.data != 0);
    U *np_pixels = np_lock.data;
    for (U y = 0; y < 48; ++y) {
        for (U x = 0; x < 48; ++x) {
            U color;
            if (y < 24)
                color = x < 24 ? 0xFF102030u : 0xFF405060u;
            else
                color = x < 24 ? 0xFF708090u : 0xFFA0B0C0u;
            np_pixels[y * 48u + x] = color;
        }
    }
    wp.window = win_np;
    wp.source = np_alloc;
    wp.color = 0;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 48;
    wp.src_rect.bottom = 48;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.sub_rect_cnt = 0;
    wp.src_sub_rects = 0;
    wp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&wp) == 0);
    CHECK(wp.optimize_for_composition == 0);

    wp.flags = D3DKMT_PRESENT_BLT;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.src_rect.left = 1;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.left = 0;
    wp.src_rect.right = 0;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.right = 16385;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc000000du);
    wp.src_rect.right = 48;
    static struct PresentRect sub_rect;
    sub_rect.left = 0;
    sub_rect.top = 0;
    sub_rect.right = 47;
    sub_rect.bottom = 48;
    wp.sub_rect_cnt = 1;
    wp.src_sub_rects = &sub_rect;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    sub_rect.right = 48;
    wp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&wp) == 0);
    CHECK(wp.optimize_for_composition == 0);
    wp.sub_rect_cnt = 2;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    wp.sub_rect_cnt = 0;
    wp.src_sub_rects = 0;

    struct CreateDevice win_other_device = {0};
    win_other_device.adapter = adapter;
    CHECK(NtGdiDdDDICreateDevice(&win_other_device) == 0);
    const U win_other_id = win_other_device.device;
    struct AllocationInfo win_other_info = {0};
    win_other_info.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
    U win_other_res = create_resource_allocation(win_other_id, 1,
        &win_other_info);
    CHECK(win_other_res != 0);
    wp.window = win_blt;
    wp.source = win_other_info.allocation;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 64;
    wp.src_rect.bottom = 64;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000008u);
    struct DestroyDevice destroy_win_other = {win_other_id};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_win_other) == 0);

    wp.window = win_np;
    wp.source = np_alloc;
    wp.color = 0;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 48;
    wp.src_rect.bottom = 48;
    wp.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    wp.sub_rect_cnt = 1;
    wp.src_sub_rects = 0;
    wp.optimize_for_composition = 0x5a;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000005u);
    CHECK(wp.optimize_for_composition == 0x5a);
    wp.src_sub_rects = (const struct PresentRect *)(uintptr_t)1;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000005u);
    CHECK(wp.optimize_for_composition == 0x5a);
    wp.sub_rect_cnt = 0;
    wp.src_sub_rects = 0;

    struct AllocationInfo flagged_info = {0};
    flagged_info.flags = 2;
    U flagged_res = create_resource_allocation(device, 1, &flagged_info);
    wp.source = flagged_info.allocation;
    wp.optimize_for_composition = 0x5b;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    CHECK(wp.optimize_for_composition == 0x5b);
    CHECK(destroy_request(0, device, flagged_res, 0, 0) == 0);

    wp.source = np_alloc;
    wp.src_rect.right = 16384;
    wp.src_rect.bottom = 16384;
    wp.optimize_for_composition = 0x5c;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc0000005u);
    CHECK(wp.optimize_for_composition == 0x5c);

    static struct FlipModelPht pht;
    for (U i = 0; i < (U)sizeof(pht); ++i)
        ((uint8_t *)&pht)[i] = 0;
    H surface = 0;
    CHECK(NtCreateCompositionSurfaceHandle(0, 3, &surface) == 0);
    CHECK(surface != 0);
    pht.logical_surface = surface;
    pht.present_count = 1;
    pht.reveal_color[3] = 1.0f;
    pht.rotation = 1;
    pht.source_rect.right = 48;
    pht.source_rect.bottom = 48;
    pht.dest_width = 48;
    pht.dest_height = 48;
    pht.transform[0] = 1.0f;
    pht.transform[3] = 1.0f;
    static struct Present rp;
    for (U i = 0; i < (U)sizeof(rp); ++i)
        ((uint8_t *)&rp)[i] = 0;
    rp.context = context;
    rp.window = win_np;
    rp.source = np_alloc;
    rp.src_rect.left = 0;
    rp.src_rect.top = 0;
    rp.src_rect.right = 48;
    rp.src_rect.bottom = 48;
    rp.present_count = 2;
    rp.flip_interval = 1;
    rp.flags = D3DKMT_PRESENT_REDIRECTEDFLIP |
        D3DKMT_PRESENT_SRCRECTVALID;
    rp.present_history_token.model = 2;
    rp.present_history_token.token_size = 0;
    rp.present_history_token.composition_binding_id = 0;
    for (U i = 0; i < (U)sizeof(pht); ++i)
        rp.present_history_token.token[i] = ((const uint8_t *)&pht)[i];
    rp.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&rp) == 0);
    CHECK(rp.optimize_for_composition == 0);
    CHECK(!NtClose(surface));

    struct AllocationInfo bad_primary_info = {0};
    bad_primary_info.vidpn_source_id = 1;
    bad_primary_info.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
    U bad_primary_res = create_resource_allocation(device, 1,
        &bad_primary_info);
    wp.window = win_blt;
    wp.source = bad_primary_info.allocation;
    wp.src_rect.left = 0;
    wp.src_rect.top = 0;
    wp.src_rect.right = 64;
    wp.src_rect.bottom = 64;
    wp.optimize_for_composition = 0x5d;
    CHECK(NtGdiDdDDIPresent(&wp) == 0xc00000bbu);
    CHECK(wp.optimize_for_composition == 0x5d);
    CHECK(destroy_request(0, device, bad_primary_res, 0, 0) == 0);
    CHECK(destroy_request(0, device, np_res, 0, 0) == 0);
}

static struct CreateSynchronizationObject make_sync_request(U device, U type,
    U flags) {
    struct CreateSynchronizationObject req = {0};
    req.device = device;
    req.pad0 = 0xdeadbeefu;
    req.info.type = type;
    req.info.flags = flags;
    req.info.shared_handle = 0xdeadbeefu;
    req.sync_object = 0xdeadbeefu;
    return req;
}

static void check_sync_preserved(const struct CreateSynchronizationObject *after,
    const uint8_t *before) {
    const uint8_t *bytes = (const uint8_t *)after;
    const size_t shared_off = offsetof(struct CreateSynchronizationObject, info) +
        offsetof(struct SynchronizationObjectInfo2, shared_handle);
    const size_t sync_off =
        offsetof(struct CreateSynchronizationObject, sync_object);
    for (size_t i = 0; i < sizeof(*after); ++i) {
        if (i >= shared_off && i < shared_off + sizeof(U))
            continue;
        if (i >= sync_off && i < sync_off + sizeof(U))
            continue;
        CHECK(bytes[i] == before[i]);
    }
}

static U create_sync(U device, U type, U flags, U *shared_out) {
    struct CreateSynchronizationObject req = make_sync_request(device, type,
        flags);
    if (type == D3DDDI_SYNC_TYPE_SEMAPHORE) {
        req.info.u.semaphore.max_count = 4;
        req.info.u.semaphore.initial_count = 2;
    } else if (type == D3DDDI_SYNC_TYPE_FENCE) {
        req.info.u.fence.fence_value = UINT64_C(0x1122334455667788);
    } else if (type == D3DDDI_SYNC_TYPE_MUTEX) {
        req.info.u.mutex.initial_state = 1;
    }
    CHECK(NtGdiDdDDICreateSynchronizationObject(&req) == 0);
    CHECK(req.sync_object != 0);
    if (shared_out)
        *shared_out = req.info.shared_handle;
    return req.sync_object;
}

static void check_configure_shared_resource(U adapter, U device,
    void *readonly_page) {
    struct CreateAllocation alloc = {0};
    alloc.device = device;
    alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    CHECK(NtGdiDdDDICreateAllocation(&alloc) == 0);
    CHECK(alloc.resource != 0);
    const U resource = alloc.resource;

    CHECK(NtGdiDdDDIConfigureSharedResource(0) == 0xc000000du);
    CHECK(NtGdiDdDDIConfigureSharedResource(
        (struct ConfigureSharedResource *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIConfigureSharedResource(
        (struct ConfigureSharedResource *)readonly_page) == 0xc000000du);

    struct ConfigureSharedResource cfg = {0};
    cfg.device = device;
    cfg.resource = resource;
    cfg.is_dwm = 0;
    cfg.process = &alloc;
    cfg.allow_access = 0;
    struct ConfigureSharedResource bad = cfg;
    bad.is_dwm = 2;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad.is_dwm = 0xff;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad = cfg;
    bad.allow_access = 2;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad.allow_access = 0xff;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad = cfg;
    bad.is_dwm = 0;
    bad.process = 0;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad = cfg;
    bad.resource = 0xdeadbeefu;
    bad.is_dwm = 2;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc000000du, bad);
    bad = cfg;
    bad.resource = 0xdeadbeefu;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);
    bad = cfg;
    bad.device = 0;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);
    bad = cfg;
    bad.device = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);

    uint8_t cfg_before[sizeof(cfg)];
    for (U i = 0; i < sizeof(cfg); ++i)
        cfg_before[i] = ((const uint8_t *)&cfg)[i];
    CHECK(NtGdiDdDDIConfigureSharedResource(&cfg) == 0);
    check_bytes_preserved(&cfg, cfg_before, sizeof(cfg));
    cfg.is_dwm = 1;
    cfg.process = 0;
    cfg.allow_access = 1;
    for (U i = 0; i < sizeof(cfg); ++i)
        cfg_before[i] = ((const uint8_t *)&cfg)[i];
    CHECK(NtGdiDdDDIConfigureSharedResource(&cfg) == 0);
    check_bytes_preserved(&cfg, cfg_before, sizeof(cfg));

    struct CreateDevice other_device = {0};
    other_device.adapter = adapter;
    CHECK(NtGdiDdDDICreateDevice(&other_device) == 0);
    struct CreateAllocation other_alloc = {0};
    other_alloc.device = other_device.device;
    other_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    CHECK(NtGdiDdDDICreateAllocation(&other_alloc) == 0);
    CHECK(other_alloc.resource != 0);
    bad = cfg;
    bad.device = device;
    bad.resource = other_alloc.resource;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);
    bad.device = other_device.device;
    bad.resource = resource;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);
    CHECK(destroy_request(0, other_device.device, other_alloc.resource, 0,
        0) == 0);
    struct DestroyDevice destroy_other = {other_device.device};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_other) == 0);

    CHECK(destroy_request(0, device, resource, 0, 0) == 0);
    bad = cfg;
    bad.device = device;
    bad.resource = resource;
    CHECK_REJECTED(NtGdiDdDDIConfigureSharedResource(&bad), 0xc0000008u, bad);
}

static void check_synchronization_objects(U adapter, U device,
    void *readonly_page) {
    CHECK(NtGdiDdDDICreateSynchronizationObject(0) == 0xc000000du);
    CHECK(NtGdiDdDDICreateSynchronizationObject(
        (struct CreateSynchronizationObject *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDICreateSynchronizationObject(
        (struct CreateSynchronizationObject *)readonly_page) == 0xc0000005u);
    CHECK(NtGdiDdDDIDestroySynchronizationObject(0) == 0xc000000du);
    CHECK(NtGdiDdDDIDestroySynchronizationObject(
        (struct DestroySynchronizationObject *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIDestroySynchronizationObject(
        (struct DestroySynchronizationObject *)readonly_page) == 0xc000000du);

    struct CreateSynchronizationObject req = make_sync_request(device,
        D3DDDI_SYNC_TYPE_MUTEX, 0);
    struct CreateSynchronizationObject bad = req;
    const U bad_flags[] = {0x800u, 0x40000000u, 0xffffffffu,
        D3DDDI_SYNC_FLAG_UNUSED, D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING,
        D3DDDI_SYNC_FLAG_RESERVED0,
        D3DDDI_SYNC_FLAG_RESERVED0 | D3DDDI_SYNC_FLAG_SHARED,
        D3DDDI_SYNC_FLAG_NO_SIGNAL | D3DDDI_SYNC_FLAG_NO_WAIT,
        D3DDDI_SYNC_FLAG_NO_SIGNAL, D3DDDI_SYNC_FLAG_NO_WAIT,
        D3DDDI_SYNC_FLAG_TOP_OF_PIPELINE,
        D3DDDI_SYNC_FLAG_NO_SIGNAL_MAX_VALUE_ON_TDR,
        D3DDDI_SYNC_FLAG_NO_GPU_ACCESS, D3DDDI_SYNC_FLAG_SIGNAL_BY_KMD};
    for (U i = 0; i < sizeof(bad_flags) / sizeof(U); ++i) {
        bad = req;
        bad.info.flags = bad_flags[i];
        CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
            0xc000000du, bad);
    }
    const U not_implemented_flags[] = {D3DDDI_SYNC_FLAG_CROSS_ADAPTER,
        D3DDDI_SYNC_FLAG_UNWAIT_CPU_WAITERS_ONLY_ON_DESTROY,
        D3DDDI_SYNC_FLAG_CROSS_ADAPTER |
            D3DDDI_SYNC_FLAG_UNWAIT_CPU_WAITERS_ONLY_ON_DESTROY};
    for (U i = 0; i < sizeof(not_implemented_flags) / sizeof(U); ++i) {
        bad = req;
        bad.info.flags = not_implemented_flags[i];
        CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
            0xc0000002u, bad);
    }
    bad = req;
    bad.info.flags = D3DDDI_SYNC_FLAG_UNUSED;
    bad.info.type = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc000000du, bad);
    bad = req;
    bad.info.type = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000002u, bad);
    bad.info.type = 4;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000002u, bad);
    bad.info.type = 0xffffffffu;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000002u, bad);
    bad = req;
    bad.info.type = D3DDDI_SYNC_TYPE_SEMAPHORE;
    bad.info.u.semaphore.max_count = 0;
    bad.info.u.semaphore.initial_count = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc000000du, bad);
    bad.info.u.semaphore.max_count = 1;
    bad.info.u.semaphore.initial_count = 2;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc000000du, bad);
    bad.info.u.semaphore.max_count = 0;
    bad.info.u.semaphore.initial_count = 1;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc000000du, bad);

    bad = req;
    bad.device = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000008u, bad);
    bad.device = 0xdead;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000008u, bad);
    bad.info.type = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000002u, bad);
    bad = req;
    bad.device = 0xdead;
    bad.info.type = D3DDDI_SYNC_TYPE_SEMAPHORE;
    bad.info.u.semaphore.max_count = 0;
    bad.info.u.semaphore.initial_count = 0;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc000000du, bad);
    bad = req;
    bad.device = 0xdead;
    bad.info.flags = D3DDDI_SYNC_FLAG_CROSS_ADAPTER;
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&bad),
        0xc0000002u, bad);

    U shared = 0xdeadbeefu;
    req = make_sync_request(device, D3DDDI_SYNC_TYPE_MUTEX, 0);
    req.info.u.mutex.initial_state = 1;
    uint8_t req_before[sizeof(req)];
    for (U i = 0; i < sizeof(req); ++i)
        req_before[i] = ((const uint8_t *)&req)[i];
    CHECK(NtGdiDdDDICreateSynchronizationObject(&req) == 0);
    CHECK(req.device == device);
    CHECK(req.pad0 == 0xdeadbeefu);
    CHECK(req.info.type == D3DDDI_SYNC_TYPE_MUTEX);
    CHECK(req.info.flags == 0);
    CHECK(req.info.u.mutex.initial_state == 1);
    CHECK(req.info.shared_handle == 0);
    CHECK(req.sync_object != 0 && req.sync_object != 0xdeadbeefu);
    check_sync_preserved(&req, req_before);
    const U mutex_sync = req.sync_object;

    U created[10];
    U created_count = 0;
    created[created_count++] = mutex_sync;
    const U types[] = {D3DDDI_SYNC_TYPE_SEMAPHORE, D3DDDI_SYNC_TYPE_FENCE,
        D3DDDI_SYNC_TYPE_MUTEX};
    for (U i = 0; i < sizeof(types) / sizeof(U); ++i) {
        shared = 0xdeadbeefu;
        U handle = create_sync(device, types[i], 0, &shared);
        CHECK(shared == 0);
        created[created_count++] = handle;
    }
    shared = 0xdeadbeefu;
    U legacy_sync = create_sync(device, D3DDDI_SYNC_TYPE_MUTEX,
        D3DDDI_SYNC_FLAG_SHARED, &shared);
    CHECK(shared != 0 && shared != legacy_sync);
    const U legacy_shared_handle = shared;
    created[created_count++] = legacy_sync;
    shared = 0xdeadbeefu;
    U legacy_sync2 = create_sync(device, D3DDDI_SYNC_TYPE_SEMAPHORE,
        D3DDDI_SYNC_FLAG_SHARED, &shared);
    CHECK(shared != 0 && shared != legacy_sync2 && shared != legacy_shared_handle);
    created[created_count++] = legacy_sync2;
    shared = 0xdeadbeefu;
    U nt_shared_sync = create_sync(device, D3DDDI_SYNC_TYPE_FENCE,
        D3DDDI_SYNC_FLAG_SHARED | D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING,
        &shared);
    CHECK(shared == 0);
    created[created_count++] = nt_shared_sync;
    shared = 0xdeadbeefu;
    U reserved_sync = create_sync(device, D3DDDI_SYNC_TYPE_MUTEX,
        D3DDDI_SYNC_FLAG_SHARED | D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING |
            D3DDDI_SYNC_FLAG_RESERVED0, &shared);
    CHECK(shared == 0);
    created[created_count++] = reserved_sync;
    for (U i = 0; i < created_count; ++i) {
        CHECK(created[i] != 0);
        for (U j = 0; j < i; ++j)
            CHECK(created[i] != created[j]);
    }

    struct DestroySynchronizationObject destroy = {0};
    CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&destroy),
        0xc000000du, destroy);
    destroy.sync_object = 0xdeadbeefu;
    CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&destroy),
        0xc000000du, destroy);
    destroy.sync_object = mutex_sync;
    CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy) == 0);
    CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&destroy),
        0xc000000du, destroy);
    for (U i = 1; i < created_count; ++i) {
        destroy.sync_object = created[i];
        CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy) == 0);
        CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&destroy),
            0xc000000du, destroy);
    }
    U fresh_sync = create_sync(device, D3DDDI_SYNC_TYPE_FENCE, 0, &shared);
    CHECK(shared == 0);
    CHECK(fresh_sync != mutex_sync);
    destroy.sync_object = fresh_sync;
    CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy) == 0);

    struct CreateDevice temp_device = {0};
    temp_device.adapter = adapter;
    CHECK(NtGdiDdDDICreateDevice(&temp_device) == 0);
    U temp_shared = 0xdeadbeefu;
    U stale_sync = create_sync(temp_device.device,
        D3DDDI_SYNC_TYPE_FENCE,
        D3DDDI_SYNC_FLAG_SHARED | D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING,
        &temp_shared);
    CHECK(temp_shared == 0);
    CHECK(stale_sync != 0);
    struct DestroyDevice destroy_temp = {temp_device.device};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_temp) == 0);
    destroy.sync_object = stale_sync;
    CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&destroy),
        0xc000000du, destroy);
    struct CreateSynchronizationObject dead_req = make_sync_request(
        temp_device.device, D3DDDI_SYNC_TYPE_MUTEX, 0);
    CHECK_REJECTED(NtGdiDdDDICreateSynchronizationObject(&dead_req),
        0xc0000008u, dead_req);
}

struct ShareOut {
    H handle;
    uint8_t tail[8];
};

static void init_share_out(struct ShareOut *out) {
    out->handle = UINT64_C(0x1122334455667788);
    for (U i = 0; i < sizeof(out->tail); ++i)
        out->tail[i] = (uint8_t)(0xa0 + i);
}

static void check_share_rejected(U count, const U *handles, const void *attr,
    U access, U expected) {
    struct ShareOut out;
    init_share_out(&out);
    uint8_t tail[sizeof(out.tail)];
    for (U i = 0; i < sizeof(tail); ++i)
        tail[i] = out.tail[i];
    CHECK(NtGdiDdDDIShareObjects(count, handles, attr, access,
        &out.handle) == expected);
    CHECK(out.handle == UINT64_C(0x1122334455667788));
    check_bytes_preserved(out.tail, tail, sizeof(tail));
}

static H share_success(U handle, const void *attr, U access) {
    struct ShareOut out;
    init_share_out(&out);
    uint8_t tail[sizeof(out.tail)];
    for (U i = 0; i < sizeof(tail); ++i)
        tail[i] = out.tail[i];
    U handles[1] = {handle};
    CHECK(NtGdiDdDDIShareObjects(1, handles, attr, access, &out.handle) == 0);
    CHECK(out.handle != 0);
    CHECK(out.handle != UINT64_C(0x1122334455667788));
    check_bytes_preserved(out.tail, tail, sizeof(tail));
    return out.handle;
}

static void check_share_objects(U adapter, U device, void *readonly_page) {
    U shared = 0xdeadbeefu;
    U shared_sync = create_sync(device, D3DDDI_SYNC_TYPE_MUTEX,
        D3DDDI_SYNC_FLAG_SHARED | D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING,
        &shared);
    CHECK(shared == 0);
    shared = 0xdeadbeefu;
    U legacy_sync = create_sync(device, D3DDDI_SYNC_TYPE_SEMAPHORE,
        D3DDDI_SYNC_FLAG_SHARED, &shared);
    CHECK(shared != 0 && shared != legacy_sync);
    U plain_sync = create_sync(device, D3DDDI_SYNC_TYPE_FENCE, 0, &shared);
    CHECK(shared == 0);

    struct CreateAllocation shared_alloc = {0};
    shared_alloc.device = device;
    shared_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
        D3DKMT_CREATEALLOCATION_CREATE_SHARED |
        D3DKMT_CREATEALLOCATION_NT_SECURITY_SHARING;
    CHECK(NtGdiDdDDICreateAllocation(&shared_alloc) == 0);
    CHECK(shared_alloc.resource != 0);
    CHECK(shared_alloc.global_share == 0);
    const U shared_res = shared_alloc.resource;

    struct CreateAllocation legacy_alloc = {0};
    legacy_alloc.device = device;
    legacy_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
        D3DKMT_CREATEALLOCATION_CREATE_SHARED;
    CHECK(NtGdiDdDDICreateAllocation(&legacy_alloc) == 0);
    CHECK(legacy_alloc.resource != 0);
    CHECK(legacy_alloc.global_share != 0);
    const U legacy_res = legacy_alloc.resource;

    struct CreateAllocation plain_alloc = {0};
    plain_alloc.device = device;
    plain_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    CHECK(NtGdiDdDDICreateAllocation(&plain_alloc) == 0);
    CHECK(plain_alloc.resource != 0);
    CHECK(plain_alloc.global_share == 0);
    const U plain_res = plain_alloc.resource;

    const U shared_sync_handle[1] = {shared_sync};
    const U legacy_sync_handle[1] = {legacy_sync};
    const U plain_sync_handle[1] = {plain_sync};
    const U shared_res_handle[1] = {shared_res};
    const U legacy_res_handle[1] = {legacy_res};
    const U plain_res_handle[1] = {plain_res};

    CHECK(NtGdiDdDDIShareObjects(1, 0, 0, 0, 0) == 0xc000000du);
    CHECK(NtGdiDdDDIShareObjects(1, shared_sync_handle, 0, 0, 0) ==
        0xc000000du);
    CHECK(NtGdiDdDDIShareObjects(1, shared_sync_handle, 0, 0,
        (H *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIShareObjects(1, shared_sync_handle, 0, 0,
        (H *)readonly_page) == 0xc0000005u);
    check_share_rejected(0, shared_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(2, shared_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(4, shared_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(1, (const U *)(uintptr_t)1, 0, 0, 0xc0000005u);
    check_share_rejected(1, (const U *)readonly_page, 0, 0, 0xc000000du);
    check_share_rejected(1, shared_sync_handle, (const void *)(uintptr_t)1,
        0, 0xc0000005u);

    U three_handles[3] = {shared_sync, shared_res, plain_sync};
    check_share_rejected(3, three_handles, 0, 0, 0xc0000002u);
    check_share_rejected(3, (const U *)(uintptr_t)1, 0, 0, 0xc0000005u);
    check_share_rejected(3, three_handles, (const void *)(uintptr_t)1, 0,
        0xc0000005u);
    CHECK(NtGdiDdDDIShareObjects(3, three_handles, 0, 0,
        (H *)readonly_page) == 0xc0000005u);

    check_share_rejected(1, legacy_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(1, plain_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(1, legacy_res_handle, 0, 0, 0xc000000du);
    check_share_rejected(1, plain_res_handle, 0, 0, 0xc000000du);

    uint8_t share_attr[48];
    for (U i = 0; i < sizeof(share_attr); ++i)
        share_attr[i] = (uint8_t)(0x80 + i);
    H nt_sync1 = share_success(shared_sync, 0, 0);
    CHECK(NtClose(nt_sync1) == 0);
    CHECK(NtClose(nt_sync1) == 0xc0000008u);
    H nt_sync2 = share_success(shared_sync, share_attr, 0x1f0003u);
    CHECK(nt_sync2 != nt_sync1);
    CHECK(NtClose(nt_sync2) == 0);
    H nt_res = share_success(shared_res, share_attr, 0);
    CHECK(NtClose(nt_res) == 0);

    struct DestroySynchronizationObject destroy_sync = {shared_sync};
    CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy_sync) == 0);
    check_share_rejected(1, shared_sync_handle, 0, 0, 0xc000000du);
    CHECK(destroy_request(0, device, shared_res, 0, 0) == 0);
    check_share_rejected(1, shared_res_handle, 0, 0, 0xc000000du);

    destroy_sync.sync_object = legacy_sync;
    CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy_sync) == 0);
    destroy_sync.sync_object = plain_sync;
    CHECK(NtGdiDdDDIDestroySynchronizationObject(&destroy_sync) == 0);
    CHECK(destroy_request(0, device, legacy_res, 0, 0) == 0);
    CHECK(destroy_request(0, device, plain_res, 0, 0) == 0);

    struct CreateDevice temp_device = {0};
    temp_device.adapter = adapter;
    CHECK(NtGdiDdDDICreateDevice(&temp_device) == 0);
    U temp_shared = 0xdeadbeefu;
    U temp_sync = create_sync(temp_device.device,
        D3DDDI_SYNC_TYPE_FENCE,
        D3DDDI_SYNC_FLAG_SHARED | D3DDDI_SYNC_FLAG_NT_SECURITY_SHARING,
        &temp_shared);
    CHECK(temp_shared == 0);
    struct CreateAllocation temp_alloc = {0};
    temp_alloc.device = temp_device.device;
    temp_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
        D3DKMT_CREATEALLOCATION_CREATE_SHARED |
        D3DKMT_CREATEALLOCATION_NT_SECURITY_SHARING;
    CHECK(NtGdiDdDDICreateAllocation(&temp_alloc) == 0);
    CHECK(temp_alloc.resource != 0 && temp_alloc.global_share == 0);
    const U temp_res = temp_alloc.resource;
    const U temp_sync_handle[1] = {temp_sync};
    const U temp_res_handle[1] = {temp_res};
    struct DestroyDevice destroy_temp = {temp_device.device};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_temp) == 0);
    check_share_rejected(1, temp_sync_handle, 0, 0, 0xc000000du);
    check_share_rejected(1, temp_res_handle, 0, 0, 0xc000000du);
    struct DestroySynchronizationObject stale_sync = {temp_sync};
    CHECK_REJECTED(NtGdiDdDDIDestroySynchronizationObject(&stale_sync),
        0xc000000du, stale_sync);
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
    for (uint64_t filter = 1; filter <= 7; ++filter) {
        enum3.filter = filter;
        enum3.count = 1;
        CHECK(NtDxgkEnumAdapters3(&enum3) == 0);
        CHECK(enum3.count == 1 && adapters3[0].adapter != 0);
    }
    enum3.filter = 8;
    CHECK(NtDxgkEnumAdapters3(&enum3) == 0xc000000du);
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
    struct {
        struct AdapterType info;
        U tail;
    } render_adapter_type = {{0xdeadbeefu}, 0xdeadbeefu};
    query.type = KMTQAITYPE_ADAPTERTYPE_RENDER;
    query.data = &render_adapter_type;
    query.data_size = sizeof(render_adapter_type.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(render_adapter_type.info.value == 0x105u);
    CHECK(render_adapter_type.tail == 0xdeadbeefu);
    render_adapter_type.info.value = 0xdeadbeefu;
    query.data_size = sizeof(render_adapter_type);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(render_adapter_type.info.value == 0x105u);
    CHECK(render_adapter_type.tail == 0xdeadbeefu);
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(render_adapter_type.info) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(render_adapter_type.info);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.type = KMTQAITYPE_WDDM_3_0_CAPS;
    struct {
        struct Wddm30Caps info;
        U tail;
    } wddm30_caps = {{0}, 0xdeadbeefu};
    wddm30_caps.info.value = UINT32_MAX;
    query.data = &wddm30_caps;
    query.data_size = sizeof(wddm30_caps.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm30_caps.info.value == 0);
    CHECK(wddm30_caps.info.hw_flip_queue_support_state == 0);
    CHECK(wddm30_caps.info.hw_flip_queue_enabled == 0);
    CHECK(wddm30_caps.info.displayable_supported == 0);
    CHECK(wddm30_caps.info.reserved == 0);
    CHECK(wddm30_caps.tail == 0xdeadbeefu);
    wddm30_caps.info.value = UINT32_MAX;
    query.data_size = sizeof(wddm30_caps);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm30_caps.info.value == 0);
    CHECK(wddm30_caps.tail == 0xdeadbeefu);
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(wddm30_caps.info) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(wddm30_caps.info);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = &wddm30_caps;

    struct {
        struct NodeMetadata info;
        uint64_t tail;
    } node_metadata;
    for (U i = 0; i < sizeof(node_metadata); ++i)
        ((uint8_t *)&node_metadata)[i] = 0xa5;
    node_metadata.info.node_ordinal_and_adapter_index = 0;
    node_metadata.tail = UINT64_C(0xdeadbeefdeadbeef);
    query.type = KMTQAITYPE_NODEMETADATA;
    query.data = &node_metadata.info;
    query.data_size = sizeof(node_metadata.info);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(node_metadata.info.node_ordinal_and_adapter_index == 0);
    CHECK(node_metadata.info.engine_type == DXGK_ENGINE_TYPE_3D);
    for (U i = 0; i < 32; ++i)
        CHECK(node_metadata.info.friendly_name[i] == 0);
    CHECK(node_metadata.info.flags == 0);
    CHECK(node_metadata.info.gpu_mmu_supported == 0);
    CHECK(node_metadata.info.io_mmu_supported == 0);
    CHECK(node_metadata.tail == UINT64_C(0xdeadbeefdeadbeef));
    for (U i = 0; i < sizeof(node_metadata); ++i)
        ((uint8_t *)&node_metadata)[i] = 0xa5;
    node_metadata.info.node_ordinal_and_adapter_index = 0;
    node_metadata.tail = UINT64_C(0xdeadbeefdeadbeef);
    query.data = &node_metadata;
    query.data_size = sizeof(node_metadata);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(node_metadata.info.engine_type == DXGK_ENGINE_TYPE_3D);
    CHECK(node_metadata.info.flags == 0);
    CHECK(node_metadata.info.gpu_mmu_supported == 0);
    CHECK(node_metadata.info.io_mmu_supported == 0);
    CHECK(node_metadata.tail == UINT64_C(0xdeadbeefdeadbeef));
    const U bad_node_indices[] = {1u, 1u << 16, (1u << 16) | 1u, UINT32_MAX};
    for (U i = 0; i < sizeof(bad_node_indices) / sizeof(U); ++i) {
        uint8_t node_before[sizeof(node_metadata)];
        for (U j = 0; j < sizeof(node_metadata); ++j)
            ((uint8_t *)&node_metadata)[j] = (uint8_t)(j * 5 + 0x11);
        node_metadata.info.node_ordinal_and_adapter_index = bad_node_indices[i];
        for (U j = 0; j < sizeof(node_metadata); ++j)
            node_before[j] = ((const uint8_t *)&node_metadata)[j];
        query.data = &node_metadata;
        query.data_size = sizeof(node_metadata.info);
        check_rejected_query(&query, 0xc000000du, &node_metadata, node_before,
            sizeof(node_metadata));
    }
    query.data = &node_metadata;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = 77;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(node_metadata.info) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = sizeof(node_metadata.info);
    query.adapter = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000008u);
    query.adapter = open.adapter;
    query.data = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc000000du);
    query.data = &node_metadata;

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

    query.adapter = open.adapter;
    U driver_update = 0xdeadbeefu;
    query.type = KMTQAITYPE_CHECKDRIVERUPDATESTATUS;
    query.data = &driver_update;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(driver_update == 0xdeadbeefu);
    query.data_size = sizeof(U) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(driver_update == 0xdeadbeefu);
    query.data_size = sizeof(U);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(driver_update == 0);
    struct {
        U info;
        U tail;
    } update_buffer = {0xdeadbeefu, 0xdeadbeefu};
    query.data = &update_buffer;
    query.data_size = sizeof(update_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(update_buffer.info == 0);
    CHECK(update_buffer.tail == 0xdeadbeefu);

    struct Wddm13Caps wddm13;
    wddm13.value = 0xdeadbeefu;
    query.type = KMTQAITYPE_WDDM_1_3_CAPS;
    query.data = &wddm13;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(wddm13.value == 0xdeadbeefu);
    query.data_size = sizeof(wddm13) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(wddm13.value == 0xdeadbeefu);
    query.data_size = sizeof(wddm13);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm13.value == 0x20u);
    CHECK(wddm13.support_miracast == 0);
    CHECK(wddm13.is_hybrid_integrated_gpu == 0);
    CHECK(wddm13.is_hybrid_discrete_gpu == 0);
    CHECK(wddm13.support_power_management_pstates == 0);
    CHECK(wddm13.support_virtual_modes == 0);
    CHECK(wddm13.support_cross_adapter_resource == 1);
    CHECK(wddm13.reserved == 0);
    struct {
        struct Wddm13Caps info;
        U tail;
    } wddm13_buffer;
    wddm13_buffer.info.value = 0xdeadbeefu;
    wddm13_buffer.tail = 0xdeadbeefu;
    query.data = &wddm13_buffer;
    query.data_size = sizeof(wddm13_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm13_buffer.info.value == 0x20u);
    CHECK(wddm13_buffer.info.support_cross_adapter_resource == 1);
    CHECK(wddm13_buffer.tail == 0xdeadbeefu);

    struct Xbox xbox;
    xbox.is_xbox = -1;
    query.type = KMTQAITYPE_XBOX;
    query.data = &xbox;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(xbox.is_xbox == -1);
    query.data_size = sizeof(xbox) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(xbox.is_xbox == -1);
    query.data_size = sizeof(xbox);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(xbox.is_xbox == 0);
    struct {
        struct Xbox info;
        U tail;
    } xbox_buffer;
    xbox_buffer.info.is_xbox = -1;
    xbox_buffer.tail = 0xdeadbeefu;
    query.data = &xbox_buffer;
    query.data_size = sizeof(xbox_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(xbox_buffer.info.is_xbox == 0);
    CHECK(xbox_buffer.tail == 0xdeadbeefu);

    struct Paravirtualization paravirt;
    paravirt.secure_container = 0xff;
    query.type = KMTQAITYPE_PARAVIRTUALIZATION_RENDER;
    query.data = &paravirt;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(paravirt.secure_container == 0xff);
    query.data_size = sizeof(paravirt) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(paravirt.secure_container == 0xff);
    query.data_size = sizeof(paravirt);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(paravirt.secure_container == 0);
    struct {
        struct Paravirtualization info;
        uint8_t tail[7];
    } paravirt_buffer;
    paravirt_buffer.info.secure_container = 0xff;
    for (U i = 0; i < 7; ++i)
        paravirt_buffer.tail[i] = 0xa5;
    query.data = &paravirt_buffer;
    query.data_size = sizeof(paravirt_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(paravirt_buffer.info.secure_container == 0);
    for (U i = 0; i < 7; ++i)
        CHECK(paravirt_buffer.tail[i] == 0xa5);

    struct CrossAdapterResourceSupport cross;
    cross.support_tier = 0xdeadbeefu;
    query.type = KMTQAITYPE_CROSSADAPTERRESOURCE_SUPPORT;
    query.data = &cross;
    query.data_size = 0;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(cross.support_tier == 0xdeadbeefu);
    query.data_size = sizeof(cross) - 1;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    CHECK(cross.support_tier == 0xdeadbeefu);
    query.data_size = sizeof(cross);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(cross.support_tier ==
        D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_TEXTURE);
    struct {
        struct CrossAdapterResourceSupport info;
        U tail;
    } cross_buffer;
    cross_buffer.info.support_tier = D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_NONE;
    cross_buffer.tail = 0xdeadbeefu;
    query.data = &cross_buffer;
    query.data_size = sizeof(cross_buffer);
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(cross_buffer.info.support_tier ==
        D3DKMT_CROSSADAPTERRESOURCE_SUPPORT_TIER_TEXTURE);
    CHECK(cross_buffer.tail == 0xdeadbeefu);

    const struct {
        U type;
        U size;
    } supported_queries[] = {
        {KMTQAITYPE_DRIVERVERSION, sizeof(struct DriverVersion)},
        {KMTQAITYPE_WDDM_1_2_CAPS, sizeof(struct Wddm12Caps)},
        {KMTQAITYPE_UMD_DRIVER_VERSION, sizeof(struct UmdDriverVersion)},
        {KMTQAITYPE_DRIVERVERSION_RENDER, sizeof(U)},
        {KMTQAITYPE_QUERY_ADAPTER_UNIQUE_GUID, sizeof(struct AdapterUniqueGuid)},
        {KMTQAITYPE_CHECKDRIVERUPDATESTATUS, sizeof(U)},
        {KMTQAITYPE_WDDM_1_3_CAPS, sizeof(struct Wddm13Caps)},
        {KMTQAITYPE_XBOX, sizeof(struct Xbox)},
        {KMTQAITYPE_PARAVIRTUALIZATION_RENDER,
            sizeof(struct Paravirtualization)},
        {KMTQAITYPE_CROSSADAPTERRESOURCE_SUPPORT,
            sizeof(struct CrossAdapterResourceSupport)},
        {KMTQAITYPE_NODEMETADATA, sizeof(struct NodeMetadata)},
        {KMTQAITYPE_QUERYREGISTRY, sizeof(struct QueryRegistryInfo)},
        {KMTQAITYPE_ADAPTERTYPE_RENDER, sizeof(struct AdapterType)},
        {KMTQAITYPE_WDDM_3_0_CAPS, sizeof(struct Wddm30Caps)}
    };
    uint64_t supported_buffer[(sizeof(struct QueryRegistryInfo) + 24) / 8];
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

    U umd_priv[3] = {0xffffffffu, 0xffffffffu, 0xffffffffu};
    query.adapter = open.adapter;
    query.type = KMTQAITYPE_UMDRIVERPRIVATE;
    query.data = umd_priv;
    query.data_size = 4;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0xc0000023u);
    query.data_size = 8;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(umd_priv[0] == 2u && umd_priv[1] == 0x3200u && umd_priv[2] == 0xffffffffu);
    query.data_size = 12;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(umd_priv[0] == 2u && umd_priv[1] == 0x3200u && umd_priv[2] == 1u);
    U wddm20_caps = 0xffffffffu;
    query.type = 24u;
    query.data = &wddm20_caps;
    query.data_size = 4;
    CHECK(NtGdiDdDDIQueryAdapterInfo(&query) == 0);
    CHECK(wddm20_caps == 0x33u);

    const struct {
        U type;
        U size;
    } unsupported_queries[] = {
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
            check_rejected_query(&query, 0xc0000034u, &registry, registry_before,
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

    struct CreateDevice create_device = {0};
    create_device.adapter = open.adapter;
    create_device.flags = 0;
    create_device.device = 0xdeadbeefu;
    create_device.command_buffer = (void *)(uintptr_t)0xdeadbeef;
    create_device.command_buffer_size = 0xdeadbeefu;
    create_device.allocation_list = (void *)(uintptr_t)0xdeadbeef;
    create_device.allocation_list_size = 0xdeadbeefu;
    create_device.patch_location_list = (void *)(uintptr_t)0xdeadbeef;
    create_device.patch_location_size = 0xdeadbeefu;
    CHECK(NtGdiDdDDICreateDevice(&create_device) == 0);
    CHECK(create_device.adapter == open.adapter);
    CHECK(create_device.flags == 0);
    CHECK(create_device.device != 0);
    CHECK(create_device.device != 0xdeadbeefu);
    CHECK(create_device.command_buffer != 0);
    CHECK(create_device.command_buffer_size == 0x10000u);
    CHECK(create_device.allocation_list != 0);
    CHECK(create_device.allocation_list_size == 64u);
    CHECK(create_device.patch_location_list != 0);
    CHECK(create_device.patch_location_size == 64u);
    const U device = create_device.device;
    struct CreateDevice bad_device = {0};
    bad_device.adapter = 0;
    CHECK(NtGdiDdDDICreateDevice(&bad_device) == 0xc0000008u);
    bad_device.adapter = 0xdead;
    CHECK(NtGdiDdDDICreateDevice(&bad_device) == 0xc0000008u);
    CHECK(NtGdiDdDDICreateDevice(0) == 0xc000000du);
    CHECK(NtGdiDdDDICreateDevice((struct CreateDevice *)(uintptr_t)1) ==
        0xc0000005u);
    CHECK(NtGdiDdDDICreateDevice((struct CreateDevice *)readonly_page) ==
        0xc0000005u);

    struct CreateContext create_context = {0};
    create_context.device = device;
    create_context.node_ordinal = 0;
    create_context.engine_affinity = 0;
    create_context.flags = 0;
    create_context.client_hint = 11;
    create_context.context = 0xdeadbeefu;
    create_context.command_buffer = (void *)(uintptr_t)0xdeadbeef;
    create_context.command_buffer_size = 0xdeadbeefu;
    create_context.allocation_list = (void *)(uintptr_t)0xdeadbeef;
    create_context.allocation_list_size = 0xdeadbeefu;
    create_context.patch_location_list = (void *)(uintptr_t)0xdeadbeef;
    create_context.patch_location_size = 0xdeadbeefu;
    create_context.command_buffer_va = UINT64_C(0xdeadbeefdeadbeef);
    CHECK(NtGdiDdDDICreateContext(&create_context) == 0);
    CHECK(create_context.device == device);
    CHECK(create_context.node_ordinal == 0);
    CHECK(create_context.engine_affinity == 0);
    CHECK(create_context.flags == 0);
    CHECK(create_context.client_hint == 11);
    CHECK(create_context.context != 0);
    CHECK(create_context.context != 0xdeadbeefu);
    CHECK(create_context.command_buffer != 0);
    CHECK(create_context.command_buffer_size == 0x10000u);
    CHECK(create_context.allocation_list != 0);
    CHECK(create_context.allocation_list_size == 64u);
    CHECK(create_context.patch_location_list != 0);
    CHECK(create_context.patch_location_size == 64u);
    CHECK(create_context.command_buffer_va ==
        (uint64_t)(uintptr_t)create_context.command_buffer);
    const U context = create_context.context;
    struct CreateContext bad_context = {0};
    bad_context.device = 0;
    CHECK(NtGdiDdDDICreateContext(&bad_context) == 0xc0000008u);
    bad_context.device = 0xdead;
    CHECK(NtGdiDdDDICreateContext(&bad_context) == 0xc0000008u);
    CHECK(NtGdiDdDDICreateContext(0) == 0xc000000du);
    CHECK(NtGdiDdDDICreateContext((struct CreateContext *)(uintptr_t)1) ==
        0xc0000005u);
    CHECK(NtGdiDdDDICreateContext((struct CreateContext *)readonly_page) ==
        0xc0000005u);

    uint8_t context_private[16];
    for (U i = 0; i < sizeof(context_private); ++i)
        context_private[i] = (uint8_t)(0x60 + i);
    uint8_t context_private_before[sizeof(context_private)];
    for (U i = 0; i < sizeof(context_private); ++i)
        context_private_before[i] = context_private[i];
    struct CreateContext bad_fields = {0};
    bad_fields.device = device;
    bad_fields.node_ordinal = 0;
    bad_fields.engine_affinity = 0;
    bad_fields.flags = 0;
    bad_fields.private_driver_data = context_private;
    bad_fields.private_driver_size = sizeof(context_private);
    bad_fields.client_hint = 11;
    bad_fields.context = 0xdeadbeefu;
    bad_fields.command_buffer = (void *)(uintptr_t)0xdeadbeef;
    bad_fields.command_buffer_size = 0xdeadbeefu;
    bad_fields.allocation_list = (void *)(uintptr_t)0xdeadbeef;
    bad_fields.allocation_list_size = 0xdeadbeefu;
    bad_fields.patch_location_list = (void *)(uintptr_t)0xdeadbeef;
    bad_fields.patch_location_size = 0xdeadbeefu;
    bad_fields.command_buffer_va = UINT64_C(0xdeadbeefdeadbeef);

    bad_fields.flags = 0x40u;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc000000du,
        bad_fields);
    bad_fields.flags = 0xffffffffu;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc000000du,
        bad_fields);
    bad_fields.flags = 0;
    bad_fields.node_ordinal = 1;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc000000du,
        bad_fields);
    bad_fields.node_ordinal = 0;
    bad_fields.engine_affinity = 2;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc000000du,
        bad_fields);
    bad_fields.engine_affinity = 0;
    bad_fields.client_hint = 20;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc000000du,
        bad_fields);
    bad_fields.client_hint = 11;
    bad_fields.private_driver_size = 8;
    bad_fields.private_driver_data = 0;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc0000005u,
        bad_fields);
    bad_fields.private_driver_data = (void *)(uintptr_t)1;
    bad_fields.private_driver_size = 1;
    CHECK_REJECTED(NtGdiDdDDICreateContext(&bad_fields), 0xc0000005u,
        bad_fields);
    bad_fields.private_driver_data = context_private;
    bad_fields.private_driver_size = sizeof(context_private);
    check_bytes_preserved(context_private, context_private_before,
        sizeof(context_private));

    uint8_t escape_data[16];
    for (U i = 0; i < sizeof(escape_data); ++i)
        escape_data[i] = (uint8_t)(0x40 + i);
    struct Escape escape = {0};
    escape.adapter = open.adapter;
    escape.device = device;
    escape.type = 0;
    escape.flags = 0;
    escape.private_driver_data = escape_data;
    escape.private_driver_data_size = sizeof(escape_data);
    escape.context = context;
    CHECK(NtGdiDdDDIEscape(&escape) == 0);
    CHECK(escape.adapter == open.adapter);
    CHECK(escape.device == device);
    CHECK(escape.type == 0);
    CHECK(escape.flags == 0);
    CHECK(escape.private_driver_data == escape_data);
    CHECK(escape.private_driver_data_size == sizeof(escape_data));
    CHECK(escape.context == context);
    for (U i = 0; i < sizeof(escape_data); ++i)
        CHECK(escape_data[i] == (uint8_t)(0x40 + i));
    CHECK(NtGdiDdDDIEscape(0) == 0xc000000du);
    CHECK(NtGdiDdDDIEscape((struct Escape *)(uintptr_t)1) == 0xc0000005u);

    uint8_t escape_data_before[sizeof(escape_data)];
    for (U i = 0; i < sizeof(escape_data); ++i)
        escape_data_before[i] = escape_data[i];
    struct Escape escape_bad = escape;

    escape_bad.adapter = 0;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000008u, escape_bad);
    escape_bad.adapter = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000008u, escape_bad);
    escape_bad = escape;
    escape_bad.device = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000008u, escape_bad);
    escape_bad = escape;
    escape_bad.device = 0;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad = escape;
    escape_bad.context = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000008u, escape_bad);
    escape_bad = escape;
    escape_bad.flags = 0x10u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad.flags = 0x20u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad.flags = 0x100u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad.flags = 0xffffffffu;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad = escape;
    escape_bad.type = 1u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc00000bbu, escape_bad);
    escape_bad.type = 1024u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc00000bbu, escape_bad);
    escape_bad.type = 7u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad.type = 1032u;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad.type = 0xffffffffu;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc000000du, escape_bad);
    escape_bad = escape;
    escape_bad.private_driver_data = 0;
    escape_bad.private_driver_data_size = sizeof(escape_data);
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000005u, escape_bad);
    escape_bad.private_driver_data = (void *)(uintptr_t)1;
    escape_bad.private_driver_data_size = 1;
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000005u, escape_bad);
    escape_bad.private_driver_data = readonly_page;
    escape_bad.private_driver_data_size = sizeof(escape_data);
    CHECK_REJECTED(NtGdiDdDDIEscape(&escape_bad), 0xc0000005u, escape_bad);
    escape_bad = escape;
    escape_bad.context = 0;
    escape_bad.private_driver_data = (void *)(uintptr_t)1;
    escape_bad.private_driver_data_size = 0;
    CHECK(NtGdiDdDDIEscape(&escape_bad) == 0);
    CHECK(escape_bad.context == 0);
    CHECK(escape_bad.private_driver_data == (void *)(uintptr_t)1);
    CHECK(escape_bad.private_driver_data_size == 0);
    check_bytes_preserved(escape_data, escape_data_before,
        sizeof(escape_data));

    struct CreateAllocation create_alloc = {0};
    create_alloc.device = device;
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 0;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.device == device);
    CHECK(create_alloc.resource != 0);
    CHECK(create_alloc.resource != 0x1234u);
    CHECK(create_alloc.global_share == 0);
    const U first_resource = create_alloc.resource;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource != 0);
    CHECK(create_alloc.resource != first_resource);
    CHECK(create_alloc.global_share == 0);
    const U second_resource = create_alloc.resource;
    CHECK(destroy_request(0, device, first_resource, 0, 0) == 0);
    CHECK(destroy_request(0, device, second_resource, 0, 0) == 0);

    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
        D3DKMT_CREATEALLOCATION_CREATE_SHARED;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource != 0);
    CHECK(create_alloc.resource != 0x1234u);
    CHECK(create_alloc.global_share != 0);
    CHECK(create_alloc.global_share != 0x5678u);
    CHECK(create_alloc.resource != create_alloc.global_share);
    const U shared_resource1 = create_alloc.resource;
    const U shared_handle1 = create_alloc.global_share;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource != 0);
    CHECK(create_alloc.resource != shared_resource1);
    CHECK(create_alloc.global_share != 0);
    CHECK(create_alloc.global_share != shared_handle1);
    CHECK(create_alloc.global_share != 0x5678u);
    CHECK(create_alloc.resource != create_alloc.global_share);
    const U shared_resource2 = create_alloc.resource;
    CHECK(destroy_request(0, device, shared_resource1, 0, 0) == 0);
    CHECK(destroy_request(0, device, shared_resource2, 0, 0) == 0);

    // CreateShared requires CreateResource.
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_SHARED;
    create_alloc.resource = 0;
    create_alloc.global_share = 0x5678u;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc000000du);
    CHECK(create_alloc.resource == 0);
    CHECK(create_alloc.global_share == 0x5678u);

    // Reserved flag bits are rejected.
    const U reserved_flags[] = {0x400000u, 0x800000u,
        0x80000000u, 0xffffffffu};
    for (U i = 0; i < sizeof(reserved_flags) / sizeof(U); ++i) {
        create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
            reserved_flags[i];
        create_alloc.resource = 0x1234u;
        create_alloc.global_share = 0x5678u;
        CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc000000du);
        CHECK(create_alloc.resource == 0x1234u);
        CHECK(create_alloc.global_share == 0x5678u);
    }

    // Swapchain resource creation flags observed from DXGI are accepted.
    create_alloc.flags = 0x457u;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 0;
    create_alloc.allocation_info = 0;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.flags == 0x457u);
    CHECK(create_alloc.resource != 0 && create_alloc.resource != 0x1234u);
    CHECK(create_alloc.global_share == 0);
    const U swapchain_resource = create_alloc.resource;
    CHECK(destroy_request(0, device, swapchain_resource, 0, 0) == 0);

    // Known public flags that aren't implemented return STATUS_NOT_IMPLEMENTED.
    const U unavailable_flags[] = {0x20u, 0x100u, 0x800u,
        0x4000u, 0x8000u, 0x10000u, 0x20000u, 0x40000u, 0x80000u,
        0x100000u, 0x200000u};
    for (U i = 0; i < sizeof(unavailable_flags) / sizeof(U); ++i) {
        create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
            unavailable_flags[i];
        create_alloc.resource = 0x1234u;
        create_alloc.global_share = 0x5678u;
        CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000002u);
        CHECK(create_alloc.resource == 0x1234u);
        CHECK(create_alloc.global_share == 0x5678u);
    }
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE |
        D3DKMT_CREATEALLOCATION_CREATE_SHARED | 0x20u;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000002u);
    CHECK(create_alloc.resource == 0x1234u);
    CHECK(create_alloc.global_share == 0x5678u);

    // Per-allocation flags use the public Primary/Stereo/reserved layout;
    // invalid flags must reject atomically before any allocation or VMM state.
    struct AllocationInfo flagged_infos[2] = {0};
    flagged_infos[0].allocation = 0xdead1001u;
    flagged_infos[0].flags = 0x4u;
    flagged_infos[1].allocation = 0xdead1002u;
    flagged_infos[1].flags = 0;
    uint8_t flagged_before[sizeof(flagged_infos)];
    for (U i = 0; i < sizeof(flagged_infos); ++i)
        flagged_before[i] = ((const uint8_t *)flagged_infos)[i];
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    create_alloc.private_driver_data = 0;
    create_alloc.private_driver_size = 0;
    create_alloc.resource = 0x1234u;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 2;
    create_alloc.allocation_info = flagged_infos;
    CHECK_REJECTED(NtGdiDdDDICreateAllocation(&create_alloc), 0xc000000du,
        create_alloc);
    check_bytes_preserved(flagged_infos, flagged_before, sizeof(flagged_infos));
    flagged_infos[0].flags = 0;
    flagged_infos[1].flags = 0x80000000u;
    for (U i = 0; i < sizeof(flagged_infos); ++i)
        flagged_before[i] = ((const uint8_t *)flagged_infos)[i];
    CHECK_REJECTED(NtGdiDdDDICreateAllocation(&create_alloc), 0xc000000du,
        create_alloc);
    check_bytes_preserved(flagged_infos, flagged_before, sizeof(flagged_infos));
    CHECK(flagged_infos[0].allocation == 0xdead1001u);
    CHECK(flagged_infos[1].allocation == 0xdead1002u);
    create_alloc.resource = 0;
    create_alloc.global_share = 0;
    create_alloc.num_allocations = 0;
    create_alloc.allocation_info = 0;

    // Flags clear and hResource zero create a stand-alone allocation.
    struct AllocationInfo standalone_info = {0};
    standalone_info.allocation = 0xdead0005u;
    create_alloc.flags = 0;
    create_alloc.resource = 0;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 1;
    create_alloc.allocation_info = &standalone_info;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource == 0);
    CHECK(create_alloc.global_share == 0);
    CHECK(standalone_info.allocation != 0);
    CHECK(standalone_info.allocation != 0xdead0005u);
    const U standalone_allocation = standalone_info.allocation;
    check_allocation_valid(device, standalone_allocation);
    CHECK(destroy_request(0, device, 0, &standalone_allocation, 1) == 0);
    check_allocation_invalid(device, standalone_allocation);

    // A nonzero hResource must name a live resource on this device when
    // CreateResource is clear.
    struct AllocationInfo attach_info = {0};
    attach_info.allocation = 0xdead0005u;
    create_alloc.flags = 0;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 1;
    create_alloc.allocation_info = &attach_info;
    create_alloc.resource = 0xdeadbeefu;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000008u);
    CHECK(create_alloc.resource == 0xdeadbeefu);
    CHECK(create_alloc.global_share == 0x5678u);
    CHECK(attach_info.allocation == 0xdead0005u);

    struct CreateDevice foreign_alloc_device = {0};
    foreign_alloc_device.adapter = open.adapter;
    CHECK(NtGdiDdDDICreateDevice(&foreign_alloc_device) == 0);
    const U foreign_alloc_device_id = foreign_alloc_device.device;
    CHECK(foreign_alloc_device_id != 0 &&
        foreign_alloc_device_id != device);
    struct AllocationInfo foreign_alloc_info = {0};
    const U foreign_alloc_resource = create_resource_allocation(
        foreign_alloc_device_id, 1, &foreign_alloc_info);
    create_alloc.resource = foreign_alloc_resource;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000008u);
    CHECK(create_alloc.resource == foreign_alloc_resource);
    CHECK(create_alloc.global_share == 0x5678u);
    CHECK(attach_info.allocation == 0xdead0005u);
    check_allocation_valid(foreign_alloc_device_id,
        foreign_alloc_info.allocation);
    CHECK(destroy_request(0, foreign_alloc_device_id,
        foreign_alloc_resource, 0, 0) == 0);
    struct DestroyDevice destroy_foreign_alloc_device = {
        foreign_alloc_device_id};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_foreign_alloc_device) == 0);

    struct AllocationInfo base_info = {0};
    const U base_resource = create_resource_allocation(device, 1, &base_info);
    const U base_allocation = base_info.allocation;
    create_alloc.flags = 0;
    create_alloc.resource = base_resource;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 1;
    create_alloc.allocation_info = &attach_info;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource == base_resource);
    CHECK(create_alloc.global_share == 0);
    CHECK(attach_info.allocation != 0);
    CHECK(attach_info.allocation != 0xdead0005u);
    const U attached_allocation = attach_info.allocation;
    check_allocation_valid(device, attached_allocation);
    check_allocation_valid(device, base_allocation);
    CHECK(destroy_request(0, device, base_resource, 0, 0) == 0);
    check_allocation_invalid(device, attached_allocation);
    check_allocation_invalid(device, base_allocation);

    // With CreateResource set, hResource is output-only even if it names a
    // live resource on this device.
    struct AllocationInfo live_info = {0};
    const U live_resource = create_resource_allocation(device, 1, &live_info);
    const U live_allocation = live_info.allocation;
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    create_alloc.resource = live_resource;
    create_alloc.global_share = 0x5678u;
    create_alloc.num_allocations = 0;
    create_alloc.allocation_info = 0;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource != 0);
    CHECK(create_alloc.resource != live_resource);
    CHECK(create_alloc.global_share == 0);
    const U fresh_resource = create_alloc.resource;
    check_allocation_valid(device, live_allocation);
    CHECK(destroy_request(0, device, fresh_resource, 0, 0) == 0);
    check_allocation_valid(device, live_allocation);
    CHECK(destroy_request(0, device, live_resource, 0, 0) == 0);
    check_allocation_invalid(device, live_allocation);

    uint8_t existing_mem[16];
    for (U i = 0; i < sizeof(existing_mem); ++i)
        existing_mem[i] = (uint8_t)(0x80 + i);
    struct AllocationInfo alloc_infos[2] = {0};
    alloc_infos[0].allocation = 0xdead0001u;
    alloc_infos[0].system_mem = 0;
    alloc_infos[0].vidpn_source_id = 0;
    alloc_infos[0].flags = 0;
    alloc_infos[1].allocation = 0xdead0002u;
    alloc_infos[1].system_mem = existing_mem;
    alloc_infos[1].vidpn_source_id = 0;
    alloc_infos[1].flags = 0;
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    create_alloc.resource = 0;
    create_alloc.global_share = 0;
    create_alloc.num_allocations = 2;
    create_alloc.allocation_info = alloc_infos;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0);
    CHECK(create_alloc.resource != 0);
    CHECK(alloc_infos[0].allocation != 0);
    CHECK(alloc_infos[0].allocation != 0xdead0001u);
    CHECK(alloc_infos[1].allocation != 0);
    CHECK(alloc_infos[1].allocation != 0xdead0002u);
    CHECK(alloc_infos[0].allocation != alloc_infos[1].allocation);
    CHECK(alloc_infos[0].system_mem == 0);
    CHECK(alloc_infos[1].system_mem == existing_mem);
    const U allocation0 = alloc_infos[0].allocation;
    const U allocation1 = alloc_infos[1].allocation;
    struct {
        U type;
        U pad;
        uint64_t size;
        U flags;
        U pad2;
    } standard_alloc = {1, 0, 4096, 0, 0};
    struct AllocationInfo standard_infos[2] = {0};
    standard_infos[0].allocation = 0xdead0003u;
    standard_infos[1].allocation = 0xdead0004u;
    standard_infos[1].system_mem = existing_mem;
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE | 0x10000u;
    create_alloc.private_driver_data = &standard_alloc;
    create_alloc.resource = 0;
    create_alloc.global_share = 0;
    create_alloc.num_allocations = 2;
    create_alloc.allocation_info = standard_infos;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000002u);
    CHECK(create_alloc.resource == 0);
    CHECK(standard_infos[0].allocation == 0xdead0003u);
    CHECK(standard_infos[1].allocation == 0xdead0004u);
    CHECK(standard_infos[1].system_mem == existing_mem);
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE | 0x20000u;
    create_alloc.private_driver_data = 0;
    create_alloc.num_allocations = 1;
    create_alloc.allocation_info = standard_infos;
    CHECK(NtGdiDdDDICreateAllocation(&create_alloc) == 0xc0000002u);
    CHECK(create_alloc.resource == 0);
    CHECK(standard_infos[0].allocation == 0xdead0003u);
    create_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    create_alloc.num_allocations = 2;
    create_alloc.allocation_info = alloc_infos;
    struct CreateAllocation bad_alloc = {0};
    bad_alloc.num_allocations = 0;
    bad_alloc.allocation_info = 0;
    bad_alloc.device = 0;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000008u);
    bad_alloc.device = 0xdead;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000008u);
    bad_alloc.device = device;
    bad_alloc.num_allocations = 1;
    bad_alloc.allocation_info = 0;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000005u);
    bad_alloc.allocation_info = (struct AllocationInfo *)(uintptr_t)1;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000005u);
    bad_alloc.allocation_info = (struct AllocationInfo *)readonly_page;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000005u);
    CHECK(NtGdiDdDDICreateAllocation(0) == 0xc000000du);
    CHECK(NtGdiDdDDICreateAllocation(
        (struct CreateAllocation *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDICreateAllocation(
        (struct CreateAllocation *)readonly_page) == 0xc0000005u);

    U pages[1] = {0};
    struct Lock lock = {0};
    lock.device = device;
    lock.allocation = allocation0;
    lock.private_driver_data = 0x11223344u;
    lock.num_pages = 1;
    lock.pages = pages;
    lock.data = (void *)(uintptr_t)0xdeadbeef;
    lock.flags = 0;
    lock.gpu_va = UINT64_C(0xdeadbeefdeadbeef);
    CHECK(NtGdiDdDDILock(&lock) == 0);
    CHECK(lock.device == device);
    CHECK(lock.allocation == allocation0);
    CHECK(lock.private_driver_data == 0x11223344u);
    CHECK(lock.num_pages == 1);
    CHECK(lock.pages == pages);
    CHECK(lock.data != 0);
    CHECK(lock.data != (void *)(uintptr_t)0xdeadbeef);
    CHECK(lock.flags == 0);
    CHECK(lock.gpu_va == (uint64_t)(uintptr_t)lock.data);
    *(volatile uint8_t *)lock.data = 0x5a;
    CHECK(*(volatile const uint8_t *)lock.data == 0x5a);
    lock.allocation = allocation1;
    lock.data = 0;
    lock.gpu_va = 0;
    CHECK(NtGdiDdDDILock(&lock) == 0);
    CHECK(lock.data == existing_mem);
    CHECK(lock.gpu_va == (uint64_t)(uintptr_t)existing_mem);
    for (U i = 0; i < sizeof(existing_mem); ++i)
        CHECK(existing_mem[i] == (uint8_t)(0x80 + i));
    struct Lock bad_lock = {0};
    bad_lock.allocation = 0;
    bad_lock.data = (void *)(uintptr_t)0xdeadbeef;
    bad_lock.gpu_va = UINT64_C(0xdeadbeefdeadbeef);
    CHECK(NtGdiDdDDILock(&bad_lock) == 0xc0000008u);
    CHECK(bad_lock.data == (void *)(uintptr_t)0xdeadbeef);
    CHECK(bad_lock.gpu_va == UINT64_C(0xdeadbeefdeadbeef));
    bad_lock.allocation = 0xdead;
    CHECK(NtGdiDdDDILock(&bad_lock) == 0xc0000008u);
    CHECK(NtGdiDdDDILock(0) == 0xc000000du);
    CHECK(NtGdiDdDDILock((struct Lock *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDILock((struct Lock *)readonly_page) == 0xc0000005u);
    check_allocation_invalid(0, allocation0);
    check_allocation_invalid(0xdead, allocation0);

    U unlock_list[1] = {allocation0};
    struct Unlock unlock = {device, 1, unlock_list};
    CHECK(NtGdiDdDDIUnlock(&unlock) == 0);
    CHECK(unlock.device == device);
    CHECK(unlock.num_allocations == 1);
    CHECK(unlock.allocations == unlock_list);

    CHECK(NtGdiDdDDIUnlock(0) == 0xc000000du);
    CHECK(NtGdiDdDDIUnlock((struct Unlock *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIUnlock((struct Unlock *)readonly_page) == 0xc000000du);
    unlock.device = device;
    unlock.num_allocations = 0;
    unlock.allocations = unlock_list;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc000000du, unlock);
    unlock.device = device;
    unlock.num_allocations = 1;
    unlock.allocations = 0;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000005u, unlock);
    unlock.allocations = (const U *)(uintptr_t)1;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000005u, unlock);
    unlock.device = 0;
    unlock.allocations = unlock_list;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000008u, unlock);
    unlock.device = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000008u, unlock);
    U unknown_unlock_list[1] = {0xdead};
    unlock.device = device;
    unlock.num_allocations = 1;
    unlock.allocations = unknown_unlock_list;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000008u, unlock);
    U mixed_unlock_list[2] = {allocation0, 0xdead};
    unlock.num_allocations = 2;
    unlock.allocations = mixed_unlock_list;
    CHECK_REJECTED(NtGdiDdDDIUnlock(&unlock), 0xc0000008u, unlock);
    U multi_unlock_list[2] = {allocation0, allocation1};
    unlock.device = device;
    unlock.num_allocations = 2;
    unlock.allocations = multi_unlock_list;
    CHECK(NtGdiDdDDIUnlock(&unlock) == 0);
    CHECK(unlock.device == device);
    CHECK(unlock.num_allocations == 2);
    CHECK(unlock.allocations == multi_unlock_list);
    check_allocation_valid(device, allocation0);

    check_destroy_errors(0, device, readonly_page);
    check_destroy_functional(0, device);
    check_destroy_errors(1, device, readonly_page);
    check_destroy_functional(1, device);
    check_destroy_validation(device, open.adapter);
    check_configure_shared_resource(open.adapter, device, readonly_page);
    check_synchronization_objects(open.adapter, device, readonly_page);
    check_share_objects(open.adapter, device, readonly_page);

    for (int v2 = 0; v2 <= 1; ++v2) {
        struct AllocationInfo fallback_info = {0};
        fallback_info.vidpn_source_id = 1;
        fallback_info.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
        U fallback_res = create_resource_allocation(device, 1,
            &fallback_info);
        U fallback_alloc = fallback_info.allocation;
        struct Lock fallback_lock = {0};
        fallback_lock.device = device;
        fallback_lock.allocation = fallback_alloc;
        CHECK(NtGdiDdDDILock(&fallback_lock) == 0);
        CHECK(fallback_lock.data != 0);
        ((volatile uint8_t *)fallback_lock.data)[0xfffff] = 0x5a;
        CHECK(((volatile const uint8_t *)fallback_lock.data)[0xfffff] ==
            0x5a);
        CHECK(destroy_request(v2, device, fallback_res, 0, 0) == 0);
        check_allocation_invalid(device, fallback_alloc);
        CHECK(destroy_request(v2, device, fallback_res, 0, 0) ==
            0xc0000008u);
    }

    struct GetDeviceState device_state = {0};
    device_state.device = device;
    device_state.state_type = D3DKMT_DEVICESTATE_EXECUTION;
    for (U i = 0; i < sizeof(device_state.state.raw); ++i)
        device_state.state.raw[i] = (uint8_t)(0x30 + i);
    uint8_t state_before[sizeof(device_state)];
    for (U i = 0; i < sizeof(device_state); ++i)
        state_before[i] = ((const uint8_t *)&device_state)[i];
    CHECK(NtGdiDdDDIGetDeviceState(&device_state) == 0);
    CHECK(device_state.device == device);
    CHECK(device_state.state_type == D3DKMT_DEVICESTATE_EXECUTION);
    CHECK(device_state.state.state_value == D3DKMT_DEVICEEXECUTION_ACTIVE);
    for (U i = 0; i < sizeof(device_state); ++i) {
        const uint8_t value = ((const uint8_t *)&device_state)[i];
        if (i >= 8 && i < 12)
            continue;
        CHECK(value == state_before[i]);
    }
    device_state.state.state_value = 0xdeadbeefu;
    uint8_t state_before2[sizeof(device_state)];
    for (U i = 0; i < sizeof(device_state); ++i)
        state_before2[i] = ((const uint8_t *)&device_state)[i];
    CHECK(NtGdiDdDDIGetDeviceState(&device_state) == 0);
    CHECK(device_state.state.state_value == D3DKMT_DEVICEEXECUTION_ACTIVE);
    for (U i = 0; i < sizeof(device_state); ++i) {
        const uint8_t value = ((const uint8_t *)&device_state)[i];
        if (i >= 8 && i < 12)
            continue;
        CHECK(value == state_before2[i]);
    }
    device_state.state.state_value = 0xdeadbeefu;
    device_state.state_type = D3DKMT_DEVICESTATE_EXECUTION;
    device_state.device = 0;
    CHECK_REJECTED(NtGdiDdDDIGetDeviceState(&device_state), 0xc0000008u,
        device_state);
    device_state.device = 0xdead;
    CHECK_REJECTED(NtGdiDdDDIGetDeviceState(&device_state), 0xc0000008u,
        device_state);
    device_state.device = device;
    const U invalid_state_types[] = {0u, 7u, 0xdeadbeefu, 0xffffffffu};
    for (U i = 0; i < sizeof(invalid_state_types) / sizeof(U); ++i) {
        device_state.state_type = invalid_state_types[i];
        CHECK_REJECTED(NtGdiDdDDIGetDeviceState(&device_state), 0xc000000du,
            device_state);
    }
    device_state.state_type = D3DKMT_DEVICESTATE_RESET;
    device_state.state.state_value = 0xdeadbeefu;
    CHECK(NtGdiDdDDIGetDeviceState(&device_state) == 0);
    CHECK(device_state.state.state_value == 0u);
    const U unsupported_state_types[] = {
        D3DKMT_DEVICESTATE_PRESENT,
        D3DKMT_DEVICESTATE_PRESENT_DWM,
        D3DKMT_DEVICESTATE_PAGE_FAULT,
        D3DKMT_DEVICESTATE_PRESENT_QUEUE
    };
    for (U i = 0; i < sizeof(unsupported_state_types) / sizeof(U); ++i) {
        device_state.state_type = unsupported_state_types[i];
        CHECK_REJECTED(NtGdiDdDDIGetDeviceState(&device_state), 0xc00000bbu,
            device_state);
    }
    device_state.state_type = D3DKMT_DEVICESTATE_EXECUTION;
    _Alignas(8) uint8_t misaligned_state[sizeof(struct GetDeviceState) + 8];
    for (U i = 0; i < sizeof(misaligned_state); ++i)
        misaligned_state[i] = (uint8_t)(0x80 + i);
    for (U i = 0; i < sizeof(device_state); ++i)
        misaligned_state[4 + i] = ((const uint8_t *)&device_state)[i];
    uint8_t misaligned_before[sizeof(misaligned_state)];
    for (U i = 0; i < sizeof(misaligned_state); ++i)
        misaligned_before[i] = misaligned_state[i];
    CHECK(NtGdiDdDDIGetDeviceState(
        (struct GetDeviceState *)(misaligned_state + 4)) == 0x80000002u);
    check_bytes_preserved(misaligned_state, misaligned_before,
        sizeof(misaligned_state));
    struct {
        struct GetDeviceState state;
        uint8_t tail[16];
    } state_boundary;
    for (U i = 0; i < sizeof(state_boundary); ++i)
        ((uint8_t *)&state_boundary)[i] = (uint8_t)(0x55 + i);
    state_boundary.state.device = device;
    state_boundary.state.state_type = D3DKMT_DEVICESTATE_EXECUTION;
    uint8_t boundary_tail[16];
    for (U i = 0; i < sizeof(boundary_tail); ++i)
        boundary_tail[i] = state_boundary.tail[i];
    CHECK(NtGdiDdDDIGetDeviceState(&state_boundary.state) == 0);
    CHECK(state_boundary.state.state.state_value ==
        D3DKMT_DEVICEEXECUTION_ACTIVE);
    for (U i = 0; i < sizeof(boundary_tail); ++i)
        CHECK(state_boundary.tail[i] == boundary_tail[i]);
    CHECK(NtGdiDdDDIGetDeviceState(0) == 0xc000000du);
    CHECK(NtGdiDdDDIGetDeviceState(
        (struct GetDeviceState *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIGetDeviceState(
        (struct GetDeviceState *)readonly_page) == 0xc0000005u);

    struct Render render = {0};
    render.context = context;
    render.command_offset = 0x10u;
    render.command_length = 0;
    render.allocation_count = 1;
    render.patch_location_count = 0;
    render.new_command_buffer = (void *)(uintptr_t)0xdeadbeef;
    render.new_command_buffer_size = 0xdeadbeefu;
    render.new_allocation_list = (void *)(uintptr_t)0xdeadbeef;
    render.new_allocation_list_size = 0xdeadbeefu;
    render.new_patch_location_list = (void *)(uintptr_t)0xdeadbeef;
    render.new_patch_location_size = 0xdeadbeefu;
    render.flags = 0;
    render.present_history_token = UINT64_C(0x1122334455667788);
    render.broadcast_context_count = 0;
    render.queued_buffer_count = 0xdeadbeefu;
    render.new_command_buffer_va = UINT64_C(0xdeadbeefdeadbeef);
    render.private_driver_data = 0;
    render.private_driver_size = 0;
    CHECK(NtGdiDdDDIRender(&render) == 0);
    CHECK(render.context == context);
    CHECK(render.command_offset == 0x10u);
    CHECK(render.command_length == 0);
    CHECK(render.allocation_count == 1);
    CHECK(render.patch_location_count == 0);
    CHECK(render.new_command_buffer == create_context.command_buffer);
    CHECK(render.new_command_buffer_size == 0x10000u);
    CHECK(render.new_allocation_list == create_context.allocation_list);
    CHECK(render.new_allocation_list_size == 64u);
    CHECK(render.new_patch_location_list ==
        create_context.patch_location_list);
    CHECK(render.new_patch_location_size == 64u);
    CHECK(render.flags == 0);
    CHECK(render.present_history_token == UINT64_C(0x1122334455667788));
    CHECK(render.broadcast_context_count == 0);
    CHECK(render.queued_buffer_count == 0);
    CHECK(render.new_command_buffer_va ==
        (uint64_t)(uintptr_t)create_context.command_buffer);
    struct Render bad_render = {0};
    bad_render.context = 0;
    CHECK(NtGdiDdDDIRender(&bad_render) == 0xc0000008u);
    bad_render.context = 0xdead;
    CHECK(NtGdiDdDDIRender(&bad_render) == 0xc0000008u);
    CHECK(NtGdiDdDDIRender(0) == 0xc000000du);
    CHECK(NtGdiDdDDIRender((struct Render *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIRender((struct Render *)readonly_page) == 0xc0000005u);

    check_present_destroy_race(device, context);

    struct AllocationInfo present_info = {0};
    present_info.vidpn_source_id = 0;
    present_info.flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
    U present_res = create_resource_allocation(device, 1, &present_info);
    const U present_alloc = present_info.allocation;
    struct Lock present_lock = {0};
    present_lock.device = device;
    present_lock.allocation = present_alloc;
    CHECK(NtGdiDdDDILock(&present_lock) == 0);
    CHECK(present_lock.data != 0);
    U *present_pixels = present_lock.data;
    for (U i = 0; i < 1280u * 720u; ++i)
        present_pixels[i] = 0xFF12AB34u;

    static struct Present present;
    present.context = context;
    present.source = present_alloc;
    present.src_rect.left = 0;
    present.src_rect.top = 0;
    present.src_rect.right = 1280;
    present.src_rect.bottom = 720;
    present.dst_rect = present.src_rect;
    present.present_count = 1;
    present.flip_interval = 1;
    present.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID |
        D3DKMT_PRESENT_DSTRECTVALID;
    present.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&present) == 0);
    CHECK(present.context == context);
    CHECK(present.source == present_alloc);
    CHECK(present.optimize_for_composition == 0);

    for (U y = 400; y < 416; ++y)
        for (U x = 600; x < 616; ++x)
            present_pixels[y * 1280u + x] = 0xFF55AA77u;

    present.flags = D3DKMT_PRESENT_FLIP | D3DKMT_PRESENT_SRCRECTVALID |
        D3DKMT_PRESENT_DSTRECTVALID;
    present.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&present) == 0);
    CHECK(present.optimize_for_composition == 0);

    present.source = 0;
    present.color = 0xFFFEDCBAu;
    present.present_count = 2;
    present.dst_rect.left = 100;
    present.dst_rect.top = 80;
    present.dst_rect.right = 260;
    present.dst_rect.bottom = 200;
    present.flags = D3DKMT_PRESENT_COLORFILL | D3DKMT_PRESENT_DSTRECTVALID;
    present.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&present) == 0);
    CHECK(present.optimize_for_composition == 0);

    static struct Present bad_present;
    bad_present.context = context;
    bad_present.source = present_alloc;
    bad_present.flip_interval = 1;
    bad_present.flags = D3DKMT_PRESENT_BLT;
    CHECK(NtGdiDdDDIPresent(0) == 0xc000000du);
    CHECK(NtGdiDdDDIPresent((struct Present *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIPresent((struct Present *)readonly_page) == 0xc0000005u);
    bad_present.context = 0;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.context = 0xdead;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.context = context;
    bad_present.source = 0;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.source = 0xdead;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.source = present_alloc;
    bad_present.flags = 0;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_COLORFILL;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.flags = D3DKMT_PRESENT_BLT | 0x200u;
    bad_present.optimize_for_composition = 0x7f;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    CHECK(bad_present.optimize_for_composition == 0x7f);
    bad_present.flags = D3DKMT_PRESENT_BLT;
    bad_present.window = 1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.window = 0;
    bad_present.destination = present_alloc;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.destination = 0;
    bad_present.broadcast_context_count = 1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.broadcast_context_count = 65;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.broadcast_context_count = 0;
    bad_present.sub_rect_cnt = 1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.sub_rect_cnt = 0;
    bad_present.vidpn_source_id = 1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.vidpn_source_id = 0;
    bad_present.flip_interval = 6;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.flip_interval = 1;
    bad_present.present_limit_semaphore = 1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000008u);
    bad_present.present_limit_semaphore = 0;
    bad_present.present_regions = &present_alloc;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.present_regions = 0;
    bad_present.broadcast_src_allocation = &present_alloc;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.broadcast_src_allocation = 0;
    bad_present.broadcast_dst_allocation = &present_alloc;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    bad_present.broadcast_dst_allocation = 0;
    bad_present.private_driver_size = 4;
    bad_present.private_driver_data = 0;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000005u);
    bad_present.private_driver_data = (const void *)(uintptr_t)1;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc0000005u);
    bad_present.private_driver_size = 0;
    bad_present.private_driver_data = 0;
    bad_present.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_SRCRECTVALID;
    bad_present.src_rect.left = 0;
    bad_present.src_rect.top = 0;
    bad_present.src_rect.right = 1281;
    bad_present.src_rect.bottom = 720;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.flags = D3DKMT_PRESENT_BLT | D3DKMT_PRESENT_DSTRECTVALID;
    bad_present.dst_rect.left = -1;
    bad_present.dst_rect.top = 0;
    bad_present.dst_rect.right = 10;
    bad_present.dst_rect.bottom = 10;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc000000du);
    bad_present.dst_rect = present.src_rect;
    bad_present.flags = D3DKMT_PRESENT_BLT;
    struct AllocationInfo nonprimary_info = {0};
    U nonprimary_res = create_resource_allocation(device, 1, &nonprimary_info);
    bad_present.source = nonprimary_info.allocation;
    CHECK(NtGdiDdDDIPresent(&bad_present) == 0xc00000bbu);
    CHECK(destroy_request(0, device, nonprimary_res, 0, 0) == 0);

    check_windowed_present(open.adapter, device, context, present_alloc,
        present_pixels);

    struct CreateDevice cleanup_device = {0};
    cleanup_device.adapter = open.adapter;
    CHECK(NtGdiDdDDICreateDevice(&cleanup_device) == 0);
    const U cleanup_device_id = cleanup_device.device;
    CHECK(cleanup_device_id != 0 && cleanup_device_id != device);
    struct AllocationInfo cleanup_infos[2] = {0};
    cleanup_infos[0].vidpn_source_id = 0;
    cleanup_infos[0].flags = D3DDDI_ALLOCATIONINFO_PRIMARY;
    cleanup_infos[1].vidpn_source_id = 0;
    cleanup_infos[1].flags = 0;
    struct CreateAllocation cleanup_alloc = {0};
    cleanup_alloc.device = cleanup_device_id;
    cleanup_alloc.flags = D3DKMT_CREATEALLOCATION_CREATE_RESOURCE;
    cleanup_alloc.num_allocations = 2;
    cleanup_alloc.allocation_info = cleanup_infos;
    CHECK(NtGdiDdDDICreateAllocation(&cleanup_alloc) == 0);
    CHECK(cleanup_alloc.resource != 0);
    const U cleanup_resource = cleanup_alloc.resource;
    const U cleanup_primary = cleanup_infos[0].allocation;
    const U cleanup_normal = cleanup_infos[1].allocation;
    CHECK(cleanup_primary != 0 && cleanup_normal != 0);
    check_allocation_valid(cleanup_device_id, cleanup_primary);
    check_allocation_valid(cleanup_device_id, cleanup_normal);
    struct CreateContext cleanup_context = {0};
    cleanup_context.device = cleanup_device_id;
    cleanup_context.client_hint = 19;
    cleanup_context.private_driver_data = readonly_page;
    cleanup_context.private_driver_size = 16;
    CHECK(NtGdiDdDDICreateContext(&cleanup_context) == 0);
    CHECK(cleanup_context.context != 0);
    const U cleanup_context_id = cleanup_context.context;
    struct Escape cleanup_escape = {0};
    cleanup_escape.adapter = open.adapter;
    cleanup_escape.device = device;
    cleanup_escape.context = cleanup_context_id;
    CHECK(NtGdiDdDDIEscape(&cleanup_escape) == 0xc0000008u);
    cleanup_escape.device = cleanup_device_id;
    CHECK(NtGdiDdDDIEscape(&cleanup_escape) == 0);
    U cleanup_unlock_list[1] = {cleanup_primary};
    struct Unlock cleanup_unlock = {device, 1, cleanup_unlock_list};
    CHECK(NtGdiDdDDIUnlock(&cleanup_unlock) == 0xc0000008u);
    cleanup_unlock.device = cleanup_device_id;
    CHECK(NtGdiDdDDIUnlock(&cleanup_unlock) == 0);
    static struct Present mismatch_present;
    mismatch_present.context = context;
    mismatch_present.source = cleanup_primary;
    mismatch_present.flip_interval = 1;
    mismatch_present.flags = D3DKMT_PRESENT_BLT;
    CHECK(NtGdiDdDDIPresent(&mismatch_present) == 0xc0000008u);
    mismatch_present.context = cleanup_context_id;
    mismatch_present.source = present_alloc;
    CHECK(NtGdiDdDDIPresent(&mismatch_present) == 0xc0000008u);
    struct DestroyDevice destroy_cleanup = {cleanup_device_id};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_cleanup) == 0);
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_cleanup) == 0xc0000008u);
    check_allocation_invalid(cleanup_device_id, cleanup_primary);
    check_allocation_invalid(cleanup_device_id, cleanup_normal);
    CHECK(destroy_request(0, cleanup_device_id, cleanup_resource, 0, 0) ==
        0xc0000008u);
    CHECK(destroy_request(1, cleanup_device_id, cleanup_resource, 0, 0) ==
        0xc0000008u);
    struct DestroyContext cleanup_dc = {cleanup_context_id};
    CHECK(NtGdiDdDDIDestroyContext(&cleanup_dc) == 0xc0000008u);
    struct Render cleanup_render = {0};
    cleanup_render.context = cleanup_context_id;
    CHECK(NtGdiDdDDIRender(&cleanup_render) == 0xc0000008u);
    struct CreateContext destroyed_context = {0};
    destroyed_context.device = cleanup_device_id;
    CHECK(NtGdiDdDDICreateContext(&destroyed_context) == 0xc0000008u);
    CHECK(destroy_request(0, device, present_res, 0, 0) == 0);

    struct DestroyContext destroy_context = {context};
    CHECK(NtGdiDdDDIDestroyContext(&destroy_context) == 0);
    CHECK(NtGdiDdDDIDestroyContext(&destroy_context) == 0xc0000008u);
    destroy_context.context = 0;
    CHECK(NtGdiDdDDIDestroyContext(&destroy_context) == 0xc0000008u);
    CHECK(NtGdiDdDDIDestroyContext(0) == 0xc000000du);
    CHECK(NtGdiDdDDIDestroyContext(
        (struct DestroyContext *)(uintptr_t)1) == 0xc0000005u);
    render.context = context;
    CHECK(NtGdiDdDDIRender(&render) == 0xc0000008u);

    {
        struct {
            U device;
            int32_t priority;
            U paging_queue;
            U sync_object;
            void *fence_va;
            U physical_adapter_index;
            U pad0;
        } pq = {device, 0, 0, 0, 0, 0, 0};
        CHECK(NtGdiDdDDICreatePagingQueue(&pq) == 0);
        CHECK(pq.paging_queue != 0 && pq.sync_object != 0 && pq.fence_va != 0);
        CHECK(*(volatile uint64_t *)pq.fence_va == 0);
        uint64_t val = 7;
        struct {
            U object_count, pad0;
            const U *handles;
            U flags, bcast_count;
            const U *bcast;
            union {
                uint64_t fence_val;
                const uint64_t *values;
                uint64_t reserved[8];
            } u;
        } sig_gpu = {1, 0, &pq.sync_object, 0, 0, 0, {0}};
        sig_gpu.u.values = &val;
        CHECK(NtGdiDdDDISignalSynchronizationObjectFromGpu2(&sig_gpu) == 0);
        CHECK(*(volatile uint64_t *)pq.fence_va == 7);
        uint64_t val2 = 11;
        struct {
            U device, count;
            const U *handles;
            const uint64_t *values;
            U flags, pad0;
        } sig_cpu = {device, 1, &pq.sync_object, &val2, 0, 0};
        CHECK(NtGdiDdDDISignalSynchronizationObjectFromCpu(&sig_cpu) == 0);
        CHECK(*(volatile uint64_t *)pq.fence_va == 11);
        struct {
            U device, count;
            const U *handles;
            const uint64_t *values;
            H async_event;
            U flags, pad0;
        } wait_cpu = {device, 1, &pq.sync_object, &val2, 0, 0, 0};
        CHECK(NtGdiDdDDIWaitForSynchronizationObjectFromCpu(&wait_cpu) == 0);
        struct {
            U device, node, affinity, flags;
            void *pdd;
            U pdd_sz, hint, ctx, pad0;
        } cv = {device, 0, 1, 0, 0, 0, 0, 0, 0};
        CHECK(NtGdiDdDDICreateContextVirtual(&cv) == 0);
        CHECK(cv.ctx != 0);
        struct DestroyContext dc = {cv.ctx};
        CHECK(NtGdiDdDDIDestroyContext(&dc) == 0);
        CHECK(NtGdiDdDDIDestroyPagingQueue(&pq.paging_queue) == 0);
        H surf = 0;
        CHECK(NtCreateCompositionSurfaceHandle(0, 3, &surf) == 0 && surf != 0);
        uint64_t present_id = 1;
        CHECK(NtNotifyPresentToCompositionSurface(surf, &present_id) == 0);
        CHECK(NtNotifyPresentToCompositionSurface(surf, 0) == 0xc000000du);
        CHECK(NtClose(surf) == 0);
    }

    struct DestroyDevice destroy_device = {device};
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_device) == 0);
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_device) == 0xc0000008u);
    destroy_device.device = 0;
    CHECK(NtGdiDdDDIDestroyDevice(&destroy_device) == 0xc0000008u);
    CHECK(NtGdiDdDDIDestroyDevice(0) == 0xc000000du);
    CHECK(NtGdiDdDDIDestroyDevice(
        (struct DestroyDevice *)(uintptr_t)1) == 0xc0000005u);
    CHECK(NtGdiDdDDIDestroyDevice(
        (struct DestroyDevice *)readonly_page) == 0xc0000008u);
    bad_context.device = device;
    CHECK(NtGdiDdDDICreateContext(&bad_context) == 0xc0000008u);
    bad_alloc.device = device;
    bad_alloc.num_allocations = 0;
    bad_alloc.allocation_info = 0;
    CHECK(NtGdiDdDDICreateAllocation(&bad_alloc) == 0xc0000008u);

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
    uint64_t properties[36];
    uint64_t properties_before[36];
    for (U i = 0; i < 36; ++i) {
        properties[i] = UINT64_C(0x1122334455667788) ^ (i * UINT64_C(0x0101010101010101));
        properties_before[i] = properties[i];
    }
    CHECK(NtDxgkGetProperties(properties) == 0xc0000002u);
    for (U i = 0; i < 36; ++i)
        CHECK(properties[i] == properties_before[i]);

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
