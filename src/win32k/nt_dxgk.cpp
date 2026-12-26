#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <atomic>
#include <condition_variable>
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

struct D3dddiSynchronizationObjectInfo2 {
    uint32_t type;
    uint32_t flags;
    union {
        struct {
            int32_t initial_state;
        } mutex;
        struct {
            uint32_t max_count;
            uint32_t initial_count;
        } semaphore;
        struct {
            uint64_t fence_value;
        } fence;
        struct {
            uint64_t initial_fence_value;
            void *fence_value_cpu_va;
            uint64_t fence_value_gpu_va;
            uint32_t engine_affinity;
            uint32_t padding;
        } monitored_fence;
        struct {
            uint32_t reserved[16];
        } reserved;
    } u;
    uint32_t shared_handle;
};

struct D3dkmtCreateSynchronizationObject {
    uint32_t device;
    uint32_t pad0;
    D3dddiSynchronizationObjectInfo2 info;
    uint32_t sync_object;
};

struct D3dkmtDestroySynchronizationObject {
    uint32_t sync_object;
};

struct D3dkmtConfigureSharedResource {
    uint32_t device;
    uint32_t resource;
    uint8_t is_dwm;
    uint8_t pad0[7];
    void *process;
    uint8_t allow_access;
    uint8_t pad1[7];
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
    union {
        uint32_t state_value;
        uint64_t align;
        uint8_t raw[48];
    } state;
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

struct D3dkmtRect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

struct D3dkmtPresentHistoryToken {
    uint32_t model;
    uint32_t token_size;
    uint64_t composition_binding_id;
    uint8_t token[1064];
};

struct D3dkmtFlipModelPht {
    uint64_t fence_value;
    uint64_t logical_surface;
    uint64_t dxg_context;
    uint32_t vidpn_source_id;
    uint32_t swap_chain_index;
    uint64_t present_limit_semaphore_id;
    uint32_t flip_interval;
    uint32_t flags;
    int64_t comp_surf;
    uint8_t comp_surf_luid[8];
    uint64_t confirmation_cookie;
    uint64_t composition_sync_key;
    D3dkmtRect scroll_rect;
    int32_t scroll_offset_x;
    int32_t scroll_offset_y;
    uint32_t present_count;
    float reveal_color[4];
    uint32_t rotation;
    alignas(8) uint8_t payload[584];
    uint32_t ink_cookie;
    D3dkmtRect source_rect;
    uint32_t dest_width;
    uint32_t dest_height;
    D3dkmtRect target_rect;
    float transform[6];
    uint32_t custom_duration;
    uint32_t custom_duration_flip_interval;
    uint32_t plane_index;
    uint32_t color_space;
    uint32_t dirty_num_rects;
    D3dkmtRect dirty_rects[16];
};

struct D3dkmtPresent {
    union {
        uint32_t device;
        uint32_t context;
    };
    uint64_t window;
    uint32_t vidpn_source_id;
    uint32_t source;
    uint32_t destination;
    uint32_t color;
    D3dkmtRect dst_rect;
    D3dkmtRect src_rect;
    uint32_t sub_rect_cnt;
    const D3dkmtRect *src_sub_rects;
    uint32_t present_count;
    uint32_t flip_interval;
    uint32_t present_flags;
    uint32_t broadcast_context_count;
    uint32_t broadcast_context[64];
    uint64_t present_limit_semaphore;
    D3dkmtPresentHistoryToken present_history_token;
    const void *present_regions;
    union {
        uint32_t adapter;
        uint32_t indirect_context;
    };
    uint32_t duration;
    const uint32_t *broadcast_src_allocation;
    const uint32_t *broadcast_dst_allocation;
    uint32_t private_driver_size;
    const void *private_driver_data;
    uint8_t optimize_for_composition;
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

struct D3dkmtWddm30Caps {
    uint32_t value;
};

#pragma pack(push, 1)
struct D3dkmtNodeMetadata {
    uint32_t node_ordinal_and_adapter_index;
    int32_t engine_type;
    uint16_t friendly_name[32];
    uint32_t flags;
    uint8_t gpu_mmu_supported;
    uint8_t io_mmu_supported;
};
#pragma pack(pop)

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
static_assert(sizeof(D3dddiSynchronizationObjectInfo2) == 80);
static_assert(alignof(D3dddiSynchronizationObjectInfo2) == 8);
static_assert(offsetof(D3dddiSynchronizationObjectInfo2, flags) == 4);
static_assert(offsetof(D3dddiSynchronizationObjectInfo2, u) == 8);
static_assert(offsetof(D3dddiSynchronizationObjectInfo2, shared_handle) == 72);
static_assert(sizeof(D3dkmtCreateSynchronizationObject) == 96);
static_assert(offsetof(D3dkmtCreateSynchronizationObject, device) == 0);
static_assert(offsetof(D3dkmtCreateSynchronizationObject, info) == 8);
static_assert(offsetof(D3dkmtCreateSynchronizationObject, sync_object) == 88);
static_assert(sizeof(D3dkmtDestroySynchronizationObject) == 4);
static_assert(sizeof(D3dkmtConfigureSharedResource) == 32);
static_assert(offsetof(D3dkmtConfigureSharedResource, device) == 0);
static_assert(offsetof(D3dkmtConfigureSharedResource, resource) == 4);
static_assert(offsetof(D3dkmtConfigureSharedResource, is_dwm) == 8);
static_assert(offsetof(D3dkmtConfigureSharedResource, process) == 16);
static_assert(offsetof(D3dkmtConfigureSharedResource, allow_access) == 24);
static_assert(sizeof(D3dkmtCreateAllocation) == 72);
static_assert(offsetof(D3dkmtCreateAllocation, resource) == 4);
static_assert(offsetof(D3dkmtCreateAllocation, global_share) == 8);
static_assert(offsetof(D3dkmtCreateAllocation, num_allocations) == 44);
static_assert(offsetof(D3dkmtCreateAllocation, allocation_info) == 48);
static_assert(offsetof(D3dkmtCreateAllocation, flags) == 56);
static_assert(sizeof(D3dddiAllocationInfo) == 40);
static_assert(alignof(D3dddiAllocationInfo) == 8);
static_assert(offsetof(D3dddiAllocationInfo, allocation) == 0);
static_assert(offsetof(D3dddiAllocationInfo, system_mem) == 8);
static_assert(offsetof(D3dddiAllocationInfo, private_driver_data) == 16);
static_assert(offsetof(D3dddiAllocationInfo, private_driver_size) == 24);
static_assert(offsetof(D3dddiAllocationInfo, vidpn_source_id) == 28);
static_assert(offsetof(D3dddiAllocationInfo, flags) == 32);
static_assert(sizeof(D3dkmtDestroyAllocation) == 24);
static_assert(sizeof(D3dkmtDestroyAllocation2) == 24);
static_assert(sizeof(D3dkmtLock) == 48);
static_assert(offsetof(D3dkmtLock, data) == 24);
static_assert(offsetof(D3dkmtLock, flags) == 32);
static_assert(offsetof(D3dkmtLock, gpu_va) == 40);
static_assert(sizeof(D3dkmtUnlock) == 16);
static_assert(sizeof(D3dkmtGetDeviceState) == 56);
static_assert(alignof(D3dkmtGetDeviceState) == 8);
static_assert(offsetof(D3dkmtGetDeviceState, state) == 8);
static_assert(offsetof(D3dkmtGetDeviceState, state.state_value) == 8);
static_assert(sizeof(D3dkmtRender) == 368);
static_assert(offsetof(D3dkmtRender, new_command_buffer) == 24);
static_assert(offsetof(D3dkmtRender, new_allocation_list) == 40);
static_assert(offsetof(D3dkmtRender, new_patch_location_list) == 56);
static_assert(offsetof(D3dkmtRender, flags) == 68);
static_assert(offsetof(D3dkmtRender, present_history_token) == 72);
static_assert(offsetof(D3dkmtRender, queued_buffer_count) == 340);
static_assert(offsetof(D3dkmtRender, new_command_buffer_va) == 344);
static_assert(sizeof(D3dkmtPresentHistoryToken) == 1080);
static_assert(sizeof(D3dkmtFlipModelPht) == 1056);
static_assert(alignof(D3dkmtFlipModelPht) == 8);
static_assert(offsetof(D3dkmtFlipModelPht, logical_surface) == 8);
static_assert(offsetof(D3dkmtFlipModelPht, scroll_rect) == 80);
static_assert(offsetof(D3dkmtFlipModelPht, present_count) == 104);
static_assert(offsetof(D3dkmtFlipModelPht, reveal_color) == 108);
static_assert(offsetof(D3dkmtFlipModelPht, rotation) == 124);
static_assert(offsetof(D3dkmtFlipModelPht, payload) == 128);
static_assert(offsetof(D3dkmtFlipModelPht, ink_cookie) == 712);
static_assert(offsetof(D3dkmtFlipModelPht, source_rect) == 716);
static_assert(offsetof(D3dkmtFlipModelPht, dest_width) == 732);
static_assert(offsetof(D3dkmtFlipModelPht, dest_height) == 736);
static_assert(offsetof(D3dkmtFlipModelPht, target_rect) == 740);
static_assert(offsetof(D3dkmtFlipModelPht, transform) == 756);
static_assert(offsetof(D3dkmtFlipModelPht, color_space) == 792);
static_assert(offsetof(D3dkmtFlipModelPht, dirty_num_rects) == 796);
static_assert(offsetof(D3dkmtFlipModelPht, dirty_rects) == 800);
static_assert(offsetof(D3dkmtPresentHistoryToken, composition_binding_id) == 8);
static_assert(offsetof(D3dkmtPresentHistoryToken, token) == 16);
static_assert(sizeof(D3dkmtPresent) == 1496);
static_assert(alignof(D3dkmtPresent) == 8);
static_assert(offsetof(D3dkmtPresent, window) == 8);
static_assert(offsetof(D3dkmtPresent, vidpn_source_id) == 16);
static_assert(offsetof(D3dkmtPresent, source) == 20);
static_assert(offsetof(D3dkmtPresent, destination) == 24);
static_assert(offsetof(D3dkmtPresent, color) == 28);
static_assert(offsetof(D3dkmtPresent, dst_rect) == 32);
static_assert(offsetof(D3dkmtPresent, src_rect) == 48);
static_assert(offsetof(D3dkmtPresent, sub_rect_cnt) == 64);
static_assert(offsetof(D3dkmtPresent, src_sub_rects) == 72);
static_assert(offsetof(D3dkmtPresent, present_count) == 80);
static_assert(offsetof(D3dkmtPresent, flip_interval) == 84);
static_assert(offsetof(D3dkmtPresent, present_flags) == 88);
static_assert(offsetof(D3dkmtPresent, broadcast_context_count) == 92);
static_assert(offsetof(D3dkmtPresent, broadcast_context) == 96);
static_assert(offsetof(D3dkmtPresent, present_limit_semaphore) == 352);
static_assert(offsetof(D3dkmtPresent, present_history_token) == 360);
static_assert(offsetof(D3dkmtPresent, present_regions) == 1440);
static_assert(offsetof(D3dkmtPresent, adapter) == 1448);
static_assert(offsetof(D3dkmtPresent, duration) == 1452);
static_assert(offsetof(D3dkmtPresent, broadcast_src_allocation) == 1456);
static_assert(offsetof(D3dkmtPresent, broadcast_dst_allocation) == 1464);
static_assert(offsetof(D3dkmtPresent, private_driver_size) == 1472);
static_assert(offsetof(D3dkmtPresent, private_driver_data) == 1480);
static_assert(offsetof(D3dkmtPresent, optimize_for_composition) == 1488);
static_assert(sizeof(D3dkmtQueryAdapterInfo) == 24);
static_assert(offsetof(D3dkmtQueryAdapterInfo, data) == 8);
static_assert(offsetof(D3dkmtQueryAdapterInfo, data_size) == 16);
static_assert(sizeof(D3dkmtAdapterType) == 4);
static_assert(sizeof(D3dkmtWddm30Caps) == 4);
static_assert(alignof(D3dkmtWddm30Caps) == 4);
static_assert(sizeof(D3dkmtNodeMetadata) == 78);
static_assert(alignof(D3dkmtNodeMetadata) == 1);
static_assert(offsetof(D3dkmtNodeMetadata, node_ordinal_and_adapter_index) == 0);
static_assert(offsetof(D3dkmtNodeMetadata, engine_type) == 4);
static_assert(offsetof(D3dkmtNodeMetadata, friendly_name) == 8);
static_assert(offsetof(D3dkmtNodeMetadata, flags) == 72);
static_assert(offsetof(D3dkmtNodeMetadata, gpu_mmu_supported) == 76);
static_assert(offsetof(D3dkmtNodeMetadata, io_mmu_supported) == 77);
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
// Public filter bits: IncludeComputeOnly, IncludeDisplayOnly, IncludeVirtualGpuOnly;
// IncludeTestOnly (0x8) is rejected.
constexpr uint64_t kEnumAdapterFilters =
    (1u << 0) | (1u << 1) | (1u << 2);
static_assert(kEnumAdapterFilters == 0x7u);
constexpr uint32_t kQueryUmdPrivate = 0;
constexpr uint32_t kQueryUmdDriverName = 1;
constexpr uint32_t kQuerySegmentSize = 3;
constexpr uint32_t kQueryDriverVersion = 13;
constexpr uint32_t kQueryAdapterType = 15;
constexpr uint32_t kQueryWddm12Caps = 17;
constexpr uint32_t kQueryUmdDriverVersion = 18;
constexpr uint32_t kQueryNodeMetadata = 25;
constexpr uint32_t kQueryPhysicalAdapterCount = 30;
constexpr uint32_t kQueryPhysicalAdapterDeviceIds = 31;
constexpr uint32_t kQueryRegistry = 48;
constexpr uint32_t kQueryDriverVersionRender = 56;
constexpr uint32_t kQueryAdapterTypeRender = 57;
constexpr uint32_t kQueryAdapterUniqueGuid = 60;
constexpr uint32_t kQueryNodePerfData = 61;
constexpr uint32_t kQueryAdapterPerfData = 62;
constexpr uint32_t kQueryDriverDescription = 65;
constexpr uint32_t kQueryDriverDescriptionRender = 66;
constexpr uint32_t kQueryWddm30Caps = 77;
constexpr int32_t kEngineType3D = 1;
constexpr uint32_t kUmdDx12 = 3;
constexpr uint32_t kPresentBlt = 0x1u;
constexpr uint32_t kPresentColorFill = 0x2u;
constexpr uint32_t kPresentFlip = 0x4u;
constexpr uint32_t kPresentDstRectValid = 0x40u;
constexpr uint32_t kPresentSrcRectValid = 0x80u;
constexpr uint32_t kPresentRestrictVidPnSource = 0x100u;
constexpr uint32_t kPresentCountValid = 0x1000u;
constexpr uint32_t kPresentRotate = 0x2000u;
constexpr uint32_t kPresentRedirectedFlip = 0x8000u;
constexpr uint32_t kPresentSupportedFlags = kPresentBlt | kPresentColorFill |
    kPresentFlip | kPresentDstRectValid | kPresentSrcRectValid |
    kPresentRestrictVidPnSource | kPresentCountValid | kPresentRotate |
    kPresentRedirectedFlip;
constexpr uint32_t kDestroyAllocation2AssumeNotInUse = 0x1u;
constexpr uint32_t kDestroyAllocation2SynchronousDestroy = 0x2u;
constexpr uint32_t kDestroyAllocation2SupportedFlags =
    kDestroyAllocation2AssumeNotInUse | kDestroyAllocation2SynchronousDestroy;
constexpr uint32_t kD3dddiFmtA8R8G8B8 = 21u;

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
        "[DXGK] adapter query type=%u: registry value not found; query_type=%u flags=0x%x value_type=%u physical_adapter_index=%u output_value_size=%u status=0x%08x name=\"%s\"\n",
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
    case kQueryUmdPrivate:
        required = 8;
        break;
    case kQueryUmdDriverName:
        required = sizeof(D3dkmtUmdFilenameInfo);
        break;
    case kQuerySegmentSize:
        required = sizeof(D3dkmtSegmentSizeInfo);
        break;
    case kQueryDriverVersion:
        required = sizeof(D3dkmtDriverVersionRender);
        break;
    case kQueryNodeMetadata:
        required = sizeof(D3dkmtNodeMetadata);
        break;
    case kQueryAdapterType:
    case kQueryAdapterTypeRender:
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
    case kQueryRegistry:
        required = sizeof(D3dddiQueryRegistryInfo);
        break;
    case kQueryAdapterUniqueGuid:
        required = sizeof(D3dkmtAdapterUniqueGuid);
        break;
    case kQueryWddm30Caps:
        required = sizeof(D3dkmtWddm30Caps);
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
    case 24u: // KMTQAITYPE_WDDM_2_0_CAPS
        required = 4;
        break;
    case 68u: // temp discovery probe
        required = 1;
        break;
    case 76u: // temp discovery probe
        required = 4;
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
        std::fprintf(stderr, "[DXGK] unsupported adapter query type=%u: %s\n",
            request.type, unsupported);
        return STATUS_INVALID_INFO_CLASS;
    }
    if (request.data_size < required)
        return STATUS_BUFFER_TOO_SMALL;
    if (!readable_user_buffer(request.data, request.data_size) ||
        !writable_user_buffer(request.data, request.data_size))
        return STATUS_ACCESS_VIOLATION;

    if (request.type == kQueryRegistry) {
        log_query_registry(request);
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (request.type == kQueryUmdPrivate) {
        const uint32_t out[3] = {2u, 0x3200u, 1u};
        const size_t n = request.data_size >= 12 ? 12 : 8;
        std::memcpy(request.data, out, n);
        return STATUS_SUCCESS;
    }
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
    } else if (request.type == kQueryNodeMetadata) {
        uint32_t index = 0;
        std::memcpy(&index, request.data, sizeof(index));
        if ((index >> 16) != 0 || (index & 0xffffu) != 0)
            return STATUS_INVALID_PARAMETER;
        D3dkmtNodeMetadata metadata{};
        metadata.node_ordinal_and_adapter_index = index;
        metadata.engine_type = kEngineType3D;
        std::memcpy(request.data, &metadata, sizeof(metadata));
    } else if (request.type == kQuerySegmentSize) {
        // This adapter exposes no VidMm memory or aperture segments.
        const D3dkmtSegmentSizeInfo sizes{};
        std::memcpy(request.data, &sizes, sizeof(sizes));
    } else if (request.type == kQueryAdapterType ||
        request.type == kQueryAdapterTypeRender) {
        const D3dkmtAdapterType type{0x105};
        std::memcpy(request.data, &type, sizeof(type));
    } else if (request.type == kQueryWddm30Caps) {
        const D3dkmtWddm30Caps caps{0};
        std::memcpy(request.data, &caps, sizeof(caps));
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
    } else if (request.type == 24u) { // KMTQAITYPE_WDDM_2_0_CAPS
        const uint32_t caps = 0x33u;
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
    uint32_t device = 0;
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
uint32_t g_next_context = 0x3001u;
std::vector<D3dkmtDeviceSlot> g_contexts;

bool known_escape_type(uint32_t type) {
    return type <= 6u ||
        (type >= 8u && type <= 18u) ||
        type == 20u || type == 21u || type == 23u || type == 24u ||
        type == 25u ||
        (type >= 27u && type <= 34u) ||
        (type >= 36u && type <= 39u) ||
        (type >= 1024u && type <= 1031u) ||
        (type >= 1035u && type <= 1038u);
}

NTSTATUS sys_NtGdiDdDDIEscape(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtEscape *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtEscape req{};
    std::memcpy(&req, user_request, sizeof(req));
    if (req.adapter != kWarpAdapter) {
        std::fprintf(stderr,
            "[DXGK] Escape invalid adapter=0x%x\n", req.adapter);
        return STATUS_INVALID_HANDLE;
    }
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        if (req.device != 0) {
            bool device_ok = false;
            for (const auto &d : g_devices) {
                if (d.handle == req.device) {
                    device_ok = true;
                    break;
                }
            }
            if (!device_ok) {
                std::fprintf(stderr,
                    "[DXGK] Escape invalid device=0x%x\n", req.device);
                return STATUS_INVALID_HANDLE;
            }
        }
        if (req.context != 0) {
            if (req.device == 0) {
                std::fprintf(stderr,
                    "[DXGK] Escape context=0x%x requires device\n",
                    req.context);
                return STATUS_INVALID_PARAMETER;
            }
            bool context_ok = false;
            for (const auto &c : g_contexts) {
                if (c.handle != req.context)
                    continue;
                if (c.device != req.device) {
                    std::fprintf(stderr,
                        "[DXGK] Escape context=0x%x device mismatch device=0x%x\n",
                        req.context, req.device);
                    return STATUS_INVALID_HANDLE;
                }
                context_ok = true;
                break;
            }
            if (!context_ok) {
                std::fprintf(stderr,
                    "[DXGK] Escape invalid context=0x%x\n", req.context);
                return STATUS_INVALID_HANDLE;
            }
        }
    }
    constexpr uint32_t kEscapeKnownFlags = 0xffu;
    constexpr uint32_t kEscapeInternalFlags = 0x10u | 0x20u;
    if (req.flags & ~kEscapeKnownFlags) {
        std::fprintf(stderr,
            "[DXGK] Escape reserved flags=0x%x\n",
            req.flags & ~kEscapeKnownFlags);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.flags & kEscapeInternalFlags) {
        std::fprintf(stderr,
            "[DXGK] Escape internal flags=0x%x cannot be set from user mode\n",
            req.flags & kEscapeInternalFlags);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.type != 0) {
        if (known_escape_type(req.type)) {
            std::fprintf(stderr,
                "[DXGK] Escape unsupported type=%u\n", req.type);
            return STATUS_NOT_SUPPORTED;
        }
        std::fprintf(stderr,
            "[DXGK] Escape invalid type=%u\n", req.type);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.private_driver_data_size > 0 &&
        (!req.private_driver_data ||
        !readable_user_buffer(req.private_driver_data,
            req.private_driver_data_size) ||
        !writable_user_buffer(req.private_driver_data,
            req.private_driver_data_size))) {
        std::fprintf(stderr,
            "[DXGK] Escape invalid private data=%p size=%u\n",
            req.private_driver_data, req.private_driver_data_size);
        return STATUS_ACCESS_VIOLATION;
    }
    if (req.private_driver_data_size == 16) {
        uint32_t words[4]{};
        std::memcpy(words, req.private_driver_data, sizeof(words));
        if (words[0] == 1u) {
            words[2] = 0u;
            words[3] = 1u;
            std::memcpy(req.private_driver_data, words, sizeof(words));
        }
    } else if (req.private_driver_data_size == 56) {
        uint32_t words[14]{};
        std::memcpy(words, req.private_driver_data, sizeof(words));
        if (words[0] == 0u && words[1] == 0u) {
            words[7] = 1u;
            std::memcpy(req.private_driver_data, words, sizeof(words));
        }
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[DXGK] Escape adapter=0x%x device=0x%x type=%u flags=0x%x size=%u ctx=0x%x\n",
            req.adapter, req.device, req.type, req.flags,
            req.private_driver_data_size, req.context);
        if (req.private_driver_data && req.private_driver_data_size > 0 &&
            req.private_driver_data_size <= 64) {
            const auto *p = static_cast<const uint8_t *>(req.private_driver_data);
            std::fprintf(stderr, "[DXGK]   esc:");
            for (uint32_t i = 0; i < req.private_driver_data_size; ++i)
                std::fprintf(stderr, " %02x", p[i]);
            std::fprintf(stderr, "\n");
        }
    }
    return STATUS_SUCCESS;
}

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
    constexpr uint32_t kCreateContextKnownFlags = 0x3fu;
    if (req.flags & ~kCreateContextKnownFlags) {
        std::fprintf(stderr,
            "[DXGK] CreateContext reserved flags=0x%x\n",
            req.flags & ~kCreateContextKnownFlags);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.node_ordinal != 0) {
        std::fprintf(stderr,
            "[DXGK] CreateContext invalid node_ordinal=%u\n",
            req.node_ordinal);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.engine_affinity > 1u) {
        std::fprintf(stderr,
            "[DXGK] CreateContext invalid engine_affinity=0x%x\n",
            req.engine_affinity);
        return STATUS_INVALID_PARAMETER;
    }
    constexpr uint32_t kClientHintMax = 20u;
    if (req.client_hint >= kClientHintMax) {
        std::fprintf(stderr,
            "[DXGK] CreateContext invalid client_hint=%u\n",
            req.client_hint);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.private_driver_size > 0 &&
        (!req.private_driver_data ||
        !readable_user_buffer(req.private_driver_data,
            req.private_driver_size))) {
        std::fprintf(stderr,
            "[DXGK] CreateContext invalid private data=%p size=%u\n",
            req.private_driver_data, req.private_driver_size);
        return STATUS_ACCESS_VIOLATION;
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
    bool ok = false;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                ok = true;
                break;
            }
        }
        if (ok) {
            handle = g_next_context++;
            g_contexts.push_back({handle, cmd_base, cmd_size, alloc_base, alloc_size, patch_base, patch_size, req.device});
        }
    }
    if (!ok) {
        size_t sz = 0;
        if (patch_base) vm.free(patch_base, sz, 0x8000u);
        sz = 0;
        if (alloc_base) vm.free(alloc_base, sz, 0x8000u);
        sz = 0;
        if (cmd_base) vm.free(cmd_base, sz, 0x8000u);
        return STATUS_INVALID_HANDLE;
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

REGISTER_NT_SYSCALL(NtGdiDdDDIEscape, 0xFFFF,
    sys_NtGdiDdDDIEscape);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateContext, 0xFFFF,
    sys_NtGdiDdDDICreateContext);
struct D3dkmtAllocationSlot {
    uint32_t handle = 0;
    uint32_t resource = 0;
    uint32_t device = 0;
    uint64_t data_va = 0;
    size_t data_size = 0;
    bool owned = false;
    bool primary = false;
    uint32_t vidpn_source_id = 0;
    uint32_t allocation_flags = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t pitch = 0;
    uint32_t format = 0;
};

struct D3dkmtResourceSlot {
    uint32_t handle = 0;
    uint32_t device = 0;
    bool shared = false;
    bool access_configured = false;
    bool allow_access = false;
    bool nt_security_sharing = false;
};

struct D3dkmtSynchronizationObjectSlot {
    uint32_t handle = 0;
    uint32_t device = 0;
    uint32_t type = 0;
    uint32_t shared_handle = 0;
    uint64_t fence_va = 0;
    bool shared = false;
    bool nt_security_sharing = false;
};

uint32_t g_next_resource = 0x4001u;
uint32_t g_next_allocation = 0x5001u;
uint32_t g_next_sync_object = 0x6001u;
uint32_t g_next_shared_sync_object = 0x7001u;
std::vector<D3dkmtAllocationSlot> g_allocations;
std::vector<D3dkmtResourceSlot> g_resources;
std::vector<D3dkmtSynchronizationObjectSlot> g_sync_objects;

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
    struct FreedRegion {
        uint64_t va;
        size_t size;
    };
    std::vector<FreedRegion> freed;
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
        if (found) {
            for (auto it = g_allocations.begin();
                it != g_allocations.end();) {
                if (it->device == request.device) {
                    if (it->owned && it->data_va && it->data_size)
                        freed.push_back({it->data_va, it->data_size});
                    it = g_allocations.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto it = g_resources.begin(); it != g_resources.end();) {
                if (it->device == request.device)
                    it = g_resources.erase(it);
                else
                    ++it;
            }
            for (auto it = g_sync_objects.begin();
                it != g_sync_objects.end();) {
                if (it->device == request.device)
                    it = g_sync_objects.erase(it);
                else
                    ++it;
            }
            for (auto it = g_contexts.begin(); it != g_contexts.end();) {
                if (it->device == request.device) {
                    if (it->cmd_base)
                        freed.push_back({it->cmd_base, it->cmd_size});
                    if (it->alloc_base)
                        freed.push_back({it->alloc_base, it->alloc_size});
                    if (it->patch_base)
                        freed.push_back({it->patch_base, it->patch_size});
                    it = g_contexts.erase(it);
                } else {
                    ++it;
                }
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
    for (auto &f : freed) {
        uint64_t base = f.va;
        size_t size = f.size;
        vm.free(base, size, 0x8000u);
    }
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] DestroyDevice device=0x%x freed=%zu\n",
            request.device, freed.size());
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyDevice, 0xFFFF,
    sys_NtGdiDdDDIDestroyDevice);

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
    constexpr uint32_t kNonSecure = 0x4u;
    constexpr uint32_t kRestrictSharedAccess = 0x10u;
    constexpr uint32_t kNtSecuritySharing = 0x40u;
    constexpr uint32_t kSwapChainBackBuffer = 0x400u;
    constexpr uint32_t kStandardAllocation = 0x10000u;
    constexpr uint32_t kExistingSection = 0x20000u;
    // D3DKMT_CREATEALLOCATIONFLAGS public bits 0..21; bits 22..31 reserved.
    constexpr uint32_t kKnownFlags = 0x3FFFFFu;
    constexpr uint32_t kSupportedFlags = kCreateResource | kCreateShared |
        kNonSecure | kRestrictSharedAccess | kNtSecuritySharing |
        kSwapChainBackBuffer;
    if (req.flags & ~kKnownFlags) {
        std::fprintf(stderr,
            "[DXGK] CreateAllocation reserved flags=0x%x\n",
            req.flags & ~kKnownFlags);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.flags & ~kSupportedFlags) {
        if (req.flags & (kStandardAllocation | kExistingSection)) {
            std::fprintf(stderr,
                "[DXGK] CreateAllocation StandardAllocation/ExistingSection flags=0x%x require D3DDDI_ALLOCATIONINFO2 unsupported\n",
                req.flags);
        } else {
            std::fprintf(stderr,
                "[DXGK] CreateAllocation unsupported flags=0x%x (supported=0x%x)\n",
                req.flags & ~kSupportedFlags, kSupportedFlags);
        }
        return STATUS_NOT_IMPLEMENTED;
    }
    if ((req.flags & kCreateShared) && !(req.flags & kCreateResource)) {
        std::fprintf(stderr,
            "[DXGK] CreateAllocation CreateShared requires CreateResource flags=0x%x\n",
            req.flags);
        return STATUS_INVALID_PARAMETER;
    }
    const bool create_resource = (req.flags & kCreateResource) != 0;
    const bool create_shared = (req.flags & kCreateShared) != 0;
    const size_t stride = sizeof(D3dddiAllocationInfo);
    if (req.num_allocations > 0) {
        if (!req.allocation_info ||
            !readable_user_buffer(req.allocation_info, req.num_allocations * stride) ||
            !writable_user_buffer(req.allocation_info, req.num_allocations * stride))
            return STATUS_ACCESS_VIOLATION;
    }
    std::lock_guard<std::mutex> lock(g_dxgk_mu);
    bool device_ok = false;
    for (const auto &d : g_devices) {
        if (d.handle == req.device) {
            device_ok = true;
            break;
        }
    }
    if (!device_ok) return STATUS_INVALID_HANDLE;
    // hResource zero with CreateResource clear is a stand-alone allocation.
    if (!create_resource && req.resource != 0) {
        bool resource_ok = false;
        for (const auto &r : g_resources) {
            if (r.handle == req.resource && r.device == req.device) {
                resource_ok = true;
                break;
            }
        }
        if (!resource_ok) {
            std::fprintf(stderr,
                "[DXGK] CreateAllocation hResource=0x%x not found on device=0x%x\n",
                req.resource, req.device);
            return STATUS_INVALID_HANDLE;
        }
    }
    // D3DDDI_ALLOCATIONINFO.Flags public bits: Primary=0x1, Stereo=0x2,
    // reserved=0xFFFFFFFC.
    constexpr uint32_t kAllocationKnownFlags = 0x3u;
    for (uint32_t i = 0; i < req.num_allocations; ++i) {
        uint32_t alloc_flags = 0;
        std::memcpy(&alloc_flags,
            req.allocation_info + i * stride + 32, sizeof(alloc_flags));
        if (alloc_flags & ~kAllocationKnownFlags) {
            std::fprintf(stderr,
                "[DXGK] CreateAllocation reserved allocation[%u] flags=0x%x\n",
                i, alloc_flags & ~kAllocationKnownFlags);
            return STATUS_INVALID_PARAMETER;
        }
    }
    struct OwnedRegion {
        uint64_t va;
        size_t size;
    };
    std::vector<OwnedRegion> owned_regions;
    std::vector<D3dkmtAllocationSlot> pending;
    pending.reserve(req.num_allocations);
    auto rollback = [&]() {
        for (auto &region : owned_regions) {
            uint64_t base = region.va;
            size_t size = region.size;
            VirtualMemoryManager::instance().free(base, size, 0x8000u);
        }
        owned_regions.clear();
        pending.clear();
    };
    for (uint32_t i = 0; i < req.num_allocations; ++i) {
        uint64_t sys_mem = 0;
        uint32_t vidpn_source_id = 0;
        uint32_t alloc_flags = 0;
        std::memcpy(&sys_mem, req.allocation_info + i * stride + 8, sizeof(sys_mem));
        std::memcpy(&vidpn_source_id, req.allocation_info + i * stride + 28, sizeof(vidpn_source_id));
        std::memcpy(&alloc_flags, req.allocation_info + i * stride + 32, sizeof(alloc_flags));
        // Public D3DDDI_ALLOCATIONINFO has no width/height/pitch/format; pPrivateDriverData is opaque UMD data.
        // Primary scanout allocations derive tight BGRA8 geometry from the current Win32k desktop mode.
        const bool primary = (alloc_flags & 1u) != 0;
        uint32_t width = 0, height = 0, pitch = 0, format = 0;
        size_t primary_bytes = 0;
        if (primary && vidpn_source_id == 0) {
            width = Win32kState::instance().width();
            height = Win32kState::instance().height();
            pitch = width * 4u;
            format = kD3dddiFmtA8R8G8B8;
            primary_bytes = static_cast<size_t>(pitch) * height;
        }
        bool owned = false;
        size_t alloc_bytes = 0;
        if (sys_mem == 0) {
            alloc_bytes = primary ? primary_bytes : 0x100000;
            if (alloc_bytes == 0) alloc_bytes = 0x100000;
            uint64_t base = 0;
            size_t region_size = alloc_bytes;
            const NTSTATUS status = VirtualMemoryManager::instance().allocate(
                base, region_size, 0x3000u, 0x04u);
            if (status != STATUS_SUCCESS) {
                std::fprintf(stderr,
                    "[DXGK] CreateAllocation VMM allocate failed alloc[%u] size=%zu status=0x%08x; rolling back %zu allocation(s)\n",
                    i, alloc_bytes, static_cast<uint32_t>(status), pending.size());
                rollback();
                // Public D3DKMTCreateAllocation contract documents
                // STATUS_NO_MEMORY for insufficient system memory; VMM
                // allocate returns that status.
                return status;
            }
            sys_mem = base;
            alloc_bytes = region_size;
            owned = true;
            owned_regions.push_back({base, region_size});
        }
        D3dkmtAllocationSlot slot{};
        slot.handle = 0;
        slot.resource = 0;
        slot.device = req.device;
        slot.data_va = sys_mem;
        slot.data_size = owned ? alloc_bytes : (primary ? primary_bytes : alloc_bytes);
        slot.owned = owned;
        slot.primary = primary;
        slot.vidpn_source_id = vidpn_source_id;
        slot.allocation_flags = alloc_flags;
        slot.width = width;
        slot.height = height;
        slot.pitch = pitch;
        slot.format = format;
        pending.push_back(slot);
    }
    auto resource_handle_in_use = [](uint32_t handle) {
        for (const auto &r : g_resources) {
            if (r.handle == handle)
                return true;
        }
        return false;
    };
    auto fresh_handle = [&](uint32_t avoid1, uint32_t avoid2) {
        for (;;) {
            const uint32_t handle = g_next_resource++;
            if (handle == 0 || handle == avoid1 || handle == avoid2 ||
                resource_handle_in_use(handle))
                continue;
            return handle;
        }
    };
    uint32_t resource_handle = req.resource;
    if (create_resource)
        resource_handle = fresh_handle(req.resource, 0);
    const bool nt_security_sharing = (req.flags & kNtSecuritySharing) != 0;
    uint32_t global_share = 0;
    if (create_shared && !nt_security_sharing)
        global_share = fresh_handle(resource_handle, req.global_share);
    if (create_resource)
        g_resources.push_back({resource_handle, req.device,
            create_shared, false, false, nt_security_sharing});
    req.resource = resource_handle;
    req.global_share = global_share;
    auto allocation_handle_in_use = [](uint32_t handle) {
        for (const auto &a : g_allocations) {
            if (a.handle == handle)
                return true;
        }
        return false;
    };
    for (uint32_t i = 0; i < pending.size(); ++i) {
        uint32_t alloc = 0;
        for (;;) {
            alloc = g_next_allocation++;
            if (alloc != 0 && !allocation_handle_in_use(alloc))
                break;
        }
        pending[i].handle = alloc;
        pending[i].resource = resource_handle;
        g_allocations.push_back(pending[i]);
        std::memcpy(req.allocation_info + i * stride, &alloc, sizeof(alloc));
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr,
                "[DXGK]   alloc[%u] handle=0x%x va=0x%llx owned=%d primary=%d geometry=%ux%u pitch=%u fmt=%u\n",
                i, alloc, static_cast<unsigned long long>(pending[i].data_va),
                pending[i].owned ? 1 : 0, pending[i].primary ? 1 : 0,
                pending[i].width, pending[i].height, pending[i].pitch,
                pending[i].format);
    }
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] CreateAllocation device=0x%x flags=0x%x num=%u -> res=0x%x share=0x%x\n",
            req.device, req.flags, req.num_allocations, req.resource,
            req.global_share);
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
            if (a.handle == req.allocation && a.device == req.device) {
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

NTSTATUS sys_NtGdiDdDDIUnlock(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtUnlock *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtUnlock req{};
    std::memcpy(&req, user_request, sizeof(req));
    if (req.num_allocations == 0) {
        std::fprintf(stderr,
            "[DXGK] Unlock invalid num_allocations=0 device=0x%x\n",
            req.device);
        return STATUS_INVALID_PARAMETER;
    }
    if (!req.allocations ||
        !readable_user_buffer(req.allocations,
            req.num_allocations * sizeof(uint32_t))) {
        std::fprintf(stderr,
            "[DXGK] Unlock invalid allocations=%p count=%u\n",
            req.allocations, req.num_allocations);
        return STATUS_ACCESS_VIOLATION;
    }
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool device_ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                device_ok = true;
                break;
            }
        }
        if (!device_ok) {
            std::fprintf(stderr,
                "[DXGK] Unlock invalid device=0x%x\n", req.device);
            return STATUS_INVALID_HANDLE;
        }
        for (uint32_t i = 0; i < req.num_allocations; ++i) {
            uint32_t handle = 0;
            std::memcpy(&handle,
                reinterpret_cast<const uint8_t *>(req.allocations) +
                    i * sizeof(uint32_t),
                sizeof(handle));
            bool handle_ok = false;
            for (const auto &a : g_allocations) {
                if (a.handle != handle)
                    continue;
                if (a.device != req.device) {
                    std::fprintf(stderr,
                        "[DXGK] Unlock allocation=0x%x device mismatch device=0x%x\n",
                        handle, req.device);
                    return STATUS_INVALID_HANDLE;
                }
                handle_ok = true;
                break;
            }
            if (!handle_ok) {
                std::fprintf(stderr,
                    "[DXGK] Unlock invalid allocation=0x%x device=0x%x\n",
                    handle, req.device);
                return STATUS_INVALID_HANDLE;
            }
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIPresent(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtPresent *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtPresent req{};
    std::memcpy(&req, user_request, sizeof(req));
    uint32_t context_device = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.context) {
                ok = true;
                context_device = d.handle;
                break;
            }
        }
        if (!ok) {
            for (const auto &c : g_contexts) {
                if (c.handle == req.context) {
                    ok = true;
                    context_device = c.device;
                    break;
                }
            }
        }
        if (!ok) return STATUS_INVALID_HANDLE;
    }
    if (req.destination != 0) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported hDestination=0x%x: destination allocation present is not implemented\n",
            req.destination);
        return STATUS_NOT_SUPPORTED;
    }
    const uint32_t flags = req.present_flags;
    if (flags & ~kPresentSupportedFlags) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported flags=0x%x (supported=0x%x)\n",
            flags & ~kPresentSupportedFlags, kPresentSupportedFlags);
        return STATUS_NOT_SUPPORTED;
    }
    const uint32_t modes = flags & (kPresentBlt | kPresentColorFill | kPresentFlip);
    const bool redirected_flip = (flags & kPresentRedirectedFlip) != 0;
    if (redirected_flip) {
        if (modes != 0) {
            std::fprintf(stderr,
                "[DXGK] Present RedirectedFlip cannot combine with Blt/ColorFill/Flip flags=0x%x\n",
                flags);
            return STATUS_INVALID_PARAMETER;
        }
    } else if (modes != kPresentBlt && modes != kPresentColorFill &&
        modes != kPresentFlip) {
        std::fprintf(stderr,
            "[DXGK] Present needs exactly one of Blt/ColorFill/Flip, got flags=0x%x\n", flags);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.flip_interval > 5u)
        return STATUS_INVALID_PARAMETER;
    if (req.broadcast_context_count > 64u)
        return STATUS_INVALID_PARAMETER;
    if (req.broadcast_context_count != 0) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported BroadcastContextCount=%u: broadcast present is not implemented\n",
            req.broadcast_context_count);
        return STATUS_NOT_SUPPORTED;
    }
    // Present completes synchronously, so there is no queue to throttle; the
    // optional handle must still be a valid NT semaphore.
    if (req.present_limit_semaphore != 0) {
        auto sem = ObjectManager::instance().get(
            static_cast<HANDLE>(req.present_limit_semaphore));
        if (!sem || sem->type != NtObjectType::Semaphore) {
            std::fprintf(stderr,
                "[DXGK] Present invalid PresentLimitSemaphore=0x%llx\n",
                static_cast<unsigned long long>(req.present_limit_semaphore));
            return STATUS_INVALID_HANDLE;
        }
    }
    if (req.present_regions != nullptr) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported pPresentRegions: present regions are not implemented\n");
        return STATUS_NOT_SUPPORTED;
    }
    if (req.broadcast_src_allocation || req.broadcast_dst_allocation) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported broadcast allocation pointers\n");
        return STATUS_NOT_SUPPORTED;
    }
    if (req.private_driver_size > 0 &&
        (!req.private_driver_data ||
        !readable_user_buffer(req.private_driver_data, req.private_driver_size)))
        return STATUS_ACCESS_VIOLATION;

    // Rotate is a no-op while the Win32k output orientation is identity.
    if (req.window != 0) {
        if (!Win32kState::instance().window_exists(req.window)) {
            std::fprintf(stderr,
                "[DXGK] Present unknown hwnd=0x%llx\n",
                static_cast<unsigned long long>(req.window));
            return STATUS_INVALID_HANDLE;
        }
        if (req.vidpn_source_id != 0 &&
            ((flags & kPresentRestrictVidPnSource) ||
            req.vidpn_source_id != 0xffffffffu)) {
            std::fprintf(stderr,
                "[DXGK] Present unsupported window VidPnSourceId=%u\n",
                req.vidpn_source_id);
            return STATUS_INVALID_PARAMETER;
        }
        if (flags & kPresentDstRectValid) {
            std::fprintf(stderr,
                "[DXGK] Present unsupported window DstRect: only full client area is implemented\n");
            return STATUS_NOT_SUPPORTED;
        }
        if (modes == kPresentFlip) {
            std::fprintf(stderr,
                "[DXGK] Present unsupported window Flip without RedirectedFlip\n");
            return STATUS_NOT_SUPPORTED;
        }
        if (redirected_flip) {
            if (req.sub_rect_cnt != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip SubRectCnt=%u\n",
                    req.sub_rect_cnt);
                return STATUS_NOT_SUPPORTED;
            }
            const auto &hist = req.present_history_token;
            if (hist.model != 2 || hist.token_size != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip token model=%u size=%u\n",
                    hist.model, hist.token_size);
                return STATUS_NOT_SUPPORTED;
            }
            if (hist.composition_binding_id != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip binding=%llu\n",
                    static_cast<unsigned long long>(hist.composition_binding_id));
                return STATUS_NOT_SUPPORTED;
            }
            D3dkmtFlipModelPht pht{};
            std::memcpy(&pht, hist.token, sizeof(pht));
            if (!pht.logical_surface) {
                std::fprintf(stderr,
                    "[DXGK] Present RedirectedFlip missing logical surface\n");
                return STATUS_INVALID_HANDLE;
            }
            auto surface = ObjectManager::instance().get(
                static_cast<HANDLE>(pht.logical_surface));
            if (!surface || surface->type != NtObjectType::CompositionSurface) {
                std::fprintf(stderr,
                    "[DXGK] Present RedirectedFlip invalid logical surface=0x%llx\n",
                    static_cast<unsigned long long>(pht.logical_surface));
                return STATUS_INVALID_HANDLE;
            }
            uint64_t sync_handle = 0;
            std::memcpy(&sync_handle, pht.payload, sizeof(sync_handle));
            if (sync_handle) {
                auto shared_sync =
                    ObjectManager::instance().get(static_cast<HANDLE>(sync_handle));
                if (!shared_sync ||
                    shared_sync->type != NtObjectType::DxgkSharedObject) {
                    std::fprintf(stderr,
                        "[DXGK] Present RedirectedFlip invalid hSyncObject=0x%llx\n",
                        static_cast<unsigned long long>(sync_handle));
                    return STATUS_INVALID_HANDLE;
                }
            }
            constexpr uint32_t kFlipTokenCompSurfaceNotifiedEarly = 1u << 25;
            if ((pht.flags & ~kFlipTokenCompSurfaceNotifiedEarly) != 0 ||
                pht.rotation != 1 || pht.color_space != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip token flags=0x%x rotation=%u colorspace=%u\n",
                    pht.flags, pht.rotation, pht.color_space);
                return STATUS_NOT_SUPPORTED;
            }
            static const uint32_t kIdentityTransform[6] = {
                0x3f800000u, 0u, 0u, 0x3f800000u, 0u, 0u
            };
            for (int i = 0; i < 6; ++i) {
                uint32_t bits = 0;
                std::memcpy(&bits, &pht.transform[i], sizeof(bits));
                if (bits != kIdentityTransform[i]) {
                    std::fprintf(stderr,
                        "[DXGK] Present unsupported RedirectedFlip transform\n");
                    return STATUS_NOT_SUPPORTED;
                }
            }
            if (pht.target_rect.left != 0 || pht.target_rect.top != 0 ||
                pht.target_rect.right != 0 || pht.target_rect.bottom != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip TargetRect\n");
                return STATUS_NOT_SUPPORTED;
            }
            if (pht.source_rect.left != 0 || pht.source_rect.top != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip SourceRect origin (%d,%d)\n",
                    pht.source_rect.left, pht.source_rect.top);
                return STATUS_NOT_SUPPORTED;
            }
            if (pht.source_rect.right <= 0 || pht.source_rect.bottom <= 0 ||
                pht.source_rect.right > 16384 || pht.source_rect.bottom > 16384 ||
                pht.dest_width == 0 || pht.dest_height == 0 ||
                pht.dest_width > 16384 || pht.dest_height > 16384) {
                std::fprintf(stderr,
                    "[DXGK] Present invalid RedirectedFlip geometry src=%dx%d dst=%ux%u\n",
                    pht.source_rect.right, pht.source_rect.bottom,
                    pht.dest_width, pht.dest_height);
                return STATUS_INVALID_PARAMETER;
            }
            const uint32_t src_w = static_cast<uint32_t>(pht.source_rect.right);
            const uint32_t src_h = static_cast<uint32_t>(pht.source_rect.bottom);
            if (pht.dest_width != src_w || pht.dest_height != src_h) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported RedirectedFlip scaling src=%ux%u dst=%ux%u\n",
                    src_w, src_h, pht.dest_width, pht.dest_height);
                return STATUS_NOT_SUPPORTED;
            }
            if (pht.dirty_num_rects > 16) {
                std::fprintf(stderr,
                    "[DXGK] Present invalid RedirectedFlip dirty rect count=%u\n",
                    pht.dirty_num_rects);
                return STATUS_INVALID_PARAMETER;
            }
            for (uint32_t i = 0; i < pht.dirty_num_rects; ++i) {
                const D3dkmtRect &r = pht.dirty_rects[i];
                if (r.left < 0 || r.top < 0 ||
                    r.right > pht.source_rect.right ||
                    r.bottom > pht.source_rect.bottom ||
                    r.left >= r.right || r.top >= r.bottom) {
                    std::fprintf(stderr,
                        "[DXGK] Present invalid RedirectedFlip dirty rect (%d,%d)-(%d,%d)\n",
                        r.left, r.top, r.right, r.bottom);
                    return STATUS_INVALID_PARAMETER;
                }
            }
            if ((flags & kPresentSrcRectValid) &&
                (req.src_rect.left != pht.source_rect.left ||
                req.src_rect.top != pht.source_rect.top ||
                req.src_rect.right != pht.source_rect.right ||
                req.src_rect.bottom != pht.source_rect.bottom)) {
                std::fprintf(stderr,
                    "[DXGK] Present RedirectedFlip SrcRect does not match token SourceRect\n");
                return STATUS_INVALID_PARAMETER;
            }
            std::vector<uint32_t> pixels;
            {
                std::lock_guard<std::mutex> lock(g_dxgk_mu);
                const D3dkmtAllocationSlot *slot = nullptr;
                for (const auto &a : g_allocations) {
                    if (a.handle == req.source) {
                        slot = &a;
                        break;
                    }
                }
                if (!slot)
                    return STATUS_INVALID_HANDLE;
                if (slot->device != context_device) {
                    std::fprintf(stderr,
                        "[DXGK] Present source alloc=0x%x belongs to device=0x%x, context device=0x%x\n",
                        slot->handle, slot->device, context_device);
                    return STATUS_INVALID_HANDLE;
                }
                if (slot->primary || slot->allocation_flags != 0) {
                    std::fprintf(stderr,
                        "[DXGK] Present unsupported RedirectedFlip source alloc=0x%x flags=0x%x\n",
                        slot->handle, slot->allocation_flags);
                    return STATUS_NOT_SUPPORTED;
                }
                const uint64_t need64 = static_cast<uint64_t>(src_w) * 4u * src_h;
                if (need64 > SIZE_MAX)
                    return STATUS_INVALID_PARAMETER;
                const size_t need = static_cast<size_t>(need64);
                if (!slot->data_va || (slot->owned && slot->data_size < need) ||
                    !readable_user_buffer(reinterpret_cast<const void *>(
                        static_cast<uintptr_t>(slot->data_va)), need)) {
                    std::fprintf(stderr,
                        "[DXGK] Present source alloc=0x%x has no readable %ux%u BGRA8 storage "
                        "(va=0x%llx size=%zu need=%zu)\n",
                        slot->handle, src_w, src_h,
                        static_cast<unsigned long long>(slot->data_va),
                        slot->data_size, need);
                    return STATUS_ACCESS_VIOLATION;
                }
                pixels.resize(need / sizeof(uint32_t));
                std::memcpy(pixels.data(),
                    reinterpret_cast<const void *>(
                        static_cast<uintptr_t>(slot->data_va)), need);
            }
            if (!Win32kState::instance().present_dxgk_window_bgra(
                    req.window, pixels.data(), src_h, src_w, 0, 0, src_w, src_h)) {
                std::fprintf(stderr,
                    "[DXGK] Present window RedirectedFlip failed hwnd=0x%llx\n",
                    static_cast<unsigned long long>(req.window));
                return STATUS_NOT_SUPPORTED;
            }
        } else if (modes == kPresentColorFill) {
            if (req.source != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present window ColorFill requires hSource=0, got 0x%x\n",
                    req.source);
                return STATUS_INVALID_PARAMETER;
            }
            if (req.sub_rect_cnt != 0) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported window ColorFill SubRectCnt=%u\n",
                    req.sub_rect_cnt);
                return STATUS_NOT_SUPPORTED;
            }
            if (!Win32kState::instance().present_dxgk_window_fill(req.window, req.color)) {
                std::fprintf(stderr,
                    "[DXGK] Present window ColorFill failed hwnd=0x%llx\n",
                    static_cast<unsigned long long>(req.window));
                return STATUS_NOT_SUPPORTED;
            }
        } else {
            std::vector<uint32_t> pixels;
            uint32_t src_height = 0;
            uint32_t src_pitch_px = 0;
            int32_t src_x = 0, src_y = 0, src_w = 0, src_h = 0;
            {
                std::lock_guard<std::mutex> lock(g_dxgk_mu);
                const D3dkmtAllocationSlot *slot = nullptr;
                for (const auto &a : g_allocations) {
                    if (a.handle == req.source) {
                        slot = &a;
                        break;
                    }
                }
                if (!slot)
                    return STATUS_INVALID_HANDLE;
                if (slot->device != context_device) {
                    std::fprintf(stderr,
                        "[DXGK] Present source alloc=0x%x belongs to device=0x%x, context device=0x%x\n",
                        slot->handle, slot->device, context_device);
                    return STATUS_INVALID_HANDLE;
                }
                uint32_t source_width = slot->width;
                uint32_t source_height = slot->height;
                uint32_t source_pitch = slot->pitch;
                if (slot->primary) {
                    if (slot->vidpn_source_id != 0 || slot->allocation_flags != 1u ||
                        slot->format != kD3dddiFmtA8R8G8B8 || slot->width == 0 ||
                        slot->height == 0 || slot->pitch != slot->width * 4u) {
                        std::fprintf(stderr,
                            "[DXGK] Present unsupported source alloc=0x%x geometry/format "
                            "(src=%u flags=0x%x %ux%u pitch=%u fmt=%u)\n",
                            slot->handle, slot->vidpn_source_id, slot->allocation_flags,
                            slot->width, slot->height, slot->pitch, slot->format);
                        return STATUS_NOT_SUPPORTED;
                    }
                } else {
                    // Non-primary allocations carry no public geometry/format;
                    // SrcRect from the origin declares tight BGRA8 storage.
                    if (slot->allocation_flags != 0) {
                        std::fprintf(stderr,
                            "[DXGK] Present unsupported non-primary source alloc=0x%x flags=0x%x\n",
                            slot->handle, slot->allocation_flags);
                        return STATUS_NOT_SUPPORTED;
                    }
                    if (!(flags & kPresentSrcRectValid) ||
                        req.src_rect.left != 0 || req.src_rect.top != 0 ||
                        req.src_rect.right <= 0 || req.src_rect.bottom <= 0) {
                        std::fprintf(stderr,
                            "[DXGK] Present unsupported source alloc=0x%x: non-primary windowed "
                            "source requires SrcRect starting at origin\n", slot->handle);
                        return STATUS_INVALID_PARAMETER;
                    }
                    if (req.src_rect.right > 16384 || req.src_rect.bottom > 16384) {
                        std::fprintf(stderr,
                            "[DXGK] Present invalid non-primary SrcRect %dx%d\n",
                            req.src_rect.right, req.src_rect.bottom);
                        return STATUS_INVALID_PARAMETER;
                    }
                    source_width = static_cast<uint32_t>(req.src_rect.right);
                    source_height = static_cast<uint32_t>(req.src_rect.bottom);
                    source_pitch = source_width * 4u;
                }
                D3dkmtRect src{0, 0, static_cast<int32_t>(source_width),
                    static_cast<int32_t>(source_height)};
                if (flags & kPresentSrcRectValid)
                    src = req.src_rect;
                if (src.left < 0 || src.top < 0 ||
                    src.right > static_cast<int32_t>(source_width) ||
                    src.bottom > static_cast<int32_t>(source_height) ||
                    src.left >= src.right || src.top >= src.bottom) {
                    std::fprintf(stderr,
                        "[DXGK] Present invalid SrcRect (%d,%d)-(%d,%d) for %ux%u\n",
                        src.left, src.top, src.right, src.bottom,
                        source_width, source_height);
                    return STATUS_INVALID_PARAMETER;
                }
                if (req.sub_rect_cnt > 1u) {
                    std::fprintf(stderr,
                        "[DXGK] Present unsupported SubRectCnt=%u: only one full-source subrect is implemented\n",
                        req.sub_rect_cnt);
                    return STATUS_NOT_SUPPORTED;
                }
                if (req.sub_rect_cnt == 1u) {
                    if (!req.src_sub_rects ||
                        !readable_user_buffer(req.src_sub_rects, sizeof(D3dkmtRect)))
                        return STATUS_ACCESS_VIOLATION;
                    D3dkmtRect sub{};
                    std::memcpy(&sub, req.src_sub_rects, sizeof(sub));
                    if (sub.left != src.left || sub.top != src.top ||
                        sub.right != src.right || sub.bottom != src.bottom) {
                        std::fprintf(stderr,
                            "[DXGK] Present unsupported subrect (%d,%d)-(%d,%d) != source "
                            "rect (%d,%d)-(%d,%d)\n",
                            sub.left, sub.top, sub.right, sub.bottom,
                            src.left, src.top, src.right, src.bottom);
                        return STATUS_NOT_SUPPORTED;
                    }
                }
                const uint64_t need64 = static_cast<uint64_t>(source_pitch) * source_height;
                if (need64 > SIZE_MAX) return STATUS_INVALID_PARAMETER;
                const size_t need = static_cast<size_t>(need64);
                if (!slot->data_va || (slot->owned && slot->data_size < need) ||
                    !readable_user_buffer(reinterpret_cast<const void *>(
                        static_cast<uintptr_t>(slot->data_va)), need)) {
                    std::fprintf(stderr,
                        "[DXGK] Present source alloc=0x%x has no readable %ux%u BGRA8 storage "
                        "(va=0x%llx size=%zu need=%zu)\n",
                        slot->handle, source_width, source_height,
                        static_cast<unsigned long long>(slot->data_va), slot->data_size, need);
                    return STATUS_ACCESS_VIOLATION;
                }
                pixels.resize(need / sizeof(uint32_t));
                std::memcpy(pixels.data(),
                    reinterpret_cast<const void *>(static_cast<uintptr_t>(slot->data_va)), need);
                src_height = source_height;
                src_pitch_px = source_pitch / 4u;
                src_x = src.left;
                src_y = src.top;
                src_w = src.right - src.left;
                src_h = src.bottom - src.top;
            }
            if (!Win32kState::instance().present_dxgk_window_bgra(req.window, pixels.data(),
                    src_height, src_pitch_px, src_x, src_y, src_w, src_h)) {
                std::fprintf(stderr,
                    "[DXGK] Present window Blt failed hwnd=0x%llx\n",
                    static_cast<unsigned long long>(req.window));
                return STATUS_NOT_SUPPORTED;
            }
        }
        Win32kState::instance().present_frame(true);
        req.optimize_for_composition = 0;
        std::memcpy(user_request, &req, sizeof(req));
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr,
                "[DXGK] Present window hwnd=0x%llx ctx=0x%x flags=0x%x src=0x%x color=0x%x\n",
                static_cast<unsigned long long>(req.window), req.context, flags,
                req.source, req.color);
        return STATUS_SUCCESS;
    }

    if (redirected_flip) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported fullscreen RedirectedFlip\n");
        return STATUS_NOT_SUPPORTED;
    }
    if (req.vidpn_source_id != 0) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported VidPnSourceId=%u (only source 0 is backed by Win32k desktop)\n",
            req.vidpn_source_id);
        return STATUS_INVALID_PARAMETER;
    }
    if (req.sub_rect_cnt != 0) {
        std::fprintf(stderr,
            "[DXGK] Present unsupported SubRectCnt=%u: sub-rect presents are not implemented\n",
            req.sub_rect_cnt);
        return STATUS_NOT_SUPPORTED;
    }

    const uint32_t fb_w = Win32kState::instance().width();
    const uint32_t fb_h = Win32kState::instance().height();
    D3dkmtRect dst{0, 0, static_cast<int32_t>(fb_w), static_cast<int32_t>(fb_h)};
    if (flags & kPresentDstRectValid)
        dst = req.dst_rect;
    if (dst.left < 0 || dst.top < 0 || dst.right > static_cast<int32_t>(fb_w) ||
        dst.bottom > static_cast<int32_t>(fb_h) || dst.left >= dst.right ||
        dst.top >= dst.bottom) {
        std::fprintf(stderr,
            "[DXGK] Present invalid DstRect (%d,%d)-(%d,%d) for %ux%u\n",
            dst.left, dst.top, dst.right, dst.bottom, fb_w, fb_h);
        return STATUS_INVALID_PARAMETER;
    }

    const bool color_fill = modes == kPresentColorFill;
    if (color_fill) {
        Win32kState::instance().present_dxgk_fill(req.color, dst.left, dst.top,
            dst.right - dst.left, dst.bottom - dst.top);
    } else {
        std::vector<uint32_t> pixels;
        uint32_t src_height = 0;
        uint32_t src_pitch_px = 0;
        int32_t src_x = 0, src_y = 0, src_w = 0, src_h = 0;
        {
            std::lock_guard<std::mutex> lock(g_dxgk_mu);
            const D3dkmtAllocationSlot *slot = nullptr;
            for (const auto &a : g_allocations) {
                if (a.handle == req.source) {
                    slot = &a;
                    break;
                }
            }
            if (!slot)
                return STATUS_INVALID_HANDLE;
            if (slot->device != context_device) {
                std::fprintf(stderr,
                    "[DXGK] Present source alloc=0x%x belongs to device=0x%x, context device=0x%x\n",
                    slot->handle, slot->device, context_device);
                return STATUS_INVALID_HANDLE;
            }
            if (!slot->primary) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported source alloc=0x%x: non-primary allocation geometry/format unknown "
                    "(public D3DDDI_ALLOCATIONINFO has no width/height/pitch/format; pPrivateDriverData is opaque)\n",
                    slot->handle);
                return STATUS_NOT_SUPPORTED;
            }
            if (slot->vidpn_source_id != 0 || slot->allocation_flags != 1u ||
                slot->format != kD3dddiFmtA8R8G8B8 || slot->width == 0 || slot->height == 0 ||
                slot->pitch != slot->width * 4u) {
                std::fprintf(stderr,
                    "[DXGK] Present unsupported source alloc=0x%x: geometry/format unsupported "
                    "(src=%u flags=0x%x %ux%u pitch=%u fmt=%u)\n",
                    slot->handle, slot->vidpn_source_id, slot->allocation_flags,
                    slot->width, slot->height, slot->pitch, slot->format);
                return STATUS_NOT_SUPPORTED;
            }
            D3dkmtRect src{0, 0, static_cast<int32_t>(slot->width),
                static_cast<int32_t>(slot->height)};
            if (flags & kPresentSrcRectValid)
                src = req.src_rect;
            if (src.left < 0 || src.top < 0 || src.right > static_cast<int32_t>(slot->width) ||
                src.bottom > static_cast<int32_t>(slot->height) || src.left >= src.right ||
                src.top >= src.bottom) {
                std::fprintf(stderr,
                    "[DXGK] Present invalid SrcRect (%d,%d)-(%d,%d) for %ux%u\n",
                    src.left, src.top, src.right, src.bottom, slot->width, slot->height);
                return STATUS_INVALID_PARAMETER;
            }
            const size_t need = static_cast<size_t>(slot->pitch) * slot->height;
            if (!slot->data_va || (slot->owned && slot->data_size < need) ||
                !readable_user_buffer(reinterpret_cast<const void *>(
                    static_cast<uintptr_t>(slot->data_va)), need)) {
                std::fprintf(stderr,
                    "[DXGK] Present source alloc=0x%x has no readable %ux%u BGRA8 storage "
                    "(va=0x%llx size=%zu need=%zu)\n",
                    slot->handle, slot->width, slot->height,
                    static_cast<unsigned long long>(slot->data_va), slot->data_size, need);
                return STATUS_ACCESS_VIOLATION;
            }
            pixels.resize(need / sizeof(uint32_t));
            std::memcpy(pixels.data(),
                reinterpret_cast<const void *>(static_cast<uintptr_t>(slot->data_va)), need);
            src_height = slot->height;
            src_pitch_px = slot->pitch / 4u;
            src_x = src.left;
            src_y = src.top;
            src_w = src.right - src.left;
            src_h = src.bottom - src.top;
        }
        Win32kState::instance().present_dxgk_bgra(pixels.data(), src_height, src_pitch_px,
            src_x, src_y, src_w, src_h,
            dst.left, dst.top, static_cast<uint32_t>(dst.right - dst.left),
            static_cast<uint32_t>(dst.bottom - dst.top));
    }
    Win32kState::instance().present_frame(true);
    req.optimize_for_composition = 0;
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] Present ctx=0x%x flags=0x%x src=0x%x dst=(%d,%d)-(%d,%d)\n",
            req.context, flags, req.source, dst.left, dst.top, dst.right, dst.bottom);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIGetDeviceState(TrapFrame &tf) {
    auto *user_request = reinterpret_cast<D3dkmtGetDeviceState *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    if (reinterpret_cast<uintptr_t>(user_request) &
        (alignof(D3dkmtGetDeviceState) - 1u)) {
        std::fprintf(stderr,
            "[DXGK] GetDeviceState misaligned request=%p\n",
            static_cast<void *>(user_request));
        return static_cast<NTSTATUS>(0x80000002u);
    }
    D3dkmtGetDeviceState req{};
    std::memcpy(&req, user_request, sizeof(req));
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool device_ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                device_ok = true;
                break;
            }
        }
        if (!device_ok) {
            std::fprintf(stderr,
                "[DXGK] GetDeviceState invalid device=0x%x\n", req.device);
            return STATUS_INVALID_HANDLE;
        }
    }
    if (req.state_type == 1u) {
        const uint32_t active = 1u; // D3DKMT_DEVICEEXECUTION_ACTIVE
        std::memcpy(reinterpret_cast<uint8_t *>(user_request) +
            offsetof(D3dkmtGetDeviceState, state.state_value),
            &active, sizeof(active));
        return STATUS_SUCCESS;
    }
    if (req.state_type == 3u) {
        const uint32_t reset_state = 0u; // D3DKMT_DEVICERESET_STATE
        std::memcpy(reinterpret_cast<uint8_t *>(user_request) +
            offsetof(D3dkmtGetDeviceState, state.state_value),
            &reset_state, sizeof(reset_state));
        return STATUS_SUCCESS;
    }
    if (req.state_type >= 2u && req.state_type <= 6u) {
        std::fprintf(stderr,
            "[DXGK] GetDeviceState unsupported state_type=%u\n",
            req.state_type);
        return STATUS_NOT_SUPPORTED;
    }
    std::fprintf(stderr,
        "[DXGK] GetDeviceState invalid state_type=%u\n",
        req.state_type);
    return STATUS_INVALID_PARAMETER;
}

NTSTATUS sys_NtGdiDdDDIConfigureSharedResource(TrapFrame &tf) {
    auto *user_request =
        reinterpret_cast<D3dkmtConfigureSharedResource *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtConfigureSharedResource req{};
    std::memcpy(&req, user_request, sizeof(req));
    if (req.is_dwm > 1 || req.allow_access > 1)
        return STATUS_INVALID_PARAMETER;
    if (!req.is_dwm && !req.process)
        return STATUS_INVALID_PARAMETER;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (auto &r : g_resources) {
            if (r.handle == req.resource && r.device == req.device) {
                r.access_configured = true;
                r.allow_access = req.allow_access != 0;
                found = true;
                break;
            }
        }
    }
    if (!found)
        return STATUS_INVALID_HANDLE;
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] ConfigureSharedResource dev=0x%x res=0x%x dwm=%u proc=%p allow=%u\n",
            req.device, req.resource, req.is_dwm, req.process,
            req.allow_access);
    return STATUS_SUCCESS;
}

// Win11 win32u resolves CreateSynchronizationObject* to INFO2 layout.
NTSTATUS sys_NtGdiDdDDICreateSynchronizationObject(TrapFrame &tf) {
    auto *user_request =
        reinterpret_cast<D3dkmtCreateSynchronizationObject *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)) ||
        !writable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreateSynchronizationObject req{};
    std::memcpy(&req, user_request, sizeof(req));
    constexpr uint32_t kMutex = 1;
    constexpr uint32_t kSemaphore = 2;
    constexpr uint32_t kFence = 3;
    constexpr uint32_t kMonitoredFence = 5;
    constexpr uint32_t kFlagShared = 1u << 0;
    constexpr uint32_t kFlagNtSecuritySharing = 1u << 1;
    constexpr uint32_t kFlagCrossAdapter = 1u << 2;
    constexpr uint32_t kFlagTopOfPipeline = 1u << 3;
    constexpr uint32_t kFlagNoSignal = 1u << 4;
    constexpr uint32_t kFlagNoWait = 1u << 5;
    constexpr uint32_t kFlagNoSignalMaxValueOnTdr = 1u << 6;
    constexpr uint32_t kFlagNoGPUAccess = 1u << 7;
    constexpr uint32_t kFlagSignalByKmd = 1u << 8;
    constexpr uint32_t kFlagUnused = 1u << 9;
    constexpr uint32_t kFlagUnwaitCpuWaitersOnlyOnDestroy = 1u << 10;
    constexpr uint32_t kFlagReserved0 = 0x80000000u;
    constexpr uint32_t kKnownFlags = kFlagShared | kFlagNtSecuritySharing |
        kFlagCrossAdapter | kFlagTopOfPipeline | kFlagNoSignal | kFlagNoWait |
        kFlagNoSignalMaxValueOnTdr | kFlagNoGPUAccess | kFlagSignalByKmd |
        kFlagUnused | kFlagUnwaitCpuWaitersOnlyOnDestroy | kFlagReserved0;
    // Win11 D3D11 sets Reserved0 (bit31) with Shared|NtSecuritySharing.
    constexpr uint32_t kSupportedFlags =
        kFlagShared | kFlagNtSecuritySharing | kFlagReserved0;
    constexpr uint32_t kUnsupportedFlags = kKnownFlags & ~kSupportedFlags;
    const uint32_t info_flags = req.info.flags;
    if (info_flags & ~kKnownFlags)
        return STATUS_INVALID_PARAMETER;
    if (info_flags & kFlagUnused)
        return STATUS_INVALID_PARAMETER;
    const bool shared = (info_flags & kFlagShared) != 0;
    const bool nt_security_sharing =
        (info_flags & kFlagNtSecuritySharing) != 0;
    if (nt_security_sharing && !shared)
        return STATUS_INVALID_PARAMETER;
    if ((info_flags & kFlagReserved0) && !(shared && nt_security_sharing))
        return STATUS_INVALID_PARAMETER;
    if ((info_flags & (kFlagNoSignal | kFlagNoWait)) ==
        (kFlagNoSignal | kFlagNoWait))
        return STATUS_INVALID_PARAMETER;
    if (req.info.type == kMutex) {
    } else if (req.info.type == kSemaphore) {
        if (req.info.u.semaphore.max_count == 0 ||
            req.info.u.semaphore.initial_count >
                req.info.u.semaphore.max_count)
            return STATUS_INVALID_PARAMETER;
    } else if (req.info.type == kFence || req.info.type == kMonitoredFence) {
    } else {
        std::fprintf(stderr,
            "[DXGK] CreateSynchronizationObject unsupported type=%u\n",
            req.info.type);
        return STATUS_NOT_IMPLEMENTED;
    }
    const uint32_t monitored_allowed = req.info.type == kMonitoredFence
        ? (kFlagNoSignalMaxValueOnTdr | kFlagNoGPUAccess | kFlagSignalByKmd |
            kFlagUnwaitCpuWaitersOnlyOnDestroy | kFlagNoSignal | kFlagNoWait)
        : 0u;
    const uint32_t unsupported_flags = info_flags & (kUnsupportedFlags & ~monitored_allowed);
    if (unsupported_flags) {
        if (unsupported_flags & (kFlagTopOfPipeline | kFlagNoSignal |
                kFlagNoWait | kFlagNoSignalMaxValueOnTdr | kFlagNoGPUAccess |
                kFlagSignalByKmd))
            return STATUS_INVALID_PARAMETER;
        std::fprintf(stderr,
            "[DXGK] CreateSynchronizationObject unsupported flags=0x%x type=%u\n",
            unsupported_flags, req.info.type);
        return STATUS_NOT_IMPLEMENTED;
    }
    uint64_t fence_va = 0;
    if (req.info.type == kMonitoredFence) {
        size_t sz = 0x1000;
        NTSTATUS alloc_st = VirtualMemoryManager::instance().allocate(
            fence_va, sz, 0x3000u, 0x04u);
        if (alloc_st != STATUS_SUCCESS)
            return alloc_st;
        std::memcpy(reinterpret_cast<void *>(fence_va),
            &req.info.u.monitored_fence.initial_fence_value, sizeof(uint64_t));
    }
    uint32_t handle = 0;
    uint32_t shared_handle = 0;
    const bool legacy_shared = shared && !nt_security_sharing;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool device_ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                device_ok = true;
                break;
            }
        }
        if (!device_ok) {
            if (fence_va) {
                size_t sz = 0;
                VirtualMemoryManager::instance().free(fence_va, sz, 0x8000u);
            }
            return STATUS_INVALID_HANDLE;
        }
        for (;;) {
            handle = g_next_sync_object++;
            bool used = false;
            for (const auto &o : g_sync_objects) {
                if (o.handle == handle) {
                    used = true;
                    break;
                }
            }
            if (handle != 0 && !used)
                break;
        }
        if (legacy_shared) {
            for (;;) {
                shared_handle = g_next_shared_sync_object++;
                bool used = false;
                for (const auto &o : g_sync_objects) {
                    if (o.shared_handle == shared_handle) {
                        used = true;
                        break;
                    }
                }
                if (shared_handle != 0 && shared_handle != handle &&
                    !used)
                    break;
            }
        }
        D3dkmtSynchronizationObjectSlot slot{};
        slot.handle = handle;
        slot.device = req.device;
        slot.type = req.info.type;
        slot.shared_handle = shared_handle;
        slot.fence_va = fence_va;
        slot.shared = shared;
        slot.nt_security_sharing = nt_security_sharing;
        g_sync_objects.push_back(slot);
    }
    if (req.info.type == kMonitoredFence) {
        req.info.u.monitored_fence.fence_value_cpu_va =
            reinterpret_cast<void *>(fence_va);
        req.info.u.monitored_fence.fence_value_gpu_va = fence_va;
    }
    req.info.shared_handle = legacy_shared ? shared_handle : 0;
    req.sync_object = handle;
    std::memcpy(user_request, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] CreateSynchronizationObject dev=0x%x type=%u flags=0x%x -> sync=0x%x share=0x%x\n",
            req.device, req.info.type, req.info.flags, handle,
            shared_handle);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroySynchronizationObject(TrapFrame &tf) {
    const auto *user_request =
        reinterpret_cast<const D3dkmtDestroySynchronizationObject *>(
            arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtDestroySynchronizationObject req{};
    std::memcpy(&req, user_request, sizeof(req));
    bool found = false;
    uint64_t fence_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (auto it = g_sync_objects.begin(); it != g_sync_objects.end();
            ++it) {
            if (it->handle == req.sync_object) {
                fence_va = it->fence_va;
                g_sync_objects.erase(it);
                found = true;
                break;
            }
        }
    }
    if (fence_va) {
        size_t sz = 0;
        VirtualMemoryManager::instance().free(fence_va, sz, 0x8000u);
    }
    return found ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS sys_NtGdiDdDDIShareObjects(TrapFrame &tf) {
    const uint32_t count = static_cast<uint32_t>(arg_at(tf, 0));
    const auto *handles =
        reinterpret_cast<const uint32_t *>(arg_at(tf, 1));
    const void *attr = reinterpret_cast<const void *>(arg_at(tf, 2));
    const uint32_t access = static_cast<uint32_t>(arg_at(tf, 3));
    auto *out = reinterpret_cast<HANDLE *>(arg_at(tf, 4));
    if (!handles || !out)
        return STATUS_INVALID_PARAMETER;
    if (count != 1 && count != 3)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(handles, count * sizeof(uint32_t)) ||
        !writable_user_buffer(out, sizeof(HANDLE)))
        return STATUS_ACCESS_VIOLATION;
    if (attr && !readable_user_buffer(attr, 48))
        return STATUS_ACCESS_VIOLATION;
    uint32_t in[3] = {};
    std::memcpy(in, handles, count * sizeof(uint32_t));
    if (count == 3) {
        std::fprintf(stderr,
            "[DXGK] ShareObjects count=3 unsupported\n");
        return STATUS_NOT_IMPLEMENTED;
    }
    bool found = false;
    const char *kind = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (const auto &o : g_sync_objects) {
            if (o.handle == in[0] && o.shared &&
                o.nt_security_sharing) {
                found = true;
                kind = "sync";
                break;
            }
        }
        if (!found) {
            for (const auto &r : g_resources) {
                if (r.handle == in[0] && r.shared &&
                    r.nt_security_sharing) {
                    found = true;
                    kind = "res";
                    break;
                }
            }
        }
    }
    if (!found)
        return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::DxgkSharedObject;
    const HANDLE handle = ObjectManager::instance().insert(obj, access);
    std::memcpy(out, &handle, sizeof(handle));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] ShareObjects count=1 handle=0x%x kind=%s access=0x%x -> nt=%p\n",
            in[0], kind, access, reinterpret_cast<void *>(handle));
    return STATUS_SUCCESS;
}

NTSTATUS destroy_allocation_impl(TrapFrame &tf, bool is_v2) {
    auto *user_request =
        reinterpret_cast<D3dkmtDestroyAllocation2 *>(arg_at(tf, 0));
    if (!user_request)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_request, sizeof(*user_request)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtDestroyAllocation2 req{};
    std::memcpy(&req, user_request, sizeof(req));
    if (!is_v2)
        req.flags = 0;
    std::vector<uint32_t> handles;
    if (req.allocation_count > 0) {
        if (!req.allocation_list ||
            !readable_user_buffer(req.allocation_list, req.allocation_count * sizeof(uint32_t)))
            return STATUS_ACCESS_VIOLATION;
        handles.resize(req.allocation_count);
        std::memcpy(handles.data(), req.allocation_list,
            req.allocation_count * sizeof(uint32_t));
    }
    if (req.resource == 0 && handles.empty())
        return STATUS_INVALID_PARAMETER;
    if (is_v2 && (req.flags & ~kDestroyAllocation2SupportedFlags)) {
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr,
                "[DXGK] DestroyAllocation2 unsupported flags=0x%x\n", req.flags);
        return STATUS_INVALID_PARAMETER;
    }
    struct FreedSlot {
        uint64_t va;
        size_t size;
    };
    std::vector<FreedSlot> freed;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool device_ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                device_ok = true;
                break;
            }
        }
        if (!device_ok)
            return STATUS_INVALID_HANDLE;
        if (req.resource != 0) {
            bool resource_ok = false;
            for (const auto &r : g_resources) {
                if (r.handle != req.resource)
                    continue;
                if (r.device != req.device)
                    return STATUS_INVALID_HANDLE;
                resource_ok = true;
            }
            for (const auto &a : g_allocations) {
                if (a.resource != req.resource)
                    continue;
                if (a.device != req.device)
                    return STATUS_INVALID_HANDLE;
                resource_ok = true;
            }
            if (!resource_ok)
                return STATUS_INVALID_HANDLE;
        }
        for (uint32_t h : handles) {
            bool handle_ok = false;
            for (const auto &a : g_allocations) {
                if (a.handle != h)
                    continue;
                if (a.device != req.device)
                    return STATUS_INVALID_HANDLE;
                handle_ok = true;
                break;
            }
            if (!handle_ok)
                return STATUS_INVALID_HANDLE;
        }
        for (auto it = g_allocations.begin(); it != g_allocations.end();) {
            bool match = req.resource != 0 && it->resource == req.resource &&
                it->device == req.device;
            if (!match && !handles.empty() && it->device == req.device) {
                for (uint32_t h : handles) {
                    if (h == it->handle) {
                        match = true;
                        break;
                    }
                }
            }
            if (!match) {
                ++it;
                continue;
            }
            if (it->owned && it->data_va && it->data_size)
                freed.push_back({it->data_va, it->data_size});
            it = g_allocations.erase(it);
        }
        if (req.resource != 0) {
            for (auto it = g_resources.begin(); it != g_resources.end();) {
                if (it->handle == req.resource && it->device == req.device)
                    it = g_resources.erase(it);
                else
                    ++it;
            }
        }
    }
    for (auto &f : freed) {
        uint64_t base = f.va;
        size_t size = f.size;
        VirtualMemoryManager::instance().free(base, size, 0x8000u);
    }
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr,
            "[DXGK] DestroyAllocation%s device=0x%x res=0x%x count=%u freed=%zu\n",
            is_v2 ? "2" : "", req.device, req.resource, req.allocation_count,
            freed.size());
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyAllocation(TrapFrame &tf) {
    return destroy_allocation_impl(tf, false);
}

NTSTATUS sys_NtGdiDdDDIDestroyAllocation2(TrapFrame &tf) {
    return destroy_allocation_impl(tf, true);
}

REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyContext, 0xFFFF,
    sys_NtGdiDdDDIDestroyContext);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateAllocation, 0xFFFF,
    sys_NtGdiDdDDICreateAllocation);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyAllocation, 0xFFFF,
    sys_NtGdiDdDDIDestroyAllocation);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyAllocation2, 0xFFFF,
    sys_NtGdiDdDDIDestroyAllocation2);
REGISTER_NT_SYSCALL(NtGdiDdDDIConfigureSharedResource, 0xFFFF,
    sys_NtGdiDdDDIConfigureSharedResource);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateSynchronizationObject, 0xFFFF,
    sys_NtGdiDdDDICreateSynchronizationObject);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateSynchronizationObject2, 0xFFFF,
    sys_NtGdiDdDDICreateSynchronizationObject);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroySynchronizationObject, 0xFFFF,
    sys_NtGdiDdDDIDestroySynchronizationObject);
REGISTER_NT_SYSCALL(NtGdiDdDDIShareObjects, 0xFFFF,
    sys_NtGdiDdDDIShareObjects);
REGISTER_NT_SYSCALL(NtGdiDdDDILock, 0xFFFF,
    sys_NtGdiDdDDILock);
REGISTER_NT_SYSCALL(NtGdiDdDDIUnlock, 0xFFFF,
    sys_NtGdiDdDDIUnlock);
REGISTER_NT_SYSCALL(NtGdiDdDDIPresent, 0xFFFF,
    sys_NtGdiDdDDIPresent);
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
    std::vector<uint8_t> cmd_trace;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (const auto &c : g_contexts) {
            if (c.handle == req.context) {
                slot = c;
                found = true;
                break;
            }
        }
        if (found && SyscallTable::instance().trace_enabled() &&
            req.command_length > 0 && req.command_length <= 64 &&
            readable_user_buffer(reinterpret_cast<const void *>(
                slot.cmd_base + req.command_offset), req.command_length)) {
            cmd_trace.resize(req.command_length);
            std::memcpy(cmd_trace.data(), reinterpret_cast<const void *>(
                slot.cmd_base + req.command_offset), req.command_length);
        }
    }
    if (!found)
        return STATUS_INVALID_HANDLE;
    if (req.command_length >= 24 && req.command_offset <= slot.cmd_size &&
        req.command_length <= slot.cmd_size - req.command_offset) {
        const auto *cmd_ptr = reinterpret_cast<const uint8_t *>(
            slot.cmd_base + req.command_offset);
        if (readable_user_buffer(cmd_ptr, 24) &&
            std::memcmp(cmd_ptr, "SYNC", 4) == 0) {
            HANDLE ev1 = 0;
            std::memcpy(&ev1, cmd_ptr + 8, sizeof(ev1));
            auto ev = ObjectManager::instance().get(ev1);
            if (ev && ev->type == NtObjectType::Event)
                signal_sync_event(ev, tf.x[18]);
        }
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[DXGK] Render ctx=0x%x off=%u cmd_len=%u allocs=%u patches=%u flags=0x%x pdd=%u in_cmd=%p/%u in_alloc=%p/%u in_patch=%p/%u bcast=%u pht=0x%llx\n",
            req.context, req.command_offset, req.command_length,
            req.allocation_count, req.patch_location_count, req.flags,
            req.private_driver_size, req.new_command_buffer,
            req.new_command_buffer_size, req.new_allocation_list,
            req.new_allocation_list_size, req.new_patch_location_list,
            req.new_patch_location_size, req.broadcast_context_count,
            static_cast<unsigned long long>(req.present_history_token));
        if (!cmd_trace.empty()) {
            std::fprintf(stderr, "[DXGK]   cmd:");
            for (uint8_t b : cmd_trace)
                std::fprintf(stderr, " %02x", b);
            std::fprintf(stderr, "\n");
        }
    }
    req.new_command_buffer = reinterpret_cast<void *>(slot.cmd_base);
    req.new_command_buffer_size = static_cast<uint32_t>(slot.cmd_size);
    req.new_allocation_list = reinterpret_cast<void *>(slot.alloc_base);
    req.new_allocation_list_size = 64u;
    req.new_patch_location_list = reinterpret_cast<void *>(slot.patch_base);
    req.new_patch_location_size = 64u;
    req.queued_buffer_count = 0u;
    req.new_command_buffer_va = slot.cmd_base;
    std::memcpy(user_request, &req, sizeof(req));
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDIGetDeviceState, 0xFFFF,
    sys_NtGdiDdDDIGetDeviceState);
REGISTER_NT_SYSCALL(NtGdiDdDDIRender, 0xFFFF,
    sys_NtGdiDdDDIRender);

struct D3dkmtCreatePagingQueue {
    uint32_t device;
    int32_t priority;
    uint32_t paging_queue;
    uint32_t sync_object;
    void *fence_value_cpu_va;
    uint32_t physical_adapter_index;
    uint32_t pad0;
};
static_assert(sizeof(D3dkmtCreatePagingQueue) == 32);

struct D3dddiDestroyPagingQueue {
    uint32_t paging_queue;
};
static_assert(sizeof(D3dddiDestroyPagingQueue) == 4);

struct D3dkmtPagingQueueSlot {
    uint32_t handle = 0;
    uint32_t device = 0;
    uint32_t sync_object = 0;
    uint64_t fence_va = 0;
};
std::vector<D3dkmtPagingQueueSlot> g_paging_queues;
uint32_t g_next_paging_queue = 0x8001u;

NTSTATUS sys_NtGdiDdDDICreatePagingQueue(TrapFrame &tf) {
    auto *user_req = reinterpret_cast<D3dkmtCreatePagingQueue *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)) ||
        !writable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreatePagingQueue req{};
    std::memcpy(&req, user_req, sizeof(req));
    if (req.physical_adapter_index != 0)
        return STATUS_INVALID_PARAMETER;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                ok = true;
                break;
            }
        }
        if (!ok)
            return STATUS_INVALID_HANDLE;
    }
    uint64_t fence_va = 0;
    size_t fence_sz = 0x1000;
    NTSTATUS st = VirtualMemoryManager::instance().allocate(
        fence_va, fence_sz, 0x3000u, 0x04u);
    if (st != STATUS_SUCCESS)
        return st;
    std::memset(reinterpret_cast<void *>(fence_va), 0, sizeof(uint64_t));
    uint32_t pq_handle = 0;
    uint32_t sync_handle = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        pq_handle = g_next_paging_queue++;
        sync_handle = g_next_sync_object++;
        g_paging_queues.push_back({pq_handle, req.device, sync_handle, fence_va});
    }
    req.paging_queue = pq_handle;
    req.sync_object = sync_handle;
    req.fence_value_cpu_va = reinterpret_cast<void *>(fence_va);
    std::memcpy(user_req, &req, sizeof(req));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIDestroyPagingQueue(TrapFrame &tf) {
    const auto *user_req =
        reinterpret_cast<const D3dddiDestroyPagingQueue *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dddiDestroyPagingQueue req{};
    std::memcpy(&req, user_req, sizeof(req));
    uint64_t fence_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        auto it = g_paging_queues.begin();
        for (; it != g_paging_queues.end(); ++it) {
            if (it->handle == req.paging_queue)
                break;
        }
        if (it == g_paging_queues.end())
            return STATUS_INVALID_HANDLE;
        fence_va = it->fence_va;
        g_paging_queues.erase(it);
    }
    if (fence_va) {
        size_t sz = 0;
        VirtualMemoryManager::instance().free(fence_va, sz, 0x8000u);
    }
    return STATUS_SUCCESS;
}

struct D3dkmtCreateContextVirtual {
    uint32_t device;
    uint32_t node_ordinal;
    uint32_t engine_affinity;
    uint32_t flags;
    void *private_driver_data;
    uint32_t private_driver_size;
    uint32_t client_hint;
    uint32_t context;
    uint32_t pad0;
};
static_assert(sizeof(D3dkmtCreateContextVirtual) == 40);

NTSTATUS sys_NtGdiDdDDICreateContextVirtual(TrapFrame &tf) {
    auto *user_req = reinterpret_cast<D3dkmtCreateContextVirtual *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)) ||
        !writable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtCreateContextVirtual req{};
    std::memcpy(&req, user_req, sizeof(req));
    if (req.private_driver_size > 0 &&
        (!req.private_driver_data ||
        !readable_user_buffer(req.private_driver_data, req.private_driver_size)))
        return STATUS_ACCESS_VIOLATION;
    uint32_t handle = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        bool ok = false;
        for (const auto &d : g_devices) {
            if (d.handle == req.device) {
                ok = true;
                break;
            }
        }
        if (!ok)
            return STATUS_INVALID_HANDLE;
        handle = g_next_context++;
        g_contexts.push_back({handle, 0, 0, 0, 0, 0, 0, req.device});
    }
    req.context = handle;
    std::memcpy(user_req, &req, sizeof(req));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[DXGK] CreateContextVirtual device=0x%x node=%u -> ctx=0x%x\n",
            req.device, req.node_ordinal, handle);
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDICreatePagingQueue, 0xFFFF,
    sys_NtGdiDdDDICreatePagingQueue);
REGISTER_NT_SYSCALL(NtGdiDdDDIDestroyPagingQueue, 0xFFFF,
    sys_NtGdiDdDDIDestroyPagingQueue);
REGISTER_NT_SYSCALL(NtGdiDdDDICreateContextVirtual, 0xFFFF,
    sys_NtGdiDdDDICreateContextVirtual);

std::condition_variable g_dxgk_cv;

uint64_t find_sync_fence_va_locked(uint32_t handle) {
    for (const auto &o : g_sync_objects) {
        if (o.handle == handle)
            return o.fence_va;
    }
    for (const auto &pq : g_paging_queues) {
        if (pq.sync_object == handle)
            return pq.fence_va;
    }
    return 0;
}

bool valid_sync_handle_locked(uint32_t handle) {
    for (const auto &o : g_sync_objects) {
        if (o.handle == handle)
            return true;
    }
    for (const auto &pq : g_paging_queues) {
        if (pq.sync_object == handle)
            return true;
    }
    return false;
}

void update_fence_value(uint64_t fence_va, uint64_t value) {
    if (!fence_va)
        return;
    auto *p = reinterpret_cast<std::atomic<uint64_t> *>(fence_va);
    uint64_t cur = p->load(std::memory_order_acquire);
    while (cur < value &&
        !p->compare_exchange_weak(cur, value, std::memory_order_release,
            std::memory_order_acquire)) {}
}

struct D3dkmtSignalSyncFromGpu2 {
    uint32_t object_count;
    uint32_t pad0;
    const uint32_t *object_handles;
    uint32_t flags;
    uint32_t broadcast_context_count;
    const uint32_t *broadcast_contexts;
    union {
        uint64_t fence_value;
        HANDLE cpu_event_handle;
        const uint64_t *monitored_fence_values;
        uint64_t reserved[8];
    } u;
};
static_assert(sizeof(D3dkmtSignalSyncFromGpu2) == 96);

struct D3dkmtSignalSyncFromCpu {
    uint32_t device;
    uint32_t object_count;
    const uint32_t *object_handles;
    const uint64_t *fence_values;
    uint32_t flags;
    uint32_t pad0;
};
static_assert(sizeof(D3dkmtSignalSyncFromCpu) == 32);

struct D3dkmtWaitSyncFromCpu {
    uint32_t device;
    uint32_t object_count;
    const uint32_t *object_handles;
    const uint64_t *fence_values;
    HANDLE async_event;
    uint32_t flags;
    uint32_t pad0;
};
static_assert(sizeof(D3dkmtWaitSyncFromCpu) == 40);

NTSTATUS sys_NtGdiDdDDISignalSynchronizationObjectFromGpu2(TrapFrame &tf) {
    const auto *user_req =
        reinterpret_cast<const D3dkmtSignalSyncFromGpu2 *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtSignalSyncFromGpu2 req{};
    std::memcpy(&req, user_req, sizeof(req));
    if (req.flags & 0x2u) {
        auto ev = ObjectManager::instance().get(req.u.cpu_event_handle);
        if (ev && ev->type == NtObjectType::Event)
            signal_sync_event(ev, tf.x[18]);
        return STATUS_SUCCESS;
    }
    if (req.object_count == 0)
        return STATUS_SUCCESS;
    if (!req.object_handles ||
        !readable_user_buffer(req.object_handles, req.object_count * sizeof(uint32_t)))
        return STATUS_ACCESS_VIOLATION;
    std::vector<uint32_t> handles(req.object_count);
    std::memcpy(handles.data(), req.object_handles, req.object_count * sizeof(uint32_t));
    std::vector<uint64_t> values(req.object_count, req.u.fence_value);
    if (req.u.monitored_fence_values &&
        readable_user_buffer(req.u.monitored_fence_values,
            req.object_count * sizeof(uint64_t))) {
        std::memcpy(values.data(), req.u.monitored_fence_values,
            req.object_count * sizeof(uint64_t));
    }
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (uint32_t i = 0; i < req.object_count; ++i) {
            if (!valid_sync_handle_locked(handles[i]))
                return STATUS_INVALID_HANDLE;
            update_fence_value(find_sync_fence_va_locked(handles[i]), values[i]);
        }
    }
    g_dxgk_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDISignalSynchronizationObjectFromCpu(TrapFrame &tf) {
    const auto *user_req =
        reinterpret_cast<const D3dkmtSignalSyncFromCpu *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtSignalSyncFromCpu req{};
    std::memcpy(&req, user_req, sizeof(req));
    if (req.object_count == 0)
        return STATUS_SUCCESS;
    if (!req.object_handles || !req.fence_values ||
        !readable_user_buffer(req.object_handles, req.object_count * sizeof(uint32_t)) ||
        !readable_user_buffer(req.fence_values, req.object_count * sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    std::vector<uint32_t> handles(req.object_count);
    std::vector<uint64_t> values(req.object_count);
    std::memcpy(handles.data(), req.object_handles, req.object_count * sizeof(uint32_t));
    std::memcpy(values.data(), req.fence_values, req.object_count * sizeof(uint64_t));
    {
        std::lock_guard<std::mutex> lock(g_dxgk_mu);
        for (uint32_t i = 0; i < req.object_count; ++i) {
            if (!valid_sync_handle_locked(handles[i]))
                return STATUS_INVALID_HANDLE;
            update_fence_value(find_sync_fence_va_locked(handles[i]), values[i]);
        }
    }
    g_dxgk_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGdiDdDDIWaitForSynchronizationObjectFromCpu(TrapFrame &tf) {
    const auto *user_req =
        reinterpret_cast<const D3dkmtWaitSyncFromCpu *>(arg_at(tf, 0));
    if (!user_req)
        return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(user_req, sizeof(*user_req)))
        return STATUS_ACCESS_VIOLATION;
    D3dkmtWaitSyncFromCpu req{};
    std::memcpy(&req, user_req, sizeof(req));
    if (req.object_count == 0)
        return STATUS_SUCCESS;
    if (!req.object_handles || !req.fence_values ||
        !readable_user_buffer(req.object_handles, req.object_count * sizeof(uint32_t)) ||
        !readable_user_buffer(req.fence_values, req.object_count * sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    std::vector<uint32_t> handles(req.object_count);
    std::vector<uint64_t> values(req.object_count);
    std::memcpy(handles.data(), req.object_handles, req.object_count * sizeof(uint32_t));
    std::memcpy(values.data(), req.fence_values, req.object_count * sizeof(uint64_t));
    const bool wait_any = (req.flags & 0x1u) != 0;
    std::unique_lock<std::mutex> lock(g_dxgk_mu);
    auto satisfied = [&] {
        bool any = false;
        bool all = true;
        for (uint32_t i = 0; i < req.object_count; ++i) {
            uint64_t fva = find_sync_fence_va_locked(handles[i]);
            uint64_t cur = fva ? reinterpret_cast<std::atomic<uint64_t> *>(fva)->load(
                std::memory_order_acquire) : values[i];
            if (cur >= values[i]) any = true;
            else all = false;
        }
        return wait_any ? any : all;
    };
    for (uint32_t i = 0; i < req.object_count; ++i) {
        if (!valid_sync_handle_locked(handles[i]))
            return STATUS_INVALID_HANDLE;
    }
    if (!satisfied()) {
        g_dxgk_cv.wait_for(lock, std::chrono::milliseconds(50), satisfied);
    }
    lock.unlock();
    if (req.async_event) {
        auto ev = ObjectManager::instance().get(req.async_event);
        if (ev && ev->type == NtObjectType::Event)
            signal_sync_event(ev, tf.x[18]);
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGdiDdDDISignalSynchronizationObjectFromGpu2, 0xFFFF,
    sys_NtGdiDdDDISignalSynchronizationObjectFromGpu2);
REGISTER_NT_SYSCALL(NtGdiDdDDISignalSynchronizationObjectFromCpu, 0xFFFF,
    sys_NtGdiDdDDISignalSynchronizationObjectFromCpu);
REGISTER_NT_SYSCALL(NtGdiDdDDIWaitForSynchronizationObjectFromCpu, 0xFFFF,
    sys_NtGdiDdDDIWaitForSynchronizationObjectFromCpu);

NTSTATUS sys_NtDxgkGetProperties(TrapFrame &tf) {
    std::fprintf(stderr,
        "[DXGK] unsupported NtDxgkGetProperties: property payload layout unavailable; data=0x%llx\n",
        static_cast<unsigned long long>(arg_at(tf, 0)));
    return STATUS_NOT_IMPLEMENTED;
}
REGISTER_NT_SYSCALL(NtDxgkGetProperties, 0xFFFF, sys_NtDxgkGetProperties);

void link_syscalls_win32k_dxgk() {}
}
