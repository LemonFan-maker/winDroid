#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ntkernel {
struct DrmNodeSummary {
    std::string path;
    std::string driver_name;
    std::string driver_desc;
    int ver_major = 0;
    int ver_minor = 0;
    int ver_patch = 0;
    bool is_panthor = false;
};

struct PanthorGpuStats {
    bool available = false;
    std::string device_path;
    int drv_major = 0;
    int drv_minor = 0;
    uint32_t gpu_id = 0;
    uint32_t gpu_rev = 0;
    uint32_t csf_id = 0;
    uint32_t l2_features = 0;
    uint32_t tiler_features = 0;
    uint32_t mem_features = 0;
    uint32_t mmu_features = 0;
    uint32_t as_present = 0;
    uint64_t shader_present = 0;
    uint64_t l2_present = 0;
    uint64_t tiler_present = 0;
    uint32_t shader_core_cnt = 0;
    uint32_t mmu_va_bits = 0;
    uint32_t csg_slot_count = 0;
    uint32_t cs_slot_count = 0;
    uint64_t timestamp_freq = 0;
    std::string marketing_name;

    bool bo_allocated = false;
    uint32_t bo_handle = 0;
    size_t bo_size = 0;
    int dmabuf_fd = -1;
};

class PanthorDrmBackend {
public:
    static PanthorDrmBackend& instance();

    bool probe();

    bool allocate_scanout_bo(uint32_t width, uint32_t height);

    void upload_frame(const uint32_t* pixels, size_t byte_len);

    void print_diagnostic_report() const;

    const PanthorGpuStats& stats() const { return stats_; }
    const std::vector<DrmNodeSummary>& nodes() const { return nodes_; }

private:
    PanthorDrmBackend() = default;
    ~PanthorDrmBackend();

    bool probed_ = false;
    int drm_fd_ = -1;
    void* bo_map_ = nullptr;
    PanthorGpuStats stats_;
    std::vector<DrmNodeSummary> nodes_;
};
}
