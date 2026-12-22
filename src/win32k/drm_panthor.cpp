#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/vm.hpp"

#include <bit>
#include <cstdio>
#include <cstring>
#include <drm/drm.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace ntkernel {
namespace {
// mainline panthor uapi
constexpr uint32_t kPanthorDevQuery = 0;
constexpr uint32_t kPanthorBoCreate = 5;
constexpr uint32_t kPanthorBoMmapOffset = 6;

constexpr uint32_t kPanthorQueryGpuInfo = 0;
constexpr uint32_t kPanthorQueryCsifInfo = 1;
constexpr uint32_t kPanthorQueryTimestampInfo = 2;

struct PanthorUapiGpuInfo {
    uint32_t gpu_id;
    uint32_t gpu_rev;
    uint32_t csf_id;
    uint32_t l2_features;
    uint32_t tiler_features;
    uint32_t mem_features;
    uint32_t mmu_features;
    uint32_t thread_features;
    uint32_t max_threads;
    uint32_t thread_max_workgroup_size;
    uint32_t thread_max_barrier_size;
    uint32_t coherency_features;
    uint32_t texture_features[4];
    uint32_t as_present;
    uint32_t pad0;
    uint64_t shader_present;
    uint64_t l2_present;
    uint64_t tiler_present;
    uint32_t core_features;
    uint32_t pad1;
    uint64_t gpu_features;
};

struct PanthorUapiCsifInfo {
    uint32_t csg_slot_count;
    uint32_t cs_slot_count;
    uint32_t cs_reg_count;
    uint32_t scoreboard_slot_count;
    uint32_t unpreserved_cs_reg_count;
    uint32_t pad;
};

struct PanthorUapiTimestampInfo {
    uint64_t timestamp_frequency;
    uint64_t current_timestamp;
    uint64_t timestamp_offset;
};

struct PanthorUapiDevQuery {
    uint32_t type;
    uint32_t size;
    uint64_t pointer;
};

struct PanthorUapiBoCreate {
    uint64_t size;
    uint32_t flags;
    uint32_t exclusive_vm_id;
    uint32_t handle;
    uint32_t pad;
};

struct PanthorUapiBoMmapOffset {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

#define WINDROID_DRM_IOCTL_PANTHOR_DEV_QUERY \
    DRM_IOWR(DRM_COMMAND_BASE + kPanthorDevQuery, PanthorUapiDevQuery)
#define WINDROID_DRM_IOCTL_PANTHOR_BO_CREATE \
    DRM_IOWR(DRM_COMMAND_BASE + kPanthorBoCreate, PanthorUapiBoCreate)
#define WINDROID_DRM_IOCTL_PANTHOR_BO_MMAP_OFFSET \
    DRM_IOWR(DRM_COMMAND_BASE + kPanthorBoMmapOffset, PanthorUapiBoMmapOffset)

std::string decode_mali_model(uint32_t gpu_id, uint32_t core_count) {
    uint32_t arch_maj = (gpu_id >> 28) & 0xFu;
    uint32_t arch_min = (gpu_id >> 24) & 0xFu;
    uint32_t prod_maj = (gpu_id >> 16) & 0xFu;
    char buf[96];
    if (arch_maj == 10 && arch_min == 8 && prod_maj == 7) {
        std::snprintf(buf, sizeof(buf), "Arm Mali-G610 MP%u", core_count ? core_count : 4);
    } else if (arch_maj == 10 && arch_min == 8 && prod_maj == 0) {
        std::snprintf(buf, sizeof(buf), "Arm Mali-G710 MP%u", core_count);
    } else if (arch_maj == 10) {
        std::snprintf(buf, sizeof(buf), "Arm Mali Valhall v10.%u MP%u", arch_min, core_count);
    } else {
        std::snprintf(buf, sizeof(buf), "Arm Mali GPU (id=0x%04x MP%u)", gpu_id >> 16, core_count);
    }
    return buf;
}
}

PanthorDrmBackend& PanthorDrmBackend::instance() {
    static PanthorDrmBackend inst;
    return inst;
}

PanthorDrmBackend::~PanthorDrmBackend() {
    if (bo_map_ && bo_map_ != MAP_FAILED && stats_.bo_size > 0) {
        host_munmap(bo_map_, stats_.bo_size);
        bo_map_ = nullptr;
    }
    if (stats_.dmabuf_fd >= 0) {
        ::close(stats_.dmabuf_fd);
        stats_.dmabuf_fd = -1;
    }
    if (drm_fd_ >= 0) {
        if (stats_.bo_handle != 0) {
            drm_gem_close gc{};
            gc.handle = stats_.bo_handle;
            ::ioctl(drm_fd_, DRM_IOCTL_GEM_CLOSE, &gc);
        }
        ::close(drm_fd_);
        drm_fd_ = -1;
    }
}

bool PanthorDrmBackend::probe() {
    if (probed_) return stats_.available;
    probed_ = true;
    nodes_.clear();

    std::vector<std::string> candidates;
    for (int r = 128; r <= 135; ++r) {
        candidates.push_back("/dev/dri/renderD" + std::to_string(r));
    }
    for (int c = 0; c <= 7; ++c) {
        candidates.push_back("/dev/dri/card" + std::to_string(c));
    }

    for (const auto& dev : candidates) {
        int fd = ::open(dev.c_str(), O_RDWR | O_CLOEXEC);
        if (fd < 0) continue;

        char name_buf[64] = {0};
        char date_buf[64] = {0};
        char desc_buf[128] = {0};
        drm_version ver{};
        ver.name_len = sizeof(name_buf) - 1;
        ver.name = name_buf;
        ver.date_len = sizeof(date_buf) - 1;
        ver.date = date_buf;
        ver.desc_len = sizeof(desc_buf) - 1;
        ver.desc = desc_buf;

        if (::ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0) {
            DrmNodeSummary sum{};
            sum.path = dev;
            sum.driver_name = name_buf;
            sum.driver_desc = desc_buf;
            sum.ver_major = ver.version_major;
            sum.ver_minor = ver.version_minor;
            sum.ver_patch = ver.version_patchlevel;
            sum.is_panthor = (sum.driver_name == "panthor");
            nodes_.push_back(sum);

            if (sum.is_panthor && !stats_.available) {
                PanthorUapiGpuInfo ginfo{};
                PanthorUapiDevQuery q{};
                q.type = kPanthorQueryGpuInfo;
                q.size = sizeof(ginfo);
                q.pointer = reinterpret_cast<uint64_t>(&ginfo);

                if (::ioctl(fd, WINDROID_DRM_IOCTL_PANTHOR_DEV_QUERY, &q) == 0 && ginfo.gpu_id != 0) {
                    stats_.available = true;
                    stats_.device_path = dev;
                    stats_.drv_major = ver.version_major;
                    stats_.drv_minor = ver.version_minor;
                    stats_.gpu_id = ginfo.gpu_id;
                    stats_.gpu_rev = ginfo.gpu_rev;
                    stats_.csf_id = ginfo.csf_id;
                    stats_.l2_features = ginfo.l2_features;
                    stats_.tiler_features = ginfo.tiler_features;
                    stats_.mem_features = ginfo.mem_features;
                    stats_.mmu_features = ginfo.mmu_features;
                    stats_.as_present = ginfo.as_present;
                    stats_.shader_present = ginfo.shader_present;
                    stats_.l2_present = ginfo.l2_present;
                    stats_.tiler_present = ginfo.tiler_present;
                    stats_.shader_core_cnt = static_cast<uint32_t>(std::popcount(ginfo.shader_present));
                    stats_.mmu_va_bits = ginfo.mmu_features & 0xFFu;
                    stats_.marketing_name = decode_mali_model(ginfo.gpu_id, stats_.shader_core_cnt);

                    PanthorUapiCsifInfo cinfo{};
                    PanthorUapiDevQuery qc{kPanthorQueryCsifInfo, sizeof(cinfo),
                        reinterpret_cast<uint64_t>(&cinfo)};
                    if (::ioctl(fd, WINDROID_DRM_IOCTL_PANTHOR_DEV_QUERY, &qc) == 0) {
                        stats_.csg_slot_count = cinfo.csg_slot_count;
                        stats_.cs_slot_count = cinfo.cs_slot_count;
                    }

                    PanthorUapiTimestampInfo tinfo{};
                    PanthorUapiDevQuery qt{kPanthorQueryTimestampInfo, sizeof(tinfo),
                        reinterpret_cast<uint64_t>(&tinfo)};
                    if (::ioctl(fd, WINDROID_DRM_IOCTL_PANTHOR_DEV_QUERY, &qt) == 0) {
                        stats_.timestamp_freq = tinfo.timestamp_frequency;
                    }

                    drm_fd_ = fd;
                    std::fprintf(stderr,
                        "[ntkernel][PANTHOR] Detected %s via %s (panthor %d.%d, gpu_id=0x%x, shaders=0x%llx [%u cores], VA=%u-bit)\n",
                        stats_.marketing_name.c_str(),
                        stats_.device_path.c_str(),
                        stats_.drv_major, stats_.drv_minor,
                        stats_.gpu_id,
                        static_cast<unsigned long long>(stats_.shader_present),
                        stats_.shader_core_cnt,
                        stats_.mmu_va_bits);
                    continue;
                }
            }
        }
        ::close(fd);
    }
    return stats_.available;
}

bool PanthorDrmBackend::allocate_scanout_bo(uint32_t width, uint32_t height) {
    if (!probe() || drm_fd_ < 0) return false;
    if (stats_.bo_allocated) return true;

    size_t raw_bytes = static_cast<size_t>(width) * height * 4ULL;
    size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    size_t aligned_bytes = (raw_bytes + ps - 1) & ~(ps - 1);

    PanthorUapiBoCreate bo{};
    bo.size = aligned_bytes;
    bo.flags = 0;
    bo.exclusive_vm_id = 0;

    if (::ioctl(drm_fd_, WINDROID_DRM_IOCTL_PANTHOR_BO_CREATE, &bo) != 0 || bo.handle == 0) {
        return false;
    }

    PanthorUapiBoMmapOffset mmo{};
    mmo.handle = bo.handle;
    if (::ioctl(drm_fd_, WINDROID_DRM_IOCTL_PANTHOR_BO_MMAP_OFFSET, &mmo) != 0) {
        drm_gem_close gc{bo.handle, 0};
        ::ioctl(drm_fd_, DRM_IOCTL_GEM_CLOSE, &gc);
        return false;
    }

    void* ptr = host_mmap(nullptr, static_cast<size_t>(bo.size),
        PROT_READ | PROT_WRITE, MAP_SHARED,
        drm_fd_, static_cast<off_t>(mmo.offset));
    if (ptr == MAP_FAILED) {
        drm_gem_close gc{bo.handle, 0};
        ::ioctl(drm_fd_, DRM_IOCTL_GEM_CLOSE, &gc);
        return false;
    }

    drm_prime_handle prime{};
    prime.handle = bo.handle;
    prime.flags = DRM_CLOEXEC | DRM_RDWR;
    prime.fd = -1;
    if (::ioctl(drm_fd_, DRM_IOCTL_PRIME_HANDLE_TO_FD, &prime) == 0) {
        stats_.dmabuf_fd = prime.fd;
    }

    bo_map_ = ptr;
    stats_.bo_allocated = true;
    stats_.bo_handle = bo.handle;
    stats_.bo_size = static_cast<size_t>(bo.size);

    std::fprintf(stderr,
        "[ntkernel][PANTHOR] Allocated headless GEM scanout BO (%ux%u, %zu KiB, handle=%u, dmabuf_fd=%d)\n",
        width, height, stats_.bo_size / 1024, stats_.bo_handle, stats_.dmabuf_fd);
    return true;
}

void PanthorDrmBackend::upload_frame(const uint32_t* pixels, size_t byte_len) {
    if (!stats_.bo_allocated || !bo_map_ || !pixels) return;
    size_t copy_len = (byte_len <= stats_.bo_size) ? byte_len : stats_.bo_size;
    std::memcpy(bo_map_, pixels, copy_len);
}

void PanthorDrmBackend::print_diagnostic_report() const {
    std::printf("winDroid Linux DRM / Headless GPU Probe\n");
    if (nodes_.empty()) {
        std::printf("No accessible /dev/dri/renderD* or /dev/dri/card* nodes found.\n");
        std::printf("(Tip: ensure user is in the 'render' / 'video' group or check /dev/dri permissions.)\n");
        return;
    }
    for (const auto& n : nodes_) {
        std::printf("  [DRM] %-20s driver='%s' v%d.%d.%d (%s)%s\n",
            n.path.c_str(), n.driver_name.c_str(),
            n.ver_major, n.ver_minor, n.ver_patch,
            n.driver_desc.c_str(),
            n.is_panthor ? " <-- ACTIVE PANTHOR CSF GPU" : "");
    }
    if (stats_.available) {
        std::printf("\nActive Mainline Panthor GPU Capabilities \n");
        std::printf("  Model: %s\n", stats_.marketing_name.c_str());
        std::printf("  Device Node: %s (panthor %d.%d)\n",
            stats_.device_path.c_str(), stats_.drv_major, stats_.drv_minor);
        std::printf("  GPU ID / CSF: gpu_id=0x%08x  csf_id=0x%08x\n", stats_.gpu_id, stats_.csf_id);
        std::printf("  Shader Cores: mask=0x%llx (%u active shader cores)\n",
            static_cast<unsigned long long>(stats_.shader_present), stats_.shader_core_cnt);
        std::printf("  Features: L2=0x%x  Tiler=0x%x  Mem=0x%x  MMU=0x%x (%u-bit VA, AS=0x%x)\n",
            stats_.l2_features, stats_.tiler_features, stats_.mem_features,
            stats_.mmu_features, stats_.mmu_va_bits, stats_.as_present);
        std::printf("  CSF Queues: %u CSG slots x %u CS slots/group  Timer=%llu Hz\n",
            stats_.csg_slot_count, stats_.cs_slot_count,
            static_cast<unsigned long long>(stats_.timestamp_freq));
        if (stats_.bo_allocated) {
            std::printf("  GEM Scanout BO: handle=%u  size=%zu KiB  PRIME dmabuf_fd=%d (HEADLESS READY)\n",
                stats_.bo_handle, stats_.bo_size / 1024, stats_.dmabuf_fd);
        }
    }
}
}
