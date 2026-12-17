#pragma once

#include "ntkernel/nt_types.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
struct LoadedImage {
    std::string path;
    uint64_t base = 0;
    size_t size = 0;
    uint64_t entry_point = 0;
    uint16_t subsystem = 0;

    std::vector<std::pair<uint64_t, uint64_t>> exec_ranges;
};

struct GuestProcessContext {
    LoadedImage main_image;
    bool has_ntdll = false;
    LoadedImage ntdll_image;

    PEB* peb = nullptr;
    TEB* teb = nullptr;
    RTL_USER_PROCESS_PARAMETERS* params = nullptr;
    KUSER_SHARED_DATA* shared_data = nullptr;

    void* stack_base = nullptr;
    void* stack_limit = nullptr;
    size_t stack_size = 0;

    std::unordered_map<uint16_t, std::string> ssn_to_name;
};

KUSER_SHARED_DATA* map_kuser_shared_data();
void refresh_kuser_shared_data_time(KUSER_SHARED_DATA* data);

bool load_pe64_image(const std::string& file_path,
    LoadedImage& out_image,
    std::string& err,
    bool* out_relocated = nullptr);

uint64_t find_pe_export(const LoadedImage& image, const std::string& name);

bool find_pe_section(const LoadedImage& image,
    const std::string& sec_name,
    uint64_t& out_addr,
    size_t& out_size);

size_t extract_ssns_from_pe(const LoadedImage& image,
    std::unordered_map<uint16_t, std::string>& ssn_to_name);

bool setup_guest_process_env(GuestProcessContext& ctx,
    const std::string& win_image_path,
    const std::string& win_cmd_line,
    const std::string& sandbox_root,
    std::string& err,
    const std::string& win_cwd = {},
    const std::vector<uint8_t>& custom_env = {});
}
