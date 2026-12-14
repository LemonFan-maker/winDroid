#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ntkernel {
struct RgbaImage {
    int width = 0;
    int height = 0;
    std::vector<uint32_t> pixels;
};

bool decode_png_rgba(const uint8_t* data, size_t size, RgbaImage& out_img);

bool extract_pe_resource(const std::string& pe_path,
    const std::string& type_name,
    uint32_t type_id,
    uint32_t res_id,
    std::vector<uint8_t>& out_data);

bool extract_pe_string_table(const std::string& pe_path,
    std::unordered_map<uint32_t, std::string>& out_strings);
}
