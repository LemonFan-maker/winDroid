#pragma once

#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>

namespace ntkernel {
inline std::u16string host_name_wide(std::string_view name) {
    try {
        return std::filesystem::path(name).u16string();
    } catch (const std::runtime_error&) {
        std::u16string wide;
        for (unsigned char byte : name) wide.push_back(byte);
        return wide;
    }
}
}
