#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ntkernel {
struct RegistryValue {
    std::string name;
    uint32_t type = 0;
    std::vector<uint8_t> data;
};

class RegfHive {
public:
    bool load(const std::string& file_path);
    bool is_loaded() const { return !buf_.empty(); }

    uint32_t root_cell() const { return root_cell_; }

    bool find_key(uint32_t start_cell, const std::string& subkey_path, uint32_t& out_cell) const;

    bool query_value(uint32_t key_cell, const std::string& value_name, RegistryValue& out_val) const;

    bool list_subkeys(uint32_t key_cell, std::vector<std::string>& out_names) const;

    bool list_values(uint32_t key_cell, std::vector<RegistryValue>& out_vals) const;

    std::string key_name(uint32_t key_cell) const;

private:
    static constexpr uint32_t kInvalidCell = 0xFFFFFFFFu;
    static constexpr size_t kHiveDataBase = 0x1000;

    const uint8_t* cell_data(uint32_t cell_offset, size_t& out_size) const;
    bool collect_subkey_cells(uint32_t list_cell, std::vector<uint32_t>& out_cells) const;
    std::string read_name(const uint8_t* ptr, size_t len, bool is_ascii) const;

    std::vector<uint8_t> buf_;
    uint32_t root_cell_ = kInvalidCell;
};

struct MountedHive {
    uint32_t id = 0;
    std::string mount_prefix;
    RegfHive hive;
};

class RegistryManager {
public:
    static RegistryManager& instance();

    void mount_standard_hives(const std::string& sandbox_root);

    bool mount_hive(const std::string& nt_prefix, const std::string& host_file_path);

    bool open_key(uint32_t parent_hive_id,
        uint32_t parent_cell,
        const std::string& sub_path,
        uint32_t& out_hive_id,
        uint32_t& out_cell) const;

    bool query_value(uint32_t hive_id,
        uint32_t key_cell,
        const std::string& value_name,
        RegistryValue& out_val) const;

    bool list_subkeys(uint32_t hive_id,
        uint32_t key_cell,
        std::vector<std::string>& out_names) const;

    bool list_values(uint32_t hive_id,
        uint32_t key_cell,
        std::vector<RegistryValue>& out_vals) const;

private:
    RegistryManager() = default;
    static std::string to_lower(std::string s);

    std::vector<MountedHive> hives_;
};
}
