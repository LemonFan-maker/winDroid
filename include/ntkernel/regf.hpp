#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ntkernel {
struct NtObject;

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
    std::u16string key_class(uint32_t key_cell) const;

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
    std::string host_path;
    RegfHive hive;
};

enum class HiveLoadStatus {
    Ok,
    NotFound,
    Corrupt,
    Collision,
};

enum class KeyRenameStatus {
    Ok,
    NotFound,
    Collision,
    Unsupported,
};

struct OverlayKeyNode {
    bool exists = false;
    bool deleted = false;
    bool has_key_class = false;
    uint32_t key_flags = 0;
    std::string display_name;
    std::u16string key_class;
    std::vector<std::string> child_order;
    std::unordered_set<std::string> child_set;
    std::vector<std::string> value_order;
    std::unordered_map<std::string, RegistryValue> values;
    std::unordered_set<std::string> deleted_values;
};

class RegistryManager {
public:
    static RegistryManager& instance();

    bool persisted_device_ids(std::u16string& ids) const;
    void mount_standard_hives(const std::string& sandbox_root);
    bool mount_hive(const std::string& nt_prefix, const std::string& host_file_path);
    HiveLoadStatus load_hive(const std::string& nt_prefix,
        const std::string& host_file_path,
        bool allow_reuse,
        std::string& out_full_path,
        uint32_t& out_hive_id,
        uint32_t& out_cell);
    std::string key_display_name(const std::string& normalized_path,
        uint32_t hive_id, uint32_t key_cell) const;
    std::u16string key_class(const std::string& normalized_path,
        uint32_t hive_id, uint32_t key_cell) const;
    uint32_t key_flags(const std::string& normalized_path) const;

    bool open_key(uint32_t parent_hive_id,
        uint32_t parent_cell,
        const std::string& sub_path,
        uint32_t& out_hive_id,
        uint32_t& out_cell) const;

    bool open_key_ex(const std::string& parent_path,
        uint32_t parent_hive_id,
        uint32_t parent_cell,
        const std::string& sub_path,
        std::string& out_full_path,
        uint32_t& out_hive_id,
        uint32_t& out_cell);

    bool create_key_ex(const std::string& parent_path,
        uint32_t parent_hive_id,
        uint32_t parent_cell,
        const std::string& sub_path,
        std::string& out_full_path,
        uint32_t& out_hive_id,
        uint32_t& out_cell,
        uint32_t& out_disposition,
        const std::u16string& key_class = {},
        uint32_t key_flags = 0);

    bool delete_key(const std::string& full_path);

    KeyRenameStatus rename_key(const std::string& full_path,
        const std::string& new_name,
        std::string& out_new_path);

    void track_key_object(const std::shared_ptr<NtObject>& obj);
    bool tracks_key_object(const NtObject& obj) const;

    bool set_value(const std::string& full_path,
        const std::string& value_name,
        uint32_t type,
        const uint8_t* data,
        size_t data_len);

    bool delete_value(const std::string& full_path,
        uint32_t hive_id,
        uint32_t key_cell,
        const std::string& value_name);

    bool query_value(uint32_t hive_id,
        uint32_t key_cell,
        const std::string& value_name,
        RegistryValue& out_val) const;

    bool query_value_ex(const std::string& full_path,
        uint32_t hive_id,
        uint32_t key_cell,
        const std::string& value_name,
        RegistryValue& out_val);

    bool list_subkeys(uint32_t hive_id,
        uint32_t key_cell,
        std::vector<std::string>& out_names) const;

    bool list_subkeys_ex(const std::string& full_path,
        uint32_t hive_id,
        uint32_t key_cell,
        std::vector<std::string>& out_names);

    bool list_values(uint32_t hive_id,
        uint32_t key_cell,
        std::vector<RegistryValue>& out_vals) const;

    bool list_values_ex(const std::string& full_path,
        uint32_t hive_id,
        uint32_t key_cell,
        std::vector<RegistryValue>& out_vals);

    void apply_session_mutation(uint32_t op,
        const std::string& full_path,
        const std::string& val_name,
        uint32_t val_type,
        const uint8_t* data,
        size_t data_len);

private:
    RegistryManager();
    void ensure_seed_unlocked();
    void ensure_overlay_chain_unlocked(const std::string& raw_full_path, const std::string& norm_full_path);
    bool resolve_backing_hive_unlocked(const std::string& norm_path, uint32_t& out_hive_id, uint32_t& out_cell) const;
    static std::string to_lower(std::string s);
    static std::string normalize_reg_path(const std::string& parent_path, const std::string& sub_path, std::string* out_display_tail = nullptr);

    mutable std::mutex mu_;
    bool seeded_ = false;
    std::vector<MountedHive> hives_;
    mutable std::unordered_map<std::string, OverlayKeyNode> overlay_;
    std::vector<std::weak_ptr<NtObject>> tracked_key_objects_;
};
}
