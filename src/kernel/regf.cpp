#include "ntkernel/regf.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace ntkernel {
namespace {
inline uint16_t rd16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t rd32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int32_t rds32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
}

bool RegfHive::load(const std::string& file_path) {
    std::ifstream ifs(file_path, std::ios::binary | std::ios::ate);
    if (!ifs) return false;
    auto sz = static_cast<size_t>(ifs.tellg());
    if (sz < kHiveDataBase + 32) return false;

    ifs.seekg(0);
    buf_.resize(sz);
    ifs.read(reinterpret_cast<char*>(buf_.data()), static_cast<std::streamsize>(sz));

    if (std::memcmp(buf_.data(), "regf", 4) != 0) {
        buf_.clear();
        return false;
    }

    root_cell_ = rd32(buf_.data() + 0x24);
    size_t root_sz = 0;
    const uint8_t* root = cell_data(root_cell_, root_sz);
    if (!root || root_sz < 0x4C || std::memcmp(root, "nk", 2) != 0) {
        buf_.clear();
        root_cell_ = kInvalidCell;
        return false;
    }
    return true;
}

const uint8_t* RegfHive::cell_data(uint32_t cell_offset, size_t& out_size) const {
    if (cell_offset == kInvalidCell) return nullptr;
    const size_t pos = kHiveDataBase + static_cast<size_t>(cell_offset);
    if (pos + 4 > buf_.size()) return nullptr;

    int32_t raw_size = rds32(buf_.data() + pos);
    if (raw_size >= 0) return nullptr;
    size_t total = static_cast<size_t>(-raw_size);
    if (total < 4 || pos + total > buf_.size()) return nullptr;

    out_size = total - 4;
    return buf_.data() + pos + 4;
}

std::string RegfHive::read_name(const uint8_t* ptr, size_t len, bool is_ascii) const {
    if (is_ascii) {
        return std::string(reinterpret_cast<const char*>(ptr), len);
    }
    std::string out;
    out.reserve(len / 2);
    for (size_t i = 0; i + 1 < len; i += 2) {
        uint16_t ch = rd16(ptr + i);
        out.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
    }
    return out;
}

std::string RegfHive::key_name(uint32_t key_cell) const {
    size_t sz = 0;
    const uint8_t* nk = cell_data(key_cell, sz);
    if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return {};
    uint16_t flags = rd16(nk + 0x02);
    uint16_t name_len = rd16(nk + 0x48);
    if (0x4Cu + static_cast<size_t>(name_len) > sz) return {};
    bool is_ascii = (flags & 0x0020u) != 0;
    return read_name(nk + 0x4C, name_len, is_ascii);
}

bool RegfHive::collect_subkey_cells(uint32_t list_cell, std::vector<uint32_t>& out_cells) const {
    size_t sz = 0;
    const uint8_t* p = cell_data(list_cell, sz);
    if (!p || sz < 4) return false;

    uint16_t count = rd16(p + 2);
    if (std::memcmp(p, "lf", 2) == 0 || std::memcmp(p, "lh", 2) == 0) {
        for (uint16_t i = 0; i < count; ++i) {
            size_t off = 4 + static_cast<size_t>(i) * 8;
            if (off + 8 > sz) break;
            out_cells.push_back(rd32(p + off));
        }
        return true;
    }
    if (std::memcmp(p, "li", 2) == 0) {
        for (uint16_t i = 0; i < count; ++i) {
            size_t off = 4 + static_cast<size_t>(i) * 4;
            if (off + 4 > sz) break;
            out_cells.push_back(rd32(p + off));
        }
        return true;
    }
    if (std::memcmp(p, "ri", 2) == 0) {
        for (uint16_t i = 0; i < count; ++i) {
            size_t off = 4 + static_cast<size_t>(i) * 4;
            if (off + 4 > sz) break;
            collect_subkey_cells(rd32(p + off), out_cells);
        }
        return true;
    }
    return false;
}

bool RegfHive::list_subkeys(uint32_t key_cell, std::vector<std::string>& out_names) const {
    size_t sz = 0;
    const uint8_t* nk = cell_data(key_cell, sz);
    if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return false;

    uint32_t sub_count = rd32(nk + 0x14);
    uint32_t list_off = rd32(nk + 0x1C);
    if (sub_count == 0 || list_off == kInvalidCell) return true;

    std::vector<uint32_t> cells;
    cells.reserve(sub_count);
    collect_subkey_cells(list_off, cells);
    for (uint32_t c : cells) {
        out_names.push_back(key_name(c));
    }
    return true;
}

bool RegfHive::find_key(uint32_t start_cell, const std::string& subkey_path, uint32_t& out_cell) const {
    uint32_t cur = start_cell;
    size_t i = 0;
    while (i < subkey_path.size()) {
        while (i < subkey_path.size() && (subkey_path[i] == '\\' || subkey_path[i] == '/')) ++i;
        if (i >= subkey_path.size()) break;
        size_t j = i;
        while (j < subkey_path.size() && subkey_path[j] != '\\' && subkey_path[j] != '/') ++j;
        std::string comp = lower_ascii(subkey_path.substr(i, j - i));
        i = j;

        if (comp == "currentcontrolset") {
            uint32_t try_cs = kInvalidCell;
            if (find_key(cur, "ControlSet001", try_cs)) {
                cur = try_cs;
                continue;
            }
        }

        size_t sz = 0;
        const uint8_t* nk = cell_data(cur, sz);
        if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return false;

        uint32_t list_off = rd32(nk + 0x1C);
        if (list_off == kInvalidCell) return false;

        std::vector<uint32_t> cells;
        collect_subkey_cells(list_off, cells);

        bool found = false;
        for (uint32_t c : cells) {
            if (lower_ascii(key_name(c)) == comp) {
                cur = c;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }

    out_cell = cur;
    return true;
}

bool RegfHive::list_values(uint32_t key_cell, std::vector<RegistryValue>& out_vals) const {
    size_t sz = 0;
    const uint8_t* nk = cell_data(key_cell, sz);
    if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return false;

    uint32_t val_count = rd32(nk + 0x24);
    uint32_t list_off = rd32(nk + 0x28);
    if (val_count == 0 || list_off == kInvalidCell) return true;

    size_t list_sz = 0;
    const uint8_t* list_ptr = cell_data(list_off, list_sz);
    if (!list_ptr) return false;

    out_vals.reserve(val_count);
    for (uint32_t i = 0; i < val_count; ++i) {
        if ((i + 1) * 4 > list_sz) break;
        uint32_t vk_off = rd32(list_ptr + i * 4);
        size_t vk_sz = 0;
        const uint8_t* vk = cell_data(vk_off, vk_sz);
        if (!vk || vk_sz < 0x14 || std::memcmp(vk, "vk", 2) != 0) continue;

        uint16_t name_len = rd16(vk + 0x02);
        uint32_t data_len = rd32(vk + 0x04);
        uint32_t data_off = rd32(vk + 0x08);
        uint32_t data_typ = rd32(vk + 0x0C);
        uint16_t flags = rd16(vk + 0x10);

        RegistryValue rv{};
        if (name_len > 0 && 0x14u + static_cast<size_t>(name_len) <= vk_sz) {
            bool is_ascii = (flags & 0x0001u) != 0;
            rv.name = read_name(vk + 0x14, name_len, is_ascii);
        }
        rv.type = data_typ;
        if (data_len & 0x80000000u) {
            uint32_t real_len = std::min<uint32_t>(data_len & 0x7FFFFFFFu, 4u);
            rv.data.assign(vk + 0x08, vk + 0x08 + real_len);
        } else if (data_len > 0) {
            size_t dsz = 0;
            const uint8_t* dptr = cell_data(data_off, dsz);
            if (dptr) {
                size_t copy_len = std::min<size_t>(data_len, dsz);
                rv.data.assign(dptr, dptr + copy_len);
            }
        }
        out_vals.push_back(std::move(rv));
    }
    return true;
}

bool RegfHive::query_value(uint32_t key_cell, const std::string& value_name, RegistryValue& out_val) const {
    size_t sz = 0;
    const uint8_t* nk = cell_data(key_cell, sz);
    if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return false;

    uint32_t val_count = rd32(nk + 0x24);
    uint32_t list_off = rd32(nk + 0x28);
    if (val_count == 0 || list_off == kInvalidCell) return false;

    size_t list_sz = 0;
    const uint8_t* list_ptr = cell_data(list_off, list_sz);
    if (!list_ptr) return false;

    const std::string target = lower_ascii(value_name);

    for (uint32_t i = 0; i < val_count; ++i) {
        if ((i + 1) * 4 > list_sz) break;
        uint32_t vk_off = rd32(list_ptr + i * 4);
        size_t vk_sz = 0;
        const uint8_t* vk = cell_data(vk_off, vk_sz);
        if (!vk || vk_sz < 0x14 || std::memcmp(vk, "vk", 2) != 0) continue;

        uint16_t name_len = rd16(vk + 0x02);
        uint32_t data_len = rd32(vk + 0x04);
        uint32_t data_off = rd32(vk + 0x08);
        uint32_t data_typ = rd32(vk + 0x0C);
        uint16_t flags = rd16(vk + 0x10);

        std::string name;
        if (name_len > 0 && 0x14u + static_cast<size_t>(name_len) <= vk_sz) {
            bool is_ascii = (flags & 0x0001u) != 0;
            name = read_name(vk + 0x14, name_len, is_ascii);
        }

        if (lower_ascii(name) != target) continue;

        out_val.name = name;
        out_val.type = data_typ;
        out_val.data.clear();

        if (data_len & 0x80000000u) {
            uint32_t real_len = std::min<uint32_t>(data_len & 0x7FFFFFFFu, 4u);
            out_val.data.assign(vk + 0x08, vk + 0x08 + real_len);
        } else if (data_len > 0) {
            size_t dsz = 0;
            const uint8_t* dptr = cell_data(data_off, dsz);
            if (dptr) {
                size_t copy_len = std::min<size_t>(data_len, dsz);
                out_val.data.assign(dptr, dptr + copy_len);
            }
        }
        return true;
    }

    return false;
}

RegistryManager& RegistryManager::instance() {
    static RegistryManager mgr;
    return mgr;
}

std::string RegistryManager::to_lower(std::string s) {
    return lower_ascii(std::move(s));
}

bool RegistryManager::mount_hive(const std::string& nt_prefix, const std::string& host_file_path) {
    MountedHive mh{};
    if (!mh.hive.load(host_file_path)) {
        return false;
    }
    mh.id = static_cast<uint32_t>(hives_.size() + 1);
    mh.mount_prefix = to_lower(nt_prefix);
    while (!mh.mount_prefix.empty() && mh.mount_prefix.back() == '\\') {
        mh.mount_prefix.pop_back();
    }
    std::fprintf(stderr, "[ntkernel] Mounted regf hive '%s' -> %s\n",
        host_file_path.c_str(), nt_prefix.c_str());
    hives_.push_back(std::move(mh));
    return true;
}

void RegistryManager::mount_standard_hives(const std::string& sandbox_root) {
    if (sandbox_root.empty()) return;
    struct Candidate { const char* nt_prefix; const char* rel1; const char* rel2; };
    const Candidate cands[] = {
        {"\\Registry\\Machine\\System", "/Windows/System32/config/SYSTEM", "/windows/system32/config/system"},
        {"\\Registry\\Machine\\Software", "/Windows/System32/config/SOFTWARE", "/windows/system32/config/software"},
    };
    for (const auto& c : cands) {
        if (!mount_hive(c.nt_prefix, sandbox_root + c.rel1)) {
            mount_hive(c.nt_prefix, sandbox_root + c.rel2);
        }
    }
}

bool RegistryManager::open_key(uint32_t parent_hive_id,
    uint32_t parent_cell,
    const std::string& sub_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell) const {
    constexpr uint32_t kVirtualRegistryRoot = 0xFFFDu;
    constexpr uint32_t kVirtualMachineRoot = 0xFFFEu;

    if (parent_hive_id == kVirtualMachineRoot) {
        std::string full = "\\registry\\machine";
        if (!sub_path.empty()) {
            if (sub_path[0] != '\\') full += '\\';
            full += sub_path;
        }
        return open_key(0, 0, full, out_hive_id, out_cell);
    }
    if (parent_hive_id == kVirtualRegistryRoot) {
        std::string full = "\\registry";
        if (!sub_path.empty()) {
            if (sub_path[0] != '\\') full += '\\';
            full += sub_path;
        }
        return open_key(0, 0, full, out_hive_id, out_cell);
    }

    if (parent_hive_id == 0xFFFCu) {
        std::string sub_low = to_lower(sub_path);
        if (sub_low.empty() ||
            sub_low == "software\\classes\\local settings" ||
            sub_low == "software\\classes" ||
            sub_low == "software") {
            out_hive_id = 0xFFFCu; // fake hkcu
            out_cell = 0;
            return true;
        }
        return false;
    }

    if (parent_hive_id != 0) {
        for (const auto& mh : hives_) {
            if (mh.id == parent_hive_id) {
                if (mh.hive.find_key(parent_cell, sub_path, out_cell)) {
                    out_hive_id = mh.id;
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    std::string norm = to_lower(sub_path);
    std::replace(norm.begin(), norm.end(), '/', '\\');
    while (!norm.empty() && norm.back() == '\\') norm.pop_back();

    if (norm == "\\registry\\machine") {
        out_hive_id = kVirtualMachineRoot;
        out_cell = 0;
        return true;
    }
    if (norm == "\\registry") {
        out_hive_id = kVirtualRegistryRoot;
        out_cell = 0;
        return true;
    }
    if (norm == "\\registry\\user" || norm == "\\registry\\user\\s-1-5-18" ||
        norm == "\\registry\\user\\.default") {
        out_hive_id = 0xFFFCu;
        out_cell = 0;
        return true;
    }

    for (const auto& mh : hives_) {
        if (norm == mh.mount_prefix ||
            (norm.size() > mh.mount_prefix.size() &&
            norm.compare(0, mh.mount_prefix.size(), mh.mount_prefix) == 0 &&
            norm[mh.mount_prefix.size()] == '\\')) {
            std::string rel = (norm.size() > mh.mount_prefix.size())
                ? norm.substr(mh.mount_prefix.size() + 1)
                    : "";
            if (mh.hive.find_key(mh.hive.root_cell(), rel, out_cell)) {
                out_hive_id = mh.id;
                return true;
            }
        }
    }
    return false;
}

bool RegistryManager::query_value(uint32_t hive_id,
    uint32_t key_cell,
    const std::string& value_name,
    RegistryValue& out_val) const {
    for (const auto& mh : hives_) {
        if (mh.id == hive_id) {
            return mh.hive.query_value(key_cell, value_name, out_val);
        }
    }
    return false;
}

bool RegistryManager::list_subkeys(uint32_t hive_id,
    uint32_t key_cell,
    std::vector<std::string>& out_names) const {
    for (const auto& mh : hives_) {
        if (mh.id == hive_id) {
            return mh.hive.list_subkeys(key_cell, out_names);
        }
    }
    return false;
}

bool RegistryManager::list_values(uint32_t hive_id,
    uint32_t key_cell,
    std::vector<RegistryValue>& out_vals) const {
    for (const auto& mh : hives_) {
        if (mh.id == hive_id) {
            return mh.hive.list_values(key_cell, out_vals);
        }
    }
    return false;
}
}
