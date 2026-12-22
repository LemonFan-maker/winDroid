#include "ntkernel/cng.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/session.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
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

std::u16string RegfHive::key_class(uint32_t key_cell) const {
    size_t sz = 0;
    const uint8_t* nk = cell_data(key_cell, sz);
    if (!nk || sz < 0x4C || std::memcmp(nk, "nk", 2) != 0) return {};
    uint32_t cls_off = rd32(nk + 0x30);
    uint16_t cls_len = rd16(nk + 0x4A);
    if (cls_len < 2 || cls_off == kInvalidCell) return {};
    size_t csz = 0;
    const uint8_t* cptr = cell_data(cls_off, csz);
    if (!cptr) return {};
    size_t bytes = std::min<size_t>(cls_len, csz) & ~size_t{1};
    std::u16string out(bytes / 2, u'\0');
    if (bytes) std::memcpy(out.data(), cptr, bytes);
    return out;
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
        while (i < subkey_path.size() && subkey_path[i] == '\\') ++i;
        if (i >= subkey_path.size()) break;
        size_t j = i;
        while (j < subkey_path.size() && subkey_path[j] != '\\') ++j;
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

RegistryManager::RegistryManager() = default;

RegistryManager& RegistryManager::instance() {
    static RegistryManager mgr;
    return mgr;
}

std::string RegistryManager::to_lower(std::string s) {
    return lower_ascii(std::move(s));
}

std::string RegistryManager::normalize_reg_path(const std::string& parent_path,
    const std::string& sub_path,
    std::string* out_display_tail) {
    std::string combined;
    if (!parent_path.empty()) {
        combined = parent_path;
        if (!sub_path.empty()) {
            if (combined.back() != '\\') combined.push_back('\\');
            combined += sub_path;
        }
    } else {
        combined = sub_path;
    }

    while (!combined.empty() && combined.back() == '\0') combined.pop_back();

    std::vector<std::string> raw_parts;
    size_t i = 0;
    while (i < combined.size()) {
        while (i < combined.size() && combined[i] == '\\') ++i;
        if (i >= combined.size()) break;
        size_t j = i;
        while (j < combined.size() && combined[j] != '\\') ++j;
        raw_parts.push_back(combined.substr(i, j - i));
        i = j;
    }

    if (out_display_tail) {
        *out_display_tail = raw_parts.empty() ? std::string() : raw_parts.back();
    }

    std::string norm;
    for (const auto& p : raw_parts) {
        norm.push_back('\\');
        norm += lower_ascii(p);
    }
    constexpr std::string_view kSecSam = "\\registry\\machine\\security\\sam";
    if (norm == kSecSam ||
        (norm.starts_with(kSecSam) && norm[kSecSam.size()] == '\\')) {
        // NT links HKLM\SECURITY\SAM to HKLM\SAM\SAM
        norm.replace(0, kSecSam.size(), "\\registry\\machine\\sam\\sam");
    }
    return norm;
}

void RegistryManager::ensure_overlay_chain_unlocked(const std::string& raw_full_path,
    const std::string& norm_full_path) {
    if (norm_full_path.empty()) return;

    std::vector<std::string> raw_parts;
    std::string clean_raw = raw_full_path;
    size_t i = 0;
    while (i < clean_raw.size()) {
        while (i < clean_raw.size() && clean_raw[i] == '\\') ++i;
        if (i >= clean_raw.size()) break;
        size_t j = i;
        while (j < clean_raw.size() && clean_raw[j] != '\\') ++j;
        raw_parts.push_back(clean_raw.substr(i, j - i));
        i = j;
    }

    std::string cur_path;
    for (size_t idx = 0; idx < raw_parts.size(); ++idx) {
        std::string parent = cur_path;
        std::string seg_low = lower_ascii(raw_parts[idx]);
        cur_path.push_back('\\');
        cur_path += seg_low;

        auto& node = overlay_[cur_path];
        node.exists = true;
        node.deleted = false;
        if (node.display_name.empty()) {
            node.display_name = raw_parts[idx];
        }
        if (!parent.empty()) {
            auto& pnode = overlay_[parent];
            pnode.exists = true;
            pnode.deleted = false;
            if (pnode.child_set.insert(seg_low).second) {
                pnode.child_order.push_back(raw_parts[idx]);
            }
        }
    }
}

void RegistryManager::ensure_seed_unlocked() {
    if (seeded_) return;
    seeded_ = true;
    const char* seeds[] = {
        "\\Registry",
        "\\Registry\\Machine",
        "\\Registry\\Machine\\System",
        "\\Registry\\Machine\\Software",
        "\\Registry\\Machine\\Software\\Classes",
        "\\Registry\\Machine\\Security",
        "\\Registry\\Machine\\SAM",
        "\\Registry\\Machine\\SAM\\SAM",
        "\\Registry\\User",
        "\\Registry\\User\\.Default",
        "\\Registry\\User\\.Default\\Software",
        "\\Registry\\User\\S-1-5-18",
        "\\Registry\\User\\S-1-5-18\\Software",
        "\\Registry\\User\\S-1-5-18\\Software\\Classes",
        "\\Registry\\User\\S-1-5-18\\Software\\Classes\\Local Settings",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\ThemeManager",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        "\\Registry\\User\\S-1-5-18\\Control Panel",
        "\\Registry\\User\\S-1-5-18\\Control Panel\\Desktop",
        "\\Registry\\User\\S-1-5-18\\Control Panel\\Colors",
        "\\Registry\\User\\S-1-5-18\\Environment",
        "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Notepad",
        "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18",
        "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
    };
    for (const char* s : seeds) {
        std::string norm = normalize_reg_path("", s);
        ensure_overlay_chain_unlocked(s, norm);
    }
    {
        std::string np_norm = normalize_reg_path("", "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Notepad");
        auto& np = overlay_[np_norm];
        RegistryValue rv{};
        rv.name = "ShowStoreBanner";
        rv.type = 4;
        rv.data.assign(4, 0);
        np.value_order.push_back("showstorebanner");
        np.values["showstorebanner"] = std::move(rv);
    }
    {
        std::string adv_norm = normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced");
        auto& adv = overlay_[adv_norm];
        RegistryValue smi{};
        smi.name = "StartMenuInit";
        smi.type = 4;
        smi.data = {13, 0, 0, 0};
        adv.value_order.push_back("startmenuinit");
        adv.values["startmenuinit"] = std::move(smi);
    }
    {
        auto add_sz_t = [](auto& k, const char* name, const char* key_lo, const char* val, uint32_t reg_type) {
            RegistryValue rv{};
            rv.name = name;
            rv.type = reg_type;
            for (const char* p = val; *p; ++p) {
                rv.data.push_back(static_cast<uint8_t>(*p));
                rv.data.push_back(0);
            }
            rv.data.push_back(0);
            rv.data.push_back(0);
            k.value_order.push_back(key_lo);
            k.values[key_lo] = std::move(rv);
        };
        auto add_dw = [](auto& k, const char* name, const char* key_lo, uint32_t val) {
            RegistryValue rv{};
            rv.name = name;
            rv.type = 4;
            rv.data.resize(4);
            std::memcpy(rv.data.data(), &val, 4);
            k.value_order.push_back(key_lo);
            k.values[key_lo] = std::move(rv);
        };
        auto& desk = overlay_[normalize_reg_path("", "\\Registry\\User\\S-1-5-18\\Control Panel\\Desktop")];
        add_sz_t(desk, "WallPaper", "wallpaper", "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg", 1);
        add_sz_t(desk, "WallpaperStyle", "wallpaperstyle", "10", 1);
        add_sz_t(desk, "TileWallpaper", "tilewallpaper", "0", 1);

        auto& colors = overlay_[normalize_reg_path("", "\\Registry\\User\\S-1-5-18\\Control Panel\\Colors")];
        add_sz_t(colors, "Background", "background", "0 120 215", 1);

        auto& prof = overlay_[normalize_reg_path("",
            "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18")];
        add_sz_t(prof, "ProfileImagePath", "profileimagepath", "C:\\Users\\Administrator", 2);
        add_dw(prof, "Flags", "flags", 0);
        add_dw(prof, "State", "state", 0);

        auto& usf = overlay_[normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders")];
        add_sz_t(usf, "Desktop", "desktop", "%USERPROFILE%\\Desktop", 2);
        add_sz_t(usf, "Personal", "personal", "%USERPROFILE%\\Documents", 2);
        add_sz_t(usf, "AppData", "appdata", "%USERPROFILE%\\AppData\\Roaming", 2);
        add_sz_t(usf, "Local AppData", "local appdata", "%USERPROFILE%\\AppData\\Local", 2);
        add_sz_t(usf, "Start Menu", "start menu",
            "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu", 2);
        add_sz_t(usf, "Programs", "programs",
            "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs", 2);
        add_sz_t(usf, "{374DE290-123F-4565-9164-39C4925E467B}",
            "{374de290-123f-4565-9164-39c4925e467b}", "%USERPROFILE%\\Downloads", 2);

        auto& sf = overlay_[normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders")];
        add_sz_t(sf, "Desktop", "desktop", "C:\\Users\\Administrator\\Desktop", 1);
        add_sz_t(sf, "Personal", "personal", "C:\\Users\\Administrator\\Documents", 1);
        add_sz_t(sf, "AppData", "appdata", "C:\\Users\\Administrator\\AppData\\Roaming", 1);
        add_sz_t(sf, "Local AppData", "local appdata", "C:\\Users\\Administrator\\AppData\\Local", 1);
        add_sz_t(sf, "Start Menu", "start menu",
            "C:\\Users\\Administrator\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu", 1);
        add_sz_t(sf, "Programs", "programs",
            "C:\\Users\\Administrator\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs", 1);

        auto& lusf = overlay_[normalize_reg_path("",
            "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders")];
        add_sz_t(lusf, "Common Desktop", "common desktop", "%PUBLIC%\\Desktop", 2);
        add_sz_t(lusf, "Common Start Menu", "common start menu",
            "%ProgramData%\\Microsoft\\Windows\\Start Menu", 2);
        add_sz_t(lusf, "Common Programs", "common programs",
            "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs", 2);

        auto& hide = overlay_[normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\HideDesktopIcons\\NewStartPanel")];
        add_dw(hide, "{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
            "{20d04fe0-3aea-1069-a2d8-08002b30309d}", 0);
        add_dw(hide, "{645FF040-5081-101B-9F08-00AA002F954E}",
            "{645ff040-5081-101b-9f08-00aa002f954e}", 0);

        auto& tm = overlay_[normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\ThemeManager")];
        add_sz_t(tm, "ThemeActive", "themeactive", "1", 1);
        add_sz_t(tm, "DllName", "dllname", "%SystemRoot%\\resources\\Themes\\Aero\\Aero.msstyles", 2);
        add_sz_t(tm, "ColorName", "colorname", "NormalColor", 1);
        add_sz_t(tm, "SizeName", "sizename", "NormalSize", 1);
        add_sz_t(tm, "LoadedBefore", "loadedbefore", "1", 1);

        auto& pers = overlay_[normalize_reg_path("",
            "\\Registry\\User\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize")];
        add_dw(pers, "AppsUseLightTheme", "appsuselighttheme", 1);
        add_dw(pers, "SystemUsesLightTheme", "systemuseslighttheme", 0);
        add_dw(pers, "EnableTransparency", "enabletransparency", 0);
    }
}

bool RegistryManager::resolve_backing_hive_unlocked(const std::string& norm_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell) const {
    out_hive_id = 0;
    out_cell = 0;
    const MountedHive* mounted = nullptr;
    for (const auto& mh : hives_) {
        const auto& prefix = mh.mount_prefix;
        if (mounted && prefix.size() <= mounted->mount_prefix.size()) continue;
        if (norm_path == prefix ||
            (norm_path.starts_with(prefix) && norm_path[prefix.size()] == '\\')) {
            mounted = &mh;
        }
    }
    if (!mounted) return false;

    size_t prefix_len = mounted->mount_prefix.size();
    std::string rel = norm_path.size() == prefix_len ? "" : norm_path.substr(prefix_len + 1);
    if (!mounted->hive.find_key(mounted->hive.root_cell(), rel, out_cell)) return false;
    out_hive_id = mounted->id;
    return true;
}

bool RegistryManager::mount_hive(const std::string& nt_prefix, const std::string& host_file_path) {
    std::string full_path;
    uint32_t hive_id = 0, cell = 0;
    return load_hive(nt_prefix, host_file_path, false, full_path, hive_id, cell) == HiveLoadStatus::Ok;
}

HiveLoadStatus RegistryManager::load_hive(const std::string& nt_prefix,
    const std::string& host_file_path,
    bool allow_reuse,
    std::string& out_full_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell) {
    out_full_path.clear();
    out_hive_id = 0;
    out_cell = 0;
    std::string norm = normalize_reg_path("", nt_prefix);
    if (norm.empty()) return HiveLoadStatus::NotFound;

    {
        std::lock_guard<std::mutex> lk(mu_);
        ensure_seed_unlocked();
        for (const auto& h : hives_) {
            if (h.mount_prefix == norm) {
                if (allow_reuse && h.host_path == host_file_path) {
                    out_full_path = norm;
                    out_hive_id = h.id;
                    out_cell = h.hive.root_cell();
                    return HiveLoadStatus::Ok;
                }
                return HiveLoadStatus::Collision;
            }
        }
    }

    std::error_code ec;
    if (!std::filesystem::is_regular_file(host_file_path, ec)) {
        return HiveLoadStatus::NotFound;
    }

    MountedHive mh{};
    if (!mh.hive.load(host_file_path)) {
        return HiveLoadStatus::Corrupt;
    }

    std::lock_guard<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    for (const auto& h : hives_) {
        if (h.mount_prefix == norm) {
            if (allow_reuse && h.host_path == host_file_path) {
                out_full_path = norm;
                out_hive_id = h.id;
                out_cell = h.hive.root_cell();
                return HiveLoadStatus::Ok;
            }
            return HiveLoadStatus::Collision;
        }
    }
    mh.id = static_cast<uint32_t>(hives_.size() + 1);
    mh.mount_prefix = norm;
    mh.host_path = host_file_path;
    ensure_overlay_chain_unlocked(nt_prefix, mh.mount_prefix);
    out_full_path = mh.mount_prefix;
    out_hive_id = mh.id;
    out_cell = mh.hive.root_cell();
    std::fprintf(stderr, "[ntkernel] Mounted regf hive '%s' -> %s\n",
        host_file_path.c_str(), nt_prefix.c_str());
    hives_.push_back(std::move(mh));
    return HiveLoadStatus::Ok;
}

bool RegistryManager::persisted_device_ids(std::u16string& ids) const {
    std::lock_guard lk(mu_);
    const auto mounted = std::find_if(hives_.begin(), hives_.end(), [](const auto& item) {
        return item.mount_prefix == "\\registry\\machine\\system";
    });
    if (mounted == hives_.end()) return false;
    const auto& hive = mounted->hive;
    uint32_t key;
    RegistryValue value;
    if (!hive.find_key(hive.root_cell(), "Select", key) ||
        !hive.query_value(key, "Current", value) || value.type != 4 || value.data.size() != 4)
        return false;
    const auto current = rd32(value.data.data());
    if (!current || current > 999) return false;
    char path[32];
    std::snprintf(path, sizeof(path), "controlset%03u\\enum", current);
    auto within = [](const std::string& child, const std::string& parent) {
        return child == parent || (child.starts_with(parent) && child[parent.size()] == '\\');
    };
    // No submount merging.
    for (const auto& branch : {"select", "currentcontrolset\\enum", static_cast<const char*>(path)}) {
        const auto target = mounted->mount_prefix + "\\" + branch;
        for (const auto& h : hives_) {
            if (&h == &*mounted) continue;
            if (within(h.mount_prefix, target) || within(target, h.mount_prefix)) return false;
        }
    }
    if (!hive.find_key(hive.root_cell(), path, key)) return false;

    auto valid = [](const std::string& part) {
        return !part.empty() && part.size() < 200 &&
            std::all_of(part.begin(), part.end(), [](unsigned char c) {
                return c > ' ' && c < 0x7f && c != ',' && c != '\\' && c != '/';
            });
    };
    std::vector<std::string> buses;
    if (!hive.list_subkeys(key, buses)) return false;
    ids.clear();
    for (const auto& bus : buses) {
        uint32_t bus_key;
        std::vector<std::string> devices;
        if (!valid(bus) || !hive.find_key(key, bus, bus_key) ||
            !hive.list_subkeys(bus_key, devices)) return false;
        for (const auto& device : devices) {
            uint32_t device_key;
            std::vector<std::string> instances;
            if (!valid(device) || !hive.find_key(bus_key, device, device_key) ||
                !hive.list_subkeys(device_key, instances)) return false;
            for (const auto& instance : instances) {
                uint32_t instance_key;
                if (!valid(instance) || !hive.find_key(device_key, instance, instance_key)) return false;
                if (!hive.query_value(instance_key, "HardwareID", value)) continue;
                if (value.type != 7 || value.data.size() < 6 || value.data.size() % 2 ||
                    !rd16(value.data.data()) ||
                    rd32(value.data.data() + value.data.size() - 4) != 0) return false;
                const auto id = bus + "\\" + device + "\\" + instance;
                if (id.size() >= 200 || ids.size() + id.size() + 2 > 1024 * 1024) return false;
                ids.append(id.begin(), id.end());
                ids.push_back(0);
            }
        }
    }
    if (ids.empty()) return false;
    ids.push_back(0);
    return true;
}

void RegistryManager::mount_standard_hives(const std::string& sandbox_root) {
    {
        std::lock_guard<std::mutex> lk(mu_);
        ensure_seed_unlocked();
    }
    if (sandbox_root.empty()) return;
    struct Candidate { const char* nt_prefix; const char* rel1; const char* rel2; };
    const Candidate cands[] = {
        {"\\Registry\\Machine\\System", "/Windows/System32/config/SYSTEM", "/windows/system32/config/system"},
        {"\\Registry\\Machine\\Software", "/Windows/System32/config/SOFTWARE", "/windows/system32/config/software"},
        {"\\Registry\\Machine\\Security", "/Windows/System32/config/SECURITY", "/windows/system32/config/security"},
        {"\\Registry\\Machine\\SAM", "/Windows/System32/config/SAM", "/windows/system32/config/sam"},
    };
    for (const auto& c : cands) {
        if (!mount_hive(c.nt_prefix, sandbox_root + c.rel1)) {
            mount_hive(c.nt_prefix, sandbox_root + c.rel2);
        }
    }
}

std::string RegistryManager::key_display_name(const std::string& normalized_path,
    uint32_t hive_id, uint32_t key_cell) const {
    std::lock_guard<std::mutex> lk(mu_);
    // winrt compares leaf casing
    for (const auto& mh : hives_) {
        if (mh.id == hive_id && key_cell != mh.hive.root_cell()) {
            auto name = mh.hive.key_name(key_cell);
            if (!name.empty()) return name;
        }
    }
    auto it = overlay_.find(normalized_path);
    if (it != overlay_.end() && !it->second.display_name.empty())
        return it->second.display_name;
    return normalized_path.substr(normalized_path.find_last_of('\\') + 1);
}

std::u16string RegistryManager::key_class(const std::string& normalized_path,
    uint32_t hive_id, uint32_t key_cell) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = overlay_.find(normalized_path);
    if (it != overlay_.end() && it->second.has_key_class) {
        return it->second.key_class;
    }
    if (hive_id != 0 && hive_id < 0xFFF0u) {
        for (const auto& mh : hives_) {
            if (mh.id == hive_id) return mh.hive.key_class(key_cell);
        }
    }
    return {};
}

uint32_t RegistryManager::key_flags(const std::string& normalized_path) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = overlay_.find(normalized_path);
    if (it != overlay_.end() && it->second.exists && !it->second.deleted)
        return it->second.key_flags;
    return 0;
}

bool RegistryManager::open_key_ex(const std::string& parent_path,
    uint32_t parent_hive_id,
    uint32_t parent_cell,
    const std::string& sub_path,
    std::string& out_full_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell) {
    std::lock_guard<std::mutex> lk(mu_);
    ensure_seed_unlocked();

    std::string norm = normalize_reg_path(parent_path, sub_path);
    if (!norm.empty()) {
        auto it = overlay_.find(norm);
        if (it != overlay_.end() && it->second.deleted) {
            return false;
        }
        uint32_t hid = 0, cell = 0;
        bool in_hive = resolve_backing_hive_unlocked(norm, hid, cell);
        bool in_overlay = (it != overlay_.end() && it->second.exists);
        if (in_hive || in_overlay) {
            out_full_path = norm;
            out_hive_id = in_hive ? hid : 0xFFF0u;
            out_cell = in_hive ? cell : 0;
            return true;
        }
    }

    if (parent_path.empty() && parent_hive_id != 0 && parent_hive_id < 0xFFF0u) {
        for (const auto& mh : hives_) {
            if (mh.id == parent_hive_id) {
                if (mh.hive.find_key(parent_cell, sub_path, out_cell)) {
                    out_hive_id = mh.id;
                    out_full_path = normalize_reg_path(mh.mount_prefix, sub_path);
                    return true;
                }
            }
        }
    }
    return false;
}

bool RegistryManager::create_key_ex(const std::string& parent_path,
    uint32_t parent_hive_id,
    uint32_t,
    const std::string& sub_path,
    std::string& out_full_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell,
    uint32_t& out_disposition,
    const std::u16string& key_class,
    uint32_t key_flags) {
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();

    std::string base_raw = parent_path;
    if (base_raw.empty() && parent_hive_id != 0 && parent_hive_id < 0xFFF0u) {
        for (const auto& mh : hives_) {
            if (mh.id == parent_hive_id) {
                base_raw = mh.mount_prefix;
                break;
            }
        }
    }
    std::string raw_combined = base_raw;
    if (!sub_path.empty()) {
        if (!raw_combined.empty() && raw_combined.back() != '\\') raw_combined.push_back('\\');
        raw_combined += sub_path;
    }

    std::string norm = normalize_reg_path(base_raw, sub_path);
    if (norm.empty()) return false;

    uint32_t hid = 0, cell = 0;
    bool in_hive = resolve_backing_hive_unlocked(norm, hid, cell);
    auto it = overlay_.find(norm);
    bool existed = (it != overlay_.end() && it->second.exists && !it->second.deleted) ||
        (in_hive && (it == overlay_.end() || !it->second.deleted));

    ensure_overlay_chain_unlocked(raw_combined, norm);
    if (!existed) {
        auto& node = overlay_[norm];
        node.has_key_class = true;
        node.key_class = key_class;
        node.key_flags = key_flags;
    }
    out_full_path = norm;
    out_hive_id = in_hive ? hid : 0xFFF0u;
    out_cell = in_hive ? cell : 0;
    out_disposition = existed ? 2u : 1u;
    bool notify = (!existed && SessionClient::instance().is_connected());
    lk.unlock();
    if (!existed) cng_changed(norm);
    if (notify) {
        SessionClient::instance().reg_mutate(1, raw_combined, "", 0, nullptr, 0);
    }
    return true;
}

bool RegistryManager::delete_key(const std::string& full_path) {
    if (full_path.empty()) return false;
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);

    auto& node = overlay_[norm];
    node.exists = false;
    node.deleted = true;
    node.has_key_class = false;
    node.key_class.clear();
    node.display_name.clear();
    node.key_flags = 0;
    node.values.clear();
    node.value_order.clear();
    node.child_order.clear();
    node.child_set.clear();

    auto slash = norm.find_last_of('\\');
    if (slash != std::string::npos && slash > 0) {
        std::string parent = norm.substr(0, slash);
        std::string leaf = norm.substr(slash + 1);
        auto pit = overlay_.find(parent);
        if (pit != overlay_.end()) {
            pit->second.child_set.erase(leaf);
            pit->second.child_order.erase(
                std::remove_if(pit->second.child_order.begin(), pit->second.child_order.end(),
                    [&](const std::string& c) { return lower_ascii(c) == leaf; }),
                pit->second.child_order.end());
        }
    }
    bool notify = SessionClient::instance().is_connected();
    lk.unlock();
    cng_changed(norm);
    if (notify) {
        SessionClient::instance().reg_mutate(2, norm, "", 0, nullptr, 0);
    }
    return true;
}

KeyRenameStatus RegistryManager::rename_key(const std::string& full_path,
    const std::string& new_name,
    std::string& out_new_path) {
    out_new_path.clear();
    if (full_path.empty() || new_name.empty()) return KeyRenameStatus::NotFound;
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);
    if (norm.empty()) return KeyRenameStatus::NotFound;
    const size_t slash = norm.find_last_of('\\');
    if (slash == std::string::npos || slash == 0) return KeyRenameStatus::Unsupported;
    const std::string parent = norm.substr(0, slash);
    const std::string old_leaf = norm.substr(slash + 1);
    const std::string new_leaf = lower_ascii(new_name);
    if (new_leaf.empty() || new_leaf.find('\\') != std::string::npos)
        return KeyRenameStatus::Unsupported;
    const std::string new_norm = parent + "\\" + new_leaf;
    if (new_norm == norm) return KeyRenameStatus::Collision;

    uint32_t hid = 0, cell = 0;
    const bool in_hive = resolve_backing_hive_unlocked(norm, hid, cell);
    if (in_hive) return KeyRenameStatus::Unsupported;
    auto old_it = overlay_.find(norm);
    if (old_it == overlay_.end() || !old_it->second.exists || old_it->second.deleted)
        return KeyRenameStatus::NotFound;

    uint32_t nhid = 0, ncell = 0;
    if (resolve_backing_hive_unlocked(new_norm, nhid, ncell))
        return KeyRenameStatus::Collision;
    auto new_it = overlay_.find(new_norm);
    if (new_it != overlay_.end() && new_it->second.exists && !new_it->second.deleted)
        return KeyRenameStatus::Collision;

    std::vector<std::pair<std::string, OverlayKeyNode>> moved;
    for (auto it = overlay_.begin(); it != overlay_.end();) {
        const std::string& key = it->first;
        bool match = key == norm ||
            (key.size() > norm.size() && key.compare(0, norm.size(), norm) == 0 &&
            key[norm.size()] == '\\');
        if (!match) {
            ++it;
            continue;
        }
        moved.push_back({key, std::move(it->second)});
        it = overlay_.erase(it);
    }
    std::vector<std::string> old_paths;
    old_paths.reserve(moved.size());
    for (auto& entry : moved) {
        const std::string& old_path = entry.first;
        old_paths.push_back(old_path);
        const std::string suffix = old_path.size() == norm.size()
            ? std::string() : old_path.substr(norm.size());
        std::string new_path = new_norm + suffix;
        if (suffix.empty()) entry.second.display_name = new_name;
        overlay_[new_path] = std::move(entry.second);
    }
    for (const auto& old_path : old_paths) {
        auto& tomb = overlay_[old_path];
        tomb.exists = false;
        tomb.deleted = true;
        tomb.has_key_class = false;
        tomb.key_class.clear();
        tomb.display_name.clear();
        tomb.key_flags = 0;
        tomb.values.clear();
        tomb.value_order.clear();
        tomb.deleted_values.clear();
        tomb.child_order.clear();
        tomb.child_set.clear();
    }

    auto pit = overlay_.find(parent);
    if (pit == overlay_.end() || !pit->second.exists || pit->second.deleted) {
        auto& pnode = overlay_[parent];
        pnode.exists = true;
        pnode.deleted = false;
        if (pnode.display_name.empty()) {
            const size_t pslash = parent.find_last_of('\\');
            pnode.display_name = parent.substr(pslash == std::string::npos ? 0 : pslash + 1);
        }
        pit = overlay_.find(parent);
    }
    auto& pnode = pit->second;
    pnode.child_set.erase(old_leaf);
    bool replaced = false;
    for (auto& c : pnode.child_order) {
        if (lower_ascii(c) != old_leaf) continue;
        if (!replaced) {
            c = new_name;
            replaced = true;
        } else {
            c.clear();
        }
    }
    pnode.child_order.erase(
        std::remove(pnode.child_order.begin(), pnode.child_order.end(), std::string()),
        pnode.child_order.end());
    if (!replaced) pnode.child_order.push_back(new_name);
    pnode.child_set.insert(new_leaf);

    for (auto it = tracked_key_objects_.begin(); it != tracked_key_objects_.end();) {
        auto obj = it->lock();
        if (!obj) {
            it = tracked_key_objects_.erase(it);
            continue;
        }
        ++it;
        if (obj->type != NtObjectType::Key) continue;
        const std::string& kp = obj->key_path;
        if (kp == norm ||
            (kp.size() > norm.size() && kp.compare(0, norm.size(), norm) == 0 &&
            kp[norm.size()] == '\\')) {
            obj->key_path = new_norm + kp.substr(norm.size());
        }
    }
    out_new_path = new_norm;
    lk.unlock();
    cng_changed(new_norm);
    return KeyRenameStatus::Ok;
}

void RegistryManager::track_key_object(const std::shared_ptr<NtObject>& obj) {
    if (!obj) return;
    std::lock_guard<std::mutex> lk(mu_);
    tracked_key_objects_.push_back(obj);
}

bool RegistryManager::tracks_key_object(const NtObject& obj) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& weak : tracked_key_objects_) {
        if (weak.lock().get() == &obj) return true;
    }
    return false;
}

bool RegistryManager::set_value(const std::string& full_path,
    const std::string& value_name,
    uint32_t type,
    const uint8_t* data,
    size_t data_len) {
    if (full_path.empty()) return false;
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);
    ensure_overlay_chain_unlocked(full_path, norm);

    auto& node = overlay_[norm];
    std::string vlow = lower_ascii(value_name);
    node.deleted_values.erase(vlow);
    if (node.values.find(vlow) == node.values.end()) {
        node.value_order.push_back(vlow);
    }
    RegistryValue rv{};
    rv.name = value_name;
    rv.type = type;
    if (data && data_len > 0) {
        rv.data.assign(data, data + data_len);
    }
    node.values[vlow] = std::move(rv);
    bool notify = SessionClient::instance().is_connected();
    lk.unlock();
    cng_changed(norm);
    if (notify) {
        SessionClient::instance().reg_mutate(3, full_path, value_name, type, data, data_len);
    }
    return true;
}

bool RegistryManager::delete_value(const std::string& full_path,
    uint32_t hive_id,
    uint32_t key_cell,
    const std::string& value_name) {
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);
    std::string vlow = lower_ascii(value_name);

    bool had_overlay = false;
    bool already_deleted = false;
    if (!norm.empty()) {
        auto it = overlay_.find(norm);
        if (it != overlay_.end()) {
            auto vit = it->second.values.find(vlow);
            if (vit != it->second.values.end()) {
                it->second.values.erase(vit);
                it->second.value_order.erase(
                    std::remove(it->second.value_order.begin(), it->second.value_order.end(), vlow),
                    it->second.value_order.end());
                had_overlay = true;
            } else if (it->second.deleted_values.count(vlow)) {
                already_deleted = true;
            }
            it->second.deleted_values.insert(vlow);
        } else {
            ensure_overlay_chain_unlocked(full_path, norm);
            overlay_[norm].deleted_values.insert(vlow);
        }
    }

    bool had_hive = false;
    if (!had_overlay && !already_deleted && hive_id != 0 && hive_id < 0xFFF0u) {
        RegistryValue dummy{};
        for (const auto& mh : hives_) {
            if (mh.id == hive_id && mh.hive.query_value(key_cell, value_name, dummy)) {
                had_hive = true;
                break;
            }
        }
    }
    bool notify = ((had_overlay || had_hive) && SessionClient::instance().is_connected());
    lk.unlock();
    if (had_overlay || had_hive) cng_changed(norm);
    if (notify) {
        SessionClient::instance().reg_mutate(4, norm, value_name, 0, nullptr, 0);
    }
    return had_overlay || had_hive;
}

void RegistryManager::apply_session_mutation(uint32_t op,
    const std::string& full_path,
    const std::string& val_name,
    uint32_t val_type,
    const uint8_t* data,
    size_t data_len) {
    if (full_path.empty()) return;
    std::unique_lock<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);
    if (norm.empty()) return;
    if (op == 1) {
        ensure_overlay_chain_unlocked(full_path, norm);
    } else if (op == 2) {
        auto& node = overlay_[norm];
        node.exists = false;
        node.deleted = true;
        node.values.clear();
        node.value_order.clear();
        auto slash = norm.find_last_of('\\');
        if (slash != std::string::npos && slash > 0) {
            std::string parent = norm.substr(0, slash);
            std::string leaf = norm.substr(slash + 1);
            auto pit = overlay_.find(parent);
            if (pit != overlay_.end()) {
                pit->second.child_set.erase(leaf);
                pit->second.child_order.erase(
                    std::remove_if(pit->second.child_order.begin(), pit->second.child_order.end(),
                        [&](const std::string& c) { return lower_ascii(c) == leaf; }),
                    pit->second.child_order.end());
            }
        }
    } else if (op == 3) {
        ensure_overlay_chain_unlocked(full_path, norm);
        auto& node = overlay_[norm];
        std::string vlow = lower_ascii(val_name);
        node.deleted_values.erase(vlow);
        if (node.values.find(vlow) == node.values.end()) {
            node.value_order.push_back(vlow);
        }
        RegistryValue rv{};
        rv.name = val_name;
        rv.type = val_type;
        if (data && data_len > 0) rv.data.assign(data, data + data_len);
        node.values[vlow] = std::move(rv);
    } else if (op == 4) {
        ensure_overlay_chain_unlocked(full_path, norm);
        auto& node = overlay_[norm];
        std::string vlow = lower_ascii(val_name);
        node.values.erase(vlow);
        node.value_order.erase(
            std::remove(node.value_order.begin(), node.value_order.end(), vlow),
            node.value_order.end());
        node.deleted_values.insert(vlow);
    }
    lk.unlock();
    cng_changed(norm);
}

bool RegistryManager::open_key(uint32_t parent_hive_id,
    uint32_t parent_cell,
    const std::string& sub_path,
    uint32_t& out_hive_id,
    uint32_t& out_cell) const {
    std::string dummy_path;
    return const_cast<RegistryManager*>(this)->open_key_ex(
        "", parent_hive_id, parent_cell, sub_path, dummy_path, out_hive_id, out_cell);
}

bool RegistryManager::query_value_ex(const std::string& full_path,
    uint32_t hive_id,
    uint32_t key_cell,
    const std::string& value_name,
    RegistryValue& out_val) {
    std::lock_guard<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    std::string norm = normalize_reg_path("", full_path);
    std::string vlow = lower_ascii(value_name);

    if (!norm.empty()) {
        auto it = overlay_.find(norm);
        if (it != overlay_.end()) {
            if (it->second.deleted) return false;
            if (it->second.deleted_values.count(vlow)) return false;
            auto vit = it->second.values.find(vlow);
            if (vit != it->second.values.end()) {
                out_val = vit->second;
                return true;
            }
        }
    }

    if (hive_id != 0 && hive_id < 0xFFF0u) {
        for (const auto& mh : hives_) {
            if (mh.id == hive_id) {
                return mh.hive.query_value(key_cell, value_name, out_val);
            }
        }
    }
    return false;
}

bool RegistryManager::query_value(uint32_t hive_id,
    uint32_t key_cell,
    const std::string& value_name,
    RegistryValue& out_val) const {
    return const_cast<RegistryManager*>(this)->query_value_ex("", hive_id, key_cell, value_name, out_val);
}

bool RegistryManager::list_subkeys_ex(const std::string& full_path,
    uint32_t hive_id,
    uint32_t key_cell,
    std::vector<std::string>& out_names) {
    std::lock_guard<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    out_names.clear();
    std::unordered_set<std::string> seen;
    std::string norm = normalize_reg_path("", full_path);

    if (hive_id != 0 && hive_id < 0xFFF0u) {
        std::vector<std::string> hive_subs;
        for (const auto& mh : hives_) {
            if (mh.id == hive_id) {
                mh.hive.list_subkeys(key_cell, hive_subs);
                break;
            }
        }
        for (const auto& s : hive_subs) {
            std::string slow = lower_ascii(s);
            if (!norm.empty()) {
                auto cit = overlay_.find(norm + "\\" + slow);
                if (cit != overlay_.end() && cit->second.deleted) continue;
            }
            if (seen.insert(slow).second) {
                out_names.push_back(s);
            }
        }
    }

    if (!norm.empty()) {
        auto it = overlay_.find(norm);
        if (it != overlay_.end() && !it->second.deleted) {
            for (const auto& s : it->second.child_order) {
                std::string slow = lower_ascii(s);
                auto cit = overlay_.find(norm + "\\" + slow);
                if (cit != overlay_.end() && cit->second.deleted) continue;
                if (seen.insert(slow).second) {
                    out_names.push_back(s);
                }
            }
        }
    }
    return true;
}

bool RegistryManager::list_subkeys(uint32_t hive_id,
    uint32_t key_cell,
    std::vector<std::string>& out_names) const {
    return const_cast<RegistryManager*>(this)->list_subkeys_ex("", hive_id, key_cell, out_names);
}

bool RegistryManager::list_values_ex(const std::string& full_path,
    uint32_t hive_id,
    uint32_t key_cell,
    std::vector<RegistryValue>& out_vals) {
    std::lock_guard<std::mutex> lk(mu_);
    ensure_seed_unlocked();
    out_vals.clear();
    std::string norm = normalize_reg_path("", full_path);
    const OverlayKeyNode* ov = nullptr;
    if (!norm.empty()) {
        auto it = overlay_.find(norm);
        if (it != overlay_.end()) {
            if (it->second.deleted) return false;
            ov = &it->second;
        }
    }

    std::unordered_set<std::string> emitted;
    if (hive_id != 0 && hive_id < 0xFFF0u) {
        std::vector<RegistryValue> hvals;
        for (const auto& mh : hives_) {
            if (mh.id == hive_id) {
                mh.hive.list_values(key_cell, hvals);
                break;
            }
        }
        for (auto& hv : hvals) {
            std::string vlow = lower_ascii(hv.name);
            if (ov && ov->deleted_values.count(vlow)) continue;
            if (ov) {
                auto vit = ov->values.find(vlow);
                if (vit != ov->values.end()) {
                    if (emitted.insert(vlow).second) out_vals.push_back(vit->second);
                    continue;
                }
            }
            if (emitted.insert(vlow).second) out_vals.push_back(std::move(hv));
        }
    }

    if (ov) {
        for (const auto& vlow : ov->value_order) {
            if (ov->deleted_values.count(vlow)) continue;
            auto vit = ov->values.find(vlow);
            if (vit != ov->values.end() && emitted.insert(vlow).second) {
                out_vals.push_back(vit->second);
            }
        }
    }
    return true;
}

bool RegistryManager::list_values(uint32_t hive_id,
    uint32_t key_cell,
    std::vector<RegistryValue>& out_vals) const {
    return const_cast<RegistryManager*>(this)->list_values_ex("", hive_id, key_cell, out_vals);
}
}
