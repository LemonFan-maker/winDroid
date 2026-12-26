#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>

namespace ntkernel {
namespace {
constexpr NTSTATUS STATUS_DATATYPE_MISALIGNMENT = static_cast<NTSTATUS>(0x80000002u);
constexpr NTSTATUS STATUS_OBJECT_TYPE_MISMATCH = static_cast<NTSTATUS>(0xC0000024u);
constexpr NTSTATUS STATUS_OBJECT_NAME_INVALID = static_cast<NTSTATUS>(0xC0000033u);
constexpr NTSTATUS STATUS_OBJECT_PATH_SYNTAX_BAD = static_cast<NTSTATUS>(0xC000003Bu);
constexpr NTSTATUS STATUS_PRIVILEGE_NOT_HELD = static_cast<NTSTATUS>(0xC0000061u);
constexpr NTSTATUS STATUS_INVALID_PARAMETER_4 = static_cast<NTSTATUS>(0xC00000F2u);
constexpr NTSTATUS STATUS_INVALID_PARAMETER_7 = static_cast<NTSTATUS>(0xC00000F5u);
constexpr NTSTATUS STATUS_INSUFFICIENT_RESOURCES = static_cast<NTSTATUS>(0xC000009Au);
constexpr NTSTATUS STATUS_CANNOT_DELETE = static_cast<NTSTATUS>(0xC0000121u);
constexpr NTSTATUS STATUS_FILE_CORRUPT_ERROR = static_cast<NTSTATUS>(0xC000014Cu);
constexpr NTSTATUS STATUS_KEY_DELETED = static_cast<NTSTATUS>(0xC000017Cu);

constexpr ULONG KEY_QUERY_VALUE = 0x0001u;
constexpr ULONG KEY_SET_VALUE = 0x0002u;
constexpr ULONG KEY_ENUMERATE_SUB_KEYS = 0x0008u;
constexpr ULONG KEY_NOTIFY = 0x0010u;
constexpr ULONG KEY_WOW64_64KEY = 0x0100u;
constexpr ULONG KEY_WOW64_32KEY = 0x0200u;
constexpr ULONG KEY_WOW64_MASK = KEY_WOW64_64KEY | KEY_WOW64_32KEY;
constexpr ULONG DELETE = 0x00010000u;
constexpr ULONG KEY_READ = 0x00020019u;
constexpr ULONG KEY_WRITE = 0x00020006u;
constexpr ULONG KEY_ALL_ACCESS = 0x000F003Fu;
constexpr ULONG GENERIC_READ = 0x80000000u;
constexpr ULONG GENERIC_WRITE = 0x40000000u;
constexpr ULONG GENERIC_EXECUTE = 0x20000000u;
constexpr ULONG GENERIC_ALL = 0x10000000u;
constexpr ULONG MAXIMUM_ALLOWED = 0x02000000u;
constexpr ULONG GENERIC_MASK = GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL;

constexpr ULONG REG_OPTION_VOLATILE = 0x00000001u;
constexpr ULONG REG_OPTION_CREATE_LINK = 0x00000002u;
constexpr ULONG REG_OPTION_BACKUP_RESTORE = 0x00000004u;
constexpr ULONG REG_OPTION_OPEN_LINK = 0x00000008u;
constexpr ULONG REG_OPTION_DONT_VIRTUALIZE = 0x00000010u;
constexpr ULONG REG_LEGAL_CREATE_OPTIONS = 0x0000001Fu;
constexpr ULONG REG_OPEN_LEGAL_OPTION = REG_OPTION_BACKUP_RESTORE |
    REG_OPTION_OPEN_LINK | REG_OPTION_DONT_VIRTUALIZE;

ULONG normalize_key_access(ULONG access) {
    ULONG out = access & ~(GENERIC_MASK | MAXIMUM_ALLOWED);
    if (access & (GENERIC_READ | GENERIC_EXECUTE)) out |= KEY_READ;
    if (access & GENERIC_WRITE) out |= KEY_WRITE;
    if (access & (GENERIC_ALL | MAXIMUM_ALLOWED)) out |= KEY_ALL_ACCESS;
    return out;
}

bool key_is_deleted(const NtObject& obj) {
    auto& rm = RegistryManager::instance();
    if (!rm.tracks_key_object(obj)) return false;
    std::string full;
    uint32_t hive_id = 0, cell = 0;
    return !rm.open_key_ex("", 0, 0, obj.key_path, full, hive_id, cell);
}

struct KeyHandle {
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    ULONG effective = 0;
};

NTSTATUS validate_key_handle(HANDLE h, ULONG required, bool check_deleted, KeyHandle& out) {
    out.obj = ObjectManager::instance().get(h, &out.access);
    if (!out.obj) return STATUS_INVALID_HANDLE;
    if (out.obj->type != NtObjectType::Key) return STATUS_OBJECT_TYPE_MISMATCH;
    out.effective = normalize_key_access(out.access);
    if (required != 0 && (out.effective & required) != required) return STATUS_ACCESS_DENIED;
    if (check_deleted && key_is_deleted(*out.obj)) return STATUS_KEY_DELETED;
    return STATUS_SUCCESS;
}

bool report_bit(std::atomic<uint64_t>& mask, ULONG bit) {
    const uint64_t b = uint64_t{1} << (bit < 63 ? bit : 63);
    return (mask.fetch_or(b) & b) == 0;
}

struct RegNotifyWatch {
    std::string key_path;
    ULONG filter;
    bool watch_tree;
    std::shared_ptr<NtObject> event;
    IO_STATUS_BLOCK* io;
    uint64_t teb;
};

std::mutex g_reg_notify_mu;
std::vector<RegNotifyWatch> g_reg_watches;

std::string norm_reg_path(std::string p) {
    for (char& c : p) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    while (p.size() > 1 && p.back() == '\\') p.pop_back();
    return p;
}

void notify_registry_change(const std::string& raw_path, ULONG change_bit) {
    const std::string path = norm_reg_path(raw_path);
    std::string parent;
    const size_t slash = path.rfind('\\');
    if (slash != std::string::npos && slash > 0) parent = path.substr(0, slash);
    std::vector<RegNotifyWatch> fired;
    {
        std::lock_guard<std::mutex> lock(g_reg_notify_mu);
        for (auto it = g_reg_watches.begin(); it != g_reg_watches.end();) {
            bool path_match = (path == it->key_path);
            if (!path_match && (change_bit & 0x1u) && !parent.empty() && parent == it->key_path)
                path_match = true;
            if (!path_match && it->watch_tree && path.size() > it->key_path.size() &&
                path.compare(0, it->key_path.size(), it->key_path) == 0 &&
                path[it->key_path.size()] == '\\')
                path_match = true;
            const bool filter_match = (it->filter == 0) || ((it->filter & change_bit) != 0);
            if (path_match && filter_match) {
                fired.push_back(std::move(*it));
                it = g_reg_watches.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& w : fired) {
        if (w.io && writable_user_buffer(w.io, sizeof(*w.io))) {
            IO_STATUS_BLOCK done{};
            done.Status = STATUS_SUCCESS;
            done.Information = 0;
            std::memcpy(w.io, &done, sizeof(done));
        }
        if (w.event) signal_sync_event(w.event, w.teb);
    }
}
void report_invalid_info(const char* fn, ULONG cls, std::atomic<uint64_t>& seen) {
    if (report_bit(seen, cls))
        std::fprintf(stderr, "[ntkernel] %s invalid info class %u\n", fn, cls);
}
void report_unimpl_class(const char* fn, ULONG cls, std::atomic<uint64_t>& seen) {
    if (report_bit(seen, cls))
        std::fprintf(stderr, "[ntkernel] %s class %u not implemented\n", fn, cls);
}

bool iequals_ascii(const std::string& s, const char* lit) {
    const size_t n = std::strlen(lit);
    if (s.size() != n) return false;
    for (size_t i = 0; i < n; ++i) {
        unsigned char a = static_cast<unsigned char>(s[i]);
        unsigned char b = static_cast<unsigned char>(lit[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

std::string utf16_units_to_utf8(const std::u16string& units) {
    std::string out;
    out.reserve(units.size());
    for (size_t i = 0; i < units.size(); ++i) {
        uint32_t ch = static_cast<uint16_t>(units[i]);
        if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < units.size()) {
            const uint32_t low = static_cast<uint16_t>(units[i + 1]);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                ch = 0x10000 + ((ch - 0xD800) << 10) + (low - 0xDC00);
                ++i;
            }
        }
        if (ch < 0x80) {
            out.push_back(static_cast<char>(ch));
        } else if (ch < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else if (ch < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (ch >> 18)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return out;
}

std::u16string utf8_to_utf16_units(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const auto b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = 0xFFFD;
        size_t extra = 0;
        if (b0 < 0x80) {
            cp = b0;
        } else if ((b0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
            cp = ((b0 & 0x1F) << 6) |
                (static_cast<unsigned char>(s[i + 1]) & 0x3F);
            extra = 1;
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
            cp = ((b0 & 0x0F) << 12) |
                ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) |
                (static_cast<unsigned char>(s[i + 2]) & 0x3F);
            extra = 2;
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < s.size()) {
            cp = ((b0 & 0x07) << 18) |
                ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 12) |
                ((static_cast<unsigned char>(s[i + 2]) & 0x3F) << 6) |
                (static_cast<unsigned char>(s[i + 3]) & 0x3F);
            extra = 3;
        }
        i += 1 + extra;
        if (cp <= 0xFFFF) {
            out.push_back(static_cast<char16_t>(cp));
        } else if (cp <= 0x10FFFF) {
            cp -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (cp >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (cp & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(0xFFFD));
        }
    }
    return out;
}

struct KeyAttr {
    OBJECT_ATTRIBUTES oa{};
    UNICODE_STRING name{};
    std::u16string name_units;
    bool has_name = false;
    NTSTATUS status = STATUS_SUCCESS;
};

KeyAttr read_key_attr(const OBJECT_ATTRIBUTES* oa_ptr) {
    KeyAttr out{};
    if (!oa_ptr) {
        out.status = STATUS_ACCESS_VIOLATION;
        return out;
    }
    if ((reinterpret_cast<uintptr_t>(oa_ptr) & 3u) != 0) {
        out.status = STATUS_DATATYPE_MISALIGNMENT;
        return out;
    }
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr))) {
        out.status = STATUS_ACCESS_VIOLATION;
        return out;
    }
    std::memcpy(&out.oa, oa_ptr, sizeof(out.oa));
    if (out.oa.Length != sizeof(OBJECT_ATTRIBUTES)) {
        out.status = STATUS_INVALID_PARAMETER;
        return out;
    }
    if (out.oa.ObjectName) {
        const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(out.oa.ObjectName);
        if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) {
            out.status = STATUS_ACCESS_VIOLATION;
            return out;
        }
        std::memcpy(&out.name, us_ptr, sizeof(out.name));
        out.has_name = true;
        if (out.name.Length > out.name.MaximumLength) {
            out.status = STATUS_INVALID_PARAMETER;
            return out;
        }
        if (out.name.Length >= 0xFFFE) {
            out.status = STATUS_OBJECT_NAME_INVALID;
            return out;
        }
        if (out.name.Length & 1u) {
            out.status = STATUS_OBJECT_NAME_INVALID;
            return out;
        }
        if (out.name.Length > 0) {
            if (!out.name.Buffer) {
                out.status = STATUS_ACCESS_VIOLATION;
                return out;
            }
            if ((reinterpret_cast<uintptr_t>(out.name.Buffer) & 1u) != 0) {
                out.status = STATUS_DATATYPE_MISALIGNMENT;
                return out;
            }
            if (!readable_user_buffer(reinterpret_cast<const void*>(out.name.Buffer),
                    out.name.Length)) {
                out.status = STATUS_ACCESS_VIOLATION;
                return out;
            }
            out.name_units.resize(out.name.Length / 2);
            std::memcpy(out.name_units.data(),
                reinterpret_cast<const void*>(out.name.Buffer), out.name.Length);
            for (char16_t ch : out.name_units) {
                if (ch == 0) {
                    out.status = STATUS_OBJECT_NAME_INVALID;
                    return out;
                }
            }
        }
    }
    return out;
}

NTSTATUS read_class_string(uint64_t va, std::u16string& out) {
    out.clear();
    if (!va) return STATUS_SUCCESS;
    const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(va);
    if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, us_ptr, sizeof(us));
    if (us.Length > us.MaximumLength) return STATUS_INVALID_PARAMETER;
    if (us.Length & 1u) return STATUS_INVALID_PARAMETER;
    if (us.Length > 0) {
        if (!us.Buffer) return STATUS_ACCESS_VIOLATION;
        if ((reinterpret_cast<uintptr_t>(us.Buffer) & 1u) != 0)
            return STATUS_DATATYPE_MISALIGNMENT;
        if (!readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
            return STATUS_ACCESS_VIOLATION;
        out.resize(us.Length / 2);
        std::memcpy(out.data(), reinterpret_cast<const void*>(us.Buffer), us.Length);
    }
    return STATUS_SUCCESS;
}

enum class ValueNameMode { Set, Query, Delete, Multiple };

NTSTATUS read_value_name(uint64_t va, ValueNameMode mode, std::string& out) {
    out.clear();
    if (!va) return STATUS_ACCESS_VIOLATION;
    const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(va);
    if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, us_ptr, sizeof(us));
    if (us.Length > us.MaximumLength) return STATUS_INVALID_PARAMETER;
    const bool set_mode = mode == ValueNameMode::Set;
    if (us.Length > 0x7FFEu)
        return set_mode ? STATUS_INVALID_PARAMETER : STATUS_OBJECT_NAME_NOT_FOUND;
    if (us.Length & 1u)
        return set_mode ? STATUS_INVALID_PARAMETER : STATUS_OBJECT_NAME_INVALID;
    std::u16string units;
    if (us.Length > 0) {
        if (!us.Buffer) return STATUS_ACCESS_VIOLATION;
        if ((reinterpret_cast<uintptr_t>(us.Buffer) & 1u) != 0)
            return STATUS_DATATYPE_MISALIGNMENT;
        if (!readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
            return STATUS_ACCESS_VIOLATION;
        units.resize(us.Length / 2);
        std::memcpy(units.data(), reinterpret_cast<const void*>(us.Buffer), us.Length);
        while (!units.empty() && units.back() == 0) units.pop_back();
    }
    out = utf16_units_to_utf8(units);
    return STATUS_SUCCESS;
}

NTSTATUS read_rename_name(uint64_t va, std::u16string& out) {
    out.clear();
    if (!va) return STATUS_ACCESS_VIOLATION;
    const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(va);
    if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, us_ptr, sizeof(us));
    if (us.Length < 2 || us.Length > 512 || (us.Length & 1u) ||
        us.Length > us.MaximumLength)
        return STATUS_INVALID_PARAMETER;
    if (!us.Buffer) return STATUS_ACCESS_VIOLATION;
    if ((reinterpret_cast<uintptr_t>(us.Buffer) & 1u) != 0)
        return STATUS_DATATYPE_MISALIGNMENT;
    if (!readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    out.resize(us.Length / 2);
    std::memcpy(out.data(), reinterpret_cast<const void*>(us.Buffer), us.Length);
    if (out[0] == 0) return STATUS_INVALID_PARAMETER;
    for (char16_t ch : out) {
        if (ch == 0 || ch == u'\\') return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

struct ParsedKeyTarget {
    bool relative = false;
    std::string parent_path;
    uint32_t parent_hive = 0;
    uint32_t parent_cell = 0;
    std::vector<std::string> parts;
    std::string sub_path;
};

std::string join_parts(const std::vector<std::string>& parts, size_t count) {
    std::string out;
    for (size_t i = 0; i < count; ++i) {
        if (i) out.push_back('\\');
        out += parts[i];
    }
    return out;
}

NTSTATUS validate_root_handle(HANDLE root, std::string& parent_path,
    uint32_t& parent_hive, uint32_t& parent_cell) {
    auto obj = ObjectManager::instance().get(root);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::Key) return STATUS_OBJECT_TYPE_MISMATCH;
    if (key_is_deleted(*obj)) return STATUS_KEY_DELETED;
    parent_path = obj->key_path;
    parent_hive = obj->key_hive_id;
    parent_cell = obj->key_cell_offset;
    return STATUS_SUCCESS;
}

NTSTATUS parse_component_list(const std::u16string& units, bool absolute,
    std::vector<std::string>& parts) {
    parts.clear();
    size_t i = 0;
    if (absolute) {
        if (units.empty()) return STATUS_OBJECT_PATH_SYNTAX_BAD;
        if (units[0] != u'\\') return STATUS_OBJECT_PATH_SYNTAX_BAD;
        if (units.size() == 1) return STATUS_OBJECT_TYPE_MISMATCH;
        if (units[1] == u'\\') return STATUS_OBJECT_NAME_INVALID;
        i = 1;
    } else if (!units.empty() && units[0] == u'\\') {
        return STATUS_OBJECT_PATH_SYNTAX_BAD;
    }
    while (i < units.size()) {
        while (i < units.size() && units[i] == u'\\') ++i;
        if (i >= units.size()) break;
        size_t j = i;
        while (j < units.size() && units[j] != u'\\') ++j;
        if (j - i > 256) return STATUS_INVALID_PARAMETER;
        std::u16string comp(units.begin() + static_cast<std::ptrdiff_t>(i),
            units.begin() + static_cast<std::ptrdiff_t>(j));
        parts.push_back(utf16_units_to_utf8(comp));
        i = j;
    }
    if (absolute) {
        if (parts.empty()) return STATUS_OBJECT_PATH_SYNTAX_BAD;
        const auto& first = parts[0];
        if (!iequals_ascii(first, "Registry")) {
            if (iequals_ascii(first, "Device") || first == "??" ||
                iequals_ascii(first, "DosDevices"))
                return STATUS_OBJECT_TYPE_MISMATCH;
            if (parts.size() == 1) return STATUS_OBJECT_NAME_NOT_FOUND;
            return STATUS_OBJECT_PATH_NOT_FOUND;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS parse_key_target(const KeyAttr& attr, ParsedKeyTarget& out) {
    out = ParsedKeyTarget{};
    out.relative = attr.oa.RootDirectory != 0;
    if (out.relative) {
        NTSTATUS st = validate_root_handle(attr.oa.RootDirectory,
            out.parent_path, out.parent_hive, out.parent_cell);
        if (st != STATUS_SUCCESS) return st;
        if (!attr.has_name) return STATUS_SUCCESS;
        st = parse_component_list(attr.name_units, false, out.parts);
        if (st != STATUS_SUCCESS) return st;
        out.sub_path = join_parts(out.parts, out.parts.size());
        return STATUS_SUCCESS;
    }
    if (!attr.has_name || attr.name_units.empty()) return STATUS_OBJECT_PATH_SYNTAX_BAD;
    NTSTATUS st = parse_component_list(attr.name_units, true, out.parts);
    if (st != STATUS_SUCCESS) return st;
    out.sub_path = "\\" + join_parts(out.parts, out.parts.size());
    return STATUS_SUCCESS;
}

NTSTATUS resolve_open_target(const ParsedKeyTarget& t,
    std::string& full_path, uint32_t& hive_id, uint32_t& cell) {
    auto& rm = RegistryManager::instance();
    if (t.relative) {
        if (t.parts.empty()) {
            if (!rm.open_key_ex(t.parent_path, t.parent_hive, t.parent_cell, "",
                    full_path, hive_id, cell))
                return STATUS_OBJECT_NAME_NOT_FOUND;
            return STATUS_SUCCESS;
        }
        for (size_t n = 1; n <= t.parts.size(); ++n) {
            std::string prefix = join_parts(t.parts, n);
            std::string tmp_full;
            uint32_t tmp_hive = 0, tmp_cell = 0;
            if (!rm.open_key_ex(t.parent_path, t.parent_hive, t.parent_cell, prefix,
                    tmp_full, tmp_hive, tmp_cell))
                return STATUS_OBJECT_NAME_NOT_FOUND;
            if (n == t.parts.size()) {
                full_path = std::move(tmp_full);
                hive_id = tmp_hive;
                cell = tmp_cell;
                return STATUS_SUCCESS;
            }
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    for (size_t n = 1; n <= t.parts.size(); ++n) {
        std::string prefix = "\\" + join_parts(t.parts, n);
        std::string tmp_full;
        uint32_t tmp_hive = 0, tmp_cell = 0;
        if (!rm.open_key_ex("", 0, 0, prefix, tmp_full, tmp_hive, tmp_cell))
            return STATUS_OBJECT_NAME_NOT_FOUND;
        if (n == t.parts.size()) {
            full_path = std::move(tmp_full);
            hive_id = tmp_hive;
            cell = tmp_cell;
            return STATUS_SUCCESS;
        }
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS create_target(const ParsedKeyTarget& t, const std::u16string& key_class,
    std::string& full_path, uint32_t& hive_id, uint32_t& cell,
    uint32_t& disposition, uint32_t key_flags = 0) {
    auto& rm = RegistryManager::instance();
    if (t.relative) {
        for (size_t n = 0; n + 1 < t.parts.size(); ++n) {
            std::string prefix = join_parts(t.parts, n + 1);
            std::string tmp_full;
            uint32_t tmp_hive = 0, tmp_cell = 0;
            if (!rm.open_key_ex(t.parent_path, t.parent_hive, t.parent_cell, prefix,
                    tmp_full, tmp_hive, tmp_cell))
                return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (!rm.create_key_ex(t.parent_path, t.parent_hive, t.parent_cell, t.sub_path,
                full_path, hive_id, cell, disposition, key_class, key_flags))
            return STATUS_OBJECT_NAME_NOT_FOUND;
        if (disposition == 1u) notify_registry_change(full_path, 0x1u);
        return STATUS_SUCCESS;
    }
    for (size_t n = 0; n + 1 < t.parts.size(); ++n) {
        std::string prefix = "\\" + join_parts(t.parts, n + 1);
        std::string tmp_full;
        uint32_t tmp_hive = 0, tmp_cell = 0;
        if (!rm.open_key_ex("", 0, 0, prefix, tmp_full, tmp_hive, tmp_cell))
            return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (!rm.create_key_ex("", 0, 0, t.sub_path,
            full_path, hive_id, cell, disposition, key_class, key_flags))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    if (disposition == 1u) notify_registry_change(full_path, 0x1u);
    return STATUS_SUCCESS;
}

NTSTATUS probe_output_pointers(uint8_t* buf, ULONG buf_len, ULONG* ret_len,
    ULONG align = 1) {
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
        return STATUS_ACCESS_VIOLATION;
    if (buf) {
        if (buf_len != 0 && align > 1 &&
            (reinterpret_cast<uintptr_t>(buf) & (align - 1)) != 0)
            return STATUS_DATATYPE_MISALIGNMENT;
        if (!writable_user_buffer(buf, buf_len ? buf_len : 1))
            return STATUS_ACCESS_VIOLATION;
    } else if (buf_len != 0) {
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}

void put_u32(std::vector<uint8_t>& rec, size_t off, ULONG value) {
    std::memcpy(rec.data() + off, &value, sizeof(value));
}

void put_u64(std::vector<uint8_t>& rec, size_t off, uint64_t value) {
    std::memcpy(rec.data() + off, &value, sizeof(value));
}

void put_u16_units(std::vector<uint8_t>& rec, size_t off, const std::u16string& units) {
    if (units.empty()) return;
    std::memcpy(rec.data() + off, units.data(), units.size() * sizeof(char16_t));
}

NTSTATUS emit_record(uint8_t* buf, ULONG buf_len, ULONG* ret_len,
    ULONG min_header, const std::vector<uint8_t>& rec) {
    if (rec.size() > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
    const ULONG needed = static_cast<ULONG>(rec.size());
    if (buf_len < min_header) {
        if (ret_len) *ret_len = needed;
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (buf_len < needed) {
        if (ret_len) *ret_len = needed;
        if (buf && buf_len) std::memcpy(buf, rec.data(), buf_len);
        return STATUS_BUFFER_OVERFLOW;
    }
    if (ret_len) *ret_len = needed;
    if (buf && needed) std::memcpy(buf, rec.data(), needed);
    return STATUS_SUCCESS;
}

NTSTATUS build_value_record(const RegistryValue& rv, ULONG info_cls,
    std::vector<uint8_t>& rec, ULONG& min_header) {
    const std::u16string name = utf8_to_utf16_units(rv.name);
    const uint64_t name_bytes64 = static_cast<uint64_t>(name.size()) * 2u;
    if (name_bytes64 > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
    const ULONG name_bytes = static_cast<ULONG>(name_bytes64);
    switch (info_cls) {
    case 0: {
        min_header = 12;
        if (12u + name_bytes64 > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(12u + name_bytes), 0);
        put_u32(rec, 0, 0);
        put_u32(rec, 4, rv.type);
        put_u32(rec, 8, name_bytes);
        put_u16_units(rec, 12, name);
        return STATUS_SUCCESS;
    }
    case 1:
    case 3: {
        min_header = 20;
        const ULONG data_len = static_cast<ULONG>(rv.data.size());
        if (rv.data.size() > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        ULONG data_offset = 0xFFFFFFFFu;
        uint64_t needed = 20u + name_bytes64;
        if (data_len > 0) {
            data_offset = static_cast<ULONG>((20u + name_bytes + 7u) & ~7u);
            needed = static_cast<uint64_t>(data_offset) + data_len;
        }
        if (needed > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(needed), 0);
        put_u32(rec, 0, 0);
        put_u32(rec, 4, rv.type);
        put_u32(rec, 8, data_offset);
        put_u32(rec, 12, data_len);
        put_u32(rec, 16, name_bytes);
        put_u16_units(rec, 20, name);
        if (data_len > 0 && !rv.data.empty())
            std::memcpy(rec.data() + data_offset, rv.data.data(), data_len);
        return STATUS_SUCCESS;
    }
    case 2: {
        min_header = 12;
        if (rv.data.size() > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        const ULONG data_len = static_cast<ULONG>(rv.data.size());
        if (12u + static_cast<uint64_t>(data_len) > 0xFFFFFFFFu)
            return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(12u + data_len), 0);
        put_u32(rec, 0, 0);
        put_u32(rec, 4, rv.type);
        put_u32(rec, 8, data_len);
        if (data_len > 0) std::memcpy(rec.data() + 12, rv.data.data(), data_len);
        return STATUS_SUCCESS;
    }
    case 4: {
        min_header = 8;
        if (rv.data.size() > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        const ULONG data_len = static_cast<ULONG>(rv.data.size());
        if (8u + static_cast<uint64_t>(data_len) > 0xFFFFFFFFu)
            return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(8u + data_len), 0);
        put_u32(rec, 0, rv.type);
        put_u32(rec, 4, data_len);
        if (data_len > 0) std::memcpy(rec.data() + 8, rv.data.data(), data_len);
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS write_value_record(const RegistryValue& rv, ULONG info_cls,
    uint8_t* buf, ULONG buf_len, ULONG* ret_len) {
    std::vector<uint8_t> rec;
    ULONG min_header = 0;
    NTSTATUS st = build_value_record(rv, info_cls, rec, min_header);
    if (st != STATUS_SUCCESS) return st;
    st = probe_output_pointers(buf, buf_len, ret_len, 4);
    if (st != STATUS_SUCCESS) return st;
    return emit_record(buf, buf_len, ret_len, min_header, rec);
}

struct KeyData {
    std::u16string name;
    std::u16string path;
    std::u16string cls;
    ULONG subkeys = 0;
    ULONG max_name_len = 0;
    ULONG max_class_len = 0;
    ULONG values = 0;
    ULONG max_val_name_len = 0;
    ULONG max_val_data_len = 0;
    ULONG fixed_value = 0;
    ULONG key_flags = 0;
};

void fill_key_stats(const std::string& path, uint32_t hive_id, uint32_t cell,
    const std::vector<std::string>& subs, const std::vector<RegistryValue>& vals,
    KeyData& kd) {
    auto& rm = RegistryManager::instance();
    kd.subkeys = static_cast<ULONG>(subs.size());
    kd.values = static_cast<ULONG>(vals.size());
    ULONG max_name = 0;
    ULONG max_class = 0;
    for (const auto& s : subs) {
        const std::u16string units = utf8_to_utf16_units(s);
        const ULONG bytes = static_cast<ULONG>(units.size() * 2);
        if (bytes > max_name) max_name = bytes;
        std::string cpath;
        uint32_t chive = 0, ccell = 0;
        if (rm.open_key_ex(path, hive_id, cell, s, cpath, chive, ccell)) {
            const std::u16string ccls = rm.key_class(cpath, chive, ccell);
            const ULONG cbytes = static_cast<ULONG>(ccls.size() * 2);
            if (cbytes > max_class) max_class = cbytes;
        }
    }
    kd.max_name_len = max_name;
    kd.max_class_len = max_class;
    ULONG max_vname = 0;
    ULONG max_vdata = 0;
    for (const auto& v : vals) {
        const std::u16string units = utf8_to_utf16_units(v.name);
        const ULONG bytes = static_cast<ULONG>(units.size() * 2);
        if (bytes > max_vname) max_vname = bytes;
        const ULONG dbytes = static_cast<ULONG>(std::min<size_t>(v.data.size(), 0xFFFFFFFFu));
        if (dbytes > max_vdata) max_vdata = dbytes;
    }
    kd.max_val_name_len = max_vname;
    kd.max_val_data_len = max_vdata;
}

NTSTATUS build_key_record(const KeyData& kd, ULONG info_cls,
    std::vector<uint8_t>& rec, ULONG& min_header) {
    const uint64_t name_bytes64 = static_cast<uint64_t>(kd.name.size()) * 2u;
    const uint64_t path_bytes64 = static_cast<uint64_t>(kd.path.size()) * 2u;
    const uint64_t cls_bytes64 = static_cast<uint64_t>(kd.cls.size()) * 2u;
    if (name_bytes64 > 0xFFFFFFFFu || path_bytes64 > 0xFFFFFFFFu ||
        cls_bytes64 > 0xFFFFFFFFu)
        return STATUS_INVALID_PARAMETER;
    const ULONG name_bytes = static_cast<ULONG>(name_bytes64);
    const ULONG cls_bytes = static_cast<ULONG>(cls_bytes64);
    switch (info_cls) {
    case 0: {
        min_header = 16;
        if (16u + name_bytes64 > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(16u + name_bytes), 0);
        put_u32(rec, 0, 0);
        put_u64(rec, 0, 0);
        put_u32(rec, 8, 0);
        put_u32(rec, 12, name_bytes);
        put_u16_units(rec, 16, kd.name);
        return STATUS_SUCCESS;
    }
    case 1: {
        min_header = 24;
        const ULONG cls_off = cls_bytes
            ? static_cast<ULONG>((24u + name_bytes + 3u) & ~3u) : 0xFFFFFFFFu;
        uint64_t needed = cls_bytes ? static_cast<uint64_t>(cls_off) + cls_bytes
                                    : 24u + name_bytes64;
        if (needed > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(needed), 0);
        put_u32(rec, 12, cls_off);
        put_u32(rec, 16, cls_bytes);
        put_u32(rec, 20, name_bytes);
        put_u16_units(rec, 24, kd.name);
        if (cls_bytes) put_u16_units(rec, cls_off, kd.cls);
        return STATUS_SUCCESS;
    }
    case 2: {
        min_header = 44;
        const ULONG cls_off = cls_bytes ? 44u : 0xFFFFFFFFu;
        const uint64_t needed = 44u + cls_bytes64;
        if (needed > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(needed), 0);
        put_u64(rec, 0, 0);
        put_u32(rec, 8, 0);
        put_u32(rec, 12, cls_off);
        put_u32(rec, 16, cls_bytes);
        put_u32(rec, 20, kd.subkeys);
        put_u32(rec, 24, kd.max_name_len);
        put_u32(rec, 28, kd.max_class_len);
        put_u32(rec, 32, kd.values);
        put_u32(rec, 36, kd.max_val_name_len);
        put_u32(rec, 40, kd.max_val_data_len);
        if (cls_bytes) put_u16_units(rec, 44, kd.cls);
        return STATUS_SUCCESS;
    }
    case 3: {
        min_header = 4;
        if (4u + path_bytes64 > 0xFFFFFFFFu) return STATUS_INVALID_PARAMETER;
        rec.assign(static_cast<size_t>(4u + path_bytes64), 0);
        put_u32(rec, 0, static_cast<ULONG>(path_bytes64));
        put_u16_units(rec, 4, kd.path);
        return STATUS_SUCCESS;
    }
    case 4: {
        min_header = 40;
        rec.assign(40, 0);
        put_u64(rec, 0, 0);
        put_u32(rec, 8, 0);
        put_u32(rec, 12, kd.subkeys);
        put_u32(rec, 16, kd.max_name_len);
        put_u32(rec, 20, kd.values);
        put_u32(rec, 24, kd.max_val_name_len);
        put_u32(rec, 28, kd.max_val_data_len);
        put_u32(rec, 32, name_bytes);
        put_u32(rec, 36, 0);
        return STATUS_SUCCESS;
    }
    case 5: {
        min_header = 12;
        rec.assign(12, 0);
        put_u32(rec, 4, kd.key_flags);
        return STATUS_SUCCESS;
    }
    case 6:
    case 7: {
        min_header = 4;
        rec.assign(4, 0);
        put_u32(rec, 0, kd.fixed_value);
        return STATUS_SUCCESS;
    }
    case 8: {
        min_header = 4;
        rec.assign(4, 0);
        put_u32(rec, 0, kd.fixed_value);
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

NTSTATUS write_key_record(const KeyData& kd, ULONG info_cls,
    uint8_t* buf, ULONG buf_len, ULONG* ret_len) {
    std::vector<uint8_t> rec;
    ULONG min_header = 0;
    NTSTATUS st = build_key_record(kd, info_cls, rec, min_header);
    if (st != STATUS_SUCCESS) return st;
    st = probe_output_pointers(buf, buf_len, ret_len, 4);
    if (st != STATUS_SUCCESS) return st;
    return emit_record(buf, buf_len, ret_len, min_header, rec);
}

NTSTATUS check_transaction_arg(HANDLE tx, const char* name) {
    if (!tx) return STATUS_INVALID_HANDLE;
    auto obj = ObjectManager::instance().get(tx);
    if (!obj) return STATUS_INVALID_HANDLE;
    std::fprintf(stderr, "[ntkernel] %s transactions not implemented\n", name);
    return STATUS_NOT_IMPLEMENTED;
}

} // namespace

NTSTATUS open_key_common(TrapFrame& tf, ULONG open_options, bool has_tx,
    HANDLE tx, const char* tx_name) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired_access = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa) return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    KeyAttr attr = read_key_attr(oa);
    if (attr.status != STATUS_SUCCESS) return attr.status;
    if (has_tx) {
        NTSTATUS tx_st = check_transaction_arg(tx, tx_name);
        if (tx_st != STATUS_SUCCESS) return tx_st;
    }
    if (open_options & ~REG_OPEN_LEGAL_OPTION) {
        std::fprintf(stderr, "[ntkernel] %s invalid options=0x%x\n", tx_name, open_options);
        return STATUS_INVALID_PARAMETER_4;
    }
    *handle_out = 0;
    if (open_options & REG_OPTION_BACKUP_RESTORE) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] %s BACKUP_RESTORE requires privilege\n", tx_name);
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    ULONG req_access = normalize_key_access(desired_access);
    if ((req_access & ~KEY_WOW64_MASK) == 0) return STATUS_ACCESS_DENIED;
    ParsedKeyTarget target{};
    NTSTATUS st = parse_key_target(attr, target);
    if (st != STATUS_SUCCESS) return st;
    std::string full_path;
    uint32_t hive_id = 0, cell = 0;
    st = resolve_open_target(target, full_path, hive_id, cell);
    if (st != STATUS_SUCCESS) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [RegOpen] root=0x%llx '%s' -> FAIL 0x%x\n",
                static_cast<unsigned long long>(attr.oa.RootDirectory),
                target.sub_path.c_str(), static_cast<unsigned>(st));
        }
        return st;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegOpen] root=0x%llx '%s' -> OK\n",
            static_cast<unsigned long long>(attr.oa.RootDirectory),
            target.sub_path.c_str());
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Key;
    obj->name = target.sub_path;
    obj->key_path = full_path;
    obj->key_hive_id = hive_id;
    obj->key_cell_offset = cell;
    RegistryManager::instance().track_key_object(obj);
    *handle_out = ObjectManager::instance().insert(std::move(obj), req_access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenKey(TrapFrame& tf) {
    return open_key_common(tf, 0, false, 0, "NtOpenKey");
}
NTSTATUS sys_NtOpenKeyEx(TrapFrame& tf) {
    return open_key_common(tf, static_cast<ULONG>(arg_at(tf, 3)), false, 0, "NtOpenKeyEx");
}
NTSTATUS sys_NtOpenKeyTransacted(TrapFrame& tf) {
    return open_key_common(tf, 0, true, arg_at(tf, 3), "NtOpenKeyTransacted");
}
NTSTATUS sys_NtOpenKeyTransactedEx(TrapFrame& tf) {
    return open_key_common(tf, static_cast<ULONG>(arg_at(tf, 3)), true,
        arg_at(tf, 4), "NtOpenKeyTransactedEx");
}

NTSTATUS create_key_common(TrapFrame& tf, bool transacted, const char* tx_name) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired_access = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    HANDLE tx = transacted ? arg_at(tf, 6) : 0;
    auto* disp_out = reinterpret_cast<ULONG*>(arg_at(tf, transacted ? 7 : 6));
    if (!handle_out || !oa) return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    if (disp_out && !writable_user_buffer(disp_out, sizeof(*disp_out)))
        return STATUS_ACCESS_VIOLATION;
    KeyAttr attr = read_key_attr(oa);
    if (attr.status != STATUS_SUCCESS) return attr.status;
    ULONG options = static_cast<ULONG>(arg_at(tf, 5));
    if (options & ~REG_LEGAL_CREATE_OPTIONS) {
        std::fprintf(stderr, "[ntkernel] %s invalid options=0x%x\n", tx_name, options);
        return STATUS_INVALID_PARAMETER;
    }
    if (options & REG_OPTION_BACKUP_RESTORE) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] %s BACKUP_RESTORE requires privilege\n", tx_name);
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if (transacted) {
        NTSTATUS tx_st = check_transaction_arg(tx, tx_name);
        if (tx_st != STATUS_SUCCESS) return tx_st;
    }
    std::u16string key_class;
    NTSTATUS st = read_class_string(arg_at(tf, 4), key_class);
    if (st != STATUS_SUCCESS) return st;
    *handle_out = 0;
    if (options & REG_OPTION_CREATE_LINK) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] %s CREATE_LINK not implemented\n", tx_name);
        return STATUS_NOT_SUPPORTED;
    }
    ULONG req_access = normalize_key_access(desired_access);
    if ((req_access & ~KEY_WOW64_MASK) == 0) return STATUS_ACCESS_DENIED;
    ParsedKeyTarget target{};
    st = parse_key_target(attr, target);
    if (st != STATUS_SUCCESS) return st;
    std::string full_path;
    uint32_t hive_id = 0, cell = 0, disposition = 1;
    st = create_target(target, key_class, full_path, hive_id, cell, disposition,
        (options & REG_OPTION_VOLATILE) ? 1u : 0u);
    if (st != STATUS_SUCCESS) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [RegCreate] root=0x%llx '%s' -> FAIL 0x%x\n",
                static_cast<unsigned long long>(attr.oa.RootDirectory),
                target.sub_path.c_str(), static_cast<unsigned>(st));
        }
        return st;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegCreate] root=0x%llx '%s' -> disp=%u\n",
            static_cast<unsigned long long>(attr.oa.RootDirectory),
            target.sub_path.c_str(), disposition);
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Key;
    obj->name = target.sub_path;
    obj->key_path = full_path;
    obj->key_hive_id = hive_id;
    obj->key_cell_offset = cell;
    RegistryManager::instance().track_key_object(obj);
    HANDLE h = ObjectManager::instance().insert(std::move(obj), req_access);
    *handle_out = h;
    if (disp_out) *disp_out = disposition;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateKey(TrapFrame& tf) {
    return create_key_common(tf, false, "NtCreateKey");
}
NTSTATUS sys_NtCreateKeyTransacted(TrapFrame& tf) {
    return create_key_common(tf, true, "NtCreateKeyTransacted");
}

NTSTATUS sys_NtSetValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG type = static_cast<ULONG>(arg_at(tf, 3));
    const auto* data = reinterpret_cast<const uint8_t*>(arg_at(tf, 4));
    ULONG data_sz = static_cast<ULONG>(arg_at(tf, 5));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_SET_VALUE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    std::string val_name;
    st = read_value_name(arg_at(tf, 1), ValueNameMode::Set, val_name);
    if (st != STATUS_SUCCESS) return st;
    if (data_sz > 0x7FFFF000u) return STATUS_INVALID_PARAMETER;
    if (data_sz > 0 && (!data || !readable_user_buffer(data, data_sz)))
        return STATUS_ACCESS_VIOLATION;
    if (!RegistryManager::instance().set_value(
            kh.obj->key_path, val_name, type, data, data_sz))
        return STATUS_INVALID_PARAMETER;
    notify_registry_change(kh.obj->key_path, 0x4u);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegSet] %s '%s' type=%u len=%u\n",
            kh.obj->key_path.c_str(), val_name.c_str(), type, data_sz);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_SET_VALUE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    std::string val_name;
    st = read_value_name(arg_at(tf, 1), ValueNameMode::Delete, val_name);
    if (st != STATUS_SUCCESS) return st;
    if (!RegistryManager::instance().delete_value(
            kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset, val_name))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    notify_registry_change(kh.obj->key_path, 0x4u);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, DELETE, false, kh);
    if (st != STATUS_SUCCESS) return st;
    if (key_is_deleted(*kh.obj)) return STATUS_SUCCESS;
    const std::string& path = kh.obj->key_path;
    size_t comps = 0;
    size_t i = 0;
    while (i < path.size()) {
        while (i < path.size() && path[i] == '\\') ++i;
        if (i >= path.size()) break;
        ++comps;
        while (i < path.size() && path[i] != '\\') ++i;
    }
    if (comps <= 2) return STATUS_ACCESS_DENIED;
    std::vector<std::string> children;
    RegistryManager::instance().list_subkeys_ex(
        path, kh.obj->key_hive_id, kh.obj->key_cell_offset, children);
    if (!children.empty()) return STATUS_CANNOT_DELETE;
    if (!RegistryManager::instance().delete_key(path))
        return STATUS_INVALID_PARAMETER;
    notify_registry_change(path, 0x1u);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFlushKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, 0, true, kh);
    if (st != STATUS_SUCCESS) return st;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_QUERY_VALUE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    static std::atomic<uint64_t> seen_invalid{0};
    if (info_cls > 4) {
        report_invalid_info("NtQueryValueKey", info_cls, seen_invalid);
        return STATUS_INVALID_PARAMETER;
    }
    std::string val_name;
    st = read_value_name(arg_at(tf, 1), ValueNameMode::Query, val_name);
    if (st != STATUS_SUCCESS) return st;
    RegistryValue rv{};
    if (!RegistryManager::instance().query_value_ex(
            kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset, val_name, rv)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [RegQuery] %s '%s' -> MISS\n",
                kh.obj->key_path.c_str(), val_name.c_str());
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegQuery] %s '%s' type=%u len=%zu\n",
            kh.obj->key_path.c_str(), val_name.c_str(), rv.type, rv.data.size());
    }
    return write_value_record(rv, info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtEnumerateValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG index = static_cast<ULONG>(arg_at(tf, 1));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_QUERY_VALUE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    static std::atomic<uint64_t> seen_invalid{0};
    if (info_cls > 2) {
        report_invalid_info("NtEnumerateValueKey", info_cls, seen_invalid);
        return STATUS_INVALID_PARAMETER;
    }
    std::vector<RegistryValue> vals;
    RegistryManager::instance().list_values_ex(
        kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset, vals);
    if (index >= vals.size()) return STATUS_NO_MORE_ENTRIES;
    return write_value_record(vals[index], info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtQueryKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, 0, false, kh);
    if (st != STATUS_SUCCESS) return st;
    static std::atomic<uint64_t> seen_invalid{0};
    if (info_cls > 8) {
        report_invalid_info("NtQueryKey", info_cls, seen_invalid);
        return STATUS_INVALID_PARAMETER;
    }
    if (info_cls == 3 || info_cls == 7) {
        if (kh.effective == 0) return STATUS_ACCESS_DENIED;
    } else if ((kh.effective & KEY_QUERY_VALUE) == 0) {
        return STATUS_ACCESS_DENIED;
    }
    if (key_is_deleted(*kh.obj)) return STATUS_KEY_DELETED;

    auto& rm = RegistryManager::instance();
    KeyData kd{};
    if (info_cls == 3) {
        kd.path = utf8_to_utf16_units(kh.obj->key_path);
    } else if (info_cls == 5 || info_cls == 6 || info_cls == 7 || info_cls == 8) {
        kd.fixed_value = info_cls == 8 ? 1u : (info_cls == 7 ? kh.obj->key_handle_tags : 0u);
        if (info_cls == 5) kd.key_flags = rm.key_flags(kh.obj->key_path);
    } else {
        const std::string display = rm.key_display_name(
            kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset);
        kd.name = utf8_to_utf16_units(display);
        if (info_cls == 1 || info_cls == 2) {
            kd.cls = rm.key_class(
                kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset);
        }
        if (info_cls == 2 || info_cls == 4) {
            std::vector<std::string> subs;
            std::vector<RegistryValue> vals;
            rm.list_subkeys_ex(kh.obj->key_path, kh.obj->key_hive_id,
                kh.obj->key_cell_offset, subs);
            rm.list_values_ex(kh.obj->key_path, kh.obj->key_hive_id,
                kh.obj->key_cell_offset, vals);
            fill_key_stats(kh.obj->key_path, kh.obj->key_hive_id,
                kh.obj->key_cell_offset, subs, vals, kd);
        }
    }
    return write_key_record(kd, info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtEnumerateKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG index = static_cast<ULONG>(arg_at(tf, 1));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_ENUMERATE_SUB_KEYS, true, kh);
    if (st != STATUS_SUCCESS) return st;
    static std::atomic<uint64_t> seen_invalid{0};
    if (info_cls > 2) {
        report_invalid_info("NtEnumerateKey", info_cls, seen_invalid);
        return STATUS_INVALID_PARAMETER;
    }
    auto& rm = RegistryManager::instance();
    std::vector<std::string> subs;
    rm.list_subkeys_ex(kh.obj->key_path, kh.obj->key_hive_id,
        kh.obj->key_cell_offset, subs);
    if (index >= subs.size()) return STATUS_NO_MORE_ENTRIES;
    const std::string& child_name = subs[index];
    KeyData kd{};
    kd.name = utf8_to_utf16_units(child_name);
    if (info_cls == 0) {
        return write_key_record(kd, info_cls, buf, buf_len, ret_len);
    }
    std::string child_path;
    uint32_t child_hive = 0, child_cell = 0;
    if (!rm.open_key_ex(kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset,
            child_name, child_path, child_hive, child_cell))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    if (info_cls == 1) {
        kd.cls = rm.key_class(child_path, child_hive, child_cell);
    } else {
        kd.path = utf8_to_utf16_units(child_path);
        kd.cls = rm.key_class(child_path, child_hive, child_cell);
        std::vector<std::string> child_subs;
        std::vector<RegistryValue> child_vals;
        rm.list_subkeys_ex(child_path, child_hive, child_cell, child_subs);
        rm.list_values_ex(child_path, child_hive, child_cell, child_vals);
        fill_key_stats(child_path, child_hive, child_cell, child_subs, child_vals, kd);
    }
    return write_key_record(kd, info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtSetInformationKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    static std::atomic<uint64_t> seen_invalid{0}, seen_unimpl{0};
    if (info_cls > 5) {
        report_invalid_info("NtSetInformationKey", info_cls, seen_invalid);
        return STATUS_INVALID_INFO_CLASS;
    }
    const ULONG needed = info_cls == 0 ? sizeof(uint64_t) : sizeof(uint32_t);
    if (len != needed) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buf || !readable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, 0, true, kh);
    if (st != STATUS_SUCCESS) return st;
    if (info_cls == 1) {
        ULONG flags = 0;
        std::memcpy(&flags, buf, sizeof(flags));
        if (flags & ~0x0Fu) return STATUS_INVALID_PARAMETER;
    }
    if (info_cls == 5) {
        uint32_t tags = 0;
        std::memcpy(&tags, buf, sizeof(tags));
        kh.obj->key_handle_tags = tags;
        return STATUS_SUCCESS;
    }
    report_unimpl_class("NtSetInformationKey", info_cls, seen_unimpl);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS sys_NtNotifyChangeKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    HANDLE ev = arg_at(tf, 1);
    uint64_t apc = arg_at(tf, 2);
    auto* io = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 4));
    ULONG filter = static_cast<ULONG>(arg_at(tf, 5));
    const bool watch_tree = arg_at(tf, 6) != 0;
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 7));
    ULONG len = static_cast<ULONG>(arg_at(tf, 8));
    ULONG async = static_cast<ULONG>(arg_at(tf, 9));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_NOTIFY, true, kh);
    if (st != STATUS_SUCCESS) return st;
    std::shared_ptr<NtObject> ev_obj;
    if (ev) {
        ev_obj = ObjectManager::instance().get(ev);
        if (!ev_obj) return STATUS_INVALID_HANDLE;
        if (ev_obj->type != NtObjectType::Event) return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (!io || !writable_user_buffer(io, sizeof(*io))) return STATUS_ACCESS_VIOLATION;
    if (buf) {
        if (!writable_user_buffer(buf, len ? len : 1)) return STATUS_ACCESS_VIOLATION;
    } else if (len != 0) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (filter & ~0x1000000Fu) return STATUS_INVALID_PARAMETER;
    if (filter & 0x10000000u) {
        if (!async || !ev || apc != 0) return STATUS_INVALID_PARAMETER;
    }
    if (async != 0 && ev_obj && apc == 0) {
        IO_STATUS_BLOCK pending{};
        pending.Status = STATUS_PENDING;
        pending.Information = 0;
        std::memcpy(io, &pending, sizeof(pending));
        std::lock_guard<std::mutex> lock(g_reg_notify_mu);
        g_reg_watches.push_back({norm_reg_path(kh.obj->key_path), filter & 0xFu,
            watch_tree, std::move(ev_obj), io, tf.x[18]});
        return STATUS_PENDING;
    }
    static std::atomic<bool> reported{false};
    if (!reported.exchange(true))
        std::fprintf(stderr, "[ntkernel] NtNotifyChangeKey sync/apc mode not implemented\n");
    return STATUS_NOT_IMPLEMENTED;
}

struct KEY_VALUE_ENTRY {
    PVOID ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
    ULONG Padding;
};
static_assert(sizeof(KEY_VALUE_ENTRY) == 24);

NTSTATUS sys_NtQueryMultipleValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* entries = reinterpret_cast<KEY_VALUE_ENTRY*>(arg_at(tf, 1));
    ULONG entry_cnt = static_cast<ULONG>(arg_at(tf, 2));
    auto* val_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    auto* buf_len_io = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto* req_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    KeyHandle kh;
    NTSTATUS st = validate_key_handle(h, KEY_QUERY_VALUE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    if (entry_cnt > 65536u) return STATUS_INSUFFICIENT_RESOURCES;
    if (!buf_len_io || !writable_user_buffer(buf_len_io, sizeof(*buf_len_io)))
        return STATUS_ACCESS_VIOLATION;
    if (req_len && !writable_user_buffer(req_len, sizeof(*req_len)))
        return STATUS_ACCESS_VIOLATION;
    ULONG cap = 0;
    std::memcpy(&cap, buf_len_io, sizeof(cap));
    if (val_buf) {
        if (!writable_user_buffer(val_buf, cap ? cap : 1))
            return STATUS_ACCESS_VIOLATION;
    } else if (cap != 0) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (entry_cnt == 0) {
        if (req_len) *req_len = 0;
        return STATUS_SUCCESS;
    }
    if (!entries) return STATUS_ACCESS_VIOLATION;
    if ((reinterpret_cast<uintptr_t>(entries) & 3u) != 0)
        return STATUS_DATATYPE_MISALIGNMENT;
    const size_t entries_bytes = static_cast<size_t>(entry_cnt) * sizeof(KEY_VALUE_ENTRY);
    if (!writable_user_buffer(entries, entries_bytes) ||
        !readable_user_buffer(entries, entries_bytes))
        return STATUS_ACCESS_VIOLATION;

    std::vector<std::string> names;
    names.reserve(entry_cnt);
    for (ULONG i = 0; i < entry_cnt; ++i) {
        std::string name;
        st = read_value_name(reinterpret_cast<uint64_t>(entries[i].ValueName),
            ValueNameMode::Multiple, name);
        if (st != STATUS_SUCCESS) return st;
        names.push_back(std::move(name));
    }
    std::vector<RegistryValue> vals;
    vals.reserve(entry_cnt);
    for (ULONG i = 0; i < entry_cnt; ++i) {
        RegistryValue rv{};
        if (!RegistryManager::instance().query_value_ex(
                kh.obj->key_path, kh.obj->key_hive_id, kh.obj->key_cell_offset,
                names[i], rv))
            return STATUS_OBJECT_NAME_NOT_FOUND;
        vals.push_back(std::move(rv));
    }
    std::vector<uint64_t> offsets(entry_cnt, 0);
    std::vector<ULONG> lengths(entry_cnt, 0);
    uint64_t total = 0;
    bool overflow = false;
    for (ULONG i = 0; i < entry_cnt; ++i) {
        if (vals[i].data.size() > 0xFFFFFFFFu) {
            overflow = true;
            lengths[i] = 0xFFFFFFFFu;
            offsets[i] = 0;
            total = 0xFFFFFFFFu;
            continue;
        }
        const uint64_t aligned = (total + 3u) & ~uint64_t{3};
        const ULONG dlen = static_cast<ULONG>(vals[i].data.size());
        if (aligned > 0xFFFFFFFFu || dlen > 0xFFFFFFFFu - aligned) {
            overflow = true;
            lengths[i] = 0;
            offsets[i] = 0;
            total = 0xFFFFFFFFu;
            continue;
        }
        offsets[i] = aligned;
        lengths[i] = dlen;
        total = aligned + dlen;
    }
    if (total > cap) overflow = true;
    bool copying = true;
    for (ULONG i = 0; i < entry_cnt; ++i) {
        bool copied = false;
        if (copying && offsets[i] <= cap && lengths[i] <= cap - offsets[i]) {
            copied = true;
            if (lengths[i] > 0 && val_buf && !vals[i].data.empty())
                std::memcpy(val_buf + offsets[i], vals[i].data.data(), lengths[i]);
        } else {
            copying = false;
        }
        const ULONG out_len = copied ? lengths[i] : 0;
        const ULONG out_off = copied ? static_cast<ULONG>(offsets[i]) : 0;
        const ULONG out_type = copied ? vals[i].type : 0;
        std::memcpy(reinterpret_cast<uint8_t*>(entries) + i * sizeof(KEY_VALUE_ENTRY) + 8,
            &out_len, sizeof(out_len));
        std::memcpy(reinterpret_cast<uint8_t*>(entries) + i * sizeof(KEY_VALUE_ENTRY) + 12,
            &out_off, sizeof(out_off));
        std::memcpy(reinterpret_cast<uint8_t*>(entries) + i * sizeof(KEY_VALUE_ENTRY) + 16,
            &out_type, sizeof(out_type));
    }
    if (req_len) *req_len = static_cast<ULONG>(total);
    if (overflow) return STATUS_BUFFER_OVERFLOW;
    *buf_len_io = static_cast<ULONG>(total);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtLoadKeyEx(TrapFrame& tf) {
    auto* target_oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* source_oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 1));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    ULONG desired_access = static_cast<ULONG>(arg_at(tf, 5));
    auto* root_handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 6));
    auto* io_status = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 7));
    if (!target_oa || !source_oa) return STATUS_ACCESS_VIOLATION;
    if (root_handle_out &&
        !writable_user_buffer(root_handle_out, sizeof(*root_handle_out)))
        return STATUS_ACCESS_VIOLATION;
    if (io_status && !writable_user_buffer(io_status, sizeof(*io_status)))
        return STATUS_ACCESS_VIOLATION;
    constexpr uint32_t kRegNoLazyFlush = 0x0004u;
    constexpr uint32_t kRegAppHive = 0x0010u;
    constexpr uint32_t kRegProcessPrivate = 0x0020u;
    constexpr uint32_t kRegHiveExactGrowth = 0x0080u;
    constexpr uint32_t kRegHiveNoRm = 0x0100u;
    constexpr uint32_t kRegHiveSingleLog = 0x0200u;
    constexpr uint32_t kRegLoadHiveOpenHandle = 0x0800u;
    constexpr uint32_t kRegFlushHiveGrowth = 0x1000u;
    constexpr uint32_t kRegOpenReadOnly = 0x2000u;
    constexpr uint32_t kRegNoImpersonationFallback = 0x8000u;
    constexpr uint32_t kSupportedFlags = kRegNoLazyFlush | kRegAppHive | kRegProcessPrivate |
        kRegHiveExactGrowth | kRegHiveNoRm | kRegHiveSingleLog | kRegLoadHiveOpenHandle |
        kRegFlushHiveGrowth | kRegOpenReadOnly | kRegNoImpersonationFallback;
    if (flags & ~kSupportedFlags) {
        std::fprintf(stderr, "[REG] NtLoadKeyEx unsupported flags=0x%x\n", flags);
        return STATUS_NOT_SUPPORTED;
    }
    KeyAttr target_attr = read_key_attr(target_oa);
    if (target_attr.status != STATUS_SUCCESS) return target_attr.status;
    KeyAttr source_attr = read_key_attr(source_oa);
    if (source_attr.status != STATUS_SUCCESS) return source_attr.status;
    if (root_handle_out && !(flags & kRegAppHive))
        return STATUS_INVALID_PARAMETER_7;

    ParsedKeyTarget target{};
    NTSTATUS st = parse_key_target(target_attr, target);
    if (st != STATUS_SUCCESS) return st;
    std::string nt_target;
    if (target.relative) {
        if (target.sub_path.empty()) return STATUS_INVALID_PARAMETER;
        nt_target = target.parent_path;
        if (nt_target.empty()) nt_target = target.sub_path;
        else {
            if (!nt_target.empty() && nt_target.back() != '\\') nt_target.push_back('\\');
            nt_target += target.sub_path;
        }
    } else {
        nt_target = target.sub_path;
    }
    if (nt_target.empty()) return STATUS_INVALID_PARAMETER;
    if (!source_attr.has_name || source_attr.name_units.empty())
        return STATUS_INVALID_PARAMETER;
    std::string src_nt = utf16_units_to_utf8(source_attr.name_units);
    if (src_nt.empty()) return STATUS_INVALID_PARAMETER;
    if (source_attr.oa.RootDirectory != 0) {
        auto dir_obj = ObjectManager::instance().get(source_attr.oa.RootDirectory);
        if (!dir_obj) return STATUS_INVALID_HANDLE;
        if (dir_obj->type != NtObjectType::File) return STATUS_OBJECT_TYPE_MISMATCH;
        std::string base = dir_obj->file_location().name;
        if (!base.empty()) {
            if (base.back() != '\\' && src_nt.front() != '\\') base.push_back('\\');
            base += src_nt;
            src_nt = std::move(base);
        }
    }
    std::string src_host;
    if (!NtVfs::instance().resolve_nt_path(src_nt, src_host))
        return STATUS_OBJECT_NAME_NOT_FOUND;
    std::string full_path;
    uint32_t hive_id = 0, cell = 0;
    const bool allow_reuse = (flags & kRegAppHive) != 0;
    auto rc = RegistryManager::instance().load_hive(
        nt_target, src_host, allow_reuse, full_path, hive_id, cell);
    NTSTATUS status = STATUS_SUCCESS;
    if (rc == HiveLoadStatus::NotFound) status = STATUS_OBJECT_NAME_NOT_FOUND;
    else if (rc == HiveLoadStatus::Corrupt) status = STATUS_FILE_CORRUPT_ERROR;
    else if (rc == HiveLoadStatus::Collision) status = STATUS_OBJECT_NAME_COLLISION;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegLoadKey] target='%s' file='%s' flags=0x%x -> 0x%x\n",
            nt_target.c_str(), src_host.c_str(), flags, static_cast<unsigned>(status));
    }
    if (status != STATUS_SUCCESS) return status;
    if (root_handle_out) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Key;
        obj->name = nt_target;
        obj->key_path = full_path;
        obj->key_hive_id = hive_id;
        obj->key_cell_offset = cell;
        RegistryManager::instance().track_key_object(obj);
        *root_handle_out = ObjectManager::instance().insert(
            std::move(obj), normalize_key_access(desired_access));
    }
    if (io_status) {
        io_status->Status = STATUS_SUCCESS;
        io_status->Information = 0;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRenameKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    std::u16string new_name;
    NTSTATUS st = read_rename_name(arg_at(tf, 1), new_name);
    if (st != STATUS_SUCCESS) return st;
    KeyHandle kh;
    st = validate_key_handle(h, KEY_WRITE, true, kh);
    if (st != STATUS_SUCCESS) return st;
    std::string new_path;
    auto rc = RegistryManager::instance().rename_key(
        kh.obj->key_path, utf16_units_to_utf8(new_name), new_path);
    if (rc == KeyRenameStatus::NotFound) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (rc == KeyRenameStatus::Collision) return STATUS_CANNOT_DELETE;
    if (rc == KeyRenameStatus::Unsupported) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] NtRenameKey hive-backed or root key not supported\n");
        return STATUS_NOT_SUPPORTED;
    }
    const std::string old_path = kh.obj->key_path;
    kh.obj->key_path = new_path;
    notify_registry_change(old_path, 0x1u);
    notify_registry_change(new_path, 0x1u);
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtOpenKey, 0x0012, sys_NtOpenKey);
REGISTER_NT_SYSCALL(NtEnumerateValueKey, 0x0013, sys_NtEnumerateValueKey);
REGISTER_NT_SYSCALL(NtQueryKey, 0x0016, sys_NtQueryKey);
REGISTER_NT_SYSCALL(NtQueryValueKey, 0x0017, sys_NtQueryValueKey);
REGISTER_NT_SYSCALL(NtCreateKey, 0x001D, sys_NtCreateKey);
REGISTER_NT_SYSCALL(NtEnumerateKey, 0x0032, sys_NtEnumerateKey);
REGISTER_NT_SYSCALL(NtSetValueKey, 0x0060, sys_NtSetValueKey);
REGISTER_NT_SYSCALL(NtCreateKeyTransacted, 0x00B6, sys_NtCreateKeyTransacted);
REGISTER_NT_SYSCALL(NtDeleteKey, 0x00DC, sys_NtDeleteKey);
REGISTER_NT_SYSCALL(NtDeleteValueKey, 0x00DF, sys_NtDeleteValueKey);
REGISTER_NT_SYSCALL(NtFlushKey, 0x00F2, sys_NtFlushKey);
REGISTER_NT_SYSCALL(NtLoadKeyEx, 0xFFFF, sys_NtLoadKeyEx);
REGISTER_NT_SYSCALL(NtOpenKeyEx, 0x011A, sys_NtOpenKeyEx);
REGISTER_NT_SYSCALL(NtNotifyChangeKey, 0x0123, sys_NtNotifyChangeKey);
REGISTER_NT_SYSCALL(NtOpenKeyTransacted, 0x012C, sys_NtOpenKeyTransacted);
REGISTER_NT_SYSCALL(NtOpenKeyTransactedEx, 0x012D, sys_NtOpenKeyTransactedEx);
REGISTER_NT_SYSCALL(NtQueryMultipleValueKey, 0x0161, sys_NtQueryMultipleValueKey);
REGISTER_NT_SYSCALL(NtSetInformationKey, 0x01AA, sys_NtSetInformationKey);
REGISTER_NT_SYSCALL(NtRenameKey, 0xFFFF, sys_NtRenameKey);

void link_syscalls_registry() {}
}
