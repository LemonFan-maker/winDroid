#include "ntkernel/host_name.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/vm.hpp"

#include <strings.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ntkernel {
namespace {
constexpr ULONG directory_query = 0x0001;
constexpr ULONG directory_all_access = 0x000f000f;
constexpr ULONG directory_mapping[4] = {0x00020003, 0x0002000c, 0x00020003, directory_all_access};
constexpr NTSTATUS status_more_entries = 0x00000105;

struct ObjectDirectoryInformation {
    UNICODE_STRING name;
    UNICODE_STRING type_name;
};
static_assert(sizeof(ObjectDirectoryInformation) == 32);

ULONG map_directory_access(ULONG desired) {
    if (desired & 0x02000000u) desired |= directory_all_access;
    if (desired & 0x80000000u) desired |= directory_mapping[0];
    if (desired & 0x40000000u) desired |= directory_mapping[1];
    if (desired & 0x20000000u) desired |= directory_mapping[2];
    if (desired & 0x10000000u) desired |= directory_mapping[3];
    return desired & 0x0dffffffu;
}

NTSTATUS sys_NtCreateDirectoryObject(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !writable_user_buffer(handle_out, sizeof(*handle_out))) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (!oa || !readable_user_buffer(oa, sizeof(*oa))) return STATUS_ACCESS_VIOLATION;
    std::string name;
    if (oa->ObjectName) {
        const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
        if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
        if (ustr->Length > 0 && (!ustr->Buffer ||
            !readable_user_buffer(reinterpret_cast<const void*>(ustr->Buffer), ustr->Length))) {
            return STATUS_ACCESS_VIOLATION;
        }
        name = NtVfs::utf16_to_utf8(*ustr);
    }
    if (oa->RootDirectory != 0) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (!root) return STATUS_INVALID_HANDLE;
        if (root->type != NtObjectType::Directory) return static_cast<NTSTATUS>(0xc0000024u);
        if (!name.empty() && name.front() == '\\') return STATUS_INVALID_PARAMETER;
        std::string base = root->name;
        while (base.size() > 1 && base.back() == '\\') base.pop_back();
        if (name.empty()) {
            name = base;
        } else if (base == "\\") {
            name = "\\" + name;
        } else {
            name = base + "\\" + name;
        }
    }
    if (!name.empty() && name.front() != '\\') name = "\\" + name;
    if (!name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(name, NtObjectType::Directory, false)) {
            constexpr ULONG obj_openif = 0x80;
            if ((oa->Attributes & obj_openif) && existing->type == NtObjectType::Directory) {
                *handle_out = ObjectManager::instance().insert(std::move(existing),
                    map_directory_access(desired));
                return static_cast<NTSTATUS>(0x40000000u);
            }
            return STATUS_OBJECT_NAME_COLLISION;
        }
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = name;
    if (!name.empty()) ObjectManager::instance().register_named(name, obj);
    *handle_out = ObjectManager::instance().insert(std::move(obj), map_directory_access(desired));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenDirectoryObject(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !writable_user_buffer(handle_out, sizeof(*handle_out))) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (!oa || !readable_user_buffer(oa, sizeof(*oa))) return STATUS_ACCESS_VIOLATION;
    if (!oa->ObjectName) return STATUS_INVALID_PARAMETER;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    if (ustr->Length > 0 && (!ustr->Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(ustr->Buffer), ustr->Length))) {
        return STATUS_ACCESS_VIOLATION;
    }

    std::string name = NtVfs::utf16_to_utf8(*ustr);
    if (oa->RootDirectory != 0) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (!root) return STATUS_INVALID_HANDLE;
        if (root->type != NtObjectType::Directory) return static_cast<NTSTATUS>(0xc0000024u);
        if (!name.empty() && name.front() == '\\') return STATUS_INVALID_PARAMETER;
        std::string base = root->name;
        while (base.size() > 1 && base.back() == '\\') base.pop_back();
        if (name.empty()) {
            name = base;
        } else if (base == "\\") {
            name = "\\" + name;
        } else {
            name = base + "\\" + name;
        }
    }
    if (name.empty()) return STATUS_INVALID_PARAMETER;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = std::move(name);
    *handle_out = ObjectManager::instance().insert(std::move(obj), map_directory_access(desired));
    return STATUS_SUCCESS;
}

std::mutex private_ns_mutex;
std::unordered_map<std::string, std::shared_ptr<NtObject>> private_namespaces;

NTSTATUS parse_boundary_key(uint64_t bd_addr, std::string& out_key, std::string& out_name) {
    struct BoundaryDescriptor {
        ULONG version;
        ULONG items;
        ULONG total_size;
        ULONG flags;
    };
    struct BoundaryEntry {
        ULONG type;
        ULONG size;
    };
    static_assert(sizeof(BoundaryDescriptor) == 16 && sizeof(BoundaryEntry) == 8);
    if (!bd_addr) return STATUS_INVALID_PARAMETER;
    const auto* raw = reinterpret_cast<const uint8_t*>(bd_addr);
    if (!readable_user_buffer(raw, sizeof(BoundaryDescriptor))) return STATUS_ACCESS_VIOLATION;
    BoundaryDescriptor hdr{};
    std::memcpy(&hdr, raw, sizeof(hdr));
    if (hdr.version != 1 || hdr.items == 0 || hdr.total_size < sizeof(BoundaryDescriptor) ||
        hdr.total_size > 65536) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(raw, hdr.total_size)) return STATUS_ACCESS_VIOLATION;

    size_t pos = sizeof(BoundaryDescriptor);
    bool has_name = false;
    std::string key;
    for (ULONG i = 0; i < hdr.items; ++i) {
        if (pos + sizeof(BoundaryEntry) > hdr.total_size) return STATUS_INVALID_PARAMETER;
        BoundaryEntry entry{};
        std::memcpy(&entry, raw + pos, sizeof(entry));
        if (entry.size < sizeof(BoundaryEntry) || pos + entry.size > hdr.total_size)
            return STATUS_INVALID_PARAMETER;
        const uint8_t* payload = raw + pos + sizeof(BoundaryEntry);
        const size_t payload_len = entry.size - sizeof(BoundaryEntry);
        if (entry.type == 1) {
            if (payload_len < 2 || (payload_len & 1)) return STATUS_INVALID_PARAMETER;
            UNICODE_STRING us{static_cast<USHORT>(payload_len), static_cast<USHORT>(payload_len),
                0, reinterpret_cast<uint64_t>(payload)};
            out_name = NtVfs::utf16_to_utf8(us);
            while (!out_name.empty() && out_name.back() == '\0') out_name.pop_back();
            std::string lower = out_name;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            key += "N:" + lower + ";";
            has_name = true;
        } else if (entry.type == 2 || entry.type == 3) {
            if (payload_len < 8) return STATUS_INVALID_PARAMETER;
            key += (entry.type == 2 ? "S:" : "I:");
            key.append(reinterpret_cast<const char*>(payload), payload_len);
            key.push_back(';');
        } else {
            return STATUS_INVALID_PARAMETER;
        }
        pos += (entry.size + 7u) & ~size_t{7};
    }
    if (!has_name) return STATUS_INVALID_PARAMETER;
    out_key = std::move(key);
    return STATUS_SUCCESS;
}

NTSTATUS read_optional_oa_name(const OBJECT_ATTRIBUTES* oa, std::string& out_name) {
    out_name.clear();
    if (!oa) return STATUS_SUCCESS;
    if (!readable_user_buffer(oa, sizeof(*oa))) return STATUS_ACCESS_VIOLATION;
    if (!oa->ObjectName) return STATUS_SUCCESS;
    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    if (ustr->Length > 0 && (!ustr->Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(ustr->Buffer), ustr->Length)))
        return STATUS_ACCESS_VIOLATION;
    out_name = NtVfs::utf16_to_utf8(*ustr);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreatePrivateNamespace(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    uint64_t bd_addr = arg_at(tf, 3);
    if (!handle_out || !writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    std::string alias;
    if (auto err = read_optional_oa_name(oa, alias)) return err;
    std::string key, bname;
    if (auto err = parse_boundary_key(bd_addr, key, bname)) return err;

    std::lock_guard lock(private_ns_mutex);
    if (private_namespaces.count(key) != 0) return STATUS_OBJECT_NAME_COLLISION;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = "\\PrivateNamespaces\\" + (alias.empty() ? bname : alias);
    private_namespaces[key] = obj;
    *handle_out = ObjectManager::instance().insert(std::move(obj), map_directory_access(desired));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenPrivateNamespace(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG desired = static_cast<ULONG>(arg_at(tf, 1));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    uint64_t bd_addr = arg_at(tf, 3);
    if (!handle_out || !writable_user_buffer(handle_out, sizeof(*handle_out)))
        return STATUS_ACCESS_VIOLATION;
    std::string alias;
    if (auto err = read_optional_oa_name(oa, alias)) return err;
    std::string key, bname;
    if (auto err = parse_boundary_key(bd_addr, key, bname)) return err;

    std::lock_guard lock(private_ns_mutex);
    auto it = private_namespaces.find(key);
    if (it == private_namespaces.end()) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [PrivateNS] open '%s' (alias='%s') -> NOT_FOUND\n",
                bname.c_str(), alias.c_str());
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    *handle_out = ObjectManager::instance().insert(it->second, map_directory_access(desired));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeletePrivateNamespace(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::Directory) return static_cast<NTSTATUS>(0xC0000024u);
    std::lock_guard lock(private_ns_mutex);
    for (auto it = private_namespaces.begin(); it != private_namespaces.end(); ++it) {
        if (it->second == obj) {
            private_namespaces.erase(it);
            return STATUS_SUCCESS;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryDirectoryObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    ULONG len = static_cast<ULONG>(arg_at(tf, 2));
    bool return_single = (arg_at(tf, 3) & 0xff) != 0;
    bool restart_scan = (arg_at(tf, 4) & 0xff) != 0;
    auto* ctx = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 6));

    if (!ctx || !writable_user_buffer(ctx, sizeof(*ctx))) return STATUS_ACCESS_VIOLATION;
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
    if (len > 0 && (!buf || !writable_user_buffer(buf, len))) return STATUS_ACCESS_VIOLATION;

    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(h, &granted);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::Directory) return static_cast<NTSTATUS>(0xc0000024u);
    if (!(granted & directory_query)) return STATUS_ACCESS_DENIED;

    auto entries = ObjectManager::instance().list_directory(obj->name);
    ULONG start = restart_scan ? 0u : *ctx;
    if (start >= entries.size()) {
        if (restart_scan) *ctx = 0;
        if (ret_len) *ret_len = 0;
        return STATUS_NO_MORE_ENTRIES;
    }

    struct WideEntry {
        std::u16string name;
        std::u16string type_name;
        size_t str_bytes() const { return (name.size() + 1 + type_name.size() + 1) * sizeof(char16_t); }
    };
    std::vector<WideEntry> packed;
    size_t str_total = 0;
    constexpr size_t rec_size = sizeof(ObjectDirectoryInformation);
    const size_t limit = return_single ? 1 : (entries.size() - start);
    for (size_t i = 0; i < limit; ++i) {
        WideEntry we{
            host_name_wide(entries[start + i].name),
            host_name_wide(entries[start + i].type_name),
        };
        const size_t need = (packed.size() + 2) * rec_size + str_total + we.str_bytes();
        if (!buf || need > len) {
            if (packed.empty()) {
                if (ret_len) *ret_len = static_cast<ULONG>(need);
                return STATUS_BUFFER_TOO_SMALL;
            }
            break;
        }
        str_total += we.str_bytes();
        packed.push_back(std::move(we));
    }

    // nt always appends a zeroed terminator record even for ReturnSingleEntry
    const size_t header_bytes = (packed.size() + 1) * rec_size;
    std::memset(buf, 0, header_bytes);
    size_t str_pos = header_bytes;
    for (size_t i = 0; i < packed.size(); ++i) {
        ObjectDirectoryInformation info{};
        const auto& we = packed[i];
        const size_t nbytes = we.name.size() * sizeof(char16_t);
        const size_t nfull = nbytes + sizeof(char16_t);
        std::memcpy(buf + str_pos, we.name.c_str(), nfull);
        info.name.Length = static_cast<USHORT>(nbytes);
        info.name.MaximumLength = static_cast<USHORT>(nfull);
        info.name.Buffer = reinterpret_cast<uint64_t>(buf + str_pos);
        str_pos += nfull;

        const size_t tbytes = we.type_name.size() * sizeof(char16_t);
        const size_t tfull = tbytes + sizeof(char16_t);
        std::memcpy(buf + str_pos, we.type_name.c_str(), tfull);
        info.type_name.Length = static_cast<USHORT>(tbytes);
        info.type_name.MaximumLength = static_cast<USHORT>(tfull);
        info.type_name.Buffer = reinterpret_cast<uint64_t>(buf + str_pos);
        str_pos += tfull;

        std::memcpy(buf + i * rec_size, &info, rec_size);
    }

    *ctx = start + static_cast<ULONG>(packed.size());
    if (ret_len) *ret_len = static_cast<ULONG>(str_pos);
    if (return_single) return STATUS_SUCCESS;
    return (start + packed.size() < entries.size()) ? status_more_entries : STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSymbolicLinkObject(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa_ptr = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa_ptr) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(handle_out, sizeof(*handle_out))) return STATUS_ACCESS_VIOLATION;
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr))) return STATUS_ACCESS_VIOLATION;
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, oa_ptr, sizeof(oa));
    if (!oa.ObjectName) return STATUS_INVALID_PARAMETER;

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(ustr, sizeof(*ustr))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING us{};
    std::memcpy(&us, ustr, sizeof(us));
    if (us.Length && !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    std::string name = NtVfs::utf16_to_utf8(us);
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    std::string target;
    if (lower == "\\knowndlls\\knowndllpath" || lower == "knowndllpath") {
        target = "C:\\Windows\\System32";
    } else if (lower == "\\??\\c:" || lower == "c:") {
        target = "\\Device\\HarddiskVolume1";
    } else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::SymbolicLink;
    obj->name = name;
    obj->link_target = target;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySymbolicLinkObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* target_out = reinterpret_cast<UNICODE_STRING*>(arg_at(tf, 1));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 2));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::SymbolicLink) return STATUS_INVALID_HANDLE;
    if (!target_out) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(target_out, sizeof(*target_out))) return STATUS_ACCESS_VIOLATION;
    UNICODE_STRING out{};
    std::memcpy(&out, target_out, sizeof(out));
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;

    const ULONG bytes = static_cast<ULONG>(obj->link_target.size() * 2);
    if (out.Buffer && out.MaximumLength >= bytes && bytes > 0 &&
        !writable_user_buffer(reinterpret_cast<const void*>(out.Buffer), bytes))
        return STATUS_ACCESS_VIOLATION;
    if (ret_len) *ret_len = bytes;
    if (!out.Buffer || out.MaximumLength < bytes) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    auto* dst = reinterpret_cast<uint16_t*>(out.Buffer);
    for (size_t i = 0; i < obj->link_target.size(); ++i) {
        dst[i] = static_cast<uint8_t>(obj->link_target[i]);
    }
    target_out->Length = static_cast<USHORT>(bytes);
    return STATUS_SUCCESS;
}

constexpr ULONG token_duplicate = 0x0002;
constexpr ULONG token_impersonate = 0x0004;
constexpr ULONG token_query = 0x0008;
constexpr ULONG token_adjust_privileges = 0x0020;
constexpr ULONG token_adjust_default = 0x0080;
constexpr ULONG token_adjust_sessionid = 0x0100;
constexpr ULONG token_all_access = 0x000f01ff;
constexpr ULONG access_system_security = 0x01000000;
constexpr ULONG maximum_allowed = 0x02000000;
constexpr ULONG generic_bits = 0xf0000000;
constexpr ULONG token_mapping[4] = {0x00020008, 0x000200e0, 0x00020000, token_all_access};
constexpr NTSTATUS no_token = STATUS_NO_TOKEN;
constexpr NTSTATUS wrong_object_type = static_cast<NTSTATUS>(0xc0000024u);
constexpr NTSTATUS bad_alignment = static_cast<NTSTATUS>(0x80000002u);
constexpr NTSTATUS not_all_privileges_assigned = 0x00000106;

bool has_modeled_privileges(const NtObject* obj) {
    const auto* token = as_token(obj);
    return token && token->privileges;
}

ULONG map_generic(ULONG access, const ULONG (&mapping)[4]) {
    if (access & 0x80000000u) access |= mapping[0];
    if (access & 0x40000000u) access |= mapping[1];
    if (access & 0x20000000u) access |= mapping[2];
    if (access & 0x10000000u) access |= mapping[3];
    return access & ~generic_bits;
}

// handle masks may still hold raw generic or MAXIMUM_ALLOWED bits
ULONG token_rights(ULONG granted) {
    if (granted & maximum_allowed) granted |= token_all_access;
    return map_generic(granted & ~maximum_allowed, token_mapping);
}

// default token DACL gives the owning identity full access
NTSTATUS grant_token_access(ULONG desired, ULONG& granted) {
    if (desired & access_system_security) return STATUS_PRIVILEGE_NOT_HELD;
    granted = token_rights(desired);
    return granted & ~token_all_access ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

std::vector<TokenPrivilege> default_system_privileges() {
    constexpr ULONG def_on = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;
    return {
        {2, 0, 0}, {3, 0, 0}, {4, 0, def_on}, {5, 0, 0}, {7, 0, def_on},
        {8, 0, 0}, {9, 0, 0}, {10, 0, 0}, {11, 0, def_on}, {12, 0, 0},
        {13, 0, def_on}, {14, 0, def_on}, {15, 0, def_on}, {16, 0, def_on},
        {17, 0, 0}, {18, 0, def_on}, {19, 0, def_on}, {20, 0, def_on}, {21, 0, def_on},
        {22, 0, def_on}, {23, 0, def_on}, {25, 0, 0}, {28, 0, 0}, {29, 0, def_on},
        {30, 0, def_on}, {31, 0, 0}, {32, 0, 0}, {33, 0, def_on},
        {34, 0, def_on}, {35, 0, def_on}, {36, 0, def_on},
    };
}

bool token_has_privilege(const TokenObject& token, ULONG low, LONG high) {
    std::lock_guard lock(token.priv_mu);
    for (const auto& p : token.privs) {
        if (p.low == low && p.high == high) return (p.attr & SE_PRIVILEGE_ENABLED) != 0;
    }
    return false;
}

std::shared_ptr<TokenObject> g_initial_process_token;

std::shared_ptr<NtObject> process_token() {
    if (g_initial_process_token) return g_initial_process_token;
    static const auto token = [] {
        auto obj = std::make_shared<TokenObject>();
        obj->type = NtObjectType::Token;
        obj->name = "\\Token\\Process";
        obj->privileges = true;
        obj->privs = default_system_privileges();
        return obj;
    }();
    return token;
}

std::shared_ptr<NtObject> current_thread_token() {
    return thread_impersonation(static_cast<int>(::gettid()));
}

// token behind a handle that needs TOKEN_QUERY
NTSTATUS query_token(HANDLE handle, std::shared_ptr<NtObject>& out) {
    if (handle == static_cast<HANDLE>(-4)) {
        out = process_token();
        return STATUS_SUCCESS;
    }
    if (handle == static_cast<HANDLE>(-5) || handle == static_cast<HANDLE>(-6)) {
        out = current_thread_token();
        if (!out && handle == static_cast<HANDLE>(-6)) out = process_token();
        return out ? STATUS_SUCCESS : no_token;
    }
    ULONG granted = 0;
    out = ObjectManager::instance().get(handle, &granted);
    if (!out) return STATUS_INVALID_HANDLE;
    if (!as_token(out.get())) return wrong_object_type;
    return token_rights(granted) & token_query ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

NTSTATUS sys_NtDuplicateObject(TrapFrame& tf) {
    constexpr ULONG close_source = 1;
    constexpr ULONG same_access = 2;
    const HANDLE src_proc = arg_at(tf, 0);
    const HANDLE src_h = arg_at(tf, 1);
    const HANDLE dst_proc = arg_at(tf, 2);
    auto* dst_out = reinterpret_cast<HANDLE*>(arg_at(tf, 3));
    const auto desired = static_cast<ULONG>(arg_at(tf, 4));
    const auto options = static_cast<ULONG>(arg_at(tf, 6));
    if (!dst_out && !(options & close_source)) return STATUS_INVALID_PARAMETER;
    if (dst_out && !writable_user_buffer(dst_out, sizeof(*dst_out)))
        return STATUS_ACCESS_VIOLATION;
    if (!src_proc || (!dst_proc && !(options & close_source))) {
        if (dst_out) {
            if (!writable_user_buffer(dst_out, sizeof(*dst_out))) return STATUS_ACCESS_VIOLATION;
            *dst_out = 0;
        }
        return src_proc ? STATUS_INVALID_PARAMETER : STATUS_INVALID_HANDLE;
    }

    auto resolve_proc_pid = [](HANDLE ph, uint64_t& pid) -> NTSTATUS {
        if (ph == NT_CURRENT_PROCESS) {
            pid = 0;
            return STATUS_SUCCESS;
        }
        auto p = ObjectManager::instance().get(ph);
        if (!p) return STATUS_INVALID_HANDLE;
        if (p->type != NtObjectType::Process) return wrong_object_type;
        pid = p->sender_pid ? p->sender_pid :
            (p->child_pid > 0 ? static_cast<uint64_t>(p->child_pid) : 0);
        if (pid == static_cast<uint64_t>(::getpid())) pid = 0;
        return STATUS_SUCCESS;
    };

    uint64_t src_pid = 0, dst_pid = 0;
    if (src_proc != NT_CURRENT_PROCESS) {
        if (NTSTATUS st = resolve_proc_pid(src_proc, src_pid); st != STATUS_SUCCESS) return st;
    }
    const bool close_only = src_pid == 0 && !dst_proc && (options & close_source);
    if (dst_proc != NT_CURRENT_PROCESS && !close_only) {
        if (NTSTATUS st = resolve_proc_pid(dst_proc, dst_pid); st != STATUS_SUCCESS) return st;
    }

    if (src_pid != 0) {
        if (!SessionClient::instance().is_connected()) return STATUS_NOT_SUPPORTED;
        if (dst_out && !writable_user_buffer(dst_out, sizeof(*dst_out)))
            return STATUS_ACCESS_VIOLATION;
        std::shared_ptr<NtObject> remote_obj;
        ULONG dup_access = 0;
        NTSTATUS st = SessionClient::instance().remote_dup_from(
            static_cast<uint32_t>(src_pid), src_h, desired, options, remote_obj, dup_access);
        if (st != STATUS_SUCCESS) return st;
        if (!dst_out) return STATUS_SUCCESS;
        if (dst_pid == 0) {
            HANDLE local_h = ObjectManager::instance().insert(std::move(remote_obj), dup_access);
            std::memcpy(dst_out, &local_h, sizeof(local_h));
            return STATUS_SUCCESS;
        }
        HANDLE remote_h = 0;
        st = SessionClient::instance().remote_dup_to(
            static_cast<uint32_t>(dst_pid), remote_obj, dup_access, remote_h);
        if (st != STATUS_SUCCESS) return st;
        std::memcpy(dst_out, &remote_h, sizeof(remote_h));
        return STATUS_SUCCESS;
    }

    if (src_h == NT_CURRENT_THREAD) {
        if (close_only) return STATUS_INVALID_HANDLE;
        if (src_proc != NT_CURRENT_PROCESS || dst_proc != NT_CURRENT_PROCESS)
            return STATUS_NOT_SUPPORTED;
        auto current = current_guest_thread_object();
        if (!current) return STATUS_INVALID_HANDLE;
        constexpr ULONG thread_access = 0x001fffffu;
        const ULONG access = (options & 2) ? thread_access : desired & thread_access;
        if (dst_out) *dst_out = ObjectManager::instance().insert(std::move(current), access);
        return STATUS_SUCCESS;
    }
    if (src_h == NT_CURRENT_PROCESS) {
        if (close_only) return STATUS_INVALID_HANDLE;
        auto pseudo = std::make_shared<NtObject>();
        pseudo->type = NtObjectType::Process;
        pseudo->name = "\\Process\\Self";
        if (dst_out) *dst_out = ObjectManager::instance().insert(std::move(pseudo));
        return STATUS_SUCCESS;
    }
    ULONG src_granted = 0;
    auto obj = ObjectManager::instance().get(src_h, &src_granted);
    if (!obj) return STATUS_INVALID_HANDLE;
    const bool local = src_pid == 0 && dst_pid == 0;
    if (!local && dst_pid != 0 && SessionClient::instance().is_connected()) {
        if (dst_out && !writable_user_buffer(dst_out, sizeof(*dst_out)))
            return STATUS_ACCESS_VIOLATION;
        ULONG dup_access = (options & 2) ? src_granted : desired;
        if (obj->type == NtObjectType::Token) {
            const auto* tok = as_token(obj.get());
            if (!tok) return wrong_object_type;
            if (dup_access & 0x02000000u) dup_access = token_all_access;
            std::vector<uint8_t> blob = serialize_token_blob(*tok, dup_access);
            HANDLE remote_h = 0;
            NTSTATUS st = SessionClient::instance().remote_dup_token(
                static_cast<uint32_t>(dst_pid), blob, dup_access, remote_h);
            if (st != STATUS_SUCCESS) return st;
            if (dst_out) std::memcpy(dst_out, &remote_h, sizeof(remote_h));
            if (options & 1) ObjectManager::instance().close(src_h);
            return STATUS_SUCCESS;
        }
        if (obj->type == NtObjectType::Section || obj->type == NtObjectType::File ||
            obj->type == NtObjectType::Event) {
            HANDLE remote_h = 0;
            NTSTATUS st = SessionClient::instance().remote_dup_to(
                static_cast<uint32_t>(dst_pid), obj, dup_access, remote_h);
            if (st != STATUS_SUCCESS) return st;
            if (dst_out) std::memcpy(dst_out, &remote_h, sizeof(remote_h));
            if (options & 1) ObjectManager::instance().close(src_h);
            return STATUS_SUCCESS;
        }
    }
    if (obj->type == NtObjectType::AlpcPort && (!local || options != 2)) return STATUS_NOT_SUPPORTED;
    const bool cm_api = obj->type == NtObjectType::CmApi;
    const bool restricted = cm_api || has_modeled_privileges(obj.get());
    if (restricted) {
        const ULONG supported = same_access | (cm_api ? close_source : 0);
        if (!local || (options & ~supported) || static_cast<ULONG>(arg_at(tf, 5))) return STATUS_NOT_SUPPORTED;
    }
    if ((restricted || close_only) && dst_out &&
        !writable_user_buffer(dst_out, sizeof(*dst_out))) return STATUS_ACCESS_VIOLATION;
    if (close_only) {
        bool inherit = false, protect = false;
        auto& objects = ObjectManager::instance();
        if (objects.get_handle_flags(src_h, inherit, protect) && protect)
            return static_cast<NTSTATUS>(0xc0000235u);
        if (!objects.close(src_h)) return STATUS_INVALID_HANDLE;
        if (dst_out) *dst_out = 0;
        return STATUS_SUCCESS;
    }
    const ULONG mask = (options & same_access) ? ~0u : desired;
    HANDLE copy = ObjectManager::instance().duplicate(src_h, mask);
    if (!copy) return STATUS_INVALID_HANDLE;
    if (dst_out) *dst_out = copy;
    if (options & close_source) ObjectManager::instance().close(src_h);
    return STATUS_SUCCESS;
}

NTSTATUS open_process_token(const TrapFrame& tf, size_t out_index, ULONG flags) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, out_index));
    if (!out) return STATUS_INVALID_PARAMETER;
    const HANDLE process = arg_at(tf, 0);
    const auto requested = static_cast<ULONG>(arg_at(tf, 1));
    bool is_self = process == NT_CURRENT_PROCESS;
    uint64_t remote_pid = 0;
    if (!is_self) {
        auto pobj = ObjectManager::instance().get(process);
        if (!pobj) return STATUS_INVALID_HANDLE;
        if (pobj->type != NtObjectType::Process) return wrong_object_type;
        is_self = pobj->child_pid < 0 && pobj->sender_pid == 0 && pobj->name == "\\Process\\Self";
        if (!is_self) {
            remote_pid = pobj->sender_pid ? pobj->sender_pid
                : (pobj->child_pid > 0 ? static_cast<uint64_t>(pobj->child_pid) : 0);
        }
    }
    const ULONG user_flags = flags & ~0x200u; // OBJ_KERNEL_HANDLE ignored in user mode
    const bool modeled = is_self && !user_flags &&
        (!(requested & ~token_all_access) || (requested & ~token_all_access) == maximum_allowed);
    if ((requested & token_adjust_privileges) && !modeled) return STATUS_NOT_SUPPORTED;
    if (!writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;
    std::shared_ptr<NtObject> obj;
    if (modeled) {
        obj = process_token();
    } else if (remote_pid && SessionClient::instance().is_connected()) {
        std::vector<uint8_t> blob;
        if (SessionClient::instance().remote_query_token(static_cast<uint32_t>(remote_pid), 0, blob) ==
            STATUS_SUCCESS) {
            obj = deserialize_token_blob(blob.data(), blob.size());
        }
    }
    if (!obj) {
        auto unmodeled = std::make_shared<TokenObject>();
        unmodeled->type = NtObjectType::Token;
        unmodeled->name = "\\Token\\Process";
        obj = std::move(unmodeled);
    }
    const HANDLE handle = ObjectManager::instance().insert(std::move(obj), requested);
    std::memcpy(out, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenProcessTokenEx(TrapFrame& tf) {
    return open_process_token(tf, 3, static_cast<ULONG>(arg_at(tf, 2)));
}

NTSTATUS sys_NtOpenProcessToken(TrapFrame& tf) {
    return open_process_token(tf, 2, 0);
}

NTSTATUS privilege_access(HANDLE handle, ULONG needed, std::shared_ptr<NtObject>& out) {
    if (handle == static_cast<HANDLE>(-4) || handle == static_cast<HANDLE>(-5) ||
        handle == static_cast<HANDLE>(-6)) {
        const NTSTATUS status = query_token(handle, out);
        if (status != STATUS_SUCCESS) return status;
        if (needed != token_query) return STATUS_ACCESS_DENIED;
        return has_modeled_privileges(out.get()) ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
    }

    ULONG granted = 0;
    out = ObjectManager::instance().get(handle, &granted);
    if (!out) return STATUS_INVALID_HANDLE;
    if (out->type != NtObjectType::Token) return wrong_object_type;
    if ((token_rights(granted) & needed) != needed) return STATUS_ACCESS_DENIED;
    return has_modeled_privileges(out.get()) ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

NTSTATUS query_token_privileges(const TrapFrame& tf) {
    std::shared_ptr<NtObject> obj;
    const NTSTATUS status = privilege_access(arg_at(tf, 0), token_query, obj);
    if (status != STATUS_SUCCESS) return status;
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    const auto cap = static_cast<ULONG>(arg_at(tf, 3));
    auto* length = reinterpret_cast<void*>(arg_at(tf, 4));
    if (cap && (reinterpret_cast<uintptr_t>(buf) & 3)) return bad_alignment;
    if (!writable_user_buffer(length, sizeof(ULONG)) ||
        (cap && !writable_user_buffer(buf, cap))) return STATUS_ACCESS_VIOLATION;
    const auto* token = as_token(obj.get());
    std::vector<TokenPrivilege> snap;
    {
        std::lock_guard lock(token->priv_mu);
        snap = token->privs;
    }
    const auto count = static_cast<ULONG>(snap.size());
    const ULONG needed = static_cast<ULONG>(sizeof(ULONG) + sizeof(TokenPrivilege) * snap.size());
    std::memcpy(length, &needed, sizeof(needed));
    if (cap < needed) return STATUS_BUFFER_TOO_SMALL;
    std::memcpy(buf, &count, sizeof(count));
    if (count) std::memcpy(buf + sizeof(count), snap.data(), sizeof(TokenPrivilege) * count);
    return STATUS_SUCCESS;
}

NTSTATUS read_privilege_list(const uint8_t* state, std::vector<TokenPrivilege>& out) {
    if (!state) return STATUS_INVALID_PARAMETER;
    if (reinterpret_cast<uintptr_t>(state) & 3) return bad_alignment;
    ULONG count;
    if (!readable_user_buffer(state, sizeof(count))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&count, state, sizeof(count));
    if (count > 66) return STATUS_INVALID_PARAMETER;
    if (!count) return STATUS_SUCCESS;
    const size_t bytes = sizeof(TokenPrivilege) * size_t{count};
    if (!readable_user_buffer(state, sizeof(count) + bytes)) return STATUS_ACCESS_VIOLATION;
    out.resize(count);
    std::memcpy(out.data(), state + sizeof(count), bytes);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAdjustPrivilegesToken(TrapFrame& tf) {
    auto* previous = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    const NTSTATUS status = privilege_access(arg_at(tf, 0),
        token_adjust_privileges | (previous ? token_query : 0), obj);
    if (status != STATUS_SUCCESS) return status;
    const bool disable_all = static_cast<BOOLEAN>(arg_at(tf, 1)) != 0;
    std::vector<TokenPrivilege> req;
    if (!disable_all) {
        const NTSTATUS rd = read_privilege_list(reinterpret_cast<const uint8_t*>(arg_at(tf, 2)), req);
        if (rd != STATUS_SUCCESS) return rd;
    }
    auto* length = reinterpret_cast<void*>(arg_at(tf, 5));
    if (previous && !writable_user_buffer(length, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;

    auto* token = as_token(obj.get());
    std::lock_guard lock(token->priv_mu);
    std::vector<TokenPrivilege> next = token->privs;
    std::vector<TokenPrivilege> changed;
    bool missing = false;
    if (disable_all) {
        for (auto& p : next) {
            if (p.attr & SE_PRIVILEGE_ENABLED) {
                changed.push_back(p);
                p.attr &= ~SE_PRIVILEGE_ENABLED;
            }
        }
    } else {
        for (const auto& r : req) {
            auto it = std::find_if(next.begin(), next.end(),
                [&](const TokenPrivilege& p) { return p.low == r.low && p.high == r.high; });
            if (it == next.end()) {
                missing = true;
                continue;
            }
            if (r.attr & SE_PRIVILEGE_REMOVED) {
                changed.push_back(*it);
                next.erase(it);
                continue;
            }
            const ULONG want = (r.attr & SE_PRIVILEGE_ENABLED) ? SE_PRIVILEGE_ENABLED : 0;
            if ((it->attr & SE_PRIVILEGE_ENABLED) != want) {
                changed.push_back(*it);
                it->attr = (it->attr & ~SE_PRIVILEGE_ENABLED) | want;
            }
        }
    }
    if (previous) {
        const auto count = static_cast<ULONG>(changed.size());
        const ULONG needed = static_cast<ULONG>(sizeof(ULONG) + sizeof(TokenPrivilege) * changed.size());
        if (static_cast<ULONG>(arg_at(tf, 3)) >= needed &&
            !writable_user_buffer(previous, needed)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(length, &needed, sizeof(needed));
        if (static_cast<ULONG>(arg_at(tf, 3)) < needed) return STATUS_BUFFER_TOO_SMALL;
        std::memcpy(previous, &count, sizeof(count));
        if (count) std::memcpy(previous + sizeof(count), changed.data(), sizeof(TokenPrivilege) * count);
    }
    token->privs = std::move(next);
    return missing ? not_all_privileges_assigned : STATUS_SUCCESS;
}

NTSTATUS token_attribute_error(HANDLE handle, NTSTATUS fallback) {
    if (handle == static_cast<HANDLE>(-5)) return static_cast<NTSTATUS>(0xC000007Cu);
    if (handle == static_cast<HANDLE>(-4) || handle == static_cast<HANDLE>(-6)) return fallback;
    ULONG requested = 0;
    auto token = ObjectManager::instance().get(handle, &requested);
    if (!token || token->type != NtObjectType::Token) return STATUS_INVALID_HANDLE;
    constexpr ULONG TOKEN_QUERY = 8;
    constexpr ULONG MAXIMUM_ALLOWED = 0x02000000;
    constexpr ULONG GENERIC_ALL = 0x10000000;
    constexpr ULONG GENERIC_READ = 0x80000000;
    if (requested & TOKEN_QUERY) return fallback;
    if (requested & (MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_READ)) return STATUS_NOT_SUPPORTED;
    return STATUS_ACCESS_DENIED;
}

NTSTATUS write_package_security_attributes(bool want_sysappid, bool want_pkg,
    uint8_t* buf, ULONG buf_len, ULONG* ret_len);

NTSTATUS sys_NtQueryInformationToken(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto check_ret_len = [&]() {
        return !ret_len || writable_user_buffer(ret_len, sizeof(*ret_len));
    };

    if (info_cls == 3) return query_token_privileges(tf);

    if (info_cls == 39) {
        const HANDLE h = arg_at(tf, 0);
        if (h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-6))
            return token_attribute_error(h, STATUS_NOT_SUPPORTED);
        NTSTATUS pkg_st = write_package_security_attributes(true, true, buf, buf_len, ret_len);
        if (pkg_st != static_cast<NTSTATUS>(0xC0000225u)) return pkg_st;
        struct SecurityAttributes {
            USHORT version;
            USHORT reserved;
            ULONG count;
            ULONG_PTR entries;
        };
        static_assert(sizeof(SecurityAttributes) == 16);
        constexpr SecurityAttributes empty{1, 0, 0, 0};
        constexpr ULONG needed = sizeof(empty);
        if (!writable_user_buffer(ret_len, sizeof(needed))) return STATUS_ACCESS_VIOLATION;
        if (buf_len >= needed && !writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(ret_len, &needed, sizeof(needed));
        if (buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        std::memcpy(buf, &empty, sizeof(empty));
        return STATUS_SUCCESS;
    }

    if (info_cls == 2) {
        const HANDLE h = arg_at(tf, 0);
        std::shared_ptr<NtObject> tok_obj;
        if (h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-5) &&
            h != static_cast<HANDLE>(-6)) {
            tok_obj = ObjectManager::instance().get(h);
            if (!tok_obj || tok_obj->type != NtObjectType::Token) return STATUS_INVALID_HANDLE;
        }
        const auto* tok_model = tok_obj ? as_token(tok_obj.get()) : nullptr;
        if (tok_model && !tok_model->groups.empty()) {
            const ULONG count = static_cast<ULONG>(tok_model->groups.size());
            ULONG sid_total = 0;
            for (const auto& g : tok_model->groups) sid_total += static_cast<ULONG>(g.sid.size());
            const ULONG needed = 8 + count * 16 + sid_total;
            if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
            if (ret_len) *ret_len = needed;
            if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
            if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
            std::memset(buf, 0, needed);
            std::memcpy(buf, &count, sizeof(count));
            ULONG pos = 8 + count * 16;
            for (ULONG i = 0; i < count; ++i) {
                const auto& g = tok_model->groups[i];
                uint8_t* sid = buf + pos;
                if (!g.sid.empty()) std::memcpy(sid, g.sid.data(), g.sid.size());
                const uint64_t ptr = reinterpret_cast<uint64_t>(sid);
                std::memcpy(buf + 8 + i * 16, &ptr, sizeof(ptr));
                std::memcpy(buf + 8 + i * 16 + 8, &g.attr, sizeof(g.attr));
                pos += static_cast<ULONG>(g.sid.size());
            }
            return STATUS_SUCCESS;
        }
        struct SidDef {
            uint8_t authority;
            uint8_t count;
            uint32_t subs[2];
        };
        static constexpr SidDef groups[] = {
            {5, 2, {32, 544}},
            {5, 1, {18, 0}},
            {5, 1, {11, 0}},
            {1, 1, {0, 0}},
        };
        constexpr ULONG count = static_cast<ULONG>(std::size(groups));
        ULONG sid_total = 0;
        for (const auto& g : groups) sid_total += 8 + g.count * 4;
        const ULONG needed = 8 + count * 16 + sid_total;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        const uint32_t group_count = count;
        std::memcpy(buf, &group_count, sizeof(group_count));
        ULONG pos = 8 + count * 16;
        for (ULONG i = 0; i < count; ++i) {
            uint8_t* sid = buf + pos;
            sid[0] = 1;
            sid[1] = groups[i].count;
            sid[7] = groups[i].authority;
            std::memcpy(sid + 8, groups[i].subs, groups[i].count * 4);
            const uint64_t ptr = reinterpret_cast<uint64_t>(sid);
            std::memcpy(buf + 8 + i * 16, &ptr, sizeof(ptr));
            constexpr uint32_t attr = 7; // mandatory | enabled by default | enabled
            std::memcpy(buf + 8 + i * 16 + 8, &attr, sizeof(attr));
            pos += 8 + groups[i].count * 4;
        }
        return STATUS_SUCCESS;
    }

    if (info_cls == 1 || (info_cls >= 4 && info_cls <= 6) ||
        info_cls == 25 || info_cls == 41) {
        const HANDLE h = arg_at(tf, 0);
        std::shared_ptr<NtObject> tok_obj;
        if (h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-5) &&
            h != static_cast<HANDLE>(-6)) {
            tok_obj = ObjectManager::instance().get(h);
            if (info_cls != 1 && (!tok_obj || tok_obj->type != NtObjectType::Token))
                return STATUS_INVALID_HANDLE;
        }
        const auto* tok_model = tok_obj ? as_token(tok_obj.get()) : nullptr;
        const std::vector<uint8_t>* custom_sid = nullptr;
        if (tok_model) {
            if (info_cls == 1 && !tok_model->user_sid.empty())
                custom_sid = &tok_model->user_sid;
            else if (info_cls == 4 && !tok_model->owner_sid.empty())
                custom_sid = &tok_model->owner_sid;
            else if (info_cls == 5 && !tok_model->primary_group_sid.empty())
                custom_sid = &tok_model->primary_group_sid;
            else if (info_cls == 25 && !tok_model->integrity_sid.empty())
                custom_sid = &tok_model->integrity_sid;
        }
        const bool custom_dacl = info_cls == 6 && tok_model && !tok_model->default_dacl.empty();
        const bool integrity = info_cls == 25;
        const bool dacl = info_cls == 6;
        const bool trust = info_cls == 41;
        const ULONG header = info_cls == 1 || integrity ? 16 : 8;
        const USHORT sid_len = custom_sid
            ? static_cast<USHORT>(custom_sid->size()) : USHORT{12};
        constexpr USHORT ace_size = 8 + 12;
        constexpr USHORT acl_size = 8 + ace_size;
        const ULONG dacl_len = custom_dacl
            ? static_cast<ULONG>(tok_model->default_dacl.size()) : ULONG{acl_size};
        const ULONG needed = header + (trust ? 0 : dacl ? dacl_len : sid_len);
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        if (trust) return STATUS_SUCCESS; // No trust SID
        auto* sid = buf + header;
        const uint64_t ptr = reinterpret_cast<uint64_t>(sid);
        std::memcpy(buf, &ptr, sizeof(ptr));
        if (custom_sid) {
            std::memcpy(sid, custom_sid->data(), sid_len);
            if (integrity) {
                const ULONG attr = tok_model ? tok_model->integrity_attributes : 0x60;
                std::memcpy(buf + 8, &attr, sizeof(attr));
            }
            return STATUS_SUCCESS;
        }
        if (custom_dacl) {
            std::memcpy(sid, tok_model->default_dacl.data(), dacl_len);
            return STATUS_SUCCESS;
        }
        if (dacl) {
            auto* acl = sid;
            acl[0] = 2;
            std::memcpy(acl + 2, &acl_size, sizeof(acl_size));
            acl[4] = 1;
            auto* ace = acl + 8;
            std::memcpy(ace + 2, &ace_size, sizeof(ace_size));
            constexpr ULONG generic_all = 0x10000000; // Owner only
            std::memcpy(ace + 4, &generic_all, sizeof(generic_all));
            sid = ace + 8;
        }
        if (integrity) {
            const ULONG attr = tok_model ? tok_model->integrity_attributes : 0x60;
            std::memcpy(buf + 8, &attr, sizeof(attr));
        }
        sid[0] = 1;
        sid[1] = 1;
        sid[7] = integrity ? 16 : 5;
        const uint32_t subauth = integrity ? 0x2000 : 18;
        std::memcpy(sid + 8, &subauth, sizeof(subauth));
        return STATUS_SUCCESS;
    }

    if (info_cls >= 8 && info_cls <= 10) {
        std::shared_ptr<NtObject> obj;
        const NTSTATUS status = query_token(arg_at(tf, 0), obj);
        if (status != STATUS_SUCCESS) return status;
        const auto* token = as_token(obj.get());
        const bool impersonation = token->token_type == TOKEN_IMPERSONATION;
        if (info_cls == 9 && !impersonation) return STATUS_INVALID_INFO_CLASS;
        const ULONG needed = info_cls == 10 ? 56 : 4;
        if (!writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;
        *ret_len = needed;
        if (buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        if (info_cls != 10) {
            std::memcpy(buf, info_cls == 8 ? &token->token_type : &token->level, 4);
            return STATUS_SUCCESS;
        }
        std::memset(buf, 0, needed);
        uint32_t tok_id = 1;
        const uint64_t auth_id = token->auth_id;
        const ULONG level = impersonation ? token->level : 0;
        std::memcpy(buf + 0, &tok_id, 4);
        std::memcpy(buf + 8, &auth_id, 8);
        std::memcpy(buf + 24, &token->token_type, 4);
        std::memcpy(buf + 28, &level, 4);
        const uint64_t modified = SYSTEM_TOKEN_MODIFIED_ID;
        std::memcpy(buf + 48, &modified, 8);
        return STATUS_SUCCESS;
    }

    if (info_cls == 44) {
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 16;
        if (!buf || buf_len < 16) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, 16)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, 16);
        return STATUS_SUCCESS;
    }

    if (info_cls == 14) {
        std::shared_ptr<NtObject> obj;
        const NTSTATUS status = query_token(arg_at(tf, 0), obj);
        if (status != STATUS_SUCCESS) return status;
        const auto* token = as_token(obj.get());
        const ULONG needed = 4;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        ULONG val = token->session_reference ? 1u : 0u;
        std::memcpy(buf, &val, sizeof(val));
        return STATUS_SUCCESS;
    }

    if (info_cls == 16) {
        std::shared_ptr<NtObject> obj;
        const NTSTATUS status = query_token(arg_at(tf, 0), obj);
        if (status != STATUS_SUCCESS) return status;
        std::vector<uint8_t> policy(30, 0);
        if (auto* tok = as_token(obj.get())) {
            std::lock_guard lock(tok->priv_mu);
            if (!tok->audit_policy.empty()) policy = tok->audit_policy;
        }
        const ULONG needed = static_cast<ULONG>(policy.size());
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(buf, policy.data(), needed);
        return STATUS_SUCCESS;
    }
    if (info_cls == 17) {
        std::shared_ptr<NtObject> obj;
        const NTSTATUS status = query_token(arg_at(tf, 0), obj);
        if (status != STATUS_SUCCESS) return status;
        const auto* token = as_token(obj.get());
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(uint64_t);
        if (!buf || buf_len < sizeof(uint64_t)) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(buf, &token->origin_id, sizeof(token->origin_id));
        return STATUS_SUCCESS;
    }

    if (info_cls == 11) {
        std::shared_ptr<NtObject> obj;
        if (NTSTATUS status = query_token(arg_at(tf, 0), obj); status != STATUS_SUCCESS) return status;
        const auto* tok_model = as_token(obj.get());
        const ULONG count = tok_model ? static_cast<ULONG>(tok_model->restricted_sids.size()) : 0;
        ULONG sid_total = 0;
        if (tok_model) {
            for (const auto& g : tok_model->restricted_sids) sid_total += static_cast<ULONG>(g.sid.size());
        }
        const ULONG needed = 8 + count * 16 + sid_total;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        std::memcpy(buf, &count, sizeof(count));
        size_t pos = 8 + size_t{count} * 16;
        if (tok_model) {
            for (ULONG i = 0; i < count; ++i) {
                const auto& g = tok_model->restricted_sids[i];
                uint8_t* sid = buf + pos;
                std::memcpy(sid, g.sid.data(), g.sid.size());
                const uint64_t ptr = reinterpret_cast<uint64_t>(sid);
                std::memcpy(buf + 8 + size_t{i} * 16, &ptr, sizeof(ptr));
                std::memcpy(buf + 8 + size_t{i} * 16 + 8, &g.attr, sizeof(g.attr));
                pos += g.sid.size();
            }
        }
        return STATUS_SUCCESS;
    }

    if (info_cls == 31) { // TokenAppContainerSid
        std::shared_ptr<NtObject> obj;
        if (NTSTATUS status = query_token(arg_at(tf, 0), obj); status != STATUS_SUCCESS) return status;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(uint64_t);
        if (!buf || buf_len < sizeof(uint64_t)) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
        uint64_t null_sid = 0;
        std::memcpy(buf, &null_sid, sizeof(null_sid));
        return STATUS_SUCCESS;
    }

    if (info_cls == 12 || info_cls == 18 || info_cls == 20 || info_cls == 26 ||
        info_cls == 27 || info_cls == 29 || info_cls == 32 || info_cls == 34 || info_cls == 42 ||
        info_cls == 46 || info_cls == 48) {
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(buf, 4)) return STATUS_ACCESS_VIOLATION;
        ULONG val = (info_cls == 12 || info_cls == 18) ? 1u : 0u;
        if (info_cls == 12 || info_cls == 27) {
            std::shared_ptr<NtObject> obj;
            if (query_token(arg_at(tf, 0), obj) == STATUS_SUCCESS) {
                const auto* token = as_token(obj.get());
                val = info_cls == 12 ? token->session_id : token->mandatory_policy;
            }
        }
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS open_thread_token(const TrapFrame& tf, size_t out_index) {
    const HANDLE th_h = arg_at(tf, 0);
    if (th_h != NT_CURRENT_THREAD) {
        auto obj = ObjectManager::instance().get(th_h);
        if (obj && obj->type == NtObjectType::Thread && !obj->thread_is_local && obj->thread_tid > 0) {
            return no_token;
        }
    }
    int tid = 0;
    NTSTATUS status = guest_thread_tid(th_h, tid);
    if (status != STATUS_SUCCESS) return status;
    auto token = thread_impersonation(tid);
    if (!token) return no_token;
    if (as_token(token.get())->level == SECURITY_ANONYMOUS) return STATUS_CANT_OPEN_ANONYMOUS;
    ULONG granted = 0;
    status = grant_token_access(static_cast<ULONG>(arg_at(tf, 1)), granted);
    if (status != STATUS_SUCCESS) return status;
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, out_index));
    if (!writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;
    const HANDLE handle = ObjectManager::instance().insert(std::move(token), granted);
    std::memcpy(out, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenThreadToken(TrapFrame& tf) {
    return open_thread_token(tf, 3);
}

NTSTATUS sys_NtOpenThreadTokenEx(TrapFrame& tf) {
    return open_thread_token(tf, 4);
}

NTSTATUS sys_NtImpersonateAnonymousToken(TrapFrame& tf) {
    int tid = 0;
    const NTSTATUS status = guest_thread_tid(static_cast<HANDLE>(arg_at(tf, 0)), tid);
    if (status != STATUS_SUCCESS) return status;
    return set_thread_impersonation_model(tid, SECURITY_ANONYMOUS, false);
}

REGISTER_NT_SYSCALL(NtQueryInformationToken, 0x0021, sys_NtQueryInformationToken);
REGISTER_NT_SYSCALL(NtOpenThreadToken, 0x0024, sys_NtOpenThreadToken);
REGISTER_NT_SYSCALL(NtOpenThreadTokenEx, 0x002F, sys_NtOpenThreadTokenEx);
REGISTER_NT_SYSCALL(NtOpenProcessTokenEx, 0x0030, sys_NtOpenProcessTokenEx);
REGISTER_NT_SYSCALL(NtImpersonateAnonymousToken, 0x0105, sys_NtImpersonateAnonymousToken);

NTSTATUS duplicate_level(const uint8_t* oa, ULONG& level) {
    level = SECURITY_ANONYMOUS;
    if (!oa) return STATUS_SUCCESS;
    OBJECT_ATTRIBUTES attrs;
    if (!readable_user_buffer(oa, sizeof(attrs))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&attrs, oa, sizeof(attrs));
    if (attrs.Length != sizeof(attrs)) return STATUS_INVALID_PARAMETER;
    const auto* qos = reinterpret_cast<const uint8_t*>(attrs.SecurityQualityOfService);
    if (!qos) return STATUS_SUCCESS;
    ULONG header[2];
    if (!readable_user_buffer(qos, 12)) return STATUS_ACCESS_VIOLATION;
    std::memcpy(header, qos, sizeof(header));
    if (header[0] != 12) return STATUS_INVALID_PARAMETER;
    if (header[1] > SECURITY_DELEGATION) return STATUS_BAD_IMPERSONATION_LEVEL;
    level = header[1];
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDuplicateToken(TrapFrame& tf) {
    const HANDLE src_h = arg_at(tf, 0);
    if (src_h == static_cast<HANDLE>(-4) || src_h == static_cast<HANDLE>(-5) ||
        src_h == static_cast<HANDLE>(-6)) {
        std::shared_ptr<NtObject> pseudo;
        const NTSTATUS status = query_token(src_h, pseudo);
        // pseudo handles are query-only
        return status != STATUS_SUCCESS ? status : STATUS_ACCESS_DENIED;
    }
    ULONG source = 0;
    auto src = ObjectManager::instance().get(src_h, &source);
    if (!src) return STATUS_INVALID_HANDLE;
    const auto* token = as_token(src.get());
    if (!token) return wrong_object_type;
    source = token_rights(source);
    if (!(source & token_duplicate)) return STATUS_ACCESS_DENIED;

    const auto type = static_cast<ULONG>(arg_at(tf, 4));
    if (type != TOKEN_PRIMARY && type != TOKEN_IMPERSONATION) return STATUS_INVALID_PARAMETER;
    ULONG level = SECURITY_ANONYMOUS;
    NTSTATUS status = duplicate_level(reinterpret_cast<const uint8_t*>(arg_at(tf, 2)), level);
    if (status != STATUS_SUCCESS) return status;
    if (token->token_type == TOKEN_IMPERSONATION &&
        (type == TOKEN_IMPERSONATION ? level > token->level : token->level < SECURITY_IMPERSONATION))
        return STATUS_BAD_IMPERSONATION_LEVEL;

    ULONG granted = source;
    if (const auto requested = static_cast<ULONG>(arg_at(tf, 1))) {
        status = grant_token_access(requested, granted);
        if (status != STATUS_SUCCESS) return status;
    }
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 5));
    if (!writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;
    auto dup = std::make_shared<TokenObject>();
    dup->type = NtObjectType::Token;
    dup->name = "\\Token\\Duplicate";
    dup->privileges = token->privileges;
    dup->token_type = type;
    dup->level = type == TOKEN_IMPERSONATION ? level : SECURITY_ANONYMOUS;
    dup->session_reference = token->session_reference;
    dup->session_id = token->session_id;
    dup->mandatory_policy = token->mandatory_policy;
    dup->origin_id = token->origin_id;
    dup->auth_id = token->auth_id;
    dup->user_sid = token->user_sid;
    dup->owner_sid = token->owner_sid;
    dup->primary_group_sid = token->primary_group_sid;
    dup->integrity_sid = token->integrity_sid;
    dup->integrity_attributes = token->integrity_attributes;
    dup->default_dacl = token->default_dacl;
    dup->groups = token->groups;
    const bool effective_only = static_cast<BOOLEAN>(arg_at(tf, 3)) != 0;
    if (token->privileges) {
        std::lock_guard lock(token->priv_mu);
        if (effective_only) {
            for (const auto& p : token->privs) {
                if (p.attr & SE_PRIVILEGE_ENABLED) dup->privs.push_back(p);
            }
        } else {
            dup->privs = token->privs;
        }
    }
    const HANDLE handle = ObjectManager::instance().insert(std::move(dup), granted);
    std::memcpy(out, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

NTSTATUS read_token_groups_list(uint64_t addr, std::vector<TokenGroup>& out) {
    out.clear();
    if (!addr) return STATUS_SUCCESS;
    const auto* raw = reinterpret_cast<const uint8_t*>(addr);
    if (!readable_user_buffer(raw, 8)) return STATUS_ACCESS_VIOLATION;
    ULONG count = 0;
    std::memcpy(&count, raw, sizeof(count));
    if (count > 256) return STATUS_INVALID_PARAMETER;
    if (!count) return STATUS_SUCCESS;
    const size_t table_bytes = 8 + size_t{count} * 16;
    if (!readable_user_buffer(raw, table_bytes)) return STATUS_ACCESS_VIOLATION;
    out.reserve(count);
    for (ULONG i = 0; i < count; ++i) {
        uint64_t sid_ptr = 0;
        ULONG attr = 0;
        std::memcpy(&sid_ptr, raw + 8 + size_t{i} * 16, sizeof(sid_ptr));
        std::memcpy(&attr, raw + 8 + size_t{i} * 16 + 8, sizeof(attr));
        if (!sid_ptr) return STATUS_INVALID_PARAMETER;
        const auto* sp = reinterpret_cast<const uint8_t*>(sid_ptr);
        if (!readable_user_buffer(sp, 8)) return STATUS_ACCESS_VIOLATION;
        if (sp[0] != 1 || sp[1] > 15) return STATUS_INVALID_PARAMETER;
        const size_t sid_len = 8 + size_t{sp[1]} * 4;
        if (!readable_user_buffer(sp, sid_len)) return STATUS_ACCESS_VIOLATION;
        TokenGroup tg;
        tg.sid.assign(sp, sp + sid_len);
        tg.attr = attr;
        out.push_back(std::move(tg));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFilterToken(TrapFrame& tf) {
    const HANDLE src_h = arg_at(tf, 0);
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 1));
    const uint64_t disable_addr = arg_at(tf, 2);
    const uint64_t del_priv_addr = arg_at(tf, 3);
    const uint64_t restrict_addr = arg_at(tf, 4);
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 5));

    if (src_h == static_cast<HANDLE>(-4) || src_h == static_cast<HANDLE>(-5) ||
        src_h == static_cast<HANDLE>(-6)) {
        std::shared_ptr<NtObject> pseudo;
        const NTSTATUS status = query_token(src_h, pseudo);
        return status != STATUS_SUCCESS ? status : STATUS_ACCESS_DENIED;
    }
    ULONG source = 0;
    auto src = ObjectManager::instance().get(src_h, &source);
    if (!src) return STATUS_INVALID_HANDLE;
    const auto* token = as_token(src.get());
    if (!token) return wrong_object_type;
    source = token_rights(source);
    if (!(source & token_duplicate)) return STATUS_ACCESS_DENIED;
    if (flags & ~0xFu) return STATUS_INVALID_PARAMETER;
    if (!out || !writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;

    std::vector<TokenGroup> sids_to_disable;
    if (auto err = read_token_groups_list(disable_addr, sids_to_disable)) return err;
    std::vector<TokenPrivilege> privs_to_delete;
    if (del_priv_addr) {
        if (auto err = read_privilege_list(reinterpret_cast<const uint8_t*>(del_priv_addr), privs_to_delete))
            return err;
    }
    std::vector<TokenGroup> restricted_sids;
    if (auto err = read_token_groups_list(restrict_addr, restricted_sids)) return err;

    auto dup = std::make_shared<TokenObject>();
    dup->type = NtObjectType::Token;
    dup->name = "\\Token\\Filtered";
    dup->privileges = token->privileges;
    dup->token_type = token->token_type;
    dup->level = token->level;
    dup->session_reference = token->session_reference;
    dup->session_id = token->session_id;
    dup->mandatory_policy = token->mandatory_policy;
    dup->origin_id = token->origin_id;
    dup->auth_id = token->auth_id;
    dup->user_sid = token->user_sid;
    dup->owner_sid = token->owner_sid;
    dup->primary_group_sid = token->primary_group_sid;
    dup->integrity_sid = token->integrity_sid;
    dup->integrity_attributes = token->integrity_attributes;
    dup->default_dacl = token->default_dacl;
    dup->groups = token->groups;
    dup->restricted_sids = token->restricted_sids;
    for (auto& rg : restricted_sids) dup->restricted_sids.push_back(std::move(rg));
    for (const auto& ds : sids_to_disable) {
        for (auto& g : dup->groups) {
            if (g.sid == ds.sid) {
                g.attr = (g.attr & ~0x4u) | 0x10u;
            }
        }
    }
    if (token->privileges) {
        std::lock_guard lock(token->priv_mu);
        for (const auto& p : token->privs) {
            if ((flags & 1u) && !(p.low == 23 && p.high == 0)) continue;
            bool del = false;
            for (const auto& d : privs_to_delete) {
                if (d.low == p.low && d.high == p.high) {
                    del = true;
                    break;
                }
            }
            if (!del) dup->privs.push_back(p);
        }
    }
    const HANDLE handle = ObjectManager::instance().insert(std::move(dup), source);
    std::memcpy(out, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

constexpr NTSTATUS unknown_revision = static_cast<NTSTATUS>(0xc0000058u);
constexpr NTSTATUS invalid_owner = static_cast<NTSTATUS>(0xc000005au);
constexpr NTSTATUS invalid_primary_group = static_cast<NTSTATUS>(0xc000005bu);
constexpr NTSTATUS invalid_acl = static_cast<NTSTATUS>(0xc0000077u);
constexpr NTSTATUS invalid_sid = static_cast<NTSTATUS>(0xc0000078u);
constexpr NTSTATUS invalid_security_descr = static_cast<NTSTATUS>(0xc0000079u);
constexpr NTSTATUS generic_not_mapped = static_cast<NTSTATUS>(0xc00000e6u);
constexpr ULONG delete_access = 0x00010000;
constexpr ULONG read_control = 0x00020000;
constexpr ULONG write_dac = 0x00040000;
constexpr ULONG write_owner = 0x00080000;
constexpr ULONG synchronize = 0x00100000;
// matches TokenIntegrityLevel
constexpr ULONG token_integrity = 0x2000;

constexpr uint8_t sid_system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
constexpr uint8_t sid_everyone[] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
constexpr uint8_t sid_authenticated[] = {1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0};
constexpr uint8_t sid_administrators[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
constexpr uint8_t sid_owner_rights[] = {1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0};
constexpr uint8_t sid_principal_self[] = {1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0};
constexpr uint8_t label_authority[] = {1, 1, 0, 0, 0, 0, 0, 16};

size_t sid_size(const uint8_t* sid) {
    return 8 + 4 * size_t{sid[1]};
}

bool same_sid(const uint8_t* a, const uint8_t* b) {
    return a[1] == b[1] && std::memcmp(a, b, sid_size(a)) == 0;
}

bool valid_sid(const uint8_t* sid, size_t limit) {
    return limit >= 8 && sid[0] == 1 && sid[1] <= 15 && sid_size(sid) <= limit;
}

// every guest token is the SYSTEM user with these groups
bool token_has_sid(const uint8_t* sid, const TokenObject* token = nullptr,
    bool for_deny = false, bool for_owner = false) {
    if (!sid) return false;
    if (!token || (token->user_sid.empty() && token->groups.empty())) {
        if (for_owner) return same_sid(sid, sid_system) || same_sid(sid, sid_administrators);
        for (const uint8_t* own : {sid_system, sid_everyone, sid_authenticated, sid_administrators}) {
            if (same_sid(sid, own)) return true;
        }
        return false;
    }
    const uint8_t* user = token->user_sid.empty() ? sid_system : token->user_sid.data();
    if (same_sid(sid, user)) return true;
    if (!token->groups.empty()) {
        constexpr ULONG SE_GROUP_ENABLED = 0x00000004u;
        constexpr ULONG SE_GROUP_OWNER = 0x00000008u;
        constexpr ULONG SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010u;
        for (const auto& g : token->groups) {
            if (g.sid.size() < 8) continue;
            if (for_owner) {
                if ((g.attr & SE_GROUP_OWNER) && same_sid(sid, g.sid.data())) return true;
            } else if (for_deny) {
                if ((g.attr & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY)) &&
                    same_sid(sid, g.sid.data())) return true;
            } else {
                if ((g.attr & SE_GROUP_ENABLED) && !(g.attr & SE_GROUP_USE_FOR_DENY_ONLY) &&
                    same_sid(sid, g.sid.data())) return true;
            }
        }
        return false;
    }
    if (for_owner) return false;
    for (const uint8_t* own : {sid_everyone, sid_authenticated, sid_administrators}) {
        if (same_sid(sid, own)) return true;
    }
    return false;
}

bool token_primary_group_allowed(const uint8_t* sid, const TokenObject* token) {
    if (!token || (token->user_sid.empty() && token->groups.empty()))
        return token_has_sid(sid, nullptr, false, false);
    for (const auto& g : token->groups) {
        if (g.sid.size() >= 8 && same_sid(sid, g.sid.data())) return true;
    }
    return false;
}

const uint8_t* user_sid(uint64_t va) {
    const auto* sid = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(sid, 8) || sid[0] != 1 || sid[1] > 15) return nullptr;
    return readable_user_buffer(sid, sid_size(sid)) ? sid : nullptr;
}

NTSTATUS read_sid_pointer(uint64_t va, const uint8_t*& sid) {
    sid = nullptr;
    if (!va) return invalid_sid;
    const auto* p = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(p, 8)) return STATUS_ACCESS_VIOLATION;
    if (p[0] != 1 || p[1] > 15) return invalid_sid;
    if (!readable_user_buffer(p, sid_size(p))) return STATUS_ACCESS_VIOLATION;
    sid = p;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationToken(TrapFrame& tf) {
    const HANDLE h = arg_at(tf, 0);
    const ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    const auto* data = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const ULONG len = static_cast<ULONG>(arg_at(tf, 3));

    if (h == static_cast<HANDLE>(-4) || h == static_cast<HANDLE>(-5) ||
        h == static_cast<HANDLE>(-6)) {
        return STATUS_ACCESS_DENIED;
    }
    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(h, &granted);
    if (!obj) return STATUS_INVALID_HANDLE;
    auto* token = as_token(obj.get());
    if (!token) return wrong_object_type;

    if (info_cls == 4 || info_cls == 5) {
        if (len < sizeof(uint64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        if (!(token_rights(granted) & token_adjust_default)) return STATUS_ACCESS_DENIED;
        uint64_t sid_va = 0;
        std::memcpy(&sid_va, data, sizeof(sid_va));
        const uint8_t* sid = nullptr;
        if (NTSTATUS status = read_sid_pointer(sid_va, sid); status != STATUS_SUCCESS)
            return status;
        if (info_cls == 4) {
            if (!token_has_sid(sid, token, false, true)) return invalid_owner;
            token->owner_sid.assign(sid, sid + sid_size(sid));
        } else {
            if (!token_primary_group_allowed(sid, token)) return invalid_primary_group;
            token->primary_group_sid.assign(sid, sid + sid_size(sid));
        }
        return STATUS_SUCCESS;
    }
    if (info_cls == 6) {
        if (len < sizeof(uint64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
        uint64_t acl_va = 0;
        std::memcpy(&acl_va, data, sizeof(acl_va));
        if (!acl_va) {
            token->default_dacl.clear();
            return STATUS_SUCCESS;
        }
        const auto* acl_p = reinterpret_cast<const uint8_t*>(acl_va);
        if (!readable_user_buffer(acl_p, 8)) return STATUS_ACCESS_VIOLATION;
        USHORT acl_sz = 0;
        std::memcpy(&acl_sz, acl_p + 2, sizeof(acl_sz));
        if (acl_sz < 8 || !readable_user_buffer(acl_p, acl_sz)) return STATUS_ACCESS_VIOLATION;
        token->default_dacl.assign(acl_p, acl_p + acl_sz);
        return STATUS_SUCCESS;
    }
    if (info_cls == 12) {
        if (len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        if (!(token_rights(granted) & token_adjust_sessionid)) return STATUS_ACCESS_DENIED;
        std::memcpy(&token->session_id, data, sizeof(token->session_id));
        return STATUS_SUCCESS;
    }
    if (info_cls == 14) {
        if (len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        if (!(token_rights(granted) & token_adjust_sessionid)) return STATUS_ACCESS_DENIED;
        ULONG value = 0;
        std::memcpy(&value, data, sizeof(value));
        token->session_reference = value != 0;
        return STATUS_SUCCESS;
    }
    if (info_cls == 16) {
        if (len > 64) return STATUS_INVALID_PARAMETER;
        if (len > 0 && (!data || !readable_user_buffer(data, len))) return STATUS_ACCESS_VIOLATION;
        if (!(token_rights(granted) & token_adjust_default)) return STATUS_ACCESS_DENIED;
        std::lock_guard lock(token->priv_mu);
        if (len == 0) {
            token->audit_policy.clear();
        } else {
            token->audit_policy.assign(data, data + len);
        }
        return STATUS_SUCCESS;
    }
    if (info_cls == 17) {
        if (len != sizeof(uint64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&token->origin_id, data, sizeof(token->origin_id));
        return STATUS_SUCCESS;
    }
    if (info_cls == 25) {
        if (len < 16) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        if (!(token_rights(granted) & token_adjust_default)) return STATUS_ACCESS_DENIED;
        uint64_t sid_va = 0;
        ULONG attributes = 0;
        std::memcpy(&sid_va, data, sizeof(sid_va));
        std::memcpy(&attributes, data + 8, sizeof(attributes));
        const uint8_t* sid = nullptr;
        if (NTSTATUS status = read_sid_pointer(sid_va, sid); status != STATUS_SUCCESS)
            return status;
        if (sid[1] != 1 || std::memcmp(sid + 2, label_authority + 2, 6) != 0)
            return invalid_sid;
        token->integrity_sid.assign(sid, sid + sid_size(sid));
        token->integrity_attributes = attributes;
        return STATUS_SUCCESS;
    }
    if (info_cls == 27) {
        if (len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!data || !readable_user_buffer(data, len)) return STATUS_ACCESS_VIOLATION;
        ULONG value = 0;
        std::memcpy(&value, data, sizeof(value));
        if (value > 7) return STATUS_INVALID_PARAMETER;
        token->mandatory_policy = value;
        return STATUS_SUCCESS;
    }

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "[TOKEN] NtSetInformationToken unsupported class=%u len=%u\n",
            info_cls, len);
    }
    return info_cls >= 1 && info_cls <= 49 ? STATUS_NOT_IMPLEMENTED : STATUS_INVALID_INFO_CLASS;
}

std::string sid_text(const uint8_t* sid) {
    if (!sid) return "-";
    uint64_t authority = 0;
    for (int i = 2; i < 8; ++i) authority = authority << 8 | sid[i];
    std::string text = "S-1-" + std::to_string(authority);
    for (int i = 0; i < sid[1]; ++i) {
        ULONG sub;
        std::memcpy(&sub, sid + 8 + 4 * i, sizeof(sub));
        text += "-" + std::to_string(sub);
    }
    return text;
}

struct Acl {
    const uint8_t* data = nullptr;
    USHORT count = 0;
};

NTSTATUS read_acl(uint64_t va, Acl& acl) {
    const auto* data = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(data, 8)) return STATUS_ACCESS_VIOLATION;
    USHORT size;
    USHORT count;
    std::memcpy(&size, data + 2, sizeof(size));
    std::memcpy(&count, data + 4, sizeof(count));
    if ((data[0] != 2 && data[0] != 4) || size < 8) return invalid_acl;
    if (!readable_user_buffer(data, size)) return STATUS_ACCESS_VIOLATION;
    size_t offset = 8;
    for (USHORT i = 0; i < count; ++i) {
        if (offset + 4 > size) return invalid_acl;
        USHORT ace_size;
        std::memcpy(&ace_size, data + offset + 2, sizeof(ace_size));
        if (ace_size < 8 || offset + ace_size > size) return invalid_acl;
        offset += ace_size;
    }
    acl = {data, count};
    return STATUS_SUCCESS;
}

template <class F>
void for_each_ace(const Acl& acl, F visit) {
    size_t offset = 8;
    for (USHORT i = 0; i < acl.count; ++i) {
        const uint8_t* ace = acl.data + offset;
        USHORT size;
        std::memcpy(&size, ace + 2, sizeof(size));
        if (!(ace[1] & 0x08)) visit(ace, size); // inherit-only
        offset += size;
    }
}

// null when malformed or bound to an object type
const uint8_t* ace_trustee(const uint8_t* ace, USHORT size) {
    size_t offset = 8;
    if (ace[0] == 5 || ace[0] == 6 || ace[0] == 11 || ace[0] == 12) {
        if (size < 12) return nullptr;
        ULONG flags;
        std::memcpy(&flags, ace + 8, sizeof(flags));
        if (flags & 1) return nullptr;
        offset = flags & 2 ? 28 : 12;
    }
    return offset < size && valid_sid(ace + offset, size - offset) ? ace + offset : nullptr;
}

struct SecurityDescriptor {
    const uint8_t* owner = nullptr;
    const uint8_t* group = nullptr;
    bool dacl_present = false;
    Acl dacl;
    Acl sacl;
};

NTSTATUS read_security_descriptor(uint64_t va, SecurityDescriptor& sd, bool require_owner_group = true) {
    const auto* data = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(data, 20)) return STATUS_ACCESS_VIOLATION;
    if (data[0] != 1) return unknown_revision;
    USHORT control;
    std::memcpy(&control, data + 2, sizeof(control));
    uint64_t owner_group_sacl_dacl[4] = {};
    if (control & 0x8000) {
        ULONG offsets[4];
        std::memcpy(offsets, data + 4, sizeof(offsets));
        for (int i = 0; i < 4; ++i) owner_group_sacl_dacl[i] = offsets[i] ? va + offsets[i] : 0;
    } else {
        if (!readable_user_buffer(data, 40)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(owner_group_sacl_dacl, data + 8, sizeof(owner_group_sacl_dacl));
    }
    const auto [owner, group, sacl, dacl] = owner_group_sacl_dacl;
    if (require_owner_group && (!owner || !group)) return invalid_security_descr;
    if (owner && !(sd.owner = user_sid(owner))) return invalid_security_descr;
    if (group && !(sd.group = user_sid(group))) return invalid_security_descr;
    sd.dacl_present = control & 0x0004;
    if (sd.dacl_present && dacl) {
        const NTSTATUS status = read_acl(dacl, sd.dacl);
        if (status != STATUS_SUCCESS) return status;
    }
    if ((control & 0x0010) && sacl) return read_acl(sacl, sd.sacl);
    return STATUS_SUCCESS;
}

size_t self_relative_sd_size(const uint8_t* data) {
    USHORT control;
    std::memcpy(&control, data + 2, sizeof(control));
    if (!(control & 0x8000)) return 0;
    ULONG offsets[4];
    std::memcpy(offsets, data + 4, sizeof(offsets));
    size_t size = 20;
    for (int i = 0; i < 4; ++i) {
        if (!offsets[i]) continue;
        const uint8_t* ptr = data + offsets[i];
        if (!readable_user_buffer(ptr, 8)) return 0;
        size_t end = offsets[i];
        if (i < 2) {
            const size_t n = sid_size(ptr);
            if (!n || !readable_user_buffer(ptr, n)) return 0;
            end += n;
        } else {
            USHORT acl_size;
            std::memcpy(&acl_size, ptr + 2, sizeof(acl_size));
            if (acl_size < 8 || !readable_user_buffer(ptr, acl_size)) return 0;
            end += acl_size;
        }
        size = std::max(size, end);
    }
    return size;
}

NTSTATUS store_security_descriptor(NtObject& obj, uint64_t va) {
    SecurityDescriptor sd;
    const NTSTATUS status = read_security_descriptor(va, sd, false);
    if (status != STATUS_SUCCESS) return status;
    const auto* data = reinterpret_cast<const uint8_t*>(va);
    USHORT control;
    std::memcpy(&control, data + 2, sizeof(control));
    if (control & 0x8000) {
        const size_t size = self_relative_sd_size(data);
        if (!size) return STATUS_NOT_SUPPORTED;
        if (!readable_user_buffer(data, size)) return STATUS_ACCESS_VIOLATION;
        obj.security_descriptor.assign(data, data + size);
        return STATUS_SUCCESS;
    }
    std::vector<uint8_t> out(20, 0);
    out[0] = 1;
    const USHORT self_control = static_cast<USHORT>(control | 0x8000);
    std::memcpy(out.data() + 2, &self_control, sizeof(self_control));
    auto append = [&](const uint8_t* src, size_t len) -> ULONG {
        const auto off = static_cast<ULONG>(out.size());
        out.insert(out.end(), src, src + len);
        return off;
    };
    ULONG offsets[4] = {};
    if (sd.owner) {
        const size_t n = sid_size(sd.owner);
        if (!readable_user_buffer(sd.owner, n)) return STATUS_ACCESS_VIOLATION;
        offsets[0] = append(sd.owner, n);
    }
    if (sd.group) {
        const size_t n = sid_size(sd.group);
        if (!readable_user_buffer(sd.group, n)) return STATUS_ACCESS_VIOLATION;
        offsets[1] = append(sd.group, n);
    }
    auto acl_bytes = [&](const Acl& acl, size_t& n) -> bool {
        if (!acl.data) return true;
        USHORT size;
        std::memcpy(&size, acl.data + 2, sizeof(size));
        if (!size || !readable_user_buffer(acl.data, size)) return false;
        n = size;
        return true;
    };
    if ((control & 0x10) && sd.sacl.data) {
        size_t n = 0;
        if (!acl_bytes(sd.sacl, n)) return STATUS_ACCESS_VIOLATION;
        offsets[2] = append(sd.sacl.data, n);
    }
    if (sd.dacl_present && sd.dacl.data) {
        size_t n = 0;
        if (!acl_bytes(sd.dacl, n)) return STATUS_ACCESS_VIOLATION;
        offsets[3] = append(sd.dacl.data, n);
    }
    std::memcpy(out.data() + 4, offsets, sizeof(offsets));
    obj.security_descriptor = std::move(out);
    return STATUS_SUCCESS;
}

ULONG integrity_blocked(const SecurityDescriptor& sd, const ULONG (&mapping)[4]) {
    ULONG level = 0x2000;
    ULONG policy = 1;
    bool found = false;
    if (sd.sacl.data) {
        for_each_ace(sd.sacl, [&](const uint8_t* ace, USHORT size) {
            const uint8_t* sid = ace_trustee(ace, size);
            if (found || ace[0] != 0x11 || !sid || std::memcmp(sid, label_authority, 8)) return;
            std::memcpy(&policy, ace + 4, sizeof(policy));
            std::memcpy(&level, sid + 8, sizeof(level));
            found = true;
        });
    }
    if (token_integrity >= level) return 0;
    ULONG blocked = 0;
    if (policy & 1)
        blocked |= (mapping[1] & ~(read_control | synchronize)) | delete_access | write_dac | write_owner;
    if (policy & 2) blocked |= mapping[0];
    if (policy & 4) blocked |= mapping[2];
    return blocked;
}

struct AccessResult {
    ULONG granted = 0;
    NTSTATUS status = STATUS_ACCESS_DENIED;
};

AccessResult evaluate_access(const SecurityDescriptor& sd, const uint8_t* self, ULONG desired,
    const ULONG (&mapping)[4], bool has_security_priv, const TokenObject* token = nullptr) {
    const bool maximum = desired & maximum_allowed;
    desired &= ~maximum_allowed;
    ULONG extra_allowed = 0;
    if (desired & access_system_security) {
        if (!has_security_priv) return {0, STATUS_PRIVILEGE_NOT_HELD};
        extra_allowed = access_system_security;
        desired &= ~access_system_security;
    }
    ULONG allowed = 0;
    if (!sd.dacl_present || !sd.dacl.data) {
        allowed = mapping[3] | desired;
    } else {
        bool owner_rights = false;
        for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
            const uint8_t* sid = ace_trustee(ace, size);
            if (sid && same_sid(sid, sid_owner_rights)) owner_rights = true;
        });
        const bool owner = sd.owner && token_has_sid(sd.owner, token, false, true);
        if (owner && !owner_rights) allowed = read_control | write_dac;
        ULONG denied = 0;
        for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
            const uint8_t* sid = ace_trustee(ace, size);
            if (!sid) return;
            const bool is_deny = (ace[0] == 1 || ace[0] == 6 || ace[0] == 10 || ace[0] == 12);
            const bool match = token_has_sid(sid, token, is_deny, false) ||
                (owner && same_sid(sid, sid_owner_rights)) ||
                (self && same_sid(sid, sid_principal_self) && token_has_sid(self, token, is_deny, false));
            if (!match) return;
            ULONG mask;
            std::memcpy(&mask, ace + 4, sizeof(mask));
            mask = map_generic(mask, mapping);
            switch (ace[0]) {
            case 0:
            case 5:
                allowed |= mask & ~denied;
                break;
            case 1:
            case 6:
            case 10: // conditions are unknown, deny still applies
            case 12:
                denied |= mask & ~allowed;
                break;
            default:
                break;
            }
        });
    }
    allowed &= ~integrity_blocked(sd, mapping);
    if (desired & ~allowed) return {};
    const ULONG granted = (maximum ? allowed : desired) | extra_allowed;
    if (!granted) return {};
    return {granted, STATUS_SUCCESS};
}

struct AccessArgs {
    uint64_t sd;
    uint64_t self;
    HANDLE token;
    ULONG desired;
    uint64_t mapping;
    uint64_t privileges;
    uint64_t privileges_length;
    uint64_t granted;
    uint64_t status;
};

NTSTATUS access_check(const char* name, const AccessArgs& a) {
    std::shared_ptr<NtObject> client;
    NTSTATUS status = query_token(a.token, client);
    if (status != STATUS_SUCCESS) return status;
    // original ntdll passes primary tokens here
    const auto* token = as_token(client.get());
    if (token->token_type == TOKEN_IMPERSONATION && token->level < SECURITY_IDENTIFICATION)
        return STATUS_BAD_IMPERSONATION_LEVEL;

    ULONG mapping[4];
    const auto* mapping_va = reinterpret_cast<const void*>(a.mapping);
    if (!readable_user_buffer(mapping_va, sizeof(mapping))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(mapping, mapping_va, sizeof(mapping));
    if (a.desired & generic_bits) return generic_not_mapped;
    auto* length = reinterpret_cast<void*>(a.privileges_length);
    auto* privileges = reinterpret_cast<void*>(a.privileges);
    auto* granted = reinterpret_cast<void*>(a.granted);
    auto* result = reinterpret_cast<void*>(a.status);
    if (!writable_user_buffer(length, sizeof(ULONG)) || !writable_user_buffer(granted, sizeof(ULONG)) ||
        !writable_user_buffer(result, sizeof(NTSTATUS))) return STATUS_ACCESS_VIOLATION;
    ULONG capacity;
    std::memcpy(&capacity, length, sizeof(capacity));
    // empty PRIVILEGE_SET header, nothing is ever used
    constexpr ULONG empty_set = 8;
    if (capacity < empty_set) {
        std::memcpy(length, &empty_set, sizeof(empty_set));
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!writable_user_buffer(privileges, empty_set)) return STATUS_ACCESS_VIOLATION;

    SecurityDescriptor sd;
    status = read_security_descriptor(a.sd, sd);
    if (status != STATUS_SUCCESS) return status;
    const uint8_t* self = nullptr;
    if (a.self && !(self = user_sid(a.self))) return invalid_sid;
    const bool has_sec_priv = token->privileges && token_has_privilege(*token, 8, 0);
    const AccessResult access = evaluate_access(sd, self, a.desired, mapping, has_sec_priv, token);
    std::memset(privileges, 0, empty_set);
    std::memcpy(granted, &access.granted, sizeof(access.granted));
    std::memcpy(result, &access.status, sizeof(access.status));
    if (SyscallTable::instance().trace_enabled()) {
        const uint8_t* first = nullptr;
        if (sd.dacl.data) {
            for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
                if (!first) first = ace_trustee(ace, size);
            });
        }
        std::fprintf(stderr, "[ntkernel][SEC] %s owner=%s ace=%s desired=0x%x granted=0x%x status=0x%08x\n",
            name, sid_text(sd.owner).c_str(), sid_text(first).c_str(), a.desired, access.granted,
            static_cast<unsigned>(access.status));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPrivilegeCheck(TrapFrame& tf) {
    std::shared_ptr<NtObject> client;
    const NTSTATUS status = query_token(arg_at(tf, 0), client);
    if (status != STATUS_SUCCESS) return status;
    const auto* token = as_token(client.get());
    if (token->token_type == TOKEN_IMPERSONATION && token->level < SECURITY_IDENTIFICATION)
        return STATUS_BAD_IMPERSONATION_LEVEL;
    auto* set = reinterpret_cast<uint8_t*>(arg_at(tf, 1));
    auto* result = reinterpret_cast<void*>(arg_at(tf, 2));
    ULONG header[2];
    if (!readable_user_buffer(set, sizeof(header))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(header, set, sizeof(header));
    if (header[0] > 1000) return STATUS_INVALID_PARAMETER;
    const size_t total = sizeof(header) + sizeof(TokenPrivilege) * size_t{header[0]};
    if (!writable_user_buffer(set, total) ||
        !writable_user_buffer(result, 1)) return STATUS_ACCESS_VIOLATION;
    std::vector<TokenPrivilege> req(header[0]);
    if (header[0]) std::memcpy(req.data(), set + sizeof(header), sizeof(TokenPrivilege) * header[0]);
    ULONG matched = 0;
    {
        std::lock_guard lock(token->priv_mu);
        for (auto& r : req) {
            bool enabled = false;
            if (token->privileges) {
                for (const auto& p : token->privs) {
                    if (p.low == r.low && p.high == r.high && (p.attr & SE_PRIVILEGE_ENABLED)) {
                        enabled = true;
                        break;
                    }
                }
            }
            if (enabled) {
                r.attr |= SE_PRIVILEGE_USED_FOR_ACCESS;
                ++matched;
            }
        }
    }
    if (header[0]) std::memcpy(set + sizeof(header), req.data(), sizeof(TokenPrivilege) * header[0]);
    constexpr ULONG all_necessary = 1;
    const uint8_t held = (header[1] & all_necessary) ? (matched == header[0]) : (matched > 0);
    std::memcpy(result, &held, sizeof(held));
    if (SyscallTable::instance().trace_enabled()) {
        std::string luids;
        for (ULONG i = 0; i < header[0] && i < 8; ++i) {
            luids += (i ? "," : "") + std::to_string(req[i].low);
        }
        std::fprintf(stderr, "[ntkernel][SEC] NtPrivilegeCheck control=%u luids=%s held=%u\n",
            header[1], luids.c_str(), held);
    }
    return STATUS_SUCCESS;
}

// Auditing is not instrumented; valid calls validate arguments and return success.
bool has_audit_privilege() {
    auto caller = current_thread_token();
    if (!caller) caller = process_token();
    const auto* tok = as_token(caller.get());
    constexpr ULONG se_audit_privilege = 21;
    return tok && tok->privileges && token_has_privilege(*tok, se_audit_privilege, 0);
}

NTSTATUS probe_audit_unicode_string(uint64_t va, bool required, const char* syscall,
    const char* param) {
    if (!va) {
        if (!required) return STATUS_SUCCESS;
        std::fprintf(stderr, "[ntkernel] %s %s is NULL\n", syscall, param);
        return STATUS_ACCESS_VIOLATION;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(bytes, sizeof(UNICODE_STRING))) {
        std::fprintf(stderr, "[ntkernel] %s %s is unreadable\n", syscall, param);
        return STATUS_ACCESS_VIOLATION;
    }
    UNICODE_STRING us;
    std::memcpy(&us, bytes, sizeof(us));
    if (us.Length && (!us.Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))) {
        std::fprintf(stderr, "[ntkernel] %s %s buffer is unreadable\n", syscall, param);
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPrivilegedServiceAuditAlarm(TrapFrame& tf) {
    std::shared_ptr<NtObject> client;
    if (const NTSTATUS status = query_token(arg_at(tf, 2), client); status != STATUS_SUCCESS) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm invalid client token 0x%08x\n",
            static_cast<unsigned>(status));
        return status;
    }
    const auto* client_tok = as_token(client.get());
    if (client_tok && client_tok->token_type == TOKEN_IMPERSONATION &&
        client_tok->level < SECURITY_IDENTIFICATION) {
        std::fprintf(stderr,
            "[ntkernel] NtPrivilegedServiceAuditAlarm bad impersonation level %u\n",
            static_cast<unsigned>(client_tok->level));
        return STATUS_BAD_IMPERSONATION_LEVEL;
    }
    if (!has_audit_privilege()) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm SeAuditPrivilege not held\n");
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    if (const NTSTATUS status = probe_audit_unicode_string(arg_at(tf, 0), false,
        "NtPrivilegedServiceAuditAlarm", "SubsystemName"); status != STATUS_SUCCESS)
        return status;
    if (const NTSTATUS status = probe_audit_unicode_string(arg_at(tf, 1), false,
        "NtPrivilegedServiceAuditAlarm", "ServiceName"); status != STATUS_SUCCESS)
        return status;

    const auto* privs = reinterpret_cast<const uint8_t*>(arg_at(tf, 3));
    if (!privs) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm Privileges is NULL\n");
        return STATUS_ACCESS_VIOLATION;
    }
    if (reinterpret_cast<uintptr_t>(privs) & 3) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm Privileges misaligned\n");
        return bad_alignment;
    }
    constexpr size_t privilege_set_min = 20; // sizeof(PRIVILEGE_SET)
    if (!readable_user_buffer(privs, privilege_set_min)) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm Privileges is unreadable\n");
        return STATUS_ACCESS_VIOLATION;
    }
    ULONG count = 0;
    std::memcpy(&count, privs, sizeof(count));
    constexpr ULONG privilege_set_max_count = 60;
    if (count > privilege_set_max_count) {
        std::fprintf(stderr, "[ntkernel] NtPrivilegedServiceAuditAlarm invalid privilege count %u\n",
            count);
        return STATUS_INVALID_PARAMETER;
    }
    const size_t privileges_size = 2 * sizeof(ULONG) + sizeof(TokenPrivilege) * size_t{count};
    if (!readable_user_buffer(privs, privileges_size)) {
        std::fprintf(stderr,
            "[ntkernel] NtPrivilegedServiceAuditAlarm Privileges span is unreadable\n");
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAccessCheck(TrapFrame& tf) {
    return access_check("NtAccessCheck", {arg_at(tf, 0), 0, arg_at(tf, 1),
        static_cast<ULONG>(arg_at(tf, 2)), arg_at(tf, 3), arg_at(tf, 4), arg_at(tf, 5),
        arg_at(tf, 6), arg_at(tf, 7)});
}

NTSTATUS sys_NtAccessCheckByType(TrapFrame& tf) {
    if (arg_at(tf, 4) && static_cast<ULONG>(arg_at(tf, 5))) {
        std::fprintf(stderr, "[ntkernel] NtAccessCheckByType object type list not implemented\n");
        return STATUS_NOT_IMPLEMENTED;
    }
    return access_check("NtAccessCheckByType", {arg_at(tf, 0), arg_at(tf, 1), arg_at(tf, 2),
        static_cast<ULONG>(arg_at(tf, 3)), arg_at(tf, 6), arg_at(tf, 7), arg_at(tf, 8),
        arg_at(tf, 9), arg_at(tf, 10)});
}

NTSTATUS access_check_current(const char* name, uint64_t sd_va, uint64_t self_va,
    ULONG desired, uint64_t mapping_va, uint64_t granted_va, uint64_t status_va,
    uint64_t on_close_va) {
    std::shared_ptr<NtObject> client = current_thread_token();
    if (!client) client = process_token();
    const auto* token = as_token(client.get());
    if (token->token_type == TOKEN_IMPERSONATION && token->level < SECURITY_IDENTIFICATION)
        return STATUS_BAD_IMPERSONATION_LEVEL;

    ULONG mapping[4];
    if (!readable_user_buffer(reinterpret_cast<const void*>(mapping_va), sizeof(mapping)))
        return STATUS_ACCESS_VIOLATION;
    std::memcpy(mapping, reinterpret_cast<const void*>(mapping_va), sizeof(mapping));
    if (desired & generic_bits) return generic_not_mapped;
    auto* granted = reinterpret_cast<void*>(granted_va);
    auto* access_status = reinterpret_cast<void*>(status_va);
    auto* on_close = reinterpret_cast<void*>(on_close_va);
    if (!writable_user_buffer(granted, sizeof(ULONG)) ||
        !writable_user_buffer(access_status, sizeof(NTSTATUS)) ||
        !writable_user_buffer(on_close, 1)) return STATUS_ACCESS_VIOLATION;

    SecurityDescriptor sd;
    NTSTATUS status = read_security_descriptor(sd_va, sd);
    if (status != STATUS_SUCCESS) return status;
    const uint8_t* self = nullptr;
    if (self_va && !(self = user_sid(self_va))) return invalid_sid;
    const bool has_sec_priv = token->privileges && token_has_privilege(*token, 8, 0);
    const AccessResult access = evaluate_access(sd, self, desired, mapping, has_sec_priv, token);
    std::memcpy(granted, &access.granted, sizeof(access.granted));
    std::memcpy(access_status, &access.status, sizeof(access.status));
    const uint8_t on_close_value = 0;
    std::memcpy(on_close, &on_close_value, 1);
    if (SyscallTable::instance().trace_enabled()) {
        const uint8_t* first = nullptr;
        if (sd.dacl.data) {
            for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
                if (!first) first = ace_trustee(ace, size);
            });
        }
        std::fprintf(stderr, "[ntkernel][SEC] %s owner=%s ace=%s desired=0x%x granted=0x%x status=0x%08x\n",
            name, sid_text(sd.owner).c_str(), sid_text(first).c_str(), desired, access.granted,
            static_cast<unsigned>(access.status));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAccessCheckAndAuditAlarm(TrapFrame& tf) {
    return access_check_current("NtAccessCheckAndAuditAlarm", arg_at(tf, 4), 0,
        static_cast<ULONG>(arg_at(tf, 5)), arg_at(tf, 6), arg_at(tf, 8), arg_at(tf, 9),
        arg_at(tf, 10));
}

NTSTATUS sys_NtCloseObjectAuditAlarm(TrapFrame& tf) {
    if (!static_cast<BOOLEAN>(arg_at(tf, 2))) return STATUS_SUCCESS;
    if (!has_audit_privilege()) {
        std::fprintf(stderr, "[ntkernel] NtCloseObjectAuditAlarm SeAuditPrivilege not held\n");
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    return probe_audit_unicode_string(arg_at(tf, 0), true,
        "NtCloseObjectAuditAlarm", "SubsystemName");
}

NTSTATUS create_token_common(const TrapFrame& tf) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out || !writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;
    const auto desired = static_cast<ULONG>(arg_at(tf, 1));
    const auto* oa = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const auto type = static_cast<ULONG>(arg_at(tf, 3));
    if (type != TOKEN_PRIMARY && type != TOKEN_IMPERSONATION) return STATUS_INVALID_PARAMETER;
    ULONG level = type == TOKEN_IMPERSONATION ? SECURITY_IMPERSONATION : SECURITY_ANONYMOUS;
    if (oa) {
        ULONG qos_level = SECURITY_ANONYMOUS;
        if (NTSTATUS st = duplicate_level(oa, qos_level); st != STATUS_SUCCESS) return st;
        if (type == TOKEN_IMPERSONATION) level = qos_level;
    }
    ULONG granted = 0;
    if (NTSTATUS st = grant_token_access(desired ? desired : token_all_access, granted);
        st != STATUS_SUCCESS) return st;

    auto tok = std::make_shared<TokenObject>();
    tok->type = NtObjectType::Token;
    tok->name = "\\Token\\Created";
    tok->token_type = type;
    tok->level = level;
    tok->privileges = true;

    const auto* auth_ptr = reinterpret_cast<const uint8_t*>(arg_at(tf, 4));
    if (auth_ptr) {
        if (!readable_user_buffer(auth_ptr, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&tok->auth_id, auth_ptr, sizeof(tok->auth_id));
    }
    const auto* user_ptr = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    if (user_ptr) {
        if (!readable_user_buffer(user_ptr, 8)) return STATUS_ACCESS_VIOLATION;
        uint64_t sid_va = 0;
        std::memcpy(&sid_va, user_ptr, sizeof(sid_va));
        if (sid_va) {
            const uint8_t* sid = user_sid(sid_va);
            if (!sid) return invalid_sid;
            tok->user_sid.assign(sid, sid + sid_size(sid));
        }
    }
    const auto* groups_ptr = reinterpret_cast<const uint8_t*>(arg_at(tf, 7));
    if (groups_ptr) {
        if (!readable_user_buffer(groups_ptr, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
        ULONG gcount = 0;
        std::memcpy(&gcount, groups_ptr, sizeof(gcount));
        if (gcount > 256) return STATUS_INVALID_PARAMETER;
        if (gcount) {
            const size_t entry_bytes = size_t{gcount} * 16;
            if (!readable_user_buffer(groups_ptr, 8 + entry_bytes)) return STATUS_ACCESS_VIOLATION;
            tok->groups.reserve(gcount);
            for (ULONG i = 0; i < gcount; ++i) {
                uint64_t sid_va = 0;
                ULONG attr = 0;
                std::memcpy(&sid_va, groups_ptr + 8 + size_t{i} * 16, sizeof(sid_va));
                std::memcpy(&attr, groups_ptr + 8 + size_t{i} * 16 + 8, sizeof(attr));
                const uint8_t* sid = user_sid(sid_va);
                if (!sid) return invalid_sid;
                TokenGroup g;
                g.sid.assign(sid, sid + sid_size(sid));
                g.attr = attr;
                tok->groups.push_back(std::move(g));
            }
        }
    }
    const auto* privs_ptr = reinterpret_cast<const uint8_t*>(arg_at(tf, 8));
    if (privs_ptr) {
        if (NTSTATUS st = read_privilege_list(privs_ptr, tok->privs); st != STATUS_SUCCESS)
            return st;
    }
    const HANDLE handle = ObjectManager::instance().insert(std::move(tok), granted);
    std::memcpy(out, &handle, sizeof(handle));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAdjustGroupsToken(TrapFrame& tf) {
    const HANDLE tok_h = arg_at(tf, 0);
    const BOOLEAN reset = static_cast<BOOLEAN>(arg_at(tf, 1));
    const auto* new_state = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* prev_state = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    if (tok_h == static_cast<HANDLE>(-4) || tok_h == static_cast<HANDLE>(-5) ||
        tok_h == static_cast<HANDLE>(-6)) return STATUS_ACCESS_DENIED;
    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(tok_h, &granted);
    if (!obj) return STATUS_INVALID_HANDLE;
    auto* tok = as_token(obj.get());
    if (!tok) return wrong_object_type;
    constexpr ULONG TOKEN_ADJUST_GROUPS = 0x0040u;
    if (!(token_rights(granted) & TOKEN_ADJUST_GROUPS)) return STATUS_ACCESS_DENIED;
    if (prev_state && !ret_len) return STATUS_INVALID_PARAMETER;
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;

    constexpr ULONG SE_GROUP_MANDATORY = 0x00000001u;
    constexpr ULONG SE_GROUP_ENABLED_BY_DEFAULT = 0x00000002u;
    constexpr ULONG SE_GROUP_ENABLED = 0x00000004u;
    constexpr NTSTATUS STATUS_CANT_DISABLE_MANDATORY = static_cast<NTSTATUS>(0xC000005Du);

    std::vector<TokenGroup> changed_prev;
    bool not_all_assigned = false;
    struct ReqGroup {
        const uint8_t* sid;
        ULONG attr;
    };
    std::vector<ReqGroup> reqs;
    if (!reset) {
        if (!new_state || !readable_user_buffer(new_state, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
        ULONG count = 0;
        std::memcpy(&count, new_state, sizeof(count));
        if (count > 256) return STATUS_INVALID_PARAMETER;
        if (count && !readable_user_buffer(new_state, 8 + size_t{count} * 16))
            return STATUS_ACCESS_VIOLATION;
        reqs.reserve(count);
        for (ULONG i = 0; i < count; ++i) {
            uint64_t sid_va = 0;
            ULONG attr = 0;
            std::memcpy(&sid_va, new_state + 8 + size_t{i} * 16, sizeof(sid_va));
            std::memcpy(&attr, new_state + 8 + size_t{i} * 16 + 8, sizeof(attr));
            const uint8_t* sid = user_sid(sid_va);
            if (!sid) return invalid_sid;
            reqs.push_back({sid, attr});
        }
    }

    std::lock_guard lk(tok->priv_mu);
    std::vector<TokenGroup> next_groups = tok->groups;
    if (reset) {
        for (auto& g : next_groups) {
            if (g.attr & SE_GROUP_MANDATORY) continue;
            const ULONG want = (g.attr & SE_GROUP_ENABLED_BY_DEFAULT)
                ? (g.attr | SE_GROUP_ENABLED) : (g.attr & ~SE_GROUP_ENABLED);
            if (want != g.attr) {
                changed_prev.push_back(g);
                g.attr = want;
            }
        }
    } else {
        for (const auto& r : reqs) {
            bool found = false;
            for (auto& g : next_groups) {
                if (g.sid.size() >= 8 && same_sid(g.sid.data(), r.sid)) {
                    found = true;
                    if ((g.attr & SE_GROUP_MANDATORY) && !(r.attr & SE_GROUP_ENABLED)) {
                        return STATUS_CANT_DISABLE_MANDATORY;
                    }
                    const ULONG next_attr = (r.attr & SE_GROUP_ENABLED)
                        ? (g.attr | SE_GROUP_ENABLED) : (g.attr & ~SE_GROUP_ENABLED);
                    if (next_attr != g.attr) {
                        changed_prev.push_back(g);
                        g.attr = next_attr;
                    }
                    break;
                }
            }
            if (!found) not_all_assigned = true;
        }
    }

    if (prev_state || ret_len) {
        size_t sid_bytes = 0;
        for (const auto& g : changed_prev) sid_bytes += g.sid.size();
        const ULONG needed = static_cast<ULONG>(8 + changed_prev.size() * 16 + sid_bytes);
        if (prev_state) {
            if (buf_len < needed) {
                if (ret_len) *ret_len = needed;
                return STATUS_BUFFER_TOO_SMALL;
            }
            if (!writable_user_buffer(prev_state, needed)) return STATUS_ACCESS_VIOLATION;
        }
        if (ret_len) *ret_len = needed;
        if (prev_state) {
            std::memset(prev_state, 0, needed);
            const ULONG cnt = static_cast<ULONG>(changed_prev.size());
            std::memcpy(prev_state, &cnt, sizeof(cnt));
            size_t sid_off = 8 + changed_prev.size() * 16;
            for (size_t i = 0; i < changed_prev.size(); ++i) {
                uint64_t sid_va = reinterpret_cast<uint64_t>(prev_state + sid_off);
                std::memcpy(prev_state + sid_off, changed_prev[i].sid.data(), changed_prev[i].sid.size());
                std::memcpy(prev_state + 8 + i * 16, &sid_va, sizeof(sid_va));
                std::memcpy(prev_state + 8 + i * 16 + 8, &changed_prev[i].attr, sizeof(ULONG));
                sid_off += changed_prev[i].sid.size();
            }
        }
    }
    tok->groups = std::move(next_groups);
    return not_all_assigned ? static_cast<NTSTATUS>(0x00000106u) : STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateToken(TrapFrame& tf) {
    return create_token_common(tf);
}

NTSTATUS sys_NtCreateTokenEx(TrapFrame& tf) {
    return create_token_common(tf);
}

NTSTATUS sys_NtAccessCheckByTypeAndAuditAlarm(TrapFrame& tf) {
    if (arg_at(tf, 9) && static_cast<ULONG>(arg_at(tf, 10))) {
        std::fprintf(stderr,
            "[ntkernel] NtAccessCheckByTypeAndAuditAlarm object type list not implemented\n");
        return STATUS_NOT_IMPLEMENTED;
    }
    return access_check_current("NtAccessCheckByTypeAndAuditAlarm", arg_at(tf, 4), arg_at(tf, 5),
        static_cast<ULONG>(arg_at(tf, 6)), arg_at(tf, 11), arg_at(tf, 13), arg_at(tf, 14),
        arg_at(tf, 15));
}

constexpr ULONG owner_info = 0x00000001u;
constexpr ULONG group_info = 0x00000002u;
constexpr ULONG dacl_info = 0x00000004u;
constexpr ULONG sacl_info = 0x00000008u;
constexpr ULONG label_info = 0x00000010u;
constexpr ULONG attribute_info = 0x00000020u;
constexpr ULONG scope_info = 0x00000040u;
constexpr ULONG trust_label_info = 0x00000080u;
constexpr ULONG access_filter_info = 0x00000100u;
constexpr ULONG backup_info = 0x00010000u;
constexpr ULONG security_info_all = 0xF00101FFu;
constexpr USHORT sd_self_relative = 0x8000u;
constexpr USHORT sd_dacl_present = 0x0004u;
constexpr USHORT sd_sacl_present = 0x0010u;

struct SdParts {
    std::vector<uint8_t> owner;
    std::vector<uint8_t> group;
    std::vector<uint8_t> sacl;
    std::vector<uint8_t> dacl;
    bool sacl_present = false;
    bool dacl_present = false;
    USHORT control = 0;
};

bool valid_acl_memory(const uint8_t* data, size_t limit) {
    if (limit < 8 || (data[0] != 2 && data[0] != 4)) return false;
    USHORT size = 0;
    USHORT count = 0;
    std::memcpy(&size, data + 2, sizeof(size));
    std::memcpy(&count, data + 4, sizeof(count));
    if (size < 8 || size > limit) return false;
    size_t offset = 8;
    for (USHORT i = 0; i < count; ++i) {
        if (offset + 4 > size) return false;
        USHORT ace_size = 0;
        std::memcpy(&ace_size, data + offset + 2, sizeof(ace_size));
        if (ace_size < 8 || offset + ace_size > size) return false;
        offset += ace_size;
    }
    return true;
}

NTSTATUS parse_stored_sd_parts(const std::vector<uint8_t>& bytes, SdParts& parts) {
    if (bytes.size() < 20 || bytes[0] != 1) return invalid_security_descr;
    USHORT control = 0;
    std::memcpy(&control, bytes.data() + 2, sizeof(control));
    if (!(control & sd_self_relative)) return invalid_security_descr;
    parts.control = control;
    ULONG offsets[4] = {};
    std::memcpy(offsets, bytes.data() + 4, sizeof(offsets));
    for (int i = 0; i < 4; ++i) {
        if (!offsets[i]) continue;
        if (offsets[i] < 20 || offsets[i] >= bytes.size()) return invalid_security_descr;
        const uint8_t* data = bytes.data() + offsets[i];
        const size_t avail = bytes.size() - offsets[i];
        if (i < 2) {
            if (!valid_sid(data, avail)) return invalid_sid;
            const size_t n = sid_size(data);
            (i == 0 ? parts.owner : parts.group).assign(data, data + n);
        } else {
            if (!valid_acl_memory(data, avail)) return invalid_acl;
            USHORT size = 0;
            std::memcpy(&size, data + 2, sizeof(size));
            (i == 2 ? parts.sacl : parts.dacl).assign(data, data + size);
        }
    }
    parts.sacl_present = (control & sd_sacl_present) || !parts.sacl.empty();
    parts.dacl_present = (control & sd_dacl_present) || !parts.dacl.empty();
    return STATUS_SUCCESS;
}

std::vector<uint8_t> single_ace_acl(const uint8_t* sid, ULONG mask, uint8_t type) {
    const size_t sid_len = sid_size(sid);
    const USHORT ace_size = static_cast<USHORT>(8 + sid_len);
    const USHORT acl_size = static_cast<USHORT>(8 + ace_size);
    std::vector<uint8_t> acl(acl_size, 0);
    acl[0] = 2;
    std::memcpy(acl.data() + 2, &acl_size, sizeof(acl_size));
    const USHORT count = 1;
    std::memcpy(acl.data() + 4, &count, sizeof(count));
    uint8_t* ace = acl.data() + 8;
    ace[0] = type;
    std::memcpy(ace + 2, &ace_size, sizeof(ace_size));
    std::memcpy(ace + 4, &mask, sizeof(mask));
    std::memcpy(ace + 8, sid, sid_len);
    return acl;
}

std::vector<uint8_t> rpc_control_acl() {
    constexpr size_t sid_len = sizeof(sid_system);
    constexpr USHORT ace_size = static_cast<USHORT>(8 + sid_len);
    constexpr USHORT acl_size = static_cast<USHORT>(8 + 2 * ace_size);
    static_assert(ace_size == 20 && acl_size == 48);
    std::vector<uint8_t> acl(acl_size, 0);
    acl[0] = 2;
    std::memcpy(acl.data() + 2, &acl_size, sizeof(acl_size));
    const USHORT count = 2;
    std::memcpy(acl.data() + 4, &count, sizeof(count));
    auto write_ace = [&](size_t offset, uint8_t flags, ULONG mask) {
        uint8_t* ace = acl.data() + offset;
        ace[0] = 0;
        ace[1] = flags;
        std::memcpy(ace + 2, &ace_size, sizeof(ace_size));
        std::memcpy(ace + 4, &mask, sizeof(mask));
        std::memcpy(ace + 8, sid_system, sid_len);
    };
    write_ace(8, 0x00, directory_all_access);
    write_ace(8 + ace_size, 0x09, 0x10000000u); // OBJECT_INHERIT | INHERIT_ONLY, GENERIC_ALL
    return acl;
}

NTSTATUS filter_sacl(const std::vector<uint8_t>& src, const bool (&wanted)[256],
    std::vector<uint8_t>& out) {
    if (src.size() < 8 || !valid_acl_memory(src.data(), src.size())) return invalid_acl;
    USHORT count = 0;
    std::memcpy(&count, src.data() + 4, sizeof(count));
    std::vector<const uint8_t*> aces;
    std::vector<USHORT> sizes;
    size_t total = 8;
    size_t offset = 8;
    for (USHORT i = 0; i < count; ++i) {
        USHORT ace_size = 0;
        std::memcpy(&ace_size, src.data() + offset + 2, sizeof(ace_size));
        if (wanted[src[offset]]) {
            aces.push_back(src.data() + offset);
            sizes.push_back(ace_size);
            total += ace_size;
        }
        offset += ace_size;
    }
    if (total > 0xffff) return invalid_acl;
    out.assign(total, 0);
    out[0] = src[0];
    const USHORT size = static_cast<USHORT>(total);
    const USHORT kept = static_cast<USHORT>(aces.size());
    std::memcpy(out.data() + 2, &size, sizeof(size));
    std::memcpy(out.data() + 4, &kept, sizeof(kept));
    size_t dst = 8;
    for (size_t i = 0; i < aces.size(); ++i) {
        std::memcpy(out.data() + dst, aces[i], sizes[i]);
        dst += sizes[i];
    }
    return STATUS_SUCCESS;
}

std::vector<uint8_t> assemble_sd(const SdParts& parts) {
    size_t total = 20 + parts.owner.size() + parts.group.size();
    if (parts.sacl_present) total += parts.sacl.size();
    if (parts.dacl_present) total += parts.dacl.size();
    std::vector<uint8_t> out(total, 0);
    out[0] = 1;
    USHORT control = static_cast<USHORT>(parts.control | sd_self_relative);
    control = static_cast<USHORT>(control & ~(sd_sacl_present | sd_dacl_present));
    if (parts.sacl_present) control = static_cast<USHORT>(control | sd_sacl_present);
    if (parts.dacl_present) control = static_cast<USHORT>(control | sd_dacl_present);
    std::memcpy(out.data() + 2, &control, sizeof(control));
    ULONG offsets[4] = {};
    ULONG offset = 20;
    auto append = [&](const std::vector<uint8_t>& part, int slot) {
        if (slot < 2) {
            if (part.empty()) return;
        } else if (slot == 2) {
            if (!parts.sacl_present || part.empty()) return;
        } else {
            if (!parts.dacl_present || part.empty()) return;
        }
        offsets[slot] = offset;
        std::memcpy(out.data() + offset, part.data(), part.size());
        offset += static_cast<ULONG>(part.size());
    };
    append(parts.owner, 0);
    append(parts.group, 1);
    append(parts.sacl, 2);
    append(parts.dacl, 3);
    std::memcpy(out.data() + 4, offsets, sizeof(offsets));
    return out;
}

USHORT stored_control_for(USHORT control, bool have_owner, bool have_group, bool have_sacl,
    bool have_dacl) {
    USHORT result = static_cast<USHORT>(control & ~sd_self_relative);
    constexpr USHORT dacl_bits = 0x0004u | 0x0008u | 0x0100u | 0x0400u | 0x1000u;
    constexpr USHORT sacl_bits = 0x0010u | 0x0020u | 0x0200u | 0x0800u | 0x2000u;
    if (!have_dacl) result = static_cast<USHORT>(result & ~dacl_bits);
    if (!have_sacl) result = static_cast<USHORT>(result & ~sacl_bits);
    if (!have_owner) result = static_cast<USHORT>(result & ~0x0001u);
    if (!have_group) result = static_cast<USHORT>(result & ~0x0002u);
    return result;
}

bool caller_has_security_privilege() {
    auto caller = current_thread_token();
    if (!caller) caller = process_token();
    const auto* token = as_token(caller.get());
    return token && token->privileges && token_has_privilege(*token, 8, 0);
}

ULONG query_object_rights(const NtObject* obj, ULONG granted) {
    if (obj && obj->type == NtObjectType::Token) return token_rights(granted);
    if (obj && obj->type == NtObjectType::Directory) return map_directory_access(granted);
    ULONG mapped = granted;
    if (mapped & maximum_allowed) mapped |= 0x001f0003u;
    if (mapped & generic_bits) mapped |= read_control;
    return mapped & ~generic_bits;
}

NTSTATUS sys_NtQuerySecurityObject(TrapFrame& tf) {
    const HANDLE handle = arg_at(tf, 0);
    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(handle, &granted);
    if (!obj) {
        if (handle != NT_CURRENT_PROCESS && handle != NT_CURRENT_THREAD)
            return STATUS_INVALID_HANDLE;
        granted = 0x001f0003u;
    } else if (obj->type == NtObjectType::CmApi) {
        return STATUS_NOT_SUPPORTED;
    }
    const ULONG info = static_cast<ULONG>(arg_at(tf, 1));
    auto* sd = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    const ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* len_needed = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    if (info & ~security_info_all) {
        std::fprintf(stderr, "[ntkernel] NtQuerySecurityObject invalid security info=0x%x\n", info);
        return STATUS_INVALID_PARAMETER;
    }
    const bool rpc = obj && obj->type == NtObjectType::Directory &&
        !strcasecmp(obj->name.c_str(), "\\RPC Control");
    if (rpc && (info & ~0x17u)) {
        std::fprintf(stderr, "[ntkernel] unsupported RPC directory security info=0x%x\n", info);
        return STATUS_NOT_SUPPORTED;
    }
    const ULONG mapped_granted = query_object_rights(obj.get(), granted);
    ULONG required = read_control;
    if (info & (sacl_info | backup_info)) required |= access_system_security;
    if ((mapped_granted & required) != required) return STATUS_ACCESS_DENIED;
    if ((info & (sacl_info | backup_info)) && !caller_has_security_privilege()) {
        std::fprintf(stderr, "[ntkernel] NtQuerySecurityObject SeSecurityPrivilege not held\n");
        return STATUS_PRIVILEGE_NOT_HELD;
    }

    SdParts out_parts;
    if (obj && !obj->security_descriptor.empty()) {
        SdParts src;
        const NTSTATUS parsed = parse_stored_sd_parts(obj->security_descriptor, src);
        if (parsed != STATUS_SUCCESS) return parsed;
        const bool include_owner = (info & (owner_info | backup_info)) != 0;
        const bool include_group = (info & (group_info | backup_info)) != 0;
        const bool include_dacl = (info & (dacl_info | backup_info)) != 0;
        const bool include_full_sacl = (info & (sacl_info | backup_info)) != 0;
        bool wanted[256] = {};
        if (info & label_info) wanted[0x11] = true;
        if (info & attribute_info) wanted[0x12] = true;
        if (info & scope_info) wanted[0x13] = true;
        if (info & trust_label_info) wanted[0x14] = true;
        if (info & access_filter_info) wanted[0x15] = true;
        const bool has_special = (info & (label_info | attribute_info | scope_info |
            trust_label_info | access_filter_info)) != 0;
        const bool include_sacl = include_full_sacl || has_special;
        if (include_owner) out_parts.owner = src.owner;
        if (include_group) out_parts.group = src.group;
        if (include_dacl) {
            out_parts.dacl_present = src.dacl_present;
            out_parts.dacl = src.dacl;
        }
        if (include_sacl) {
            if (include_full_sacl) {
                out_parts.sacl_present = src.sacl_present;
                out_parts.sacl = src.sacl;
            } else if (has_special && src.sacl_present) {
                out_parts.sacl_present = true;
                if (!src.sacl.empty()) {
                    std::vector<uint8_t> filtered;
                    const NTSTATUS status = filter_sacl(src.sacl, wanted, filtered);
                    if (status != STATUS_SUCCESS) return status;
                    out_parts.sacl = std::move(filtered);
                }
            }
        }
        out_parts.control = stored_control_for(src.control, !out_parts.owner.empty(),
            !out_parts.group.empty(), out_parts.sacl_present, out_parts.dacl_present);
    } else if (rpc) {
        // The RPC runtime inherits its endpoint ACL from the object directory. Keep
        // directory rights separate from the generic rights mapped on child ports.
        if (info & owner_info) out_parts.owner.assign(sid_system, sid_system + sizeof(sid_system));
        if (info & group_info) out_parts.group.assign(sid_system, sid_system + sizeof(sid_system));
        if (info & dacl_info) {
            out_parts.dacl_present = true;
            out_parts.dacl = rpc_control_acl();
        }
    } else if (obj && obj->type == NtObjectType::Token) {
        if (info & (attribute_info | scope_info | trust_label_info | access_filter_info)) {
            std::fprintf(stderr,
                "[ntkernel] NtQuerySecurityObject unsupported token security info=0x%x\n", info);
            return STATUS_NOT_SUPPORTED;
        }
        const auto* token = as_token(obj.get());
        const bool include_owner = (info & (owner_info | backup_info)) != 0;
        const bool include_group = (info & (group_info | backup_info)) != 0;
        const bool include_dacl = (info & (dacl_info | backup_info)) != 0;
        const bool include_label = (info & (label_info | sacl_info | backup_info)) != 0;
        if (include_owner) {
            if (token->owner_sid.empty()) {
                out_parts.owner.assign(sid_system, sid_system + sizeof(sid_system));
            } else {
                if (!valid_sid(token->owner_sid.data(), token->owner_sid.size()))
                    return invalid_sid;
                out_parts.owner = token->owner_sid;
            }
        }
        if (include_group) {
            if (token->primary_group_sid.empty()) {
                out_parts.group.assign(sid_system, sid_system + sizeof(sid_system));
            } else {
                if (!valid_sid(token->primary_group_sid.data(), token->primary_group_sid.size()))
                    return invalid_sid;
                out_parts.group = token->primary_group_sid;
            }
        }
        if (include_dacl) {
            out_parts.dacl_present = true;
            if (token->default_dacl.empty()) {
                out_parts.dacl = single_ace_acl(sid_system, token_all_access, 0);
            } else {
                if (!valid_acl_memory(token->default_dacl.data(), token->default_dacl.size()))
                    return invalid_acl;
                out_parts.dacl = token->default_dacl;
            }
        }
        if (include_label) {
            static constexpr uint8_t medium_label[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0};
            const uint8_t* label_sid = medium_label;
            if (!token->integrity_sid.empty()) {
                if (!valid_sid(token->integrity_sid.data(), token->integrity_sid.size()) ||
                    token->integrity_sid[1] != 1 ||
                    std::memcmp(token->integrity_sid.data() + 2, label_authority + 2, 6) != 0)
                    return invalid_sid;
                label_sid = token->integrity_sid.data();
            }
            out_parts.sacl_present = true;
            out_parts.sacl = single_ace_acl(label_sid, 1, 0x11);
        }
    } else {
        if (info & (sacl_info | backup_info | label_info | attribute_info | scope_info |
            trust_label_info | access_filter_info)) {
            const unsigned type = obj ? static_cast<unsigned>(obj->type) : 63u;
            std::fprintf(stderr,
                "[ntkernel] NtQuerySecurityObject unsupported security info=0x%x type=%u\n",
                info, type);
            return STATUS_NOT_SUPPORTED;
        }
        if (info & owner_info) out_parts.owner.assign(sid_system, sid_system + sizeof(sid_system));
        if (info & group_info) out_parts.group.assign(sid_system, sid_system + sizeof(sid_system));
        if (info & dacl_info) {
            constexpr ULONG generic_all_access = 0x001f01ffu;
            out_parts.dacl_present = true;
            out_parts.dacl = single_ace_acl(sid_system, generic_all_access, 0);
        }
    }

    const std::vector<uint8_t> output = assemble_sd(out_parts);
    if (rpc && !len_needed) return STATUS_ACCESS_VIOLATION;
    if (len_needed && !writable_user_buffer(len_needed, sizeof(*len_needed)))
        return STATUS_ACCESS_VIOLATION;
    const ULONG needed = static_cast<ULONG>(output.size());
    if (sd && len >= needed && !writable_user_buffer(sd, needed))
        return STATUS_ACCESS_VIOLATION;
    if (len_needed) *len_needed = needed;
    if (!sd || len < needed) return STATUS_BUFFER_TOO_SMALL;
    std::memcpy(sd, output.data(), needed);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetSecurityObject(TrapFrame& tf) {
    const HANDLE handle = arg_at(tf, 0);
    const ULONG info = static_cast<ULONG>(arg_at(tf, 1));
    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(handle, &granted);
    if (obj && obj->type == NtObjectType::CmApi) return STATUS_NOT_SUPPORTED;
    if (!obj && handle != NT_CURRENT_PROCESS && handle != NT_CURRENT_THREAD) return STATUS_INVALID_HANDLE;
    if (obj && (obj->type == NtObjectType::Token || obj->type == NtObjectType::Event ||
        obj->type == NtObjectType::Key)) {
        if (info & ~security_info_all) {
            std::fprintf(stderr, "[ntkernel] NtSetSecurityObject invalid security info=0x%x\n",
                info);
            return STATUS_INVALID_PARAMETER;
        }
        if (obj->type == NtObjectType::Token) {
            ULONG needed = 0;
            if (info & (dacl_info | attribute_info | 0x20000000u | 0x80000000u))
                needed |= write_dac;
            if (info & (owner_info | group_info | label_info)) needed |= write_owner;
            if (info & (sacl_info | scope_info | 0x10000000u | 0x40000000u))
                needed |= access_system_security;
            if (info & backup_info) needed |= write_dac | write_owner | access_system_security;
            if ((token_rights(granted) & needed) != needed) return STATUS_ACCESS_DENIED;
            return store_security_descriptor(*obj, arg_at(tf, 2));
        }
        return store_security_descriptor(*obj, arg_at(tf, 2));
    }
    if (!readable_user_buffer(reinterpret_cast<const void*>(arg_at(tf, 2)), 20)) return STATUS_ACCESS_VIOLATION;
    static std::atomic<uint64_t> reported{0};
    const unsigned type = obj ? static_cast<unsigned>(obj->type) : 63u;
    const uint64_t bit = uint64_t{1} << (type & 63);
    if (!(reported.fetch_or(bit) & bit)) {
        std::fprintf(stderr, "[ntkernel] NtSetSecurityObject unsupported for object type %u info=0x%x\n",
            type, static_cast<unsigned>(arg_at(tf, 1)));
    }
    return STATUS_NOT_SUPPORTED;
}

struct PackageIdentity {
    bool valid = false;
    std::u16string full_name;
    std::u16string publisher_id;
    std::u16string app_id;
};

std::string sha256_publisher_id(const std::string& pub) {
    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    std::vector<uint8_t> msg;
    msg.reserve(pub.size() * 2 + 72);
    for (unsigned char c : pub) {
        msg.push_back(c);
        msg.push_back(0);
    }
    uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    auto rotr = [](uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); };
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                static_cast<uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    uint64_t top64 = (static_cast<uint64_t>(h[0]) << 32) | h[1];
    static constexpr char alpha[] = "0123456789abcdefghjkmnpqrstvwxyz";
    std::string out(13, '0');
    for (int i = 0; i < 13; ++i) {
        int shift = 59 - i * 5;
        uint32_t idx = (shift >= 0) ? static_cast<uint32_t>((top64 >> shift) & 31u)
            : static_cast<uint32_t>((top64 << (-shift)) & 31u);
        out[static_cast<size_t>(i)] = alpha[idx];
    }
    return out;
}

std::string xml_attr(const std::string& tag, const char* attr) {
    std::string needle = std::string(attr) + "=\"";
    size_t pos = tag.find(needle);
    if (pos == std::string::npos) return {};
    pos += needle.size();
    size_t end = tag.find('"', pos);
    if (end == std::string::npos) return {};
    return tag.substr(pos, end - pos);
}

std::u16string ascii_to_u16(const std::string& s) {
    std::u16string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(c);
    return out;
}

const PackageIdentity& current_package_identity() {
    static PackageIdentity id = [] {
        PackageIdentity res{};
        const auto& exe = kernel_launch_config().target_exe;
        if (exe.empty()) return res;
        std::error_code ec;
        std::filesystem::path dir = std::filesystem::path(exe).parent_path();
        if (dir.empty()) return res;
        std::filesystem::path manifest;
        for (const char* cand : {"AppxManifest.xml", "appxmanifest.xml"}) {
            auto p = dir / cand;
            if (std::filesystem::is_regular_file(p, ec)) {
                manifest = p;
                break;
            }
        }
        if (manifest.empty()) return res;
        std::ifstream ifs(manifest);
        if (!ifs) return res;
        std::string xml((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        auto tag_text = [&](const char* open) -> std::string {
            const size_t olen = std::strlen(open);
            size_t pos = 0;
            while ((pos = xml.find(open, pos)) != std::string::npos) {
                if (pos + olen < xml.size()) {
                    char next = xml[pos + olen];
                    if (next == ' ' || next == '\t' || next == '\r' || next == '\n' || next == '>') {
                        size_t e = xml.find('>', pos);
                        if (e != std::string::npos) return xml.substr(pos, e - pos + 1);
                        return {};
                    }
                }
                pos += olen;
            }
            return {};
        };
        std::string id_tag = tag_text("<Identity");
        std::string app_tag = tag_text("<Application");
        std::string name = xml_attr(id_tag, "Name");
        std::string pub = xml_attr(id_tag, "Publisher");
        std::string ver = xml_attr(id_tag, "Version");
        std::string arch = xml_attr(id_tag, "ProcessorArchitecture");
        std::string resid = xml_attr(id_tag, "ResourceId");
        std::string app_id = xml_attr(app_tag, "Id");
        if (name.empty() || pub.empty() || ver.empty()) return res;
        if (arch.empty()) arch = "neutral";
        if (app_id.empty()) app_id = "App";
        std::string pub_id = sha256_publisher_id(pub);
        std::string full = name + "_" + ver + "_" + arch + "_" + resid + "_" + pub_id;
        res.valid = true;
        res.full_name = ascii_to_u16(full);
        res.publisher_id = ascii_to_u16(pub_id);
        res.app_id = ascii_to_u16(app_id);
        return res;
    }();
    return id;
}

bool ustr_ieq_ascii(const UNICODE_STRING& u, const char* ascii) {
    size_t n = std::strlen(ascii);
    if (u.Length != n * 2 || !u.Buffer) return false;
    if (!readable_user_buffer(reinterpret_cast<const void*>(u.Buffer), u.Length)) return false;
    const auto* w = reinterpret_cast<const uint16_t*>(u.Buffer);
    for (size_t i = 0; i < n; ++i) {
        uint16_t a = w[i];
        uint16_t b = static_cast<unsigned char>(ascii[i]);
        if (a >= 'a' && a <= 'z') a -= 32;
        if (b >= 'a' && b <= 'z') b -= 32;
        if (a != b) return false;
    }
    return true;
}

NTSTATUS write_package_security_attributes(bool want_sysappid, bool want_pkg,
    uint8_t* buf, ULONG buf_len, ULONG* ret_len) {
    constexpr NTSTATUS STATUS_NOT_FOUND = static_cast<NTSTATUS>(0xC0000225u);
    const auto& pkg = current_package_identity();
    if (!pkg.valid) return STATUS_NOT_FOUND;
    const ULONG count = (want_sysappid ? 1u : 0u) + (want_pkg ? 1u : 0u);
    if (count == 0) return STATUS_NOT_FOUND;
    if (!ret_len || !writable_user_buffer(ret_len, sizeof(*ret_len))) return STATUS_ACCESS_VIOLATION;

    struct SecAttrsHdr {
        USHORT version;
        USHORT reserved;
        ULONG count;
        uint64_t entries;
    };
    struct SecAttrV1 {
        UNICODE_STRING name;
        USHORT value_type;
        USHORT reserved;
        ULONG flags;
        ULONG value_count;
        ULONG pad;
        uint64_t values;
    };
    static_assert(sizeof(SecAttrsHdr) == 16 && sizeof(SecAttrV1) == 40);

    auto align8 = [](size_t v) { return (v + 7u) & ~size_t(7u); };
    const std::u16string k_sysappid = u"WIN://SYSAPPID";
    const std::u16string k_pkg = u"WIN://PKG";

    size_t needed = sizeof(SecAttrsHdr) + count * sizeof(SecAttrV1);
    if (want_sysappid) {
        needed = align8(needed) + 3 * sizeof(UNICODE_STRING);
        needed = align8(needed) + (k_sysappid.size() + 1) * 2;
        needed = align8(needed) + (pkg.full_name.size() + 1) * 2;
        needed = align8(needed) + (pkg.publisher_id.size() + 1) * 2;
        needed = align8(needed) + (pkg.app_id.size() + 1) * 2;
    }
    if (want_pkg) {
        needed = align8(needed) + sizeof(uint64_t);
        needed = align8(needed) + (k_pkg.size() + 1) * 2;
    }
    needed = align8(needed);
    ULONG needed_u32 = static_cast<ULONG>(needed);
    if (buf && buf_len >= needed_u32 && !writable_user_buffer(buf, needed_u32))
        return STATUS_ACCESS_VIOLATION;
    std::memcpy(ret_len, &needed_u32, sizeof(needed_u32));
    if (!buf || buf_len < needed_u32) return STATUS_BUFFER_TOO_SMALL;

    std::memset(buf, 0, needed_u32);
    const uint64_t base_va = reinterpret_cast<uint64_t>(buf);
    SecAttrsHdr hdr{1, 0, count, base_va + sizeof(SecAttrsHdr)};
    std::memcpy(buf, &hdr, sizeof(hdr));

    size_t cursor = sizeof(SecAttrsHdr) + count * sizeof(SecAttrV1);
    auto push_u16 = [&](const std::u16string& s, UNICODE_STRING& out) {
        cursor = align8(cursor);
        size_t bytes = s.size() * 2;
        std::memcpy(buf + cursor, s.data(), bytes);
        uint16_t nul = 0;
        std::memcpy(buf + cursor + bytes, &nul, 2);
        out.Length = static_cast<USHORT>(bytes);
        out.MaximumLength = static_cast<USHORT>(bytes + 2);
        out.Buffer = base_va + cursor;
        cursor += bytes + 2;
    };

    ULONG idx = 0;
    if (want_sysappid) {
        SecAttrV1 a{};
        push_u16(k_sysappid, a.name);
        a.value_type = 0x0003u; // TOKEN_SECURITY_ATTRIBUTE_TYPE_STRING
        a.flags = 0x0001u;
        a.value_count = 3;
        cursor = align8(cursor);
        size_t vals_off = cursor;
        a.values = base_va + vals_off;
        cursor += 3 * sizeof(UNICODE_STRING);
        UNICODE_STRING vals[3]{};
        push_u16(pkg.full_name, vals[0]);
        push_u16(pkg.publisher_id, vals[1]);
        push_u16(pkg.app_id, vals[2]);
        std::memcpy(buf + vals_off, vals, sizeof(vals));
        std::memcpy(buf + sizeof(SecAttrsHdr) + idx * sizeof(SecAttrV1), &a, sizeof(a));
        ++idx;
    }
    if (want_pkg) {
        SecAttrV1 a{};
        push_u16(k_pkg, a.name);
        a.value_type = 0x0002u; // TOKEN_SECURITY_ATTRIBUTE_TYPE_UINT64
        a.flags = 0x0001u;
        a.value_count = 1;
        cursor = align8(cursor);
        a.values = base_va + cursor;
        uint64_t pkg_val = 1ULL;
        std::memcpy(buf + cursor, &pkg_val, sizeof(pkg_val));
        cursor += sizeof(pkg_val);
        std::memcpy(buf + sizeof(SecAttrsHdr) + idx * sizeof(SecAttrV1), &a, sizeof(a));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySecurityAttributesToken(TrapFrame& tf) {
    constexpr NTSTATUS STATUS_NOT_FOUND = static_cast<NTSTATUS>(0xC0000225u);
    const HANDLE h = arg_at(tf, 0);
    const NTSTATUS access_st = token_attribute_error(h, STATUS_SUCCESS);
    if (access_st != STATUS_SUCCESS) return access_st;

    const auto& pkg = current_package_identity();
    if (!pkg.valid) return STATUS_NOT_FOUND;

    const auto* attrs_req = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    const ULONG num_req = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    const ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    if (num_req) {
        if (!attrs_req ||
            !readable_user_buffer(attrs_req, size_t{num_req} * sizeof(UNICODE_STRING)))
            return STATUS_ACCESS_VIOLATION;
        for (ULONG i = 0; i < num_req; ++i) {
            UNICODE_STRING u{};
            std::memcpy(&u, attrs_req + i, sizeof(u));
            if (u.Length && (!u.Buffer ||
                !readable_user_buffer(reinterpret_cast<const void*>(u.Buffer), u.Length)))
                return STATUS_ACCESS_VIOLATION;
        }
    }

    bool want_sysappid = (num_req == 0);
    bool want_pkg = (num_req == 0);
    for (ULONG i = 0; i < num_req; ++i) {
        if (ustr_ieq_ascii(attrs_req[i], "WIN://SYSAPPID")) want_sysappid = true;
        else if (ustr_ieq_ascii(attrs_req[i], "WIN://PKG")) want_pkg = true;
    }
    return write_package_security_attributes(want_sysappid, want_pkg, buf, buf_len, ret_len);
}

NTSTATUS sys_NtQueryObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    ULONG granted = 0;
    auto obj = ObjectManager::instance().get(h, &granted);
    if (!obj && h != NT_CURRENT_PROCESS && h != NT_CURRENT_THREAD) {
        return STATUS_INVALID_HANDLE;
    }

    const bool has_grant = obj && (obj->type == NtObjectType::CmApi || has_modeled_privileges(obj.get()));
    if (has_grant) {
        if ((ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))) ||
            (buf && len && !writable_user_buffer(buf, len))) return STATUS_ACCESS_VIOLATION;
    }
    auto check_ret_len = [&]() {
        return !ret_len || writable_user_buffer(ret_len, sizeof(*ret_len));
    };
    if (cls == 0) { // ObjectBasicInformation
        constexpr ULONG kNeeded = 56;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = kNeeded;
        if (!buf || len < kNeeded) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, kNeeded)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, kNeeded);
        uint32_t access = 0x001F0003u, handles = 1, ptrs = 1;
        if (has_grant) {
            access = granted;
            handles = ObjectManager::instance().handle_count(obj.get());
            ptrs = static_cast<uint32_t>(obj.use_count());
        }
        std::memcpy(buf + 4, &access, 4);
        std::memcpy(buf + 8, &handles, 4);
        std::memcpy(buf + 12, &ptrs, 4);
        return STATUS_SUCCESS;
    }

    if (cls == 1) { // ObjectNameInformation
        std::u16string name;
        if (obj && obj->type == NtObjectType::File) {
            name = host_name_wide(obj->file_location().name);
            if (name.size() >= UINT16_MAX / sizeof(char16_t))
                return static_cast<NTSTATUS>(0xC0000106u);
        } else if (obj) {
            name.reserve(obj->name.size());
            for (unsigned char byte : obj->name) name.push_back(byte);
        }
        const ULONG str_bytes = static_cast<ULONG>(name.size() * sizeof(char16_t));
        ULONG needed = static_cast<ULONG>(sizeof(UNICODE_STRING)) + str_bytes + 2;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || len < needed) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, sizeof(UNICODE_STRING));
        auto* us = reinterpret_cast<UNICODE_STRING*>(buf);
        auto* dst = buf + sizeof(UNICODE_STRING);
        std::memcpy(dst, name.c_str(), str_bytes + sizeof(char16_t));
        us->Length = static_cast<USHORT>(str_bytes);
        us->MaximumLength = static_cast<USHORT>(str_bytes + 2);
        us->Buffer = str_bytes ? reinterpret_cast<uint64_t>(dst) : 0;
        return STATUS_SUCCESS;
    }

    if (cls == 2) { // ObjectTypeInformation
        struct OBJECT_TYPE_INFORMATION {
            UNICODE_STRING TypeName;
            ULONG TotalNumberOfObjects;
            ULONG TotalNumberOfHandles;
            ULONG TotalPagedPoolUsage;
            ULONG TotalNonPagedPoolUsage;
            ULONG TotalNamePoolUsage;
            ULONG TotalHandleTableUsage;
            ULONG HighWaterNumberOfObjects;
            ULONG HighWaterNumberOfHandles;
            ULONG HighWaterPagedPoolUsage;
            ULONG HighWaterNonPagedPoolUsage;
            ULONG HighWaterNamePoolUsage;
            ULONG HighWaterHandleTableUsage;
            ULONG InvalidAttributes;
            ULONG GenericMapping[4];
            ULONG ValidAccessMask;
            uint8_t SecurityRequired;
            uint8_t MaintainHandleCount;
            uint8_t TypeIndex;
            int8_t ReservedByte;
            ULONG PoolType;
            ULONG DefaultPagedPoolCharge;
            ULONG DefaultNonPagedPoolCharge;
        };
        static_assert(sizeof(OBJECT_TYPE_INFORMATION) == 0x68);
        const char* type_name = obj ? ObjectManager::type_name(obj->type)
            : (h == NT_CURRENT_PROCESS ? "Process" : "Thread");
        const ULONG name_chars = static_cast<ULONG>(std::strlen(type_name));
        const ULONG name_bytes = name_chars * 2;
        const ULONG needed = sizeof(OBJECT_TYPE_INFORMATION) + name_bytes + 2;
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = needed;
        if (!buf || len < needed) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, sizeof(OBJECT_TYPE_INFORMATION));
        auto* info = reinterpret_cast<OBJECT_TYPE_INFORMATION*>(buf);
        auto* dst = reinterpret_cast<char16_t*>(buf + sizeof(OBJECT_TYPE_INFORMATION));
        for (ULONG i = 0; i < name_chars; ++i)
            dst[i] = static_cast<unsigned char>(type_name[i]);
        dst[name_chars] = 0;
        info->TypeName.Length = static_cast<USHORT>(name_bytes);
        info->TypeName.MaximumLength = static_cast<USHORT>(name_bytes + 2);
        info->TypeName.Buffer = reinterpret_cast<uint64_t>(dst);
        info->TotalNumberOfObjects = 1;
        info->TotalNumberOfHandles = obj ? ObjectManager::instance().handle_count(obj.get()) : 1;
        info->ValidAccessMask = 0x001F0003u;
        return STATUS_SUCCESS;
    }

    if (cls == 4) { // ObjectHandleFlagInformation
        if (!check_ret_len()) return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 2;
        if (!buf || len < 2) return STATUS_INFO_LENGTH_MISMATCH;
        bool inherit = false, protect = false;
        if (!ObjectManager::instance().get_handle_flags(h, inherit, protect))
            return STATUS_INVALID_HANDLE;
        if (!writable_user_buffer(buf, 2)) return STATUS_ACCESS_VIOLATION;
        buf[0] = inherit ? 1 : 0;
        buf[1] = protect ? 1 : 0;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

REGISTER_NT_SYSCALL(NtAccessCheck, 0x0000, sys_NtAccessCheck);
REGISTER_NT_SYSCALL(NtQueryObject, 0x0010, sys_NtQueryObject);
REGISTER_NT_SYSCALL(NtAccessCheckAndAuditAlarm, 0x0029, sys_NtAccessCheckAndAuditAlarm);
REGISTER_NT_SYSCALL(NtCloseObjectAuditAlarm, 0x003B, sys_NtCloseObjectAuditAlarm);
REGISTER_NT_SYSCALL(NtDuplicateObject, 0x003C, sys_NtDuplicateObject);
REGISTER_NT_SYSCALL(NtAdjustPrivilegesToken, 0x0041, sys_NtAdjustPrivilegesToken);
REGISTER_NT_SYSCALL(NtDuplicateToken, 0x0042, sys_NtDuplicateToken);
REGISTER_NT_SYSCALL(NtOpenDirectoryObject, 0x0058, sys_NtOpenDirectoryObject);
REGISTER_NT_SYSCALL(NtAccessCheckByType, 0x0063, sys_NtAccessCheckByType);
REGISTER_NT_SYSCALL(NtAccessCheckByTypeAndAuditAlarm, 0x0059, sys_NtAccessCheckByTypeAndAuditAlarm);
REGISTER_NT_SYSCALL(NtCreateDirectoryObject, 0x00AC, sys_NtCreateDirectoryObject);
REGISTER_NT_SYSCALL(NtCreateDirectoryObjectEx, 0x00AD, sys_NtCreateDirectoryObject);
REGISTER_NT_SYSCALL(NtCreatePrivateNamespace, 0x00BF, sys_NtCreatePrivateNamespace);
REGISTER_NT_SYSCALL(NtAdjustGroupsToken, 0x006C, sys_NtAdjustGroupsToken);
REGISTER_NT_SYSCALL(NtCreateToken, 0x00CD, sys_NtCreateToken);
REGISTER_NT_SYSCALL(NtCreateTokenEx, 0xFFFF, sys_NtCreateTokenEx);
REGISTER_NT_SYSCALL(NtDeletePrivateNamespace, 0x00DD, sys_NtDeletePrivateNamespace);
REGISTER_NT_SYSCALL(NtFilterToken, 0x00ED, sys_NtFilterToken);
REGISTER_NT_SYSCALL(NtOpenSymbolicLinkObject, 0x0125, sys_NtOpenSymbolicLinkObject);
REGISTER_NT_SYSCALL(NtOpenProcessToken, 0x0129, sys_NtOpenProcessToken);
REGISTER_NT_SYSCALL(NtOpenPrivateNamespace, 0x0132, sys_NtOpenPrivateNamespace);
REGISTER_NT_SYSCALL(NtPrivilegeCheck, 0x0142, sys_NtPrivilegeCheck);
REGISTER_NT_SYSCALL(NtPrivilegedServiceAuditAlarm, 0xFFFF, sys_NtPrivilegedServiceAuditAlarm);
REGISTER_NT_SYSCALL(NtQueryDirectoryObject, 0x014E, sys_NtQueryDirectoryObject);
REGISTER_NT_SYSCALL(NtQuerySymbolicLinkObject, 0x0162, sys_NtQuerySymbolicLinkObject);
REGISTER_NT_SYSCALL(NtQuerySecurityAttributesToken, 0x0167, sys_NtQuerySecurityAttributesToken);
REGISTER_NT_SYSCALL(NtQuerySecurityObject, 0x0168, sys_NtQuerySecurityObject);
REGISTER_NT_SYSCALL(NtSetInformationToken, 0x01AD, sys_NtSetInformationToken);
REGISTER_NT_SYSCALL(NtSetSecurityObject, 0x01B9, sys_NtSetSecurityObject);

std::mutex impersonation_mutex;
std::unordered_map<int, std::shared_ptr<NtObject>> impersonation_by_tid;
}

bool caller_has_sid(const uint8_t* sid) {
    std::shared_ptr<NtObject> tok = current_thread_token();
    if (!tok) tok = process_token();
    return token_has_sid(sid, as_token(tok.get()), false, false);
}

std::vector<uint8_t> serialize_caller_sids() {
    std::shared_ptr<NtObject> tok_obj = process_token();
    const auto* tok = as_token(tok_obj.get());
    std::vector<std::vector<uint8_t>> sids;
    if (tok && !tok->user_sid.empty()) {
        sids.push_back(tok->user_sid);
    } else {
        sids.emplace_back(sid_system, sid_system + sizeof(sid_system));
    }
    if (tok && !tok->groups.empty()) {
        std::lock_guard lock(tok->priv_mu);
        for (const auto& g : tok->groups) {
            if (g.sid.empty() || g.sid.size() > 68) continue;
            if ((g.attr & 0x00000010u) || !(g.attr & 0x00000004u)) continue;
            sids.push_back(g.sid);
        }
    } else {
        sids.emplace_back(sid_administrators, sid_administrators + sizeof(sid_administrators));
        sids.emplace_back(sid_everyone, sid_everyone + sizeof(sid_everyone));
        sids.emplace_back(sid_authenticated, sid_authenticated + sizeof(sid_authenticated));
    }
    std::vector<uint8_t> out(4);
    const uint32_t count = static_cast<uint32_t>(sids.size());
    std::memcpy(out.data(), &count, 4);
    for (const auto& s : sids) {
        const uint32_t len = static_cast<uint32_t>(s.size());
        const size_t pos = out.size();
        out.resize(pos + 4 + len);
        std::memcpy(out.data() + pos, &len, 4);
        std::memcpy(out.data() + pos + 4, s.data(), len);
    }
    return out;
}

NTSTATUS check_port_access(uint64_t descriptor) {
    // All processes in the session currently share the same guest user and groups.
    if (!descriptor) return STATUS_SUCCESS;
    SecurityDescriptor sd;
    auto status = read_security_descriptor(descriptor, sd, false);
    if (status != STATUS_SUCCESS) return status;
    constexpr ULONG connect = 1;
    constexpr ULONG mapping[] = {read_control | connect, read_control | connect,
        read_control | connect, 0xf0000 | connect};
    bool supported = true;
    for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
        const auto* sid = ace_trustee(ace, size);
        if (ace[0] > 1 || !sid) supported = false;
        if (SyscallTable::instance().trace_enabled()) {
            ULONG mask;
            std::memcpy(&mask, ace + 4, sizeof(mask));
            std::fprintf(stderr, "[ALPC] port ACE type=%u mask=0x%x sid=%s\n",
                ace[0], mask, sid_text(sid).c_str());
        }
    });
    if (!supported) {
        std::fprintf(stderr, "[ALPC] unsupported port DACL\n");
        return STATUS_NOT_SUPPORTED;
    }
    auto access = evaluate_access(sd, nullptr, connect, mapping, false);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "[ALPC] port access owner=%s dacl=%u sacl=%u blocked=0x%x status=0x%x\n",
            sid_text(sd.owner).c_str(), sd.dacl.count, sd.sacl.count, integrity_blocked(sd, mapping),
            static_cast<ULONG>(access.status));
    }
    return access.status;
}

NTSTATUS set_thread_impersonation(int tid, HANDLE handle) {
    if (!handle) {
        clear_thread_impersonation(tid);
        return STATUS_SUCCESS;
    }
    // pseudo token handles carry query access only
    if (handle == static_cast<HANDLE>(-4) || handle == static_cast<HANDLE>(-5) ||
        handle == static_cast<HANDLE>(-6)) return STATUS_ACCESS_DENIED;
    ULONG granted = 0;
    auto token = ObjectManager::instance().get(handle, &granted);
    if (!token) return STATUS_INVALID_HANDLE;
    const auto* model = as_token(token.get());
    if (!model) return wrong_object_type;
    if (!(token_rights(granted) & token_impersonate)) return STATUS_ACCESS_DENIED;
    if (model->token_type != TOKEN_IMPERSONATION) return STATUS_BAD_TOKEN_TYPE;
    std::lock_guard lock(impersonation_mutex);
    impersonation_by_tid[tid] = std::move(token);
    return STATUS_SUCCESS;
}

std::shared_ptr<NtObject> thread_impersonation(int tid) {
    std::lock_guard lock(impersonation_mutex);
    auto it = impersonation_by_tid.find(tid);
    return it == impersonation_by_tid.end() ? nullptr : it->second;
}

NTSTATUS set_thread_impersonation_model(int tid, ULONG level, bool privileges) {
    if (level > SECURITY_DELEGATION) return STATUS_INVALID_PARAMETER;
    auto token = std::make_shared<TokenObject>();
    token->type = NtObjectType::Token;
    token->name = level == SECURITY_ANONYMOUS ? "\\Token\\Anonymous" : "\\Token\\Impersonation";
    token->token_type = TOKEN_IMPERSONATION;
    token->level = level;
    token->privileges = privileges;
    if (privileges) token->privs = default_system_privileges();
    std::lock_guard lock(impersonation_mutex);
    impersonation_by_tid[tid] = std::move(token);
    return STATUS_SUCCESS;
}

NTSTATUS set_thread_impersonation_from_blob(int tid, ULONG level, const uint8_t* data, size_t len) {
    if (level > SECURITY_DELEGATION) return STATUS_INVALID_PARAMETER;
    auto token = deserialize_token_blob(data, len);
    if (!token) return STATUS_INVALID_PARAMETER;
    token->name = "\\Token\\Impersonation";
    token->token_type = TOKEN_IMPERSONATION;
    token->level = level;
    std::lock_guard lock(impersonation_mutex);
    impersonation_by_tid[tid] = std::move(token);
    return STATUS_SUCCESS;
}

std::vector<uint8_t> serialize_effective_token_blob(int tid) {
    std::shared_ptr<NtObject> tok = tid > 0 ? thread_impersonation(tid) : nullptr;
    if (!tok) tok = process_token();
    const auto* model = as_token(tok.get());
    if (!model) return {};
    return serialize_token_blob(*model, token_all_access);
}

void clear_thread_impersonation(int tid) {
    std::shared_ptr<NtObject> old;
    std::lock_guard lock(impersonation_mutex);
    auto it = impersonation_by_tid.find(tid);
    if (it == impersonation_by_tid.end()) return;
    old = std::move(it->second);
    impersonation_by_tid.erase(it);
}

std::vector<uint8_t> serialize_token_blob(const TokenObject& tok, ULONG granted_access) {
    std::vector<TokenPrivilege> privs;
    {
        std::lock_guard lock(tok.priv_mu);
        privs = tok.privs;
    }
    size_t grp_bytes = 0;
    for (const auto& g : tok.groups) grp_bytes += 8 + g.sid.size();
    SessionTokenWire wire{};
    wire.token_type = tok.token_type;
    wire.level = tok.level;
    wire.flags = (tok.privileges ? 1u : 0u) | (tok.session_reference ? 2u : 0u);
    wire.granted_access = granted_access;
    wire.auth_id = tok.auth_id;
    wire.user_sid_len = static_cast<uint32_t>(tok.user_sid.size());
    wire.priv_count = static_cast<uint32_t>(privs.size());
    wire.group_count = static_cast<uint32_t>(tok.groups.size());
    wire.session_id = tok.session_id;
    wire.mandatory_policy = tok.mandatory_policy;
    wire.origin_id = tok.origin_id;
    std::vector<uint8_t> blob(sizeof(wire) + tok.user_sid.size() +
        sizeof(TokenPrivilege) * privs.size() + grp_bytes + 4 + tok.default_dacl.size() +
        12 + tok.owner_sid.size() + tok.primary_group_sid.size() + tok.integrity_sid.size() + 4);
    std::memcpy(blob.data(), &wire, sizeof(wire));
    size_t off = sizeof(wire);
    if (!tok.user_sid.empty()) {
        std::memcpy(blob.data() + off, tok.user_sid.data(), tok.user_sid.size());
        off += tok.user_sid.size();
    }
    if (!privs.empty()) {
        std::memcpy(blob.data() + off, privs.data(), sizeof(TokenPrivilege) * privs.size());
        off += sizeof(TokenPrivilege) * privs.size();
    }
    for (const auto& g : tok.groups) {
        uint32_t gattr = g.attr;
        uint32_t glen = static_cast<uint32_t>(g.sid.size());
        std::memcpy(blob.data() + off, &gattr, 4);
        std::memcpy(blob.data() + off + 4, &glen, 4);
        off += 8;
        if (glen) {
            std::memcpy(blob.data() + off, g.sid.data(), glen);
            off += glen;
        }
    }
    uint32_t dacl_len = static_cast<uint32_t>(tok.default_dacl.size());
    std::memcpy(blob.data() + off, &dacl_len, 4);
    off += 4;
    if (dacl_len) {
        std::memcpy(blob.data() + off, tok.default_dacl.data(), dacl_len);
        off += dacl_len;
    }
    auto write_sid = [&](const std::vector<uint8_t>& sid) {
        uint32_t len = static_cast<uint32_t>(sid.size());
        std::memcpy(blob.data() + off, &len, 4);
        off += 4;
        if (len) {
            std::memcpy(blob.data() + off, sid.data(), len);
            off += len;
        }
    };
    write_sid(tok.owner_sid);
    write_sid(tok.primary_group_sid);
    write_sid(tok.integrity_sid);
    uint32_t attrs = tok.integrity_attributes;
    std::memcpy(blob.data() + off, &attrs, 4);
    off += 4;
    return blob;
}

std::shared_ptr<TokenObject> deserialize_token_blob(const uint8_t* data, size_t len,
    ULONG* out_granted) {
    if (!data || len < sizeof(SessionTokenWire)) return nullptr;
    SessionTokenWire wire{};
    std::memcpy(&wire, data, sizeof(wire));
    const size_t base_need = sizeof(wire) + wire.user_sid_len +
        sizeof(TokenPrivilege) * size_t{wire.priv_count};
    if (len < base_need || wire.user_sid_len > 128 ||
        wire.priv_count > 128 || wire.group_count > 256) return nullptr;
    auto tok = std::make_shared<TokenObject>();
    tok->type = NtObjectType::Token;
    tok->name = "\\Token\\Process";
    tok->token_type = wire.token_type;
    tok->level = wire.level;
    tok->privileges = (wire.flags & 1u) != 0;
    tok->session_reference = (wire.flags & 2u) != 0;
    tok->auth_id = wire.auth_id;
    tok->session_id = wire.session_id;
    tok->mandatory_policy = wire.mandatory_policy;
    tok->origin_id = wire.origin_id;
    const uint8_t* p = data + sizeof(wire);
    const uint8_t* end = data + len;
    if (wire.user_sid_len) tok->user_sid.assign(p, p + wire.user_sid_len);
    p += wire.user_sid_len;
    if (wire.priv_count) {
        tok->privs.resize(wire.priv_count);
        std::memcpy(tok->privs.data(), p, sizeof(TokenPrivilege) * size_t{wire.priv_count});
        p += sizeof(TokenPrivilege) * size_t{wire.priv_count};
    }
    tok->groups.reserve(wire.group_count);
    for (uint32_t gi = 0; gi < wire.group_count; ++gi) {
        if (static_cast<size_t>(end - p) < 8) return nullptr;
        uint32_t gattr = 0, glen = 0;
        std::memcpy(&gattr, p, 4);
        std::memcpy(&glen, p + 4, 4);
        p += 8;
        if (glen > 128 || static_cast<size_t>(end - p) < glen) return nullptr;
        TokenGroup g;
        g.attr = gattr;
        g.sid.assign(p, p + glen);
        p += glen;
        tok->groups.push_back(std::move(g));
    }
    bool dacl_ok = false;
    if (static_cast<size_t>(end - p) >= 4) {
        uint32_t dacl_len = 0;
        std::memcpy(&dacl_len, p, 4);
        p += 4;
        if (dacl_len <= 4096 && static_cast<size_t>(end - p) >= dacl_len) {
            if (dacl_len) tok->default_dacl.assign(p, p + dacl_len);
            p += dacl_len;
            dacl_ok = true;
        }
    }
    if (dacl_ok && static_cast<size_t>(end - p) >= 16) {
        const uint8_t* q = p;
        auto read_sid = [&](std::vector<uint8_t>& out) {
            if (static_cast<size_t>(end - q) < 4) return false;
            uint32_t len = 0;
            std::memcpy(&len, q, 4);
            q += 4;
            if (len > 128 || static_cast<size_t>(end - q) < len) return false;
            if (len) out.assign(q, q + len);
            q += len;
            return true;
        };
        std::vector<uint8_t> owner, primary, integrity;
        if (read_sid(owner) && read_sid(primary) && read_sid(integrity) &&
            static_cast<size_t>(end - q) >= 4) {
            uint32_t attrs = 0;
            std::memcpy(&attrs, q, 4);
            tok->owner_sid = std::move(owner);
            tok->primary_group_sid = std::move(primary);
            tok->integrity_sid = std::move(integrity);
            tok->integrity_attributes = attrs;
        }
    }
    if (out_granted) *out_granted = wire.granted_access;
    return tok;
}

void init_process_token_from_blob(const uint8_t* data, size_t len) {
    if (auto tok = deserialize_token_blob(data, len)) {
        tok->name = "\\Token\\Process";
        g_initial_process_token = std::move(tok);
    }
}

void link_syscalls_object() {}
}
