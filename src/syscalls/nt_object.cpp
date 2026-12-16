#include "ntkernel/host_name.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/vm.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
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
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa || !oa->ObjectName) return STATUS_INVALID_PARAMETER;

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string name = NtVfs::utf16_to_utf8(*ustr);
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

    const ULONG bytes = static_cast<ULONG>(obj->link_target.size() * 2);
    if (ret_len) *ret_len = bytes;
    if (!target_out->Buffer || target_out->MaximumLength < bytes) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    auto* dst = reinterpret_cast<uint16_t*>(target_out->Buffer);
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
        {17, 0, 0}, {18, 0, 0}, {19, 0, 0}, {20, 0, def_on}, {21, 0, def_on},
        {22, 0, 0}, {23, 0, def_on}, {25, 0, 0}, {28, 0, 0}, {29, 0, def_on},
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

std::shared_ptr<NtObject> process_token() {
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
    HANDLE src_h = arg_at(tf, 1);
    auto* dst_out = reinterpret_cast<HANDLE*>(arg_at(tf, 3));
    if (!dst_out) return STATUS_INVALID_PARAMETER;

    if (src_h == NT_CURRENT_THREAD) {
        if (arg_at(tf, 0) != NT_CURRENT_PROCESS || arg_at(tf, 2) != NT_CURRENT_PROCESS)
            return STATUS_NOT_SUPPORTED;
        auto current = current_guest_thread_object();
        if (!current) return STATUS_INVALID_HANDLE;
        constexpr ULONG thread_access = 0x001fffffu;
        const ULONG access = (arg_at(tf, 6) & 2) ? thread_access
            : static_cast<ULONG>(arg_at(tf, 4)) & thread_access;
        *dst_out = ObjectManager::instance().insert(std::move(current), access);
        return STATUS_SUCCESS;
    }
    if (src_h == NT_CURRENT_PROCESS) {
        auto pseudo = std::make_shared<NtObject>();
        pseudo->type = NtObjectType::Process;
        pseudo->name = "\\Process\\Self";
        *dst_out = ObjectManager::instance().insert(std::move(pseudo));
        return STATUS_SUCCESS;
    }
    auto obj = ObjectManager::instance().get(src_h);
    if (!obj) return STATUS_INVALID_HANDLE;
    const bool local = arg_at(tf, 0) == NT_CURRENT_PROCESS && arg_at(tf, 2) == NT_CURRENT_PROCESS;
    const auto options = static_cast<ULONG>(arg_at(tf, 6));
    if (obj->type == NtObjectType::AlpcPort && (!local || options != 2)) return STATUS_NOT_SUPPORTED;
    if (obj->type == NtObjectType::CmApi || has_modeled_privileges(obj.get())) {
        if (!local || (options & ~2u) || static_cast<ULONG>(arg_at(tf, 5))) return STATUS_NOT_SUPPORTED;
        if (!writable_user_buffer(dst_out, sizeof(*dst_out))) return STATUS_ACCESS_VIOLATION;
    }
    const ULONG mask = (arg_at(tf, 6) & 2) ? ~0u : static_cast<ULONG>(arg_at(tf, 4));
    HANDLE copy = ObjectManager::instance().duplicate(src_h, mask);
    if (!copy) return STATUS_INVALID_HANDLE;
    *dst_out = copy;
    return STATUS_SUCCESS;
}

NTSTATUS open_process_token(const TrapFrame& tf, size_t out_index, ULONG flags) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, out_index));
    if (!out) return STATUS_INVALID_PARAMETER;
    const HANDLE process = arg_at(tf, 0);
    const auto requested = static_cast<ULONG>(arg_at(tf, 1));
    const bool modeled = process == NT_CURRENT_PROCESS &&
        !flags && !(requested & ~token_all_access);
    if (requested & token_adjust_privileges) {
        if (process != NT_CURRENT_PROCESS) {
            auto obj = ObjectManager::instance().get(process);
            if (!obj) return STATUS_INVALID_HANDLE;
            if (obj->type != NtObjectType::Process) return wrong_object_type;
        }
        if (!modeled) return STATUS_NOT_SUPPORTED;
    }
    if (modeled && !writable_user_buffer(out, sizeof(*out))) return STATUS_ACCESS_VIOLATION;
    std::shared_ptr<NtObject> obj;
    if (modeled) {
        obj = process_token();
    } else {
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
        std::memcpy(length, &needed, sizeof(needed));
        if (static_cast<ULONG>(arg_at(tf, 3)) < needed) return STATUS_BUFFER_TOO_SMALL;
        if (!writable_user_buffer(previous, needed)) return STATUS_ACCESS_VIOLATION;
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

NTSTATUS sys_NtQueryInformationToken(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (info_cls == 3) return query_token_privileges(tf);

    if (info_cls == 39) {
        const HANDLE h = arg_at(tf, 0);
        if (h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-6))
            return token_attribute_error(h, STATUS_NOT_SUPPORTED);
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

    if (info_cls == 1 || (info_cls >= 4 && info_cls <= 6) ||
        info_cls == 25 || info_cls == 41) {
        const HANDLE h = arg_at(tf, 0);
        if (info_cls != 1 && h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-6)) {
            auto token = ObjectManager::instance().get(h);
            if (!token || token->type != NtObjectType::Token) return STATUS_INVALID_HANDLE;
        }
        const bool integrity = info_cls == 25;
        const bool dacl = info_cls == 6;
        const bool trust = info_cls == 41;
        const ULONG header = info_cls == 1 || integrity ? 16 : 8;
        constexpr USHORT sid_size = 12;
        constexpr USHORT ace_size = 8 + sid_size;
        constexpr USHORT acl_size = 8 + ace_size;
        const ULONG needed = header + (trust ? 0 : dacl ? acl_size : sid_size);
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, needed);
        if (trust) return STATUS_SUCCESS; // No trust SID
        auto* sid = buf + header;
        const uint64_t ptr = reinterpret_cast<uint64_t>(sid);
        std::memcpy(buf, &ptr, sizeof(ptr));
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
        if (integrity) buf[8] = 0x60; // medium integrity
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
        uint32_t auth_id = 0x3E7;
        const ULONG level = impersonation ? token->level : 0;
        std::memcpy(buf + 0, &tok_id, 4);
        std::memcpy(buf + 8, &auth_id, 4);
        std::memcpy(buf + 24, &token->token_type, 4);
        std::memcpy(buf + 28, &level, 4);
        return STATUS_SUCCESS;
    }

    if (info_cls == 44) {
        if (ret_len) *ret_len = 16;
        if (!buf || buf_len < 16) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, 16);
        return STATUS_SUCCESS;
    }

    if (info_cls == 12 || info_cls == 18 || info_cls == 20 || info_cls == 26 ||
        info_cls == 27 || info_cls == 29 || info_cls == 34 || info_cls == 42 || info_cls == 46) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        ULONG val = (info_cls == 12 || info_cls == 18) ? 1u : 0u;
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS open_thread_token(const TrapFrame& tf, size_t out_index) {
    int tid = 0;
    NTSTATUS status = guest_thread_tid(arg_at(tf, 0), tid);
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

REGISTER_NT_SYSCALL(NtQueryInformationToken, 0x0021, sys_NtQueryInformationToken);
REGISTER_NT_SYSCALL(NtOpenThreadToken, 0x0024, sys_NtOpenThreadToken);
REGISTER_NT_SYSCALL(NtOpenThreadTokenEx, 0x002F, sys_NtOpenThreadTokenEx);
REGISTER_NT_SYSCALL(NtOpenProcessTokenEx, 0x0030, sys_NtOpenProcessTokenEx);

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

constexpr NTSTATUS unknown_revision = static_cast<NTSTATUS>(0xc0000058u);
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
bool token_has_sid(const uint8_t* sid) {
    for (const uint8_t* own : {sid_system, sid_everyone, sid_authenticated, sid_administrators}) {
        if (same_sid(sid, own)) return true;
    }
    return false;
}

const uint8_t* user_sid(uint64_t va) {
    const auto* sid = reinterpret_cast<const uint8_t*>(va);
    if (!readable_user_buffer(sid, 8) || sid[0] != 1 || sid[1] > 15) return nullptr;
    return readable_user_buffer(sid, sid_size(sid)) ? sid : nullptr;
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

NTSTATUS read_security_descriptor(uint64_t va, SecurityDescriptor& sd) {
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
    if (!owner || !group) return invalid_security_descr;
    sd.owner = user_sid(owner);
    sd.group = user_sid(group);
    if (!sd.owner || !sd.group) return invalid_security_descr;
    sd.dacl_present = control & 0x0004;
    if (sd.dacl_present && dacl) {
        const NTSTATUS status = read_acl(dacl, sd.dacl);
        if (status != STATUS_SUCCESS) return status;
    }
    if ((control & 0x0010) && sacl) return read_acl(sacl, sd.sacl);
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
    const ULONG (&mapping)[4], bool has_security_priv) {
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
        const bool owner = token_has_sid(sd.owner);
        if (owner && !owner_rights) allowed = read_control | write_dac;
        ULONG denied = 0;
        for_each_ace(sd.dacl, [&](const uint8_t* ace, USHORT size) {
            const uint8_t* sid = ace_trustee(ace, size);
            if (!sid) return;
            const bool match = token_has_sid(sid) ||
                (owner && same_sid(sid, sid_owner_rights)) ||
                (self && same_sid(sid, sid_principal_self) && token_has_sid(self));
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
    const AccessResult access = evaluate_access(sd, self, a.desired, mapping, has_sec_priv);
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

// no object keeps a security descriptor yet
NTSTATUS sys_NtSetSecurityObject(TrapFrame& tf) {
    const HANDLE handle = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(handle);
    if (obj && obj->type == NtObjectType::CmApi) return STATUS_NOT_SUPPORTED;
    if (!obj && handle != NT_CURRENT_PROCESS && handle != NT_CURRENT_THREAD) return STATUS_INVALID_HANDLE;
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

NTSTATUS sys_NtQuerySecurityAttributesToken(TrapFrame& tf) {
    constexpr NTSTATUS STATUS_NOT_FOUND = static_cast<NTSTATUS>(0xC0000225u);
    return token_attribute_error(arg_at(tf, 0), STATUS_NOT_FOUND);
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
    if (cls == 0) { // ObjectBasicInformation
        constexpr ULONG kNeeded = 56;
        if (ret_len) *ret_len = kNeeded;
        if (!buf || len < kNeeded) return STATUS_INFO_LENGTH_MISMATCH;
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
        if (ret_len) *ret_len = needed;
        if (!buf || len < needed) return STATUS_INFO_LENGTH_MISMATCH;
        std::memset(buf, 0, sizeof(UNICODE_STRING));
        auto* us = reinterpret_cast<UNICODE_STRING*>(buf);
        auto* dst = buf + sizeof(UNICODE_STRING);
        std::memcpy(dst, name.c_str(), str_bytes + sizeof(char16_t));
        us->Length = static_cast<USHORT>(str_bytes);
        us->MaximumLength = static_cast<USHORT>(str_bytes + 2);
        us->Buffer = str_bytes ? reinterpret_cast<uint64_t>(dst) : 0;
        return STATUS_SUCCESS;
    }

    if (cls == 4) { // ObjectHandleFlagInformation
        if (ret_len) *ret_len = 2;
        if (!buf || len < 2) return STATUS_INFO_LENGTH_MISMATCH;
        buf[0] = 0;
        buf[1] = 0;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

REGISTER_NT_SYSCALL(NtAccessCheck, 0x0000, sys_NtAccessCheck);
REGISTER_NT_SYSCALL(NtQueryObject, 0x0010, sys_NtQueryObject);
REGISTER_NT_SYSCALL(NtDuplicateObject, 0x003C, sys_NtDuplicateObject);
REGISTER_NT_SYSCALL(NtAdjustPrivilegesToken, 0x0041, sys_NtAdjustPrivilegesToken);
REGISTER_NT_SYSCALL(NtDuplicateToken, 0x0042, sys_NtDuplicateToken);
REGISTER_NT_SYSCALL(NtOpenDirectoryObject, 0x0058, sys_NtOpenDirectoryObject);
REGISTER_NT_SYSCALL(NtAccessCheckByType, 0x0063, sys_NtAccessCheckByType);
REGISTER_NT_SYSCALL(NtOpenSymbolicLinkObject, 0x0125, sys_NtOpenSymbolicLinkObject);
REGISTER_NT_SYSCALL(NtOpenProcessToken, 0x0129, sys_NtOpenProcessToken);
REGISTER_NT_SYSCALL(NtPrivilegeCheck, 0x0142, sys_NtPrivilegeCheck);
REGISTER_NT_SYSCALL(NtQueryDirectoryObject, 0x014E, sys_NtQueryDirectoryObject);
REGISTER_NT_SYSCALL(NtQuerySymbolicLinkObject, 0x0162, sys_NtQuerySymbolicLinkObject);
REGISTER_NT_SYSCALL(NtQuerySecurityAttributesToken, 0x0167, sys_NtQuerySecurityAttributesToken);
REGISTER_NT_SYSCALL(NtSetSecurityObject, 0x01B9, sys_NtSetSecurityObject);

std::mutex impersonation_mutex;
std::unordered_map<int, std::shared_ptr<NtObject>> impersonation_by_tid;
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

void clear_thread_impersonation(int tid) {
    std::shared_ptr<NtObject> old;
    std::lock_guard lock(impersonation_mutex);
    auto it = impersonation_by_tid.find(tid);
    if (it == impersonation_by_tid.end()) return;
    old = std::move(it->second);
    impersonation_by_tid.erase(it);
}

void link_syscalls_object() {}
}
