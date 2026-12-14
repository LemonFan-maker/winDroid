#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"

#include <cstring>

namespace ntkernel {
namespace {
NTSTATUS open_key_common(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa || !oa->ObjectName) {
        return STATUS_INVALID_PARAMETER;
    }

    uint32_t parent_hive = 0;
    uint32_t parent_cell = 0;
    if (oa->RootDirectory != 0) {
        auto parent_obj = ObjectManager::instance().get(oa->RootDirectory);
        if (!parent_obj || parent_obj->type != NtObjectType::Key) {
            return STATUS_INVALID_HANDLE;
        }
        parent_hive = parent_obj->key_hive_id;
        parent_cell = parent_obj->key_cell_offset;
    }

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string path = NtVfs::utf16_to_utf8(*ustr);

    uint32_t hive_id = 0;
    uint32_t cell = 0;
    if (!RegistryManager::instance().open_key(parent_hive, parent_cell, path, hive_id, cell)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Key;
    obj->name = path;
    obj->key_hive_id = hive_id;
    obj->key_cell_offset = cell;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenKey(TrapFrame& tf) {
    return open_key_common(tf);
}

NTSTATUS sys_NtOpenKeyEx(TrapFrame& tf) {
    return open_key_common(tf);
}

NTSTATUS sys_NtQueryValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* val_ustr = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) {
        return STATUS_INVALID_HANDLE;
    }

    std::string val_name = val_ustr ? NtVfs::utf16_to_utf8(*val_ustr) : "";
    RegistryValue rv{};
    if (!RegistryManager::instance().query_value(obj->key_hive_id, obj->key_cell_offset, val_name, rv)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (info_cls == 2) {
        const ULONG needed = 12 + static_cast<ULONG>(rv.data.size());
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;

        ULONG hdr[3] = {0, rv.type, static_cast<ULONG>(rv.data.size())};
        std::memcpy(buf, hdr, sizeof(hdr));
        if (!rv.data.empty()) {
            std::memcpy(buf + 12, rv.data.data(), rv.data.size());
        }
        return STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        const ULONG name_bytes = static_cast<ULONG>(rv.name.size() * 2);
        const ULONG data_offset = (20 + name_bytes + 7) & ~7u;
        const ULONG needed = data_offset + static_cast<ULONG>(rv.data.size());
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;

        std::memset(buf, 0, needed);
        ULONG hdr[5] = {0, rv.type, data_offset, static_cast<ULONG>(rv.data.size()), name_bytes};
        std::memcpy(buf, hdr, sizeof(hdr));
        for (size_t i = 0; i < rv.name.size(); ++i) {
            uint16_t ch = static_cast<uint8_t>(rv.name[i]);
            std::memcpy(buf + 20 + i * 2, &ch, 2);
        }
        if (!rv.data.empty()) {
            std::memcpy(buf + data_offset, rv.data.data(), rv.data.size());
        }
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtEnumerateKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG index = static_cast<ULONG>(arg_at(tf, 1));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;

    std::vector<std::string> subkeys;
    RegistryManager::instance().list_subkeys(obj->key_hive_id, obj->key_cell_offset, subkeys);
    if (index >= subkeys.size()) return STATUS_NO_MORE_ENTRIES;

    if (info_cls == 0) {
        const auto& name = subkeys[index];
        const ULONG name_bytes = static_cast<ULONG>(name.size() * 2);
        const ULONG needed = 16 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;

        std::memset(buf, 0, needed);
        std::memcpy(buf + 12, &name_bytes, 4);
        for (size_t i = 0; i < name.size(); ++i) {
            uint16_t ch = static_cast<uint8_t>(name[i]);
            std::memcpy(buf + 16 + i * 2, &ch, 2);
        }
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

REGISTER_NT_SYSCALL(NtOpenKey, 0x0012, sys_NtOpenKey);
REGISTER_NT_SYSCALL(NtQueryValueKey, 0x0017, sys_NtQueryValueKey);
REGISTER_NT_SYSCALL(NtEnumerateKey, 0x0032, sys_NtEnumerateKey);
REGISTER_NT_SYSCALL(NtOpenKeyEx, 0x011A, sys_NtOpenKeyEx);
}

void link_syscalls_registry() {}
}
