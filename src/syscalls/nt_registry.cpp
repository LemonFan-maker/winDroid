#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"

#include <cstdio>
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
    bool ok = RegistryManager::instance().open_key(parent_hive, parent_cell, path, hive_id, cell);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegOpen] root=0x%llx '%s' -> %s\n",
            static_cast<unsigned long long>(oa->RootDirectory),
            path.c_str(), ok ? "OK" : "NOT_FOUND");
    }
    if (!ok) {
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

NTSTATUS write_key_value_info(const RegistryValue& rv,
    ULONG info_cls,
    uint8_t* buf,
    ULONG buf_len,
    ULONG* ret_len) {
    if (info_cls == 0) {
        const ULONG name_bytes = static_cast<ULONG>(rv.name.size() * 2);
        const ULONG needed = 12 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        ULONG hdr[3] = {0, rv.type, name_bytes};
        std::memcpy(buf, hdr, sizeof(hdr));
        for (size_t i = 0; i < rv.name.size(); ++i) {
            uint16_t ch = static_cast<uint8_t>(rv.name[i]);
            std::memcpy(buf + 12 + i * 2, &ch, 2);
        }
        return STATUS_SUCCESS;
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
    return write_key_value_info(rv, info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtEnumerateValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG index = static_cast<ULONG>(arg_at(tf, 1));
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 2));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;

    std::vector<RegistryValue> vals;
    RegistryManager::instance().list_values(obj->key_hive_id, obj->key_cell_offset, vals);
    if (index >= vals.size()) return STATUS_NO_MORE_ENTRIES;

    return write_key_value_info(vals[index], info_cls, buf, buf_len, ret_len);
}

NTSTATUS sys_NtQueryKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;

    if (info_cls == 7) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        ULONG tags = 0;
        std::memcpy(buf, &tags, 4);
        return STATUS_SUCCESS;
    }

    if (info_cls == 2) {
        std::vector<std::string> subkeys;
        std::vector<RegistryValue> vals;
        RegistryManager::instance().list_subkeys(obj->key_hive_id, obj->key_cell_offset, subkeys);
        RegistryManager::instance().list_values(obj->key_hive_id, obj->key_cell_offset, vals);

        ULONG max_sub_len = 0, max_val_name = 0, max_val_data = 0;
        for (const auto& s : subkeys) max_sub_len = std::max<ULONG>(max_sub_len, static_cast<ULONG>(s.size() * 2));
        for (const auto& v : vals) {
            max_val_name = std::max<ULONG>(max_val_name, static_cast<ULONG>(v.name.size() * 2));
            max_val_data = std::max<ULONG>(max_val_data, static_cast<ULONG>(v.data.size()));
        }

        struct KEY_FULL_INFORMATION {
            uint64_t LastWriteTime;
            ULONG TitleIndex;
            ULONG ClassOffset;
            ULONG ClassLength;
            ULONG SubKeys;
            ULONG MaxNameLen;
            ULONG MaxClassLen;
            ULONG Values;
            ULONG MaxValueNameLen;
            ULONG MaxValueDataLen;
            uint16_t Class[1];
        };
        const ULONG needed = sizeof(KEY_FULL_INFORMATION);
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
        KEY_FULL_INFORMATION kfi{};
        kfi.SubKeys = static_cast<ULONG>(subkeys.size());
        kfi.MaxNameLen = max_sub_len;
        kfi.Values = static_cast<ULONG>(vals.size());
        kfi.MaxValueNameLen = max_val_name;
        kfi.MaxValueDataLen = max_val_data;
        std::memcpy(buf, &kfi, sizeof(kfi));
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

NTSTATUS sys_NtSetInformationKey(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtNotifyChangeKey(TrapFrame& tf) {
    HANDLE ev = arg_at(tf, 1);
    return ev ? STATUS_PENDING : STATUS_SUCCESS;
}

struct KEY_VALUE_ENTRY {
    PVOID ValueName;
    ULONG DataLength;
    ULONG DataOffset;
    ULONG Type;
    ULONG Padding;
};

NTSTATUS sys_NtQueryMultipleValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* entries = reinterpret_cast<KEY_VALUE_ENTRY*>(arg_at(tf, 1));
    ULONG entry_cnt = static_cast<ULONG>(arg_at(tf, 2));
    auto* val_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    auto* buf_len_io = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto* req_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;
    if (!entries || !buf_len_io) return STATUS_INVALID_PARAMETER;

    ULONG cap = *buf_len_io;
    ULONG cur = 0;
    bool overflow = false;

    for (ULONG i = 0; i < entry_cnt; ++i) {
        if (!entries[i].ValueName) return STATUS_INVALID_PARAMETER;
        const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(entries[i].ValueName);
        std::string vname = NtVfs::utf16_to_utf8(*ustr);
        RegistryValue rv{};
        if (!RegistryManager::instance().query_value(obj->key_hive_id, obj->key_cell_offset, vname, rv)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        cur = (cur + 3u) & ~3u;
        ULONG dlen = static_cast<ULONG>(rv.data.size());
        entries[i].DataLength = dlen;
        entries[i].DataOffset = cur;
        entries[i].Type = rv.type;
        if (val_buf && cur + dlen <= cap) {
            if (dlen > 0) std::memcpy(val_buf + cur, rv.data.data(), dlen);
        } else {
            overflow = true;
        }
        cur += dlen;
    }
    if (req_len) *req_len = cur;
    if (overflow) return STATUS_BUFFER_OVERFLOW;
    *buf_len_io = cur;
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtQueryMultipleValueKey, 0x0161, sys_NtQueryMultipleValueKey);
REGISTER_NT_SYSCALL(NtOpenKey, 0x0012, sys_NtOpenKey);
REGISTER_NT_SYSCALL(NtEnumerateValueKey, 0x0013, sys_NtEnumerateValueKey);
REGISTER_NT_SYSCALL(NtQueryKey, 0x0016, sys_NtQueryKey);
REGISTER_NT_SYSCALL(NtQueryValueKey, 0x0017, sys_NtQueryValueKey);
REGISTER_NT_SYSCALL(NtEnumerateKey, 0x0032, sys_NtEnumerateKey);
REGISTER_NT_SYSCALL(NtOpenKeyEx, 0x011A, sys_NtOpenKeyEx);
REGISTER_NT_SYSCALL(NtNotifyChangeKey, 0x0123, sys_NtNotifyChangeKey);
REGISTER_NT_SYSCALL(NtSetInformationKey, 0x01AA, sys_NtSetInformationKey);
}

void link_syscalls_registry() {}
}
