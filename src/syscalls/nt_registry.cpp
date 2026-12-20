#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ntkernel {
namespace {
bool extract_key_target(const OBJECT_ATTRIBUTES* oa,
    std::string& out_parent_path,
    uint32_t& out_parent_hive,
    uint32_t& out_parent_cell,
    std::string& out_sub_path) {
    out_parent_path.clear();
    out_parent_hive = 0;
    out_parent_cell = 0;
    out_sub_path.clear();
    if (!oa) return false;

    if (oa->RootDirectory != 0) {
        auto parent_obj = ObjectManager::instance().get(oa->RootDirectory);
        if (!parent_obj || parent_obj->type != NtObjectType::Key) {
            return false;
        }
        out_parent_path = parent_obj->key_path;
        out_parent_hive = parent_obj->key_hive_id;
        out_parent_cell = parent_obj->key_cell_offset;
    }

    if (oa->ObjectName != 0) {
        const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
        out_sub_path = NtVfs::utf16_to_utf8(*ustr);
    } else if (oa->RootDirectory == 0) {
        return false;
    }
    return true;
}

void write_ascii_as_utf16_partial(uint8_t* dst, const std::string& s, ULONG max_bytes) {
    ULONG pos = 0;
    for (size_t i = 0; i < s.size() && pos < max_bytes; ++i) {
        uint8_t b[2] = {static_cast<uint8_t>(s[i]), 0};
        ULONG n = std::min<ULONG>(2, max_bytes - pos);
        std::memcpy(dst + pos, b, n);
        pos += n;
    }
}

std::string leaf_key_name(const NtObject& key) {
    return RegistryManager::instance().key_display_name(
        key.key_path, key.key_hive_id, key.key_cell_offset);
}

NTSTATUS open_key_common(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa) {
        return STATUS_INVALID_PARAMETER;
    }

    std::string parent_path, sub_path;
    uint32_t parent_hive = 0, parent_cell = 0;
    if (!extract_key_target(oa, parent_path, parent_hive, parent_cell, sub_path)) {
        return oa->RootDirectory ? STATUS_INVALID_HANDLE : STATUS_INVALID_PARAMETER;
    }

    std::string full_path;
    uint32_t hive_id = 0, cell = 0;
    bool ok = RegistryManager::instance().open_key_ex(
        parent_path, parent_hive, parent_cell, sub_path, full_path, hive_id, cell);
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegOpen] root=0x%llx '%s' -> %s (%s)\n",
            static_cast<unsigned long long>(oa->RootDirectory),
            sub_path.c_str(), ok ? "OK" : "NOT_FOUND", full_path.c_str());
    }
    if (!ok) {
        if (SyscallTable::instance().trace_enabled() && sub_path == "SecDesc") {
            std::fprintf(stderr, "    [RegOpenChain] lr=0x%llx chain:",
                static_cast<unsigned long long>(tf.x[30]));
            uint64_t fp = tf.x[29];
            for (int i = 0; i < 24; ++i) {
                if (fp < 0x10000ULL || (fp & 7) ||
                    !readable_user_buffer(reinterpret_cast<const void*>(fp), 16)) break;
                const uint64_t next = *reinterpret_cast<const uint64_t*>(fp);
                const uint64_t ret = *reinterpret_cast<const uint64_t*>(fp + 8);
                std::fprintf(stderr, " 0x%llx", static_cast<unsigned long long>(ret));
                if (next <= fp || next - fp > 0x4000000ULL) break;
                fp = next;
            }
            std::fprintf(stderr, "\n");
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Key;
    obj->name = sub_path;
    obj->key_path = full_path;
    obj->key_hive_id = hive_id;
    obj->key_cell_offset = cell;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS create_key_common(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    auto* disp_out = reinterpret_cast<ULONG*>(arg_at(tf, 6));
    if (!handle_out || !oa) {
        return STATUS_INVALID_PARAMETER;
    }

    std::string parent_path, sub_path;
    uint32_t parent_hive = 0, parent_cell = 0;
    if (!extract_key_target(oa, parent_path, parent_hive, parent_cell, sub_path)) {
        return oa->RootDirectory ? STATUS_INVALID_HANDLE : STATUS_INVALID_PARAMETER;
    }

    std::u16string key_class;
    auto* class_us = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 4));
    if (class_us) {
        if (!readable_user_buffer(class_us, sizeof(*class_us))) return STATUS_ACCESS_VIOLATION;
        if (class_us->Length > 0) {
            if (!class_us->Buffer ||
                !readable_user_buffer(reinterpret_cast<const void*>(class_us->Buffer), class_us->Length)) {
                return STATUS_ACCESS_VIOLATION;
            }
            const size_t chars = class_us->Length / 2;
            key_class.resize(chars);
            if (chars) {
                std::memcpy(key_class.data(), reinterpret_cast<const void*>(class_us->Buffer), chars * 2);
            }
        }
    }

    std::string full_path;
    uint32_t hive_id = 0, cell = 0, disposition = 1;
    if (!RegistryManager::instance().create_key_ex(
        parent_path, parent_hive, parent_cell, sub_path, full_path, hive_id, cell, disposition, key_class)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [RegCreate] root=0x%llx '%s' -> FAIL\n",
                static_cast<unsigned long long>(oa->RootDirectory), sub_path.c_str());
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegCreate] root=0x%llx '%s' -> %s disp=%u\n",
            static_cast<unsigned long long>(oa->RootDirectory), sub_path.c_str(),
            full_path.c_str(), disposition);
    }
    if (disp_out) *disp_out = disposition;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Key;
    obj->name = sub_path;
    obj->key_path = full_path;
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

NTSTATUS sys_NtOpenKeyTransacted(TrapFrame& tf) {
    return open_key_common(tf);
}

NTSTATUS sys_NtOpenKeyTransactedEx(TrapFrame& tf) {
    return open_key_common(tf);
}

NTSTATUS sys_NtCreateKey(TrapFrame& tf) {
    return create_key_common(tf);
}

NTSTATUS sys_NtCreateKeyTransacted(TrapFrame& tf) {
    return create_key_common(tf);
}

NTSTATUS sys_NtSetValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* val_ustr = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    ULONG type = static_cast<ULONG>(arg_at(tf, 3));
    const auto* data = reinterpret_cast<const uint8_t*>(arg_at(tf, 4));
    ULONG data_sz = static_cast<ULONG>(arg_at(tf, 5));

    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;

    std::string val_name = val_ustr ? NtVfs::utf16_to_utf8(*val_ustr) : "";
    if (!RegistryManager::instance().set_value(obj->key_path, val_name, type, data, data_sz)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegSet] %s '%s' type=%u len=%u\n",
            obj->key_path.c_str(), val_name.c_str(), type, data_sz);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteValueKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* val_ustr = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;

    std::string val_name = val_ustr ? NtVfs::utf16_to_utf8(*val_ustr) : "";
    if (!RegistryManager::instance().delete_value(
        obj->key_path, obj->key_hive_id, obj->key_cell_offset, val_name)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;
    if (!RegistryManager::instance().delete_key(obj->key_path)) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFlushKey(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Key) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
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
        if (!buf || buf_len < 12) return STATUS_BUFFER_TOO_SMALL;
        ULONG hdr[3] = {0, rv.type, name_bytes};
        std::memcpy(buf, hdr, sizeof(hdr));
        write_ascii_as_utf16_partial(buf + 12, rv.name, buf_len - 12);
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 2) {
        const ULONG needed = 12 + static_cast<ULONG>(rv.data.size());
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 12) return STATUS_BUFFER_TOO_SMALL;
        ULONG hdr[3] = {0, rv.type, static_cast<ULONG>(rv.data.size())};
        std::memcpy(buf, hdr, sizeof(hdr));
        const size_t copy_len = std::min<size_t>(buf_len - 12, rv.data.size());
        if (copy_len > 0) {
            std::memcpy(buf + 12, rv.data.data(), copy_len);
        }
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        const ULONG name_bytes = static_cast<ULONG>(rv.name.size() * 2);
        const ULONG data_offset = (20 + name_bytes + 7) & ~7u;
        const ULONG needed = data_offset + static_cast<ULONG>(rv.data.size());
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 20) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, std::min(buf_len, needed));
        ULONG hdr[5] = {0, rv.type, data_offset, static_cast<ULONG>(rv.data.size()), name_bytes};
        std::memcpy(buf, hdr, sizeof(hdr));
        write_ascii_as_utf16_partial(buf + 20, rv.name, buf_len - 20);
        if (buf_len > data_offset && !rv.data.empty()) {
            const size_t copy_len = std::min<size_t>(buf_len - data_offset, rv.data.size());
            std::memcpy(buf + data_offset, rv.data.data(), copy_len);
        }
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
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
    if (!RegistryManager::instance().query_value_ex(
        obj->key_path, obj->key_hive_id, obj->key_cell_offset, val_name, rv)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "    [RegQuery] %s '%s' -> MISS\n",
                obj->key_path.c_str(), val_name.c_str());
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [RegQuery] %s '%s' type=%u len=%zu\n",
            obj->key_path.c_str(), val_name.c_str(), rv.type, rv.data.size());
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
    RegistryManager::instance().list_values_ex(
        obj->key_path, obj->key_hive_id, obj->key_cell_offset, vals);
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

    if (info_cls == 0) {
        std::string leaf = leaf_key_name(*obj);
        ULONG name_bytes = static_cast<ULONG>(leaf.size() * 2);
        ULONG needed = 16 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 16) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, std::min(buf_len, needed));
        std::memcpy(buf + 12, &name_bytes, 4);
        write_ascii_as_utf16_partial(buf + 16, leaf, buf_len - 16);
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        std::string leaf = leaf_key_name(*obj);
        std::u16string cls = RegistryManager::instance().key_class(
            obj->key_path, obj->key_hive_id, obj->key_cell_offset);
        ULONG name_bytes = static_cast<ULONG>(leaf.size() * 2);
        ULONG cls_bytes = static_cast<ULONG>(cls.size() * 2);
        ULONG needed = 24 + name_bytes + cls_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 24) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, std::min(buf_len, needed));
        ULONG cls_off = cls_bytes ? (24u + name_bytes) : 0xFFFFFFFFu;
        std::memcpy(buf + 12, &cls_off, 4);
        std::memcpy(buf + 16, &cls_bytes, 4);
        std::memcpy(buf + 20, &name_bytes, 4);
        write_ascii_as_utf16_partial(buf + 24, leaf, buf_len - 24);
        if (cls_bytes > 0 && buf_len > 24 + name_bytes) {
            ULONG avail = buf_len - (24 + name_bytes);
            std::memcpy(buf + 24 + name_bytes, cls.data(), std::min(cls_bytes, avail));
        }
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 3) {
        ULONG name_bytes = static_cast<ULONG>(obj->key_path.size() * 2);
        ULONG needed = 4 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        std::memcpy(buf, &name_bytes, 4);
        write_ascii_as_utf16_partial(buf + 4, obj->key_path, buf_len - 4);
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 7) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        ULONG tags = 0;
        std::memcpy(buf, &tags, 4);
        return STATUS_SUCCESS;
    }

    if (info_cls == 2 || info_cls == 4) {
        std::vector<std::string> subkeys;
        std::vector<RegistryValue> vals;
        RegistryManager::instance().list_subkeys_ex(
            obj->key_path, obj->key_hive_id, obj->key_cell_offset, subkeys);
        RegistryManager::instance().list_values_ex(
            obj->key_path, obj->key_hive_id, obj->key_cell_offset, vals);

        ULONG max_sub_len = 0, max_val_name = 0, max_val_data = 0;
        for (const auto& s : subkeys) max_sub_len = std::max<ULONG>(max_sub_len, static_cast<ULONG>(s.size() * 2));
        for (const auto& v : vals) {
            max_val_name = std::max<ULONG>(max_val_name, static_cast<ULONG>(v.name.size() * 2));
            max_val_data = std::max<ULONG>(max_val_data, static_cast<ULONG>(v.data.size()));
        }

        if (info_cls == 4) {
            struct KEY_CACHED_INFORMATION {
                uint64_t LastWriteTime;
                ULONG TitleIndex;
                ULONG SubKeys;
                ULONG MaxNameLen;
                ULONG Values;
                ULONG MaxValueNameLen;
                ULONG MaxValueDataLen;
                ULONG NameLength;
                ULONG Pad;
            };
            const ULONG needed = sizeof(KEY_CACHED_INFORMATION);
            if (ret_len) *ret_len = needed;
            if (!buf || buf_len < needed) return STATUS_BUFFER_TOO_SMALL;
            KEY_CACHED_INFORMATION kci{};
            kci.SubKeys = static_cast<ULONG>(subkeys.size());
            kci.MaxNameLen = max_sub_len;
            kci.Values = static_cast<ULONG>(vals.size());
            kci.MaxValueNameLen = max_val_name;
            kci.MaxValueDataLen = max_val_data;
            kci.NameLength = static_cast<ULONG>(leaf_key_name(*obj).size() * 2);
            std::memcpy(buf, &kci, needed);
            return STATUS_SUCCESS;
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
        std::u16string cls = RegistryManager::instance().key_class(
            obj->key_path, obj->key_hive_id, obj->key_cell_offset);
        const ULONG cls_bytes = static_cast<ULONG>(cls.size() * 2);
        const ULONG needed = 44 + cls_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 44) return STATUS_BUFFER_TOO_SMALL;
        KEY_FULL_INFORMATION kfi{};
        kfi.ClassOffset = cls_bytes ? 44u : 0xFFFFFFFFu;
        kfi.ClassLength = cls_bytes;
        kfi.SubKeys = static_cast<ULONG>(subkeys.size());
        kfi.MaxNameLen = max_sub_len;
        kfi.Values = static_cast<ULONG>(vals.size());
        kfi.MaxValueNameLen = max_val_name;
        kfi.MaxValueDataLen = max_val_data;
        std::memcpy(buf, &kfi, 44);
        if (cls_bytes > 0 && buf_len > 44) {
            std::memcpy(buf + 44, cls.data(), std::min<ULONG>(cls_bytes, buf_len - 44));
        }
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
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
    RegistryManager::instance().list_subkeys_ex(
        obj->key_path, obj->key_hive_id, obj->key_cell_offset, subkeys);
    if (index >= subkeys.size()) return STATUS_NO_MORE_ENTRIES;

    const auto& name = subkeys[index];
    const ULONG name_bytes = static_cast<ULONG>(name.size() * 2);

    if (info_cls == 0) {
        const ULONG needed = 16 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 16) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, std::min(buf_len, needed));
        std::memcpy(buf + 12, &name_bytes, 4);
        write_ascii_as_utf16_partial(buf + 16, name, buf_len - 16);
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (info_cls == 1) {
        const ULONG needed = 24 + name_bytes;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < 24) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, std::min(buf_len, needed));
        ULONG no_cls = 0xFFFFFFFFu;
        std::memcpy(buf + 12, &no_cls, 4);
        std::memcpy(buf + 20, &name_bytes, 4);
        write_ascii_as_utf16_partial(buf + 24, name, buf_len - 24);
        return (buf_len < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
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
        if (!RegistryManager::instance().query_value_ex(
            obj->key_path, obj->key_hive_id, obj->key_cell_offset, vname, rv)) {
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

NTSTATUS sys_NtLoadKeyEx(TrapFrame& tf) {
    auto* target_oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 0));
    auto* source_oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 1));
    uint32_t flags = static_cast<uint32_t>(arg_at(tf, 2));
    auto* root_handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 6));
    auto* io_status = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 7));

    if (!target_oa || !source_oa) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(target_oa, sizeof(*target_oa)) ||
        !readable_user_buffer(source_oa, sizeof(*source_oa))) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (root_handle_out && !writable_user_buffer(root_handle_out, sizeof(*root_handle_out))) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (io_status && !writable_user_buffer(io_status, sizeof(*io_status))) {
        return STATUS_ACCESS_VIOLATION;
    }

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

    std::string parent_path, sub_path;
    uint32_t parent_hive = 0, parent_cell = 0;
    if (!extract_key_target(target_oa, parent_path, parent_hive, parent_cell, sub_path)) {
        return target_oa->RootDirectory ? STATUS_INVALID_HANDLE : STATUS_INVALID_PARAMETER;
    }
    std::string nt_target;
    if (!parent_path.empty()) {
        nt_target = parent_path;
        if (!sub_path.empty()) {
            if (nt_target.back() != '\\') nt_target.push_back('\\');
            nt_target += sub_path;
        }
    } else {
        nt_target = sub_path;
    }
    if (nt_target.empty()) return STATUS_INVALID_PARAMETER;

    if (!source_oa->ObjectName) return STATUS_INVALID_PARAMETER;
    const auto* src_us = reinterpret_cast<const UNICODE_STRING*>(source_oa->ObjectName);
    if (!readable_user_buffer(src_us, sizeof(*src_us))) return STATUS_ACCESS_VIOLATION;
    if (src_us->Length > 0 &&
        (!src_us->Buffer || !readable_user_buffer(reinterpret_cast<const void*>(src_us->Buffer), src_us->Length))) {
        return STATUS_ACCESS_VIOLATION;
    }
    std::string src_nt = NtVfs::utf16_to_utf8(*src_us);
    if (src_nt.empty()) return STATUS_INVALID_PARAMETER;
    if (source_oa->RootDirectory != 0) {
        auto dir_obj = ObjectManager::instance().get(source_oa->RootDirectory);
        if (!dir_obj || dir_obj->type != NtObjectType::File) return STATUS_INVALID_HANDLE;
        std::string base = dir_obj->file_location().name;
        if (!base.empty()) {
            if (base.back() != '\\' && src_nt.front() != '\\') base.push_back('\\');
            base += src_nt;
            src_nt = std::move(base);
        }
    }
    std::string src_host;
    if (!NtVfs::instance().resolve_nt_path(src_nt, src_host)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    std::string full_path;
    uint32_t hive_id = 0, cell = 0;
    bool allow_reuse = (flags & kRegAppHive) != 0;
    auto rc = RegistryManager::instance().load_hive(
        nt_target, src_host, allow_reuse, full_path, hive_id, cell);
    NTSTATUS status = STATUS_SUCCESS;
    if (rc == HiveLoadStatus::NotFound) {
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    } else if (rc == HiveLoadStatus::Corrupt) {
        status = static_cast<NTSTATUS>(0xC000014Cu);
    } else if (rc == HiveLoadStatus::Collision) {
        status = STATUS_OBJECT_NAME_COLLISION;
    }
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
        *root_handle_out = ObjectManager::instance().insert(std::move(obj));
    }
    if (io_status) {
        io_status->Status = STATUS_SUCCESS;
        io_status->Information = 0;
    }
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
}

void link_syscalls_registry() {}
}
