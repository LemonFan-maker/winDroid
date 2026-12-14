#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace ntkernel {
namespace {
NTSTATUS sys_NtOpenDirectoryObject(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 2));
    if (!handle_out || !oa || !oa->ObjectName) return STATUS_INVALID_PARAMETER;

    const auto* ustr = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    std::string name = NtVfs::utf16_to_utf8(*ustr);

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = name;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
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

NTSTATUS sys_NtDuplicateObject(TrapFrame& tf) {
    HANDLE src_h = arg_at(tf, 1);
    auto* dst_out = reinterpret_cast<HANDLE*>(arg_at(tf, 3));
    if (!dst_out) return STATUS_INVALID_PARAMETER;

    if (src_h == NT_CURRENT_PROCESS || src_h == NT_CURRENT_THREAD) {
        *dst_out = src_h;
        return STATUS_SUCCESS;
    }
    auto obj = ObjectManager::instance().get(src_h);
    if (!obj) return STATUS_INVALID_HANDLE;
    *dst_out = ObjectManager::instance().insert(obj);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenProcessTokenEx(TrapFrame& tf) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 3));
    if (!out) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Token;
    obj->name = "\\Token\\Process";
    *out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenProcessToken(TrapFrame& tf) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 2));
    if (!out) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Token;
    obj->name = "\\Token\\Process";
    *out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationToken(TrapFrame& tf) {
    ULONG info_cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (info_cls == 20) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        ULONG val = 0;
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    if (info_cls == 29) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_BUFFER_TOO_SMALL;
        ULONG val = 0;
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtOpenThreadToken(TrapFrame& /*tf*/) {
    return static_cast<NTSTATUS>(0xC000007Cu);
}

NTSTATUS sys_NtOpenThreadTokenEx(TrapFrame& /*tf*/) {
    return static_cast<NTSTATUS>(0xC000007Cu);
}

REGISTER_NT_SYSCALL(NtQueryInformationToken, 0x0021, sys_NtQueryInformationToken);
REGISTER_NT_SYSCALL(NtOpenThreadToken, 0x0024, sys_NtOpenThreadToken);
REGISTER_NT_SYSCALL(NtOpenThreadTokenEx, 0x002F, sys_NtOpenThreadTokenEx);
REGISTER_NT_SYSCALL(NtOpenProcessTokenEx, 0x0030, sys_NtOpenProcessTokenEx);
REGISTER_NT_SYSCALL(NtDuplicateObject, 0x003C, sys_NtDuplicateObject);
REGISTER_NT_SYSCALL(NtOpenDirectoryObject, 0x0058, sys_NtOpenDirectoryObject);
REGISTER_NT_SYSCALL(NtOpenSymbolicLinkObject, 0x0125, sys_NtOpenSymbolicLinkObject);
REGISTER_NT_SYSCALL(NtOpenProcessToken, 0x0129, sys_NtOpenProcessToken);
REGISTER_NT_SYSCALL(NtQuerySymbolicLinkObject, 0x0162, sys_NtQuerySymbolicLinkObject);
}

void link_syscalls_object() {}
}
