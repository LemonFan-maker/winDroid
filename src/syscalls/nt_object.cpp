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
        auto pseudo = std::make_shared<NtObject>();
        pseudo->type = (src_h == NT_CURRENT_PROCESS) ? NtObjectType::Process : NtObjectType::Thread;
        pseudo->name = (src_h == NT_CURRENT_PROCESS) ? "\\Process\\Self" : "\\Thread\\Self";
        *dst_out = ObjectManager::instance().insert(std::move(pseudo));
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

    if (info_cls == 1 || info_cls == 25) {
        const bool integrity = info_cls == 25;
        if (integrity) {
            const HANDLE h = arg_at(tf, 0);
            auto token = ObjectManager::instance().get(h);
            if (h != static_cast<HANDLE>(-4) && h != static_cast<HANDLE>(-6) &&
                (!token || token->type != NtObjectType::Token))
                return STATUS_INVALID_HANDLE;
        }
        constexpr ULONG kNeeded = 28;
        if (ret_len) *ret_len = kNeeded;
        if (!buf || buf_len < kNeeded) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, kNeeded);
        uint64_t sid_ptr = reinterpret_cast<uint64_t>(buf + 16);
        std::memcpy(buf + 0, &sid_ptr, 8);
        if (integrity) buf[8] = 0x60; // medium integrity
        buf[16] = 1;
        buf[17] = 1;
        buf[23] = integrity ? 16 : 5;
        uint32_t subauth = integrity ? 0x2000 : 18;
        std::memcpy(buf + 24, &subauth, 4);
        return STATUS_SUCCESS;
    }

    if (info_cls == 10) {
        constexpr ULONG kNeeded = 56;
        if (ret_len) *ret_len = kNeeded;
        if (!buf || buf_len < kNeeded) return STATUS_BUFFER_TOO_SMALL;
        std::memset(buf, 0, kNeeded);
        uint32_t tok_id = 1;
        uint32_t auth_id = 0x3E7;
        uint32_t tok_type = 1;
        std::memcpy(buf + 0, &tok_id, 4);
        std::memcpy(buf + 8, &auth_id, 4);
        std::memcpy(buf + 24, &tok_type, 4);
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

NTSTATUS sys_NtAccessCheck(TrapFrame& tf) {
    auto* granted = reinterpret_cast<ULONG*>(arg_at(tf, 6));
    auto* status = reinterpret_cast<NTSTATUS*>(arg_at(tf, 7));
    ULONG desired = static_cast<ULONG>(arg_at(tf, 2));
    if (granted) *granted = desired;
    if (status) *status = STATUS_SUCCESS;
    return STATUS_SUCCESS;
}
NTSTATUS sys_NtQuerySecurityAttributesToken(TrapFrame& /*tf*/) {
    return static_cast<NTSTATUS>(0xC0000225u);
}

NTSTATUS sys_NtQueryObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj && h != NT_CURRENT_PROCESS && h != NT_CURRENT_THREAD) {
        return STATUS_INVALID_HANDLE;
    }

    if (cls == 0) { // ObjectBasicInformation
        constexpr ULONG kNeeded = 56;
        if (ret_len) *ret_len = kNeeded;
        if (!buf || len < kNeeded) return STATUS_INFO_LENGTH_MISMATCH;
        std::memset(buf, 0, kNeeded);
        uint32_t access = 0x001F0003u, handles = 1, ptrs = 1;
        std::memcpy(buf + 4, &access, 4);
        std::memcpy(buf + 8, &handles, 4);
        std::memcpy(buf + 12, &ptrs, 4);
        return STATUS_SUCCESS;
    }

    if (cls == 1) { // ObjectNameInformation
        const std::string& nm = obj ? obj->name : std::string{};
        ULONG str_bytes = static_cast<ULONG>(nm.size() * 2);
        ULONG needed = static_cast<ULONG>(sizeof(UNICODE_STRING)) + str_bytes + 2;
        if (ret_len) *ret_len = needed;
        if (!buf || len < needed) return STATUS_INFO_LENGTH_MISMATCH;
        std::memset(buf, 0, needed);
        auto* us = reinterpret_cast<UNICODE_STRING*>(buf);
        auto* dst = reinterpret_cast<uint16_t*>(buf + sizeof(UNICODE_STRING));
        for (size_t i = 0; i < nm.size(); ++i) dst[i] = static_cast<uint8_t>(nm[i]);
        dst[nm.size()] = 0;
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
REGISTER_NT_SYSCALL(NtQuerySecurityAttributesToken, 0x0167, sys_NtQuerySecurityAttributesToken);
REGISTER_NT_SYSCALL(NtDuplicateObject, 0x003C, sys_NtDuplicateObject);
REGISTER_NT_SYSCALL(NtOpenDirectoryObject, 0x0058, sys_NtOpenDirectoryObject);
REGISTER_NT_SYSCALL(NtOpenSymbolicLinkObject, 0x0125, sys_NtOpenSymbolicLinkObject);
REGISTER_NT_SYSCALL(NtOpenProcessToken, 0x0129, sys_NtOpenProcessToken);
REGISTER_NT_SYSCALL(NtQuerySymbolicLinkObject, 0x0162, sys_NtQuerySymbolicLinkObject);
}

void link_syscalls_object() {}
}
