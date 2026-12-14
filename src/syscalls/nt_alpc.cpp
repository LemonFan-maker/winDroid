#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"

#include <cstdio>
#include <cstring>
#include <sys/mman.h>

namespace ntkernel {
namespace {
struct PORT_VIEW {
    ULONG Length;
    ULONG Padding0;
    HANDLE SectionHandle;
    ULONG SectionOffset;
    ULONG Padding1;
    SIZE_T ViewSize;
    PVOID ViewBase;
    PVOID ViewRemoteBase;
};

NTSTATUS connect_port_common(TrapFrame& tf, bool is_secure) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* name_ustr = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    auto* client_view = reinterpret_cast<PORT_VIEW*>(arg_at(tf, 3));
    auto* max_msg_len = reinterpret_cast<ULONG*>(arg_at(tf, is_secure ? 6 : 5));
    auto* conn_info = reinterpret_cast<uint8_t*>(arg_at(tf, is_secure ? 7 : 6));
    auto* conn_len = reinterpret_cast<ULONG*>(arg_at(tf, is_secure ? 8 : 7));

    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string port_name = name_ustr ? NtVfs::utf16_to_utf8(*name_ustr) : "";

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [ConnectPort] name='%s' conn_len=%u\n",
            port_name.c_str(), conn_len ? *conn_len : 0u);
    }

    if (client_view && client_view->SectionHandle != 0) {
        auto sec = ObjectManager::instance().get(client_view->SectionHandle);
        if (sec && sec->fd >= 0) {
            size_t sz = client_view->ViewSize ? client_view->ViewSize : 65536;
            void* mapped = ::mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED,
                sec->fd, static_cast<off_t>(client_view->SectionOffset));
            if (mapped != MAP_FAILED) {
                client_view->ViewBase = reinterpret_cast<PVOID>(mapped);
                client_view->ViewRemoteBase = client_view->ViewBase;
                client_view->ViewSize = sz;
            }
        }
    }

    if (max_msg_len) *max_msg_len = 0x1000;

    (void)conn_info;

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = port_name;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtConnectPort(TrapFrame& tf) {
    return connect_port_common(tf, false);
}

NTSTATUS sys_NtSecureConnectPort(TrapFrame& tf) {
    return connect_port_common(tf, true);
}

NTSTATUS sys_NtAlpcConnectPort(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* name_ustr = reinterpret_cast<const UNICODE_STRING*>(arg_at(tf, 1));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string port_name = name_ustr ? NtVfs::utf16_to_utf8(*name_ustr) : "";
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcConnectPort] name='%s'\n", port_name.c_str());
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = port_name;
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRequestWaitReplyPort(TrapFrame& tf) {
    const auto* req = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    auto* rep = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    if (req && rep) {
        uint16_t total_len = 0;
        std::memcpy(&total_len, req + 2, 2);
        if (total_len > 0 && total_len <= 0x1000) {
            std::memcpy(rep, req, total_len);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcSendWaitReceivePort(TrapFrame& tf) {
    const auto* send_msg = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    auto* recv_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    if (send_msg && recv_msg && send_msg != recv_msg) {
        uint16_t total_len = 0;
        std::memcpy(&total_len, send_msg + 2, 2);
        if (total_len > 0 && total_len <= 0x1000) {
            std::memcpy(recv_msg, send_msg, total_len);
        }
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtRequestWaitReplyPort, 0x0022, sys_NtRequestWaitReplyPort);
REGISTER_NT_SYSCALL(NtAlpcSendWaitReceivePort, 0x008A, sys_NtAlpcSendWaitReceivePort);
REGISTER_NT_SYSCALL(NtAlpcConnectPort, 0x007E, sys_NtAlpcConnectPort);
REGISTER_NT_SYSCALL(NtConnectPort, 0x00A4, sys_NtConnectPort);
REGISTER_NT_SYSCALL(NtSecureConnectPort, 0x0195, sys_NtSecureConnectPort);
}

void link_syscalls_alpc() {}
}
