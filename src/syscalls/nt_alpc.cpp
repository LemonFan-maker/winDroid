#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/win32k.hpp"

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

    if (conn_info && conn_len && *conn_len >= 0x30 && port_name.find("ApiPort") != std::string::npos) {
        constexpr uint64_t kSrvBase = 0x7F000000ULL;
        uint64_t shared_base = kSrvBase;
        uint64_t static_data = kSrvBase + 0x0000ULL;
        uint64_t srv_pid = 4;
        uint32_t ok_status = 0;
        std::memcpy(conn_info + 0x00, &shared_base, 8);
        std::memcpy(conn_info + 0x08, &static_data, 8);
        std::memcpy(conn_info + 0x10, &srv_pid, 8);
        std::memcpy(conn_info + 0x24, &ok_status, 4);
    }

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
    auto* send_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    auto* recv_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 4));

    if (send_msg) {
        uint16_t data_len = 0;
        uint16_t total_len = 0;
        std::memcpy(&data_len, send_msg + 0, 2);
        std::memcpy(&total_len, send_msg + 2, 2);

        if (total_len >= 0x54) {
            uint32_t api_num = 0;
            uint32_t dll_idx = 0;
            uint64_t conn_ptr = 0;
            uint32_t conn_len = 0;
            std::memcpy(&api_num, send_msg + 0x30, 4);
            std::memcpy(&dll_idx, send_msg + 0x40, 4);
            std::memcpy(&conn_ptr, send_msg + 0x48, 8);
            std::memcpy(&conn_len, send_msg + 0x50, 4);

            if (SyscallTable::instance().trace_enabled()) {
                std::fprintf(stderr,
                    "    [ALPC] total=0x%x api=0x%x dll_idx=%u conn_ptr=0x%llx conn_len=0x%x\n",
                    total_len, api_num, dll_idx,
                    static_cast<unsigned long long>(conn_ptr), conn_len);
            }

            if (dll_idx == 3 && conn_ptr > 0x10000 && conn_len >= 0x200 && conn_len <= 0x1000) { // usersrv
                Win32kState::instance().fill_user_connect_info(reinterpret_cast<void*>(conn_ptr), conn_len);
                uint32_t zero = 0;
                std::memcpy(send_msg + 0x34, &zero, 4);
            }
        }

        if (recv_msg && send_msg != recv_msg && total_len > 0 && total_len <= 0x1000) {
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
