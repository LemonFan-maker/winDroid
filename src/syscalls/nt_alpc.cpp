#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/win32k.hpp"

#include <atomic>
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

NTSTATUS sys_NtAlpcConnectPortEx(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* conn_oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 1));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string port_name;
    if (conn_oa && conn_oa->ObjectName) {
        port_name = NtVfs::utf16_to_utf8(*reinterpret_cast<const UNICODE_STRING*>(conn_oa->ObjectName));
    }
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcConnectPortEx] name='%s'\n", port_name.c_str());
    }
    if (port_name.find("CoreMessagingRegistrar") != std::string::npos) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Directory;
        obj->name = port_name;
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        return STATUS_SUCCESS;
    }
    if (port_name.find("ntsvcs") != std::string::npos) {
        return STATUS_ACCESS_DENIED;
    }
    return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS sys_NtAlpcCreatePort(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(arg_at(tf, 1));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    std::string port_name;
    if (oa && oa->ObjectName) {
        port_name = NtVfs::utf16_to_utf8(*reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName));
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Directory;
    obj->name = port_name;
    if (!port_name.empty()) {
        ObjectManager::instance().register_named(port_name, obj);
    }
    *handle_out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcSetInformation(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcDisconnectPort(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcCreateResourceReserve(TrapFrame& tf) {
    auto* res_id = reinterpret_cast<uint64_t*>(arg_at(tf, 3));
    if (res_id) {
        static std::atomic<uint64_t> s_res_id{1};
        *res_id = s_res_id.fetch_add(1);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcDeleteResourceReserve(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcQueryInformation(TrapFrame& tf) {
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    if (buf && len > 0) std::memset(buf, 0, len);
    if (ret_len) *ret_len = len;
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
    HANDLE port_h = arg_at(tf, 0);
    auto* send_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    auto* recv_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 4));

    if (auto port = ObjectManager::instance().get(port_h)) {
        if (port->name.find("CoreMessagingRegistrar") != std::string::npos) {
            auto* recv_len = reinterpret_cast<SIZE_T*>(arg_at(tf, 5));
            uint16_t req_method = 0;
            if (send_msg) {
                uint16_t stlen = 0;
                std::memcpy(&stlen, send_msg + 2, 2);
                if (stlen >= 0x58) std::memcpy(&req_method, send_msg + 0x56, 2);
                if (SyscallTable::instance().trace_enabled()) {
                    uint32_t sfl = 0, spl = 0;
                    std::memcpy(&sfl, send_msg + 0x38, 4);
                    std::memcpy(&spl, send_msg + 0x48, 4);
                    std::fprintf(stderr, "    [CoreMsgReg] req tlen=0x%x flags=0x%x plen=0x%x method=%u\n",
                        stlen, sfl, spl, req_method);
                }
            }
            if (recv_msg && (!recv_len || *recv_len >= 0x8C)) {
                const bool is_m23 = (req_method == 23);
                const bool is_m20 = (req_method == 20);
                const uint16_t kPayload = is_m23 ? 0x3C : (is_m20 ? 0x2C : 0x38);
                const uint16_t kTotal = static_cast<uint16_t>(0x50 + kPayload);
                const uint16_t kData = static_cast<uint16_t>(kTotal - 0x28);
                std::memset(recv_msg, 0, kTotal);
                uint16_t dlen = kData, tlen = kTotal, mtype = 3; // LPC_DATAGRAM
                uint32_t cm_flags = 0x01; // reply to client
                uint16_t chunk_cnt = 1;
                uint32_t plen = kPayload;
                std::memcpy(recv_msg + 0x00, &dlen, 2);
                std::memcpy(recv_msg + 0x02, &tlen, 2);
                std::memcpy(recv_msg + 0x04, &mtype, 2);
                std::memcpy(recv_msg + 0x38, &cm_flags, 4);
                std::memcpy(recv_msg + 0x42, &chunk_cnt, 2);
                std::memcpy(recv_msg + 0x48, &plen, 4);

                uint32_t dwords = kPayload >> 2;
                uint16_t rep_idx = 0;
                uint16_t rep_method = is_m23 ? 29 : (is_m20 ? 26 : 4);
                uint32_t s0 = 0, s4 = 4, s8 = 8, s16 = 16;
                static std::atomic<uint32_t> s_cm_next_id{1};
                uint32_t ep_id = s_cm_next_id.fetch_add(1);
                uint32_t status = 0;
                uint64_t conn_id = ep_id;
                uint8_t guid[16] = {1,2,3,4,5,6,7,8,9,10,11,12,0,0,0,0};
                std::memcpy(guid + 12, &ep_id, 4);
                uint8_t* p = recv_msg + 0x50;
                std::memcpy(p + 0x00, &dwords, 4);
                std::memcpy(p + 0x04, &rep_idx, 2);
                std::memcpy(p + 0x06, &rep_method, 2);
                if (is_m23) {
                    // rep_method 29: status(u32), id(u32), conn(u64), guid(16), arr(0)
                    std::memcpy(p + 0x08, &s4, 4);
                    std::memcpy(p + 0x0C, &status, 4);
                    std::memcpy(p + 0x10, &s4, 4);
                    std::memcpy(p + 0x14, &ep_id, 4);
                    std::memcpy(p + 0x18, &s8, 4);
                    std::memcpy(p + 0x1C, &conn_id, 8);
                    std::memcpy(p + 0x24, &s16, 4);
                    std::memcpy(p + 0x28, guid, 16);
                    std::memcpy(p + 0x38, &s0, 4);
                } else if (is_m20) {
                    // rep_method 26: status(u32), client(u32), ep(u32), conn(u64)
                    std::memcpy(p + 0x08, &s4, 4);
                    std::memcpy(p + 0x0C, &status, 4);
                    std::memcpy(p + 0x10, &s4, 4);
                    std::memcpy(p + 0x14, &ep_id, 4);
                    std::memcpy(p + 0x18, &s4, 4);
                    std::memcpy(p + 0x1C, &ep_id, 4);
                    std::memcpy(p + 0x20, &s8, 4);
                    std::memcpy(p + 0x24, &conn_id, 8);
                } else {
                    // rep_method 4: status(u32), conn(u64), guid(16), ep(u32)
                    std::memcpy(p + 0x08, &s4, 4);
                    std::memcpy(p + 0x0C, &status, 4);
                    std::memcpy(p + 0x10, &s8, 4);
                    std::memcpy(p + 0x14, &conn_id, 8);
                    std::memcpy(p + 0x1C, &s16, 4);
                    std::memcpy(p + 0x20, guid, 16);
                    std::memcpy(p + 0x30, &s4, 4);
                    std::memcpy(p + 0x34, &ep_id, 4);
                }
                if (recv_len) *recv_len = kTotal;
            }
            return STATUS_SUCCESS;
        }
    }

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
            } else if (api_num == 0x1001Eu) { // BaseSrvSxsCreateActivationContext
                uint32_t res_nf = 0xC0000089u; // STATUS_RESOURCE_DATA_NOT_FOUND
                std::memcpy(send_msg + 0x34, &res_nf, 4);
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
REGISTER_NT_SYSCALL(NtAlpcConnectPortEx, 0x007C, sys_NtAlpcConnectPortEx);
REGISTER_NT_SYSCALL(NtAlpcCreatePort, 0x007D, sys_NtAlpcCreatePort);
REGISTER_NT_SYSCALL(NtAlpcCreateResourceReserve, 0x007F, sys_NtAlpcCreateResourceReserve);
REGISTER_NT_SYSCALL(NtAlpcDeleteResourceReserve, 0x0083, sys_NtAlpcDeleteResourceReserve);
REGISTER_NT_SYSCALL(NtAlpcDisconnectPort, 0x0086, sys_NtAlpcDisconnectPort);
REGISTER_NT_SYSCALL(NtAlpcQueryInformation, 0x008B, sys_NtAlpcQueryInformation);
REGISTER_NT_SYSCALL(NtAlpcSetInformation, 0x008F, sys_NtAlpcSetInformation);
REGISTER_NT_SYSCALL(NtConnectPort, 0x00A4, sys_NtConnectPort);
REGISTER_NT_SYSCALL(NtSecureConnectPort, 0x0195, sys_NtSecureConnectPort);
}

void link_syscalls_alpc() {}
}
