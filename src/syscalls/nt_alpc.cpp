#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/win32k.hpp"
#include "ntkernel/vm.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <strings.h>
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

bool is_rpc_port(const std::string& name) {
    constexpr char prefix[] = "\\RPC Control\\";
    return strncasecmp(name.c_str(), prefix, sizeof(prefix) - 1) == 0;
}

bool is_theme_port(const std::string& name) {
    constexpr char port[] = "\\ThemeApiPort";
    return name.size() == sizeof(port) - 1 && !strcasecmp(name.c_str(), port);
}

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

    if (is_rpc_port(port_name) || is_theme_port(port_name)) return STATUS_OBJECT_NAME_NOT_FOUND;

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

bool alpc_buffer(const void* ptr, size_t size, bool write = false) {
    constexpr uint64_t top = 0x00007FFFFFFF0000ULL;
    auto address = reinterpret_cast<uint64_t>(ptr);
    if (address < 0x10000 || address >= top || size > top - address) return false;
    while (size) {
        VmRegion region{};
        auto& vm = VirtualMemoryManager::instance();
        if (vm.query(address, region) != STATUS_SUCCESS || !(region.state & MEM_COMMIT) ||
            address < region.base || address - region.base >= region.size) return false;
        int access = vm.nt_protect_to_posix(region.protect);
        if (!(access & PROT_READ) || (write && !(access & PROT_WRITE))) return false;
        size_t count = std::min<size_t>(size, region.size - (address - region.base));
        address += count;
        size -= count;
    }
    return true;
}

NTSTATUS alpc_name(uint64_t address, OBJECT_ATTRIBUTES* oa, std::string& name) {
    if (!address) return STATUS_SUCCESS;
    if (oa) {
        auto* source = reinterpret_cast<const void*>(address);
        if (!alpc_buffer(source, sizeof(*oa))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(oa, source, sizeof(*oa));
        address = oa->ObjectName;
        if (!address) return STATUS_SUCCESS;
    }
    auto* text = reinterpret_cast<const void*>(address);
    UNICODE_STRING us{};
    if (!alpc_buffer(text, sizeof(us))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&us, text, sizeof(us));
    if ((us.Length & 1u) || us.Length > us.MaximumLength) return STATUS_INVALID_PARAMETER;
    if (us.Length && !alpc_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length))
        return STATUS_ACCESS_VIOLATION;
    name = NtVfs::utf16_to_utf8(us);
    return STATUS_SUCCESS;
}

struct AlpcPort final : NtObject {
    std::atomic<uint64_t> endpoint{0};
    uint64_t generation = 0;

    NTSTATUS disconnect() {
        uint64_t id = endpoint.exchange(0);
        if (!id) return STATUS_PORT_DISCONNECTED;
        uint64_t ignored = 0;
        alpc::Bytes bytes;
        return SessionClient::instance().alpc_request(SessionOp::AlpcClose, id, 0, {},
            {}, {}, ignored, bytes, generation);
    }

    void on_last_handle() override {
        disconnect();
    }
};

NTSTATUS install_port(HANDLE* handle, const std::string& name, uint64_t endpoint,
    uint64_t generation) {
    if (!endpoint) return STATUS_PORT_DISCONNECTED;
    auto obj = std::make_shared<AlpcPort>();
    obj->type = NtObjectType::AlpcPort;
    obj->name = name;
    obj->endpoint = endpoint;
    obj->generation = generation;
    if (!alpc_buffer(handle, sizeof(*handle), true)) {
        obj->disconnect();
        return STATUS_ACCESS_VIOLATION;
    }
    *handle = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

alpc::Deadline alpc_deadline(const int64_t* timeout) {
    if (!timeout) return UINT64_MAX;
    using namespace std::chrono;
    int64_t ticks;
    std::memcpy(&ticks, timeout, sizeof(ticks));
    if (ticks < 0) return alpc::now() + (0ULL - static_cast<uint64_t>(ticks));
    const int64_t utc = duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count()
        / 100 + 116444736000000000LL;
    return alpc::now() + static_cast<uint64_t>(std::max<int64_t>(0, ticks - utc));
}

NTSTATUS capture_alpc(const uint8_t* input, uint64_t size, alpc::Bytes& body, uint32_t* id = nullptr) {
    if (!input || size < alpc::header_size) return STATUS_INVALID_PARAMETER;
    alpc::PortMessage msg{};
    if (!alpc_buffer(input, sizeof(msg))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&msg, input, sizeof(msg));
    if (msg.total > size || msg.total > alpc::max_total) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(input, msg.total)) return STATUS_ACCESS_VIOLATION;
    const auto code = alpc::decode({input, msg.total}, body);
    if (code == alpc::Code::unsupported) return STATUS_NOT_SUPPORTED;
    if (code != alpc::Code::ok) return STATUS_INVALID_PARAMETER;
    if (id) *id = msg.id;
    return STATUS_SUCCESS;
}

NTSTATUS put_alpc(NTSTATUS status, const alpc::Bytes& bytes, uint64_t info, uint8_t* output,
    SIZE_T* length) {
    if (length && !alpc_buffer(length, sizeof(*length), true)) return STATUS_ACCESS_VIOLATION;
    if (status == STATUS_BUFFER_TOO_SMALL && length) *length = info;
    if (status != STATUS_SUCCESS) return status;
    if (bytes.size() < alpc::header_size || bytes.size() > alpc::max_total)
        return STATUS_INVALID_PARAMETER;
    if (!output) return bytes.size() == alpc::header_size ? STATUS_SUCCESS : STATUS_BUFFER_TOO_SMALL;
    if (!length || bytes.size() > *length) return STATUS_BUFFER_TOO_SMALL;
    if (!alpc_buffer(output, bytes.size(), true)) return STATUS_ACCESS_VIOLATION;
    std::memcpy(output, bytes.data(), bytes.size());
    *length = bytes.size();
    return STATUS_SUCCESS;
}

NTSTATUS connect_alpc(TrapFrame& tf, const std::string& name, HANDLE* out) {
    auto& session = SessionClient::instance();
    if (!session.is_connected()) return STATUS_OBJECT_NAME_NOT_FOUND;
    const auto generation = session.generation();
    if (!alpc_buffer(reinterpret_cast<const void*>(tf.sp), 3 * sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    if (arg_at(tf, 2) || arg_at(tf, 3) || static_cast<ULONG>(arg_at(tf, 4)) ||
        arg_at(tf, 5) || arg_at(tf, 8) || arg_at(tf, 9)) return STATUS_NOT_SUPPORTED;
    auto* message = reinterpret_cast<uint8_t*>(arg_at(tf, 6));
    auto* len = reinterpret_cast<SIZE_T*>(arg_at(tf, 7));
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 10));
    if (timeout && !alpc_buffer(timeout, sizeof(*timeout))) return STATUS_ACCESS_VIOLATION;
    if (len && !alpc_buffer(len, sizeof(*len), true)) return STATUS_ACCESS_VIOLATION;
    alpc::Request req{};
    req.deadline = alpc_deadline(timeout);
    req.capacity = alpc::header_size;
    alpc::Bytes body;
    if (message) {
        if (!len) return STATUS_INVALID_PARAMETER;
        req.capacity = static_cast<uint32_t>(std::min<SIZE_T>(*len, alpc::max_total));
        auto result = capture_alpc(message, req.capacity, body);
        if (result != STATUS_SUCCESS) return result;
        if (!alpc_buffer(message, req.capacity, true)) return STATUS_ACCESS_VIOLATION;
    }
    uint64_t info = 0;
    alpc::Bytes reply;
    auto status = session.alpc_request(SessionOp::AlpcConnect, 0, 0, req, name, body,
        info, reply, generation);
    auto copied = put_alpc(status, reply, info, message, len);
    if (copied != STATUS_SUCCESS) {
        if (status == STATUS_SUCCESS) {
            uint64_t ignored = 0;
            session.alpc_request(SessionOp::AlpcClose, info, 0, {}, {}, {}, ignored, reply, generation);
        }
        return copied;
    }
    return install_port(out, name, info, generation);
}

NTSTATUS sys_NtAlpcAcceptConnectPort(TrapFrame& tf) {
    auto* handle = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto obj = ObjectManager::instance().get(arg_at(tf, 1));
    if (!obj || obj->type != NtObjectType::AlpcPort) return STATUS_INVALID_HANDLE;
    auto& listener = static_cast<AlpcPort&>(*obj);
    const auto id = listener.endpoint.load();
    if (!id) return STATUS_PORT_DISCONNECTED;
    if (!alpc_buffer(reinterpret_cast<const void*>(tf.sp), sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    const bool accept = static_cast<BOOLEAN>(arg_at(tf, 8)) != 0;
    if (accept && !handle) return STATUS_INVALID_PARAMETER;
    if (accept && !alpc_buffer(handle, sizeof(*handle), true)) return STATUS_ACCESS_VIOLATION;
    if (static_cast<ULONG>(arg_at(tf, 2)) || arg_at(tf, 3) || arg_at(tf, 4) ||
        arg_at(tf, 5) || arg_at(tf, 7)) return STATUS_NOT_SUPPORTED;
    auto* message = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    alpc::Request req{};
    alpc::Bytes body;
    auto status = capture_alpc(message, alpc::max_total, body, &req.message);
    if (status != STATUS_SUCCESS) return status;
    uint64_t endpoint = 0;
    alpc::Bytes output;
    status = SessionClient::instance().alpc_request(SessionOp::AlpcAccept, id, accept,
        req, {}, body, endpoint, output, listener.generation);
    if (status != STATUS_SUCCESS || !accept) return status;
    return install_port(handle, obj->name, endpoint, listener.generation);
}

NTSTATUS exchange_alpc(TrapFrame& tf, AlpcPort& port) {
    const uint64_t id = port.endpoint.load();
    if (!id) return STATUS_PORT_DISCONNECTED;
    auto flags = static_cast<ULONG>(arg_at(tf, 1));
    auto* send = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    auto* receive = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    auto* length = reinterpret_cast<SIZE_T*>(arg_at(tf, 5));
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 7));
    if (arg_at(tf, 3) || arg_at(tf, 6)) return STATUS_NOT_SUPPORTED;
    if (!((flags == 0 && !send && receive) || (flags == 1 && send && !receive) ||
        (flags == 0x20000 && send && receive))) return STATUS_NOT_SUPPORTED;
    if (receive && !length) return STATUS_INVALID_PARAMETER;
    alpc::Request req{};
    if (receive) {
        if (!alpc_buffer(length, sizeof(*length), true)) return STATUS_ACCESS_VIOLATION;
        if (timeout && !alpc_buffer(timeout, sizeof(*timeout))) return STATUS_ACCESS_VIOLATION;
        req.capacity = static_cast<uint32_t>(std::min<SIZE_T>(*length, alpc::max_total));
        if (!alpc_buffer(receive, req.capacity, true)) return STATUS_ACCESS_VIOLATION;
        req.deadline = alpc_deadline(timeout);
    }
    alpc::Bytes body;
    if (send) {
        auto status = capture_alpc(send, alpc::max_total, body, flags == 1 ? &req.message : nullptr);
        if (status != STATUS_SUCCESS) return status;
    }
    alpc::Bytes output;
    uint64_t info = 0;
    auto status = SessionClient::instance().alpc_request(SessionOp::AlpcExchange, id, flags,
        req, {}, body, info, output, port.generation);
    if (!receive) return status;
    return put_alpc(status, output, info, receive, length);
}

NTSTATUS sys_NtAlpcConnectPort(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(handle_out, sizeof(*handle_out), true)) return STATUS_ACCESS_VIOLATION;
    std::string port_name;
    auto named = alpc_name(arg_at(tf, 1), nullptr, port_name);
    if (named != STATUS_SUCCESS) return named;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcConnectPort] name='%s'\n", port_name.c_str());
    }
    NTSTATUS status = STATUS_SUCCESS;
    if (is_rpc_port(port_name)) {
        status = connect_alpc(tf, port_name, handle_out);
    } else if (is_theme_port(port_name)) {
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    } else {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Directory;
        obj->name = port_name;
        *handle_out = ObjectManager::instance().insert(std::move(obj));
    }
    if (shell_activation_active()) {
        trace_shell_activation("alpc-connect", port_name.c_str(), static_cast<ULONG>(status), tf.x[30]);
    }
    return status;
}

NTSTATUS sys_NtAlpcConnectPortEx(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(handle_out, sizeof(*handle_out), true)) return STATUS_ACCESS_VIOLATION;
    std::string port_name;
    OBJECT_ATTRIBUTES oa{};
    auto named = alpc_name(arg_at(tf, 1), &oa, port_name);
    if (named != STATUS_SUCCESS) return named;
    const auto report = [&](NTSTATUS status) {
        if (shell_activation_active()) {
            trace_shell_activation("alpc-connect-ex", port_name.c_str(),
                static_cast<ULONG>(status), tf.x[30]);
        }
        return status;
    };
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcConnectPortEx] name='%s'\n", port_name.c_str());
    }
    if (!is_rpc_port(port_name) && port_name.find("CoreMessagingRegistrar") != std::string::npos) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Directory;
        obj->name = port_name;
        *handle_out = ObjectManager::instance().insert(std::move(obj));
        return report(STATUS_SUCCESS);
    }
    if (is_rpc_port(port_name) && SessionClient::instance().is_connected()) {
        if (oa.Length != sizeof(oa) || oa.RootDirectory || oa.SecurityDescriptor ||
            oa.SecurityQualityOfService || (oa.Attributes & ~0x40u)) return report(STATUS_NOT_SUPPORTED);
        return report(connect_alpc(tf, port_name, handle_out));
    }
    if (port_name.find("ntsvcs") != std::string::npos) {
        return report(STATUS_ACCESS_DENIED);
    }
    return report(STATUS_OBJECT_NAME_NOT_FOUND);
}

NTSTATUS sys_NtAlpcCreatePort(TrapFrame& tf) {
    auto* handle_out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!handle_out) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(handle_out, sizeof(*handle_out), true)) return STATUS_ACCESS_VIOLATION;
    std::string port_name;
    OBJECT_ATTRIBUTES oa{};
    auto named = alpc_name(arg_at(tf, 1), &oa, port_name);
    if (named != STATUS_SUCCESS) return named;
    if (is_theme_port(port_name)) return STATUS_NOT_SUPPORTED;
    auto& session = SessionClient::instance();
    if (is_rpc_port(port_name) && session.is_connected()) {
        if (arg_at(tf, 2) || oa.Length != sizeof(oa) || oa.RootDirectory || oa.SecurityDescriptor ||
            oa.SecurityQualityOfService || (oa.Attributes & ~0x40u)) return STATUS_NOT_SUPPORTED;
        uint64_t endpoint = 0;
        alpc::Bytes output;
        const auto generation = session.generation();
        auto status = session.alpc_request(SessionOp::AlpcCreate, 0, 0, {}, port_name,
            {}, endpoint, output, generation);
        if (status != STATUS_SUCCESS) return status;
        return install_port(handle_out, port_name, endpoint, generation);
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
    if (obj->type == NtObjectType::Directory) return STATUS_SUCCESS;
    if (obj->type != NtObjectType::AlpcPort) return STATUS_INVALID_HANDLE;
    if (static_cast<ULONG>(arg_at(tf, 1)) != 2) return STATUS_NOT_IMPLEMENTED;
    struct Association {
        uint64_t key;
        HANDLE completion;
    } input{};
    static_assert(sizeof(input) == 16);
    if (static_cast<ULONG>(arg_at(tf, 3)) != sizeof(input)) return STATUS_INFO_LENGTH_MISMATCH;
    auto* buffer = reinterpret_cast<const void*>(arg_at(tf, 2));
    if (!alpc_buffer(buffer, sizeof(input))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&input, buffer, sizeof(input));
    auto queue = ObjectManager::instance().get(input.completion);
    if (!queue || queue->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;
    auto& port = static_cast<AlpcPort&>(*obj);
    return SessionClient::instance().alpc_associate(port.endpoint.load(),
        port.generation, std::move(queue), input.key);
}

NTSTATUS sys_NtAlpcDisconnectPort(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type == NtObjectType::AlpcPort) {
        if (arg_at(tf, 1)) return STATUS_NOT_SUPPORTED;
        return static_cast<AlpcPort&>(*obj).disconnect();
    }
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
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (obj && obj->type == NtObjectType::AlpcPort) return STATUS_NOT_IMPLEMENTED;
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    if (buf && len > 0) std::memset(buf, 0, len);
    if (ret_len) *ret_len = len;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRequestWaitReplyPort(TrapFrame& tf) {
    auto port = ObjectManager::instance().get(arg_at(tf, 0));
    if (port && is_rpc_port(port->name)) return STATUS_NOT_IMPLEMENTED;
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

NTSTATUS alpc_send_wait_receive_port(TrapFrame& tf) {
    HANDLE port_h = arg_at(tf, 0);
    auto* send_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    auto* recv_msg = reinterpret_cast<uint8_t*>(arg_at(tf, 4));

    auto port = ObjectManager::instance().get(port_h);
    if (port && port->type == NtObjectType::AlpcPort)
        return exchange_alpc(tf, static_cast<AlpcPort&>(*port));
    if (!send_msg && recv_msg) {
        if (!port || port->type != NtObjectType::Directory) return STATUS_INVALID_HANDLE;
        return STATUS_PORT_DISCONNECTED;
    }
    if (!port && SessionClient::instance().is_connected()) return STATUS_INVALID_HANDLE;
    if (port) {
        if (is_rpc_port(port->name)) return STATUS_NOT_IMPLEMENTED;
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

NTSTATUS sys_NtAlpcSendWaitReceivePort(TrapFrame& tf) {
    const bool active = shell_activation_active();
    const auto status = alpc_send_wait_receive_port(tf);
    if (active) {
        auto port = ObjectManager::instance().get(arg_at(tf, 0));
        trace_shell_activation("alpc-send", port ? port->name.c_str() : "",
            static_cast<ULONG>(status), tf.x[30]);
    }
    return status;
}

REGISTER_NT_SYSCALL(NtRequestWaitReplyPort, 0x0022, sys_NtRequestWaitReplyPort);
REGISTER_NT_SYSCALL(NtAlpcSendWaitReceivePort, 0x008A, sys_NtAlpcSendWaitReceivePort);
REGISTER_NT_SYSCALL(NtAlpcConnectPort, 0x007E, sys_NtAlpcConnectPort);
REGISTER_NT_SYSCALL(NtAlpcConnectPortEx, 0x007C, sys_NtAlpcConnectPortEx);
REGISTER_NT_SYSCALL(NtAlpcAcceptConnectPort, 0x0079, sys_NtAlpcAcceptConnectPort);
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
