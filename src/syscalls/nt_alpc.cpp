#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/win32k.hpp"
#include "ntkernel/vm.hpp"

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <strings.h>
#include <sys/mman.h>
#include <unordered_set>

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

bool is_umdf_port(const std::string& name) {
    constexpr char prefix[] = "\\UMDFCommunicationPorts\\";
    return strncasecmp(name.c_str(), prefix, sizeof(prefix) - 1) == 0;
}

bool is_theme_port(const std::string& name) {
    constexpr char port[] = "\\ThemeApiPort";
    return name.size() == sizeof(port) - 1 && !strcasecmp(name.c_str(), port);
}

bool is_se_lsa_port(const std::string& name) {
    constexpr char port[] = "\\SeLsaCommandPort";
    return name.size() == sizeof(port) - 1 && !strcasecmp(name.c_str(), port);
}

bool is_se_rm_port(const std::string& name) {
    constexpr char port[] = "\\SeRmCommandPort";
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

constexpr NTSTATUS status_invalid_sid = static_cast<NTSTATUS>(0xC0000078u);
constexpr uint8_t sid_system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};

NTSTATUS check_required_server_sid(uint64_t address) {
    if (!address) return STATUS_SUCCESS;
    const auto* sid = reinterpret_cast<const uint8_t*>(address);
    if (!alpc_buffer(sid, 8)) return STATUS_ACCESS_VIOLATION;
    const size_t size = 8 + 4u * sid[1];
    if (sid[0] != 1 || sid[1] > 15 || !alpc_buffer(sid, size)) return status_invalid_sid;
    if (size != sizeof(sid_system) || std::memcmp(sid, sid_system, size) != 0)
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

NTSTATUS capture_required_server_sid(uint64_t address, alpc::Request& req) {
    if (!address) return STATUS_SUCCESS;
    const auto* sid = reinterpret_cast<const uint8_t*>(address);
    if (!alpc_buffer(sid, 8)) return STATUS_ACCESS_VIOLATION;
    const size_t size = 8 + 4u * sid[1];
    if (sid[0] != 1 || sid[1] > 15 || size > sizeof(req.required_sid) || !alpc_buffer(sid, size))
        return status_invalid_sid;
    std::memcpy(req.required_sid, sid, size);
    req.required_sid_len = static_cast<uint32_t>(size);
    return STATUS_SUCCESS;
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

constexpr ULONG reply_message = 1;
constexpr ULONG release_message = 0x10000;
constexpr ULONG sync_request = 0x20000;
constexpr ULONG track_port_references = 0x40000;
constexpr ULONG wait_user_mode = 0x100000;
constexpr ULONG signal_alertable = 0x400000;
constexpr ULONG wake_policy2 = 0x800000;

NTSTATUS unsupported_alpc(const char* field, ULONG value) {
    std::fprintf(stderr, "[ALPC] unsupported %s=0x%x\n", field, value);
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS local_port_attributes(uint64_t address) {
    if (!address) return STATUS_SUCCESS;
    OBJECT_ATTRIBUTES oa{};
    auto* source = reinterpret_cast<const void*>(address);
    if (!alpc_buffer(source, sizeof(oa))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&oa, source, sizeof(oa));
    if (oa.Length != sizeof(oa)) return STATUS_INVALID_PARAMETER;
    if (oa.RootDirectory || oa.ObjectName || oa.SecurityDescriptor || oa.SecurityQualityOfService ||
        (oa.Attributes & ~0x40u)) return unsupported_alpc("communication port attributes", oa.Attributes);
    return STATUS_SUCCESS;
}

NTSTATUS port_attributes(uint64_t address, alpc::Request& req, ULONG& port_flags) {
    if (!address) return STATUS_SUCCESS;
    struct Attributes {
        ULONG flags, qos_size, level;
        BOOLEAN tracking, effective;
        USHORT padding;
        SIZE_T max_length, bandwidth, pool, section, view, total;
        ULONG types, reserved;
    } a{};
    static_assert(sizeof(a) == 72);
    const auto* source = reinterpret_cast<const void*>(address);
    if (!alpc_buffer(source, sizeof(a))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&a, source, sizeof(a));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[ALPC] port flags=0x%x qos=%u/%u/%u/%u limit=%llu types=0x%x\n",
            a.flags, a.qos_size, a.level, a.tracking, a.effective,
            static_cast<unsigned long long>(a.max_length), a.types);
    // These allow optional capabilities; no handle or identity is granted on connect.
    constexpr ULONG allow = 0x10000 | 0x20000 | 0x40000 | 0x80000 | 0x2000000;
    if (a.flags & ~allow) return unsupported_alpc("port flags", a.flags);
    if (a.types & ~0xffdu) return unsupported_alpc("duplicate types", a.types);
    if (a.qos_size != 0 && a.qos_size != 12) return STATUS_INVALID_PARAMETER;
    if (a.qos_size && (a.level > SECURITY_DELEGATION || a.tracking > 1 || a.effective > 1))
        return STATUS_INVALID_PARAMETER;
    if (a.max_length < alpc::header_size || a.max_length > alpc::max_total)
        return STATUS_INVALID_PARAMETER;
    if (a.bandwidth) return unsupported_alpc("port quotas", a.flags);
    req.limit = static_cast<ULONG>(a.max_length);
    port_flags = a.flags;
    return STATUS_SUCCESS;
}

enum class AttrUse { receive, empty, request, reply, accept };

struct MessageAttributes {
    static constexpr ULONG security = 0x80000000;
    static constexpr ULONG view = 0x40000000;
    static constexpr ULONG context = 0x20000000;
    static constexpr ULONG handle = 0x10000000;
    static constexpr ULONG token = 0x08000000;
    static constexpr ULONG direct = 0x04000000;
    static constexpr ULONG work_on_behalf = 0x02000000;
    struct Header { ULONG allocated, valid; } header{};
    struct Context {
        uint64_t port, message;
        ULONG sequence, id, callback, padding;
    };
    static_assert(sizeof(Header) == 8 && sizeof(Context) == 32);
    uint8_t* buffer = nullptr;
    size_t offset = sizeof(Header);
    size_t ticket_offset = 0;
    uint64_t message_context = 0;
    uint64_t work_ticket = 0;

    size_t extent(ULONG mask) const {
        if (mask & work_on_behalf) return ticket_offset + sizeof(work_ticket);
        if (mask & context) return offset + sizeof(Context);
        return sizeof(Header);
    }

    NTSTATUS capture(uint64_t address, AttrUse use, ULONG reply_to = 0) {
        if (!address) return STATUS_SUCCESS;
        const bool receive = use == AttrUse::receive;
        buffer = reinterpret_cast<uint8_t*>(address);
        if (!alpc_buffer(buffer, sizeof(header), receive)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&header, buffer, sizeof(header));
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "[ALPC] %s attributes allocated=0x%x valid=0x%x\n",
                receive ? "receive" : "send", header.allocated, header.valid);
        if (!receive) {
            if (header.valid & ~header.allocated) return STATUS_INVALID_PARAMETER;
            if (!header.valid) return STATUS_SUCCESS;
            const ULONG allowed = use == AttrUse::accept ? context :
                use == AttrUse::request ? (security | context | work_on_behalf) :
                (context | work_on_behalf);
            if ((header.valid & ~allowed) || use == AttrUse::empty)
                return unsupported_alpc("send attributes", header.valid);
        }
        // Slots are packed in descending bit order, including unused allocated slots.
        if (header.allocated & security) offset += 24;
        if (header.allocated & view) offset += 32;
        const ULONG mask = receive ? header.allocated : header.valid;
        if (mask & work_on_behalf) {
            ticket_offset = offset;
            if (header.allocated & context) ticket_offset += sizeof(Context);
            if (header.allocated & handle) ticket_offset += 24;
            if (header.allocated & token) ticket_offset += 24;
            if (header.allocated & direct) ticket_offset += 8;
        }
        if (extent(mask) > sizeof(Header) && !alpc_buffer(buffer, extent(mask), receive))
            return STATUS_ACCESS_VIOLATION;
        if (receive) return STATUS_SUCCESS;
        if (mask & security) {
            if (!alpc_buffer(buffer + sizeof(Header), 24)) return STATUS_ACCESS_VIOLATION;
        }
        if (mask & work_on_behalf) std::memcpy(&work_ticket, buffer + ticket_offset, sizeof(work_ticket));
        if (mask & context) {
            Context value;
            std::memcpy(&value, buffer + offset, sizeof(value));
            if (use == AttrUse::request) {
                // The caller's cookie belongs to its reply, not to the receiving process.
                message_context = value.message;
            } else if (value.id != reply_to || value.sequence != reply_to || value.callback) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        return STATUS_SUCCESS;
    }

    NTSTATUS deliver(uint64_t port, ULONG id, const uint8_t* ticket, uint64_t msg_ctx_override = 0) const {
        if (!buffer) return STATUS_SUCCESS;
        const ULONG valid = header.allocated & (context | (ticket ? work_on_behalf : 0));
        if (!alpc_buffer(buffer, extent(valid), true)) return STATUS_ACCESS_VIOLATION;
        if (valid & work_on_behalf) std::memcpy(buffer + ticket_offset, ticket, sizeof(work_ticket));
        if (valid & context) {
            const uint64_t msg_ctx = message_context ? message_context : msg_ctx_override;
            const Context value{port, msg_ctx, id, id, 0, 0};
            std::memcpy(buffer + offset, &value, sizeof(value));
        }
        std::memcpy(buffer + offsetof(Header, valid), &valid, sizeof(valid));
        return STATUS_SUCCESS;
    }
};

struct AlpcPort final : NtObject {
    enum class LocalKind { none, lsa_listener, rm_client, accepted };
    std::atomic<uint64_t> endpoint{0};
    uint64_t generation = 0;
    ULONG flags = 0;
    uint64_t context = 0;
    LocalKind local_kind = LocalKind::none;
    std::mutex local_mu;
    std::condition_variable local_cv;
    std::deque<alpc::Bytes> local_inbox;
    bool local_closed = false;
    uint64_t next_sec_ctx = 1;
    std::unordered_set<uint64_t> sec_contexts;

    void push_local(alpc::Bytes message) {
        {
            std::lock_guard lk(local_mu);
            local_inbox.push_back(std::move(message));
        }
        local_cv.notify_one();
    }

    NTSTATUS disconnect() {
        uint64_t id = endpoint.exchange(0);
        if (!id) return STATUS_PORT_DISCONNECTED;
        uint64_t ignored = 0;
        alpc::Bytes bytes;
        return SessionClient::instance().alpc_request(SessionOp::AlpcClose, id, 0, {},
            {}, {}, ignored, bytes, generation);
    }

    void on_last_handle() override {
        if (local_kind != LocalKind::none) {
            {
                std::lock_guard lk(local_mu);
                local_closed = true;
            }
            local_cv.notify_all();
            return;
        }
        disconnect();
    }
};

alpc::Bytes make_local_message(uint16_t type, uint32_t id, const void* body, size_t size) {
    alpc::PortMessage msg{};
    msg.length = static_cast<uint16_t>(size);
    msg.total = static_cast<uint16_t>(alpc::header_size + size);
    msg.type = type;
    msg.id = id;
    msg.pid = 4;
    msg.tid = 4;
    alpc::Bytes bytes(msg.total);
    std::memcpy(bytes.data(), &msg, sizeof(msg));
    if (size) std::memcpy(bytes.data() + alpc::header_size, body, size);
    return bytes;
}

std::shared_ptr<AlpcPort> find_local_lsa_listener() {
    auto obj = ObjectManager::instance().find_named("\\SeLsaCommandPort", NtObjectType::AlpcPort, true);
    if (!obj || obj->type != NtObjectType::AlpcPort) return nullptr;
    auto listener = std::static_pointer_cast<AlpcPort>(obj);
    if (listener->local_kind != AlpcPort::LocalKind::lsa_listener) return nullptr;
    return listener;
}

NTSTATUS install_port(HANDLE* handle, const std::string& name, uint64_t endpoint,
    uint64_t generation, ULONG flags, uint64_t context = 0) {
    if (!endpoint) return STATUS_PORT_DISCONNECTED;
    auto obj = std::make_shared<AlpcPort>();
    obj->type = NtObjectType::AlpcPort;
    obj->name = name;
    obj->endpoint = endpoint;
    obj->generation = generation;
    obj->flags = flags;
    obj->context = context;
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

void trace_alpc_bytes(const char* what, const uint8_t* data, size_t size) {
    if (!SyscallTable::instance().trace_enabled()) return;
    size_t limit = std::min<size_t>(size, 160);
    std::string line;
    char head[64];
    std::snprintf(head, sizeof(head), "[ALPC] %s bytes(%zu):", what, size);
    line = head;
    char byte[4];
    for (size_t i = 0; i < limit; ++i) {
        std::snprintf(byte, sizeof(byte), " %02x", data[i]);
        line += byte;
    }
    if (limit < size) {
        line += " ...";
        size_t tail = size > 64 ? size - 64 : limit;
        if (tail < limit) tail = limit;
        for (size_t i = tail; i < size; ++i) {
            std::snprintf(byte, sizeof(byte), " %02x", data[i]);
            line += byte;
        }
    }
    line += '\n';
    std::fwrite(line.data(), 1, line.size(), stderr);
}

NTSTATUS capture_alpc(const uint8_t* input, uint64_t size, alpc::Bytes& body, uint32_t* id = nullptr) {
    if (!input || size < alpc::header_size) return STATUS_INVALID_PARAMETER;
    alpc::PortMessage msg{};
    if (!alpc_buffer(input, sizeof(msg))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&msg, input, sizeof(msg));
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[ALPC] send type=0x%x id=%u length=%u total=%u offset=%u\n",
            msg.type, msg.id, msg.length, msg.total, msg.offset);
    if (msg.total > size || msg.total > alpc::max_total) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(input, msg.total)) return STATUS_ACCESS_VIOLATION;
    trace_alpc_bytes("send", input + alpc::header_size, msg.total - alpc::header_size);
    const auto code = alpc::decode({input, msg.total}, body);
    if (code == alpc::Code::unsupported) return STATUS_NOT_SUPPORTED;
    if (code != alpc::Code::ok) return STATUS_INVALID_PARAMETER;
    if (id) *id = msg.id;
    return STATUS_SUCCESS;
}

NTSTATUS put_alpc(NTSTATUS status, const alpc::Bytes& bytes, uint64_t info, uint8_t* output,
    SIZE_T* length, const MessageAttributes& attrs) {
    if (length && !alpc_buffer(length, sizeof(*length), true)) return STATUS_ACCESS_VIOLATION;
    if (status == STATUS_BUFFER_TOO_SMALL && length) *length = info;
    if (status != STATUS_SUCCESS) return status;
    if (bytes.size() < alpc::header_size) return STATUS_INVALID_PARAMETER;
    alpc::PortMessage msg{};
    std::memcpy(&msg, bytes.data(), sizeof(msg));
    if (msg.total != alpc::header_size + msg.length || msg.total > alpc::max_total)
        return STATUS_INVALID_PARAMETER;
    const uint8_t* ticket = nullptr;
    if (bytes.size() != msg.total) {
        if (bytes.size() != msg.total + sizeof(uint64_t) || (msg.type != 1 && msg.type != 2))
            return STATUS_INVALID_PARAMETER;
        ticket = bytes.data() + msg.total;
    }
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[ALPC] put type=0x%x id=%u length=%u total=%u\n",
            msg.type, msg.id, msg.length, msg.total);
    trace_alpc_bytes("put", bytes.data() + alpc::header_size, bytes.size() - alpc::header_size);
    if (output) {
        if (!length || msg.total > *length) return STATUS_BUFFER_TOO_SMALL;
        if (!alpc_buffer(output, msg.total, true)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(output, bytes.data(), msg.total);
        *length = msg.total;
    } else if (msg.total != alpc::header_size) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    return attrs.deliver(msg.type == 1 ? info : 0, msg.id, ticket, msg.type == 2 ? info : 0);
}

NTSTATUS connect_alpc(TrapFrame& tf, const std::string& name, HANDLE* out, bool extended) {
    auto& session = SessionClient::instance();
    if (!session.is_connected()) return STATUS_OBJECT_NAME_NOT_FOUND;
    const auto generation = session.generation();
    if (!alpc_buffer(reinterpret_cast<const void*>(tf.sp), 3 * sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    const auto flags = static_cast<ULONG>(arg_at(tf, 4));
    if (flags & ~(sync_request | wait_user_mode)) return unsupported_alpc("connect flags", flags);
    if (auto status = local_port_attributes(arg_at(tf, 2))) return status;
    alpc::Request req{};
    ULONG port_flags = 0;
    if (auto status = port_attributes(arg_at(tf, 3), req, port_flags)) return status;
    NTSTATUS access = STATUS_SUCCESS;
    if (extended) {
        access = check_port_access(arg_at(tf, 5));
        if (access != STATUS_SUCCESS && access != STATUS_ACCESS_DENIED) return access;
    } else if (auto status = capture_required_server_sid(arg_at(tf, 5), req); status != STATUS_SUCCESS) {
        return status;
    }
    MessageAttributes send_attrs, receive_attrs;
    if (auto status = send_attrs.capture(arg_at(tf, 8), AttrUse::empty)) return status;
    if (auto status = receive_attrs.capture(arg_at(tf, 9), AttrUse::receive)) return status;
    auto* message = reinterpret_cast<uint8_t*>(arg_at(tf, 6));
    auto* len = reinterpret_cast<SIZE_T*>(arg_at(tf, 7));
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 10));
    if (timeout && !alpc_buffer(timeout, sizeof(*timeout))) return STATUS_ACCESS_VIOLATION;
    if (len && !alpc_buffer(len, sizeof(*len), true)) return STATUS_ACCESS_VIOLATION;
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
    // Resolve the name before enforcing the two descriptors, in one broker operation.
    auto status = session.alpc_request(SessionOp::AlpcConnect, 0, access == STATUS_ACCESS_DENIED,
        req, name, body, info, reply, generation);
    auto copied = put_alpc(status, reply, info, message, len, receive_attrs);
    if (copied != STATUS_SUCCESS) {
        if (status == STATUS_SUCCESS) {
            uint64_t ignored = 0;
            session.alpc_request(SessionOp::AlpcClose, info, 0, {}, {}, {}, ignored, reply, generation);
        }
        return copied;
    }
    return install_port(out, name, info, generation, port_flags);
}

NTSTATUS sys_NtAlpcAcceptConnectPort(TrapFrame& tf) {
    auto* handle = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto obj = ObjectManager::instance().get(arg_at(tf, 1));
    if (!obj || obj->type != NtObjectType::AlpcPort) return STATUS_INVALID_HANDLE;
    auto& listener = static_cast<AlpcPort&>(*obj);
    if (!alpc_buffer(reinterpret_cast<const void*>(tf.sp), sizeof(uint64_t)))
        return STATUS_ACCESS_VIOLATION;
    const bool accept = static_cast<BOOLEAN>(arg_at(tf, 8)) != 0;
    if (accept && !handle) return STATUS_INVALID_PARAMETER;
    if (accept && !alpc_buffer(handle, sizeof(*handle), true)) return STATUS_ACCESS_VIOLATION;
    const auto flags = static_cast<ULONG>(arg_at(tf, 2));
    if (flags) return unsupported_alpc("accept flags", flags);
    if (auto status = local_port_attributes(arg_at(tf, 3))) return status;
    alpc::Request req{};
    ULONG port_flags = 0;
    if (auto status = port_attributes(arg_at(tf, 4), req, port_flags)) return status;
    req.port_context = arg_at(tf, 5);
    auto* message = reinterpret_cast<const uint8_t*>(arg_at(tf, 6));
    alpc::Bytes body;
    auto status = capture_alpc(message, alpc::max_total, body, &req.message);
    if (status != STATUS_SUCCESS) return status;
    MessageAttributes attrs;
    if (auto error = attrs.capture(arg_at(tf, 7), AttrUse::accept, req.message)) return error;
    if (listener.local_kind != AlpcPort::LocalKind::none) {
        if (!accept) return STATUS_SUCCESS;
        auto accepted = std::make_shared<AlpcPort>();
        accepted->type = NtObjectType::AlpcPort;
        accepted->name = obj->name;
        accepted->local_kind = AlpcPort::LocalKind::accepted;
        accepted->flags = port_flags;
        accepted->context = req.port_context;
        *handle = ObjectManager::instance().insert(std::move(accepted));
        return STATUS_SUCCESS;
    }
    const auto id = listener.endpoint.load();
    if (!id) return STATUS_PORT_DISCONNECTED;
    uint64_t endpoint = 0;
    alpc::Bytes output;
    status = SessionClient::instance().alpc_request(SessionOp::AlpcAccept, id, accept,
        req, {}, body, endpoint, output, listener.generation);
    if (status != STATUS_SUCCESS || !accept) return status;
    return install_port(handle, obj->name, endpoint, listener.generation, port_flags, req.port_context);
}

struct LogonSessionRecord {
    std::u16string account;
    std::u16string domain;
};

struct KernelRmState {
    std::mutex mu;
    std::vector<uint8_t> system_audit_policy;
    std::unordered_map<std::string, std::vector<uint8_t>> global_sacls;
    std::unordered_map<uint64_t, LogonSessionRecord> logon_sessions;
};

KernelRmState& kernel_rm_state() {
    static KernelRmState state;
    return state;
}

NTSTATUS exchange_local_alpc(TrapFrame& tf, AlpcPort& port) {
    const auto flags = static_cast<ULONG>(arg_at(tf, 1));
    auto* send = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    auto* receive = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    auto* length = reinterpret_cast<SIZE_T*>(arg_at(tf, 5));
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 7));
    MessageAttributes send_attrs, receive_attrs;
    if (auto st = receive_attrs.capture(arg_at(tf, 6), AttrUse::receive)) return st;
    uint32_t send_id = 0;
    alpc::Bytes body;
    if (send) {
        auto st = capture_alpc(send, alpc::max_total, body, &send_id);
        if (st != STATUS_SUCCESS) return st;
    }
    const auto use = send ? (flags == sync_request ? AttrUse::request : AttrUse::reply) : AttrUse::empty;
    if (auto st = send_attrs.capture(arg_at(tf, 3), use, send_id)) return st;
    if (receive && !length) return STATUS_INVALID_PARAMETER;
    if (receive) {
        if (!alpc_buffer(length, sizeof(*length), true)) return STATUS_ACCESS_VIOLATION;
        if (timeout && !alpc_buffer(timeout, sizeof(*timeout))) return STATUS_ACCESS_VIOLATION;
    }

    if (port.local_kind == AlpcPort::LocalKind::rm_client) {
        if (flags != sync_request || !send || !receive || !length)
            return unsupported_alpc("kernel RM exchange flags", flags);
        if (body.size() < 4) return STATUS_INVALID_PARAMETER;
        uint32_t command = 0;
        std::memcpy(&command, body.data(), 4);
        const uint8_t* payload = body.data() + 4;
        const size_t payload_len = body.size() - 4;
        alpc::Bytes reply_body;
        uint32_t rm_status = 0;
        bool supported = true;
        if (command == 1) {
            constexpr size_t system_audit_policy_size = 120;
            if (payload_len < system_audit_policy_size) {
                std::fprintf(stderr, "[ALPC] kernel RM audit policy too short: %zu\n", payload_len);
                return STATUS_INVALID_PARAMETER;
            }
            {
                std::lock_guard lk(kernel_rm_state().mu);
                kernel_rm_state().system_audit_policy.assign(payload,
                    payload + system_audit_policy_size);
            }
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr, "[ALPC] kernel RM apply audit policy len=%zu\n",
                    system_audit_policy_size);
        } else if (command == 2 || command == 3) {
            if (payload_len < 8) return STATUS_INVALID_PARAMETER;
            ULONG low = 0;
            uint32_t high = 0;
            std::memcpy(&low, payload, 4);
            std::memcpy(&high, payload + 4, 4);
            const uint64_t luid = (static_cast<uint64_t>(high) << 32) | low;
            std::lock_guard lk(kernel_rm_state().mu);
            if (command == 2) {
                if (!kernel_rm_state().logon_sessions.try_emplace(luid).second)
                    rm_status = 0xC00000EEu; // STATUS_LOGON_SESSION_EXISTS
            } else if (!kernel_rm_state().logon_sessions.erase(luid)) {
                rm_status = 0xC000005Fu; // STATUS_NO_SUCH_LOGON_SESSION
            }
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr, "[ALPC] kernel RM %s logon session %08x:%08x -> 0x%x\n",
                    command == 2 ? "create" : "delete", high, low, rm_status);
        } else if (command == 4) {
            if (payload_len < 40) return STATUS_INVALID_PARAMETER;
            ULONG low = 0;
            uint32_t high = 0;
            std::memcpy(&low, payload, 4);
            std::memcpy(&high, payload + 4, 4);
            const uint64_t luid = (static_cast<uint64_t>(high) << 32) | low;
            auto read_string = [&](size_t offset, std::u16string& out) -> NTSTATUS {
                USHORT length = 0;
                USHORT max_length = 0;
                uint64_t buffer = 0;
                std::memcpy(&length, payload + offset, 2);
                std::memcpy(&max_length, payload + offset + 2, 2);
                std::memcpy(&buffer, payload + offset + 8, 8);
                if (length > max_length || (length & 1)) return STATUS_INVALID_PARAMETER;
                out.clear();
                if (!length) return STATUS_SUCCESS;
                const auto* src = reinterpret_cast<const uint8_t*>(buffer);
                if (!alpc_buffer(src, length)) return STATUS_ACCESS_VIOLATION;
                out.resize(length / 2);
                std::memcpy(out.data(), src, length);
                return STATUS_SUCCESS;
            };
            LogonSessionRecord record;
            if (auto st = read_string(8, record.account); st != STATUS_SUCCESS) return st;
            if (auto st = read_string(24, record.domain); st != STATUS_SUCCESS) return st;
            {
                std::lock_guard lk(kernel_rm_state().mu);
                kernel_rm_state().logon_sessions[luid] = std::move(record);
            }
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr, "[ALPC] kernel RM set logon session %08x:%08x\n",
                    high, low);
        } else if (command == 5) {
            if (payload_len < 2) return STATUS_INVALID_PARAMETER;
            uint16_t name_bytes = 0;
            std::memcpy(&name_bytes, payload, 2);
            if (name_bytes == 0 || name_bytes > payload_len - 2 || (name_bytes & 1))
                return STATUS_INVALID_PARAMETER;
            std::string type_name;
            for (size_t i = 0; i < name_bytes; i += 2) {
                uint16_t ch = static_cast<uint16_t>(payload[2 + i] | (payload[3 + i] << 8));
                if (!ch) break;
                type_name.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
            }
            bool has_global_sacl = false;
            {
                std::lock_guard lk(kernel_rm_state().mu);
                has_global_sacl = kernel_rm_state().global_sacls.count(type_name) != 0;
            }
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr, "[ALPC] kernel RM global SACL type='%s' present=%d\n",
                    type_name.c_str(), has_global_sacl ? 1 : 0);
            rm_status = has_global_sacl ? 0u : 0xC0000034u;
        } else {
            supported = false;
            std::fprintf(stderr, "[ALPC] unsupported kernel RM command id=%u body=%zu\n",
                command, body.size());
            uint64_t fp = tf.x[29];
            for (int i = 0; i < 8 && fp; ++i) {
                const auto* frame = reinterpret_cast<const uint64_t*>(fp);
                uint64_t saved_fp = frame[0];
                uint64_t ret = frame[1];
                std::fprintf(stderr, "[ALPC] RM stack[%d] fp=0x%llx ret=0x%llx\n",
                    i, static_cast<unsigned long long>(fp), static_cast<unsigned long long>(ret));
                if (saved_fp <= fp || saved_fp - fp > 0x10000) break;
                fp = saved_fp;
            }
        }
        if (!supported) return STATUS_NOT_SUPPORTED;
        reply_body.assign(8, 0);
        std::memcpy(reply_body.data(), &rm_status, 4);
        auto reply = make_local_message(2, send_id, reply_body.data(), reply_body.size());
        const auto capacity = static_cast<size_t>(*length);
        if (reply.size() > capacity) {
            *length = reply.size();
            return STATUS_BUFFER_TOO_SMALL;
        }
        if (!alpc_buffer(receive, reply.size(), true)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(receive, reply.data(), reply.size());
        *length = reply.size();
        alpc::PortMessage header{};
        std::memcpy(&header, reply.data(), sizeof(header));
        return receive_attrs.deliver(0, header.id, nullptr);
    }

    if (send && receive) {
        if (flags != release_message && flags != 0)
            return unsupported_alpc("kernel LSA exchange flags", flags);
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "[ALPC] kernel LSA reply id=%u body=%zu\n", send_id, body.size());
    } else if (send) {
        if (flags != reply_message && flags != release_message)
            return unsupported_alpc("kernel LSA send flags", flags);
        return STATUS_SUCCESS;
    } else if (!receive || flags != 0) {
        return unsupported_alpc("kernel LSA receive flags", flags);
    }

    alpc::Bytes message;
    {
        std::unique_lock lk(port.local_mu);
        if (port.local_inbox.empty() && !port.local_closed) {
            if (timeout) {
                const auto deadline = alpc_deadline(timeout);
                while (port.local_inbox.empty() && !port.local_closed) {
                    const auto now = alpc::now();
                    if (now >= deadline) return STATUS_TIMEOUT;
                    port.local_cv.wait_for(lk, std::chrono::nanoseconds((deadline - now) * 100));
                }
            } else {
                port.local_cv.wait(lk, [&] {
                    return !port.local_inbox.empty() || port.local_closed;
                });
            }
        }
        if (port.local_inbox.empty())
            return port.local_closed ? STATUS_PORT_DISCONNECTED : STATUS_TIMEOUT;
        message = std::move(port.local_inbox.front());
        port.local_inbox.pop_front();
    }
    const auto capacity = static_cast<size_t>(*length);
    if (message.size() > capacity) {
        *length = message.size();
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!alpc_buffer(receive, message.size(), true)) return STATUS_ACCESS_VIOLATION;
    std::memcpy(receive, message.data(), message.size());
    *length = message.size();
    alpc::PortMessage header{};
    std::memcpy(&header, message.data(), sizeof(header));
    return receive_attrs.deliver(0, header.id, nullptr);
}

NTSTATUS exchange_alpc(TrapFrame& tf, AlpcPort& port) {
    if (port.local_kind != AlpcPort::LocalKind::none)
        return exchange_local_alpc(tf, port);
    const uint64_t id = port.endpoint.load();
    if (!id) return STATUS_PORT_DISCONNECTED;
    auto flags = static_cast<ULONG>(arg_at(tf, 1));
    auto* send = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    auto* receive = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    auto* length = reinterpret_cast<SIZE_T*>(arg_at(tf, 5));
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 7));
    flags &= ~(wait_user_mode | track_port_references);
    if (flags == (reply_message | release_message) || flags == (release_message | signal_alertable))
        flags = reply_message;
    const bool async_send = (send && !receive &&
        (flags & ~(release_message | signal_alertable | wake_policy2)) == 0);
    if (!((!flags && !send && receive) || (flags == reply_message && send && !receive) ||
        (flags == sync_request && send && receive) || async_send))
        return unsupported_alpc("exchange flags", flags);
    MessageAttributes send_attrs, receive_attrs;
    if (auto status = receive_attrs.capture(arg_at(tf, 6), AttrUse::receive)) return status;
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
        auto status = capture_alpc(send, alpc::max_total, body, flags == reply_message ? &req.message : nullptr);
        if (status != STATUS_SUCCESS) return status;
    }
    const auto use = (flags == sync_request || async_send) ? AttrUse::request :
        send ? AttrUse::reply : AttrUse::empty;
    if (auto status = send_attrs.capture(arg_at(tf, 3), use, req.message)) return status;
    req.has_work_ticket = (send_attrs.header.valid & MessageAttributes::work_on_behalf) != 0;
    req.work_ticket = send_attrs.work_ticket;
    if (async_send) req.port_context = send_attrs.message_context;
    receive_attrs.message_context = send_attrs.message_context;
    alpc::Bytes output;
    uint64_t info = 0;
    const ULONG wire_flags = async_send ? 0u : flags;
    auto status = SessionClient::instance().alpc_request(SessionOp::AlpcExchange, id, wire_flags,
        req, {}, body, info, output, port.generation);
    if (async_send && status == STATUS_SUCCESS && alpc_buffer(send, alpc::header_size, true)) {
        auto msg_id = static_cast<uint32_t>(info);
        std::memcpy(const_cast<uint8_t*>(send) + offsetof(alpc::PortMessage, id), &msg_id, sizeof(msg_id));
    }
    if (!receive) return status;
    return put_alpc(status, output, info, receive, length, receive_attrs);
}

NTSTATUS local_rm_connect(TrapFrame& tf, const std::string& name, HANDLE* out) {
    const auto flags = static_cast<ULONG>(arg_at(tf, 4));
    if (flags & ~(sync_request | wait_user_mode)) return unsupported_alpc("connect flags", flags);
    if (auto status = local_port_attributes(arg_at(tf, 2))) return status;
    alpc::Request req{};
    ULONG port_flags = 0;
    if (auto status = port_attributes(arg_at(tf, 3), req, port_flags)) return status;
    if (auto status = check_required_server_sid(arg_at(tf, 5)); status != STATUS_SUCCESS) return status;
    if (arg_at(tf, 6) || arg_at(tf, 7)) return unsupported_alpc("connection message", 1);
    MessageAttributes send_attrs, receive_attrs;
    if (auto status = send_attrs.capture(arg_at(tf, 8), AttrUse::empty)) return status;
    if (auto status = receive_attrs.capture(arg_at(tf, 9), AttrUse::receive)) return status;
    auto* timeout = reinterpret_cast<const int64_t*>(arg_at(tf, 10));
    if (timeout && !alpc_buffer(timeout, sizeof(*timeout))) return STATUS_ACCESS_VIOLATION;
    auto listener = find_local_lsa_listener();
    if (!listener) return STATUS_PORT_DISCONNECTED;
    auto obj = std::make_shared<AlpcPort>();
    obj->type = NtObjectType::AlpcPort;
    obj->name = name;
    obj->local_kind = AlpcPort::LocalKind::rm_client;
    obj->flags = port_flags;
    obj->context = req.port_context;
    *out = ObjectManager::instance().insert(std::move(obj));
    listener->push_local(make_local_message(10, 1, nullptr, 0));
    return STATUS_SUCCESS;
}

NTSTATUS local_lsa_create(TrapFrame& tf, const std::string& name, HANDLE* out) {
    if (arg_at(tf, 1)) {
        OBJECT_ATTRIBUTES oa{};
        const auto* source = reinterpret_cast<const void*>(arg_at(tf, 1));
        if (!alpc_buffer(source, sizeof(oa))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&oa, source, sizeof(oa));
        if (oa.Length != sizeof(oa)) return STATUS_INVALID_PARAMETER;
        if (oa.RootDirectory || oa.SecurityDescriptor || oa.SecurityQualityOfService ||
            (oa.Attributes & ~0x40u))
            return unsupported_alpc("communication port attributes", oa.Attributes);
    }
    alpc::Request req{};
    ULONG port_flags = 0;
    if (auto status = port_attributes(arg_at(tf, 2), req, port_flags)) return status;
    auto obj = std::make_shared<AlpcPort>();
    obj->type = NtObjectType::AlpcPort;
    obj->name = name;
    obj->local_kind = AlpcPort::LocalKind::lsa_listener;
    obj->flags = port_flags;
    ObjectManager::instance().register_named(name, obj);
    *out = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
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
        status = connect_alpc(tf, port_name, handle_out, false);
    } else if (is_theme_port(port_name)) {
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    } else if (is_se_rm_port(port_name)) {
        status = local_rm_connect(tf, port_name, handle_out);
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
        return report(connect_alpc(tf, port_name, handle_out, true));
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
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcCreatePort] name='%s'\n", port_name.c_str());
    }
    if (is_theme_port(port_name)) return STATUS_NOT_SUPPORTED;
    if (is_se_lsa_port(port_name)) return local_lsa_create(tf, port_name, handle_out);
    auto& session = SessionClient::instance();
    if ((is_rpc_port(port_name) || is_umdf_port(port_name)) && session.is_connected()) {
        if (oa.Length != sizeof(oa) || oa.RootDirectory || oa.SecurityQualityOfService ||
            (oa.Attributes & ~0x40u)) return unsupported_alpc("listener attributes", oa.Attributes);
        alpc::Request req{};
        ULONG port_flags = 0;
        if (auto status = port_attributes(arg_at(tf, 2), req, port_flags)) return status;
        const auto access = check_port_access(oa.SecurityDescriptor);
        if (access != STATUS_SUCCESS && access != STATUS_ACCESS_DENIED) return access;
        uint64_t endpoint = 0;
        alpc::Bytes output;
        const auto generation = session.generation();
        auto server_sids = serialize_caller_sids();
        auto status = session.alpc_request(SessionOp::AlpcCreate, 0, access == STATUS_ACCESS_DENIED,
            req, port_name, server_sids, endpoint, output, generation);
        if (status != STATUS_SUCCESS) return status;
        return install_port(handle_out, port_name, endpoint, generation, port_flags);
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

NTSTATUS sys_NtAlpcCreateSecurityContext(TrapFrame& tf) {
    const HANDLE port_h = arg_at(tf, 0);
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 1));
    auto* attr_buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    if (flags) return STATUS_INVALID_PARAMETER;
    if (!attr_buf || !alpc_buffer(attr_buf, 24, true)) return STATUS_ACCESS_VIOLATION;
    auto obj = ObjectManager::instance().get(port_h);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xC0000024u);
    struct AlpcSecurityAttr {
        ULONG flags;
        ULONG pad;
        uint64_t qos;
        uint64_t context_handle;
    } attr{};
    static_assert(sizeof(attr) == 24);
    std::memcpy(&attr, attr_buf, sizeof(attr));
    if (attr.qos) {
        if (!alpc_buffer(reinterpret_cast<const void*>(attr.qos), 12)) return STATUS_ACCESS_VIOLATION;
        ULONG qos_len = 0, qos_level = 0;
        std::memcpy(&qos_len, reinterpret_cast<const uint8_t*>(attr.qos), 4);
        std::memcpy(&qos_level, reinterpret_cast<const uint8_t*>(attr.qos) + 4, 4);
        if (qos_len != 12 || qos_level > 3) return STATUS_INVALID_PARAMETER;
    }
    auto& port = static_cast<AlpcPort&>(*obj);
    uint64_t ctx_id = 0;
    {
        std::lock_guard lk(port.local_mu);
        ctx_id = 0x53430000ULL + port.next_sec_ctx++;
        port.sec_contexts.insert(ctx_id);
    }
    attr.context_handle = ctx_id;
    std::memcpy(attr_buf + offsetof(AlpcSecurityAttr, context_handle), &ctx_id, sizeof(ctx_id));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcDeleteSecurityContext(TrapFrame& tf) {
    const HANDLE port_h = arg_at(tf, 0);
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 1));
    const uint64_t ctx_id = arg_at(tf, 2);
    if (flags) return STATUS_INVALID_PARAMETER;
    auto obj = ObjectManager::instance().get(port_h);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xC0000024u);
    auto& port = static_cast<AlpcPort&>(*obj);
    std::lock_guard lk(port.local_mu);
    if (!port.sec_contexts.erase(ctx_id)) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS check_alpc_message(const uint8_t* message, alpc::PortMessage& msg) {
    if (!message) return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(message, sizeof(msg))) return STATUS_ACCESS_VIOLATION;
    std::memcpy(&msg, message, sizeof(msg));
    if (msg.total < alpc::header_size || msg.total > alpc::max_total)
        return STATUS_INVALID_PARAMETER;
    if (!alpc_buffer(message, msg.total)) return STATUS_ACCESS_VIOLATION;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcQueryInformationMessage(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(static_cast<HANDLE>(arg_at(tf, 0)));
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xc0000024u);
    const auto* message = reinterpret_cast<const uint8_t*>(arg_at(tf, 1));
    const auto info_class = static_cast<ULONG>(arg_at(tf, 2));
    auto* buffer = reinterpret_cast<uint8_t*>(arg_at(tf, 3));
    const auto length = static_cast<ULONG>(arg_at(tf, 4));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 5));
    alpc::PortMessage msg{};
    if (auto status = check_alpc_message(message, msg); status != STATUS_SUCCESS) return status;
    if (info_class != 1) {
        std::fprintf(stderr, "[ALPC] unsupported message query class=%u\n", info_class);
        return STATUS_NOT_IMPLEMENTED;
    }
    constexpr ULONG needed = 8;
    if (length < needed) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buffer || !alpc_buffer(buffer, needed, true)) return STATUS_ACCESS_VIOLATION;
    if (ret_len && !alpc_buffer(ret_len, sizeof(*ret_len), true)) return STATUS_ACCESS_VIOLATION;
    const uint64_t modified = SYSTEM_TOKEN_MODIFIED_ID;
    std::memcpy(buffer, &modified, sizeof(modified));
    if (ret_len) *ret_len = needed;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcOpenSenderProcess(TrapFrame& tf) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const HANDLE port_h = arg_at(tf, 1);
    const auto* message = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 3));
    const ULONG desired = static_cast<ULONG>(arg_at(tf, 4));
    const uint64_t oa_addr = arg_at(tf, 5);
    if (!alpc_buffer(out, sizeof(*out), true)) return STATUS_ACCESS_VIOLATION;
    if (flags) return STATUS_INVALID_PARAMETER;
    if (oa_addr) {
        OBJECT_ATTRIBUTES oa{};
        if (!alpc_buffer(reinterpret_cast<const void*>(oa_addr), sizeof(oa)))
            return STATUS_ACCESS_VIOLATION;
        std::memcpy(&oa, reinterpret_cast<const void*>(oa_addr), sizeof(oa));
        if (oa.Length != sizeof(oa)) return STATUS_INVALID_PARAMETER;
        if (oa.RootDirectory || oa.ObjectName || oa.SecurityDescriptor ||
            oa.SecurityQualityOfService || (oa.Attributes & ~0x40u))
            return STATUS_NOT_SUPPORTED;
    }
    auto port = ObjectManager::instance().get(port_h);
    if (!port) return STATUS_INVALID_HANDLE;
    if (port->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xc0000024u);
    alpc::PortMessage msg{};
    if (auto status = check_alpc_message(message, msg); status != STATUS_SUCCESS) return status;
    if (!msg.pid) return STATUS_INVALID_PARAMETER;
    auto proc = std::make_shared<NtObject>();
    proc->type = NtObjectType::Process;
    if (msg.pid == static_cast<uint64_t>(::getpid())) {
        proc->name = "\\Process\\Self";
    } else {
        proc->name = "\\Process\\" + std::to_string(msg.pid);
        proc->sender_pid = msg.pid;
    }
    *out = ObjectManager::instance().insert(std::move(proc), desired);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcOpenSenderThread(TrapFrame& tf) {
    auto* out = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const HANDLE port_h = arg_at(tf, 1);
    const auto* message = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const ULONG flags = static_cast<ULONG>(arg_at(tf, 3));
    const ULONG desired = static_cast<ULONG>(arg_at(tf, 4));
    const uint64_t oa_addr = arg_at(tf, 5);
    if (!alpc_buffer(out, sizeof(*out), true)) return STATUS_ACCESS_VIOLATION;
    if (flags) return STATUS_INVALID_PARAMETER;
    if (oa_addr) {
        OBJECT_ATTRIBUTES oa{};
        if (!alpc_buffer(reinterpret_cast<const void*>(oa_addr), sizeof(oa)))
            return STATUS_ACCESS_VIOLATION;
        std::memcpy(&oa, reinterpret_cast<const void*>(oa_addr), sizeof(oa));
        if (oa.Length != sizeof(oa)) return STATUS_INVALID_PARAMETER;
        if (oa.RootDirectory || oa.ObjectName || oa.SecurityDescriptor ||
            oa.SecurityQualityOfService || (oa.Attributes & ~0x40u))
            return STATUS_NOT_SUPPORTED;
    }
    auto port = ObjectManager::instance().get(port_h);
    if (!port) return STATUS_INVALID_HANDLE;
    if (port->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xc0000024u);
    alpc::PortMessage msg{};
    if (auto status = check_alpc_message(message, msg); status != STATUS_SUCCESS) return status;
    if (!msg.pid || !msg.tid) return STATUS_INVALID_PARAMETER;
    auto th = std::make_shared<NtObject>();
    th->type = NtObjectType::Thread;
    th->name = "\\Thread\\" + std::to_string(msg.pid) + ":" + std::to_string(msg.tid);
    th->sender_pid = msg.pid;
    th->thread_tid = static_cast<int>(msg.tid);
    th->thread_is_local = (msg.pid == static_cast<uint64_t>(::getpid()));
    *out = ObjectManager::instance().insert(std::move(th), desired);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlpcImpersonateClientOfPort(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(static_cast<HANDLE>(arg_at(tf, 0)));
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::AlpcPort) return static_cast<NTSTATUS>(0xc0000024u);
    const auto flags = static_cast<ULONG>(arg_at(tf, 2));
    if (flags & ~1u) return STATUS_INVALID_PARAMETER;
    alpc::PortMessage msg{};
    if (auto status = check_alpc_message(
            reinterpret_cast<const uint8_t*>(arg_at(tf, 1)), msg); status != STATUS_SUCCESS)
        return status;
    int tid = 0;
    if (auto status = guest_thread_tid(NT_CURRENT_THREAD, tid); status != STATUS_SUCCESS)
        return status;
    std::vector<uint8_t> blob;
    if (msg.pid != 0 && msg.pid != static_cast<uint64_t>(::getpid()) &&
        SessionClient::instance().is_connected()) {
        if (SessionClient::instance().remote_query_token(
                static_cast<uint32_t>(msg.pid), static_cast<uint32_t>(msg.tid), blob) == STATUS_SUCCESS &&
            !blob.empty()) {
            return set_thread_impersonation_from_blob(tid, SECURITY_IMPERSONATION,
                blob.data(), blob.size());
        }
    } else if (msg.pid == static_cast<uint64_t>(::getpid())) {
        blob = serialize_effective_token_blob(static_cast<int>(msg.tid));
        if (!blob.empty()) {
            return set_thread_impersonation_from_blob(tid, SECURITY_IMPERSONATION,
                blob.data(), blob.size());
        }
    }
    return set_thread_impersonation_model(tid, SECURITY_IMPERSONATION, true);
}

NTSTATUS sys_NtAlpcQueryInformation(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj) return STATUS_INVALID_HANDLE;
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    if (obj->type == NtObjectType::AlpcPort) {
        const auto cls = static_cast<ULONG>(arg_at(tf, 1));
        if (cls != 0) {
            std::fprintf(stderr, "[ALPC] unsupported query class=%u\n", cls);
            return STATUS_NOT_IMPLEMENTED;
        }
        const auto& port = static_cast<const AlpcPort&>(*obj);
        const auto endpoint = port.endpoint.load();
        if (!endpoint) return STATUS_PORT_DISCONNECTED;
        struct BasicInfo { ULONG flags, sequence; uint64_t context; };
        static_assert(sizeof(BasicInfo) == 16);
        if (len < sizeof(BasicInfo)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!alpc_buffer(buf, sizeof(BasicInfo), true) ||
            (ret_len && !alpc_buffer(ret_len, sizeof(*ret_len), true))) return STATUS_ACCESS_VIOLATION;
        const BasicInfo info{port.flags, static_cast<ULONG>(endpoint), port.context};
        std::memcpy(buf, &info, sizeof(info));
        if (ret_len) *ret_len = sizeof(info);
        return STATUS_SUCCESS;
    }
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
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [AlpcSwrp] lr=0x%llx chain:",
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
REGISTER_NT_SYSCALL(NtAlpcCreateSecurityContext, 0xFFFF, sys_NtAlpcCreateSecurityContext);
REGISTER_NT_SYSCALL(NtAlpcDeleteResourceReserve, 0x0083, sys_NtAlpcDeleteResourceReserve);
REGISTER_NT_SYSCALL(NtAlpcDeleteSecurityContext, 0xFFFF, sys_NtAlpcDeleteSecurityContext);
REGISTER_NT_SYSCALL(NtAlpcDisconnectPort, 0x0086, sys_NtAlpcDisconnectPort);
REGISTER_NT_SYSCALL(NtAlpcImpersonateClientOfPort, 0x0088, sys_NtAlpcImpersonateClientOfPort);
REGISTER_NT_SYSCALL(NtAlpcQueryInformation, 0x008B, sys_NtAlpcQueryInformation);
REGISTER_NT_SYSCALL(NtAlpcQueryInformationMessage, 0x008C, sys_NtAlpcQueryInformationMessage);
REGISTER_NT_SYSCALL(NtAlpcOpenSenderProcess, 0x0089, sys_NtAlpcOpenSenderProcess);
REGISTER_NT_SYSCALL(NtAlpcOpenSenderThread, 0xFFFF, sys_NtAlpcOpenSenderThread);
REGISTER_NT_SYSCALL(NtAlpcSetInformation, 0x008F, sys_NtAlpcSetInformation);
REGISTER_NT_SYSCALL(NtConnectPort, 0x00A4, sys_NtConnectPort);
REGISTER_NT_SYSCALL(NtSecureConnectPort, 0x0195, sys_NtSecureConnectPort);
}

NTSTATUS alpc_deferred_send(HANDLE port_handle, ULONG flags, const void* message) {
    if (flags & sync_request) return STATUS_INVALID_PARAMETER;
    if (!(flags & 0x40000) || !message) return STATUS_INVALID_PARAMETER;
    auto obj = ObjectManager::instance().get(port_handle);
    if (!obj || obj->type != NtObjectType::AlpcPort) return STATUS_INVALID_HANDLE;
    auto& port = static_cast<AlpcPort&>(*obj);
    const uint64_t id = port.endpoint.load();
    if (!id) return STATUS_PORT_DISCONNECTED;
    alpc::Request req{};
    alpc::Bytes body;
    auto status = capture_alpc(static_cast<const uint8_t*>(message), alpc::max_total, body,
        &req.message);
    if (status != STATUS_SUCCESS) return status;
    if (!req.message) {
        std::fprintf(stderr, "[ALPC] deferred send without reply message id\n");
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t info = 0;
    alpc::Bytes output;
    return SessionClient::instance().alpc_request(SessionOp::AlpcExchange, id, reply_message,
        req, {}, body, info, output, port.generation);
}

void link_syscalls_alpc() {}
}
