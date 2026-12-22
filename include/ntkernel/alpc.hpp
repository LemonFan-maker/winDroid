#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <list>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ntkernel::alpc {

using Client = uint32_t;
using Endpoint = uint64_t;
using Message = uint32_t;
using Deadline = uint64_t;
using Bytes = std::vector<uint8_t>;

constexpr size_t header_size = 40;
constexpr size_t max_total = 65535;
constexpr size_t max_entries = 4096;
constexpr size_t max_view_bytes = 4 * 1024 * 1024;

struct PortMessage {
    uint16_t length;
    uint16_t total;
    uint16_t type;
    uint16_t offset;
    uint64_t pid;
    uint64_t tid;
    uint32_t id;
    uint32_t reserved;
    uint64_t tail;
};
static_assert(sizeof(PortMessage) == header_size);

struct HandleTransfer {
    uint32_t object_type = 0;
    uint32_t access = 0;
    Bytes blob{};
};

struct Request {
    Deadline deadline = UINT64_MAX;
    uint32_t tid = 0;
    uint32_t capacity = 0;
    uint32_t name_size = 0;
    uint32_t message = 0;
    uint32_t limit = max_total;
    uint32_t has_work_ticket = 0;
    uint64_t port_context = 0;
    uint64_t work_ticket = 0;
    uint32_t required_sid_len = 0;
    uint32_t required_sid_pad = 0;
    uint8_t required_sid[68] = {};
    uint8_t required_sid_tail[4] = {};
    uint32_t handle_blob_size = 0;
    uint32_t handle_object_type = 0;
    uint32_t handle_access = 0;
    uint32_t handle_pad = 0;
    uint32_t view_size = 0;
    uint32_t view_flags = 0;
};
static_assert(sizeof(Request) == 152);

inline Deadline now() {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count() / 100;
}

enum class Code {
    ok, pending, missing, collision, invalid, denied, quota, stale,
    refused, timeout, closed, too_small, too_large, unsupported
};

enum class Event { connection, accepted, request, reply, receive, connect_reply, port_closed };

struct Call {
    Client client;
    uint32_t seq;
    uint32_t tid = 0;
    bool operator==(const Call& other) const {
        return client == other.client && seq == other.seq;
    }
};

struct Notice {
    Client client;
    Endpoint listener;
    Message message;
};

struct Completion {
    Call call;
    Code status;
    Event event;
    Endpoint endpoint;
    Message message;
    Client sender;
    size_t required;
    Bytes body;
    uint32_t sender_tid = 0;
    uint64_t port_context = 0;
    std::optional<uint64_t> work_ticket{};
    std::optional<HandleTransfer> handle{};
    std::optional<Bytes> view{};
};

inline Code decode(std::span<const uint8_t> frame, Bytes& body) {
    if (frame.size() < header_size || frame.size() > max_total) return Code::invalid;
    const auto u16 = [&](size_t p) { return unsigned(frame[p]) | (unsigned(frame[p + 1]) << 8); };
    if (u16(2) != frame.size() || u16(0) != frame.size() - header_size) return Code::invalid;
    if (u16(6)) return Code::unsupported;
    body.assign(frame.begin() + header_size, frame.end());
    return Code::ok;
}

class Broker {
    enum class Role { listener, server, client };
    struct Port {
        Role role;
        Client owner;
        Endpoint listener;
        Endpoint peer;
        size_t limit;
        bool associated = false;
        Message notified = 0;
        uint64_t context = 0;
        bool deny_connect = false;
        std::vector<Bytes> server_sids = {};
    };
    struct Wait {
        Call call;
        Endpoint listener;
        size_t capacity;
        Deadline deadline;
    };
    struct InFlight {
        Wait wait;
        Endpoint client_port;
        Message id;
        bool delivered;
        Bytes body;
        size_t limit;
        std::optional<uint64_t> work_ticket;
        bool async_reply = false;
        uint64_t message_context = 0;
        std::optional<HandleTransfer> handle{};
        bool async_connect = false;
        Endpoint async_client = 0;
        std::optional<Bytes> view{};
        bool self_post = false;
    };
    struct ClientReply {
        Endpoint client_port;
        Message id;
        Client sender;
        uint32_t sender_tid;
        Bytes body;
        std::optional<uint64_t> work_ticket;
        uint64_t message_context;
        std::optional<HandleTransfer> handle{};
        Event event = Event::reply;
        std::optional<Bytes> view{};
    };
    struct ClosedReply {
        Message id;
        Endpoint listener;
        size_t limit;
    };
    std::map<Endpoint, Port> ports_;
    std::map<std::string, Endpoint> names_;
    std::list<InFlight> pending_;
    std::list<ClosedReply> closed_replies_;
    std::list<ClientReply> client_replies_;
    std::list<Wait> receivers_;
    std::vector<Completion> done_;
    Endpoint next_port_ = 1;
    Message next_message_ = 1;

    Code validate(Call call, size_t capacity) const {
        if (!call.client || !call.seq || capacity > max_total) return Code::invalid;
        if (done_.size() >= max_entries) return Code::quota;
        for (const auto& p : pending_) if (!p.async_reply && !p.async_connect && p.wait.call == call) return Code::collision;
        for (const auto& w : receivers_) if (w.call == call) return Code::collision;
        for (const auto& d : done_) if (d.call == call) return Code::collision;
        return Code::ok;
    }

    Code check(Client owner, Endpoint port, Role role) const {
        auto it = ports_.find(port);
        if (it == ports_.end()) return Code::missing;
        if (it->second.owner != owner) return Code::denied;
        if (it->second.role != role) return Code::invalid;
        return Code::ok;
    }

    void match(Endpoint listener) {
        for (auto r = receivers_.begin(); r != receivers_.end();) {
            if (r->listener != listener) {
                ++r;
                continue;
            }
            auto p = std::find_if(pending_.begin(), pending_.end(), [listener](const InFlight& item) {
                return item.wait.listener == listener && !item.delivered;
            });
            if (p == pending_.end()) break;
            const size_t required = p->body.size() + header_size;
            if (r->capacity < required) {
                done_.push_back({r->call, Code::too_small, Event::receive, listener, 0, 0, required, {}});
            } else {
                const auto target = p->client_port ? ports_.at(p->client_port).peer : listener;
                const auto kind = p->self_post ? Event::request :
                    (p->client_port ? Event::request : Event::connection);
                done_.push_back({r->call, Code::ok, kind, target, p->id, p->wait.call.client,
                    required, std::move(p->body), p->wait.call.tid, ports_.at(target).context,
                    p->work_ticket, std::move(p->handle), std::move(p->view)});
                if (p->self_post) pending_.erase(p);
                else p->delivered = true;
            }
            r = receivers_.erase(r);
        }
    }

    void match_client(Endpoint client_port) {
        for (auto r = receivers_.begin(); r != receivers_.end();) {
            if (r->listener != client_port) {
                ++r;
                continue;
            }
            auto it = std::find_if(client_replies_.begin(), client_replies_.end(),
                [client_port](const ClientReply& item) { return item.client_port == client_port; });
            if (it == client_replies_.end()) break;
            const size_t required = it->body.size() + header_size;
            if (r->capacity < required) {
                done_.push_back({r->call, Code::too_small, Event::reply, client_port, 0, 0, required, {}});
            } else {
                done_.push_back({r->call, Code::ok, it->event, client_port, it->id, it->sender,
                    required, std::move(it->body), it->sender_tid, it->message_context, it->work_ticket,
                    std::move(it->handle), std::move(it->view)});
                client_replies_.erase(it);
            }
            r = receivers_.erase(r);
        }
    }

    Code submit(Wait wait, Endpoint client, Bytes bytes, size_t limit, std::optional<uint64_t> ticket,
        std::optional<HandleTransfer> handle = {}, std::optional<Bytes> view = {}) {
        auto code = validate(wait.call, wait.capacity);
        if (code != Code::ok) return code;
        if (limit < header_size || limit > max_total) return Code::invalid;
        if (bytes.size() > limit - header_size) return Code::too_large;
        if (!next_message_ || pending_.size() >= max_entries) return Code::quota;
        pending_.push_back({wait, client, next_message_++, false, std::move(bytes), limit, ticket,
            false, 0, std::move(handle), false, 0, std::move(view)});
        match(wait.listener);
        return Code::pending;
    }

    auto lookup(Message id) {
        return std::find_if(pending_.begin(), pending_.end(), [id](const InFlight& p) {
            return p.id == id && p.delivered;
        });
    }

    template<class P, class W>
    void abort_if(Code reason, P cancel, W wake) {
        pending_.remove_if([&](const InFlight& p) {
            if (!cancel(p)) return false;
            if (!p.async_reply && !p.async_connect) {
                done_.push_back({p.wait.call, reason, p.client_port ? Event::reply : Event::accepted,
                    p.client_port, p.id, 0, 0, {}});
            }
            return true;
        });
        receivers_.remove_if([&](const Wait& w) {
            if (!wake(w)) return false;
            done_.push_back({w.call, reason, Event::receive, w.listener, 0, 0, 0, {}});
            return true;
        });
    }

public:
    Code create(Client owner, const std::string& name, size_t limit, Endpoint& out, bool deny_connect,
        std::vector<Bytes> server_sids = {}) {
        if (!owner || name.empty() || name.size() > 255 || name.find(char(0)) != std::string::npos ||
            limit < header_size || limit > max_total) return Code::invalid;
        if (names_.contains(name)) return Code::collision;
        if (ports_.size() >= max_entries || !next_port_) return Code::quota;
        const auto id = next_port_++;
        Port listener{Role::listener, owner, id, 0, limit};
        listener.deny_connect = deny_connect;
        listener.server_sids = std::move(server_sids);
        ports_.emplace(id, std::move(listener));
        names_.emplace(name, id);
        out = id;
        return Code::ok;
    }

    Code connect(Call call, const std::string& name, Bytes data, size_t cap, Deadline due,
        size_t limit, bool deny_connect, std::span<const uint8_t> required_sid = {}) {
        auto n = names_.find(name);
        if (n == names_.end()) return Code::missing;
        const auto& listener = ports_.at(n->second);
        if (deny_connect || listener.deny_connect) return Code::denied;
        if (!required_sid.empty()) {
            bool matched = false;
            for (const auto& s : listener.server_sids) {
                if (s.size() == required_sid.size() &&
                    std::equal(s.begin(), s.end(), required_sid.begin())) {
                    matched = true;
                    break;
                }
            }
            if (!matched) return Code::denied;
        }
        return submit({call, n->second, cap, due}, 0, std::move(data), std::min(limit, listener.limit), std::nullopt);
    }

    Code connect_async(Client owner, uint32_t tid, const std::string& name, Bytes data,
        size_t limit, bool deny_connect, Endpoint& out, std::span<const uint8_t> required_sid = {},
        Client* server_owner = nullptr) {
        if (!owner) return Code::invalid;
        auto n = names_.find(name);
        if (n == names_.end()) return Code::missing;
        const auto& listener = ports_.at(n->second);
        if (deny_connect || listener.deny_connect) return Code::denied;
        if (!required_sid.empty()) {
            bool matched = false;
            for (const auto& s : listener.server_sids) {
                if (s.size() == required_sid.size() &&
                    std::equal(s.begin(), s.end(), required_sid.begin())) {
                    matched = true;
                    break;
                }
            }
            if (!matched) return Code::denied;
        }
        const size_t eff_limit = std::min(limit, listener.limit);
        if (eff_limit < header_size || eff_limit > max_total) return Code::invalid;
        if (data.size() > eff_limit - header_size) return Code::too_large;
        if (ports_.size() > max_entries - 2 || !next_port_ || !next_message_ ||
            pending_.size() >= max_entries) return Code::quota;
        const Endpoint client = next_port_++;
        ports_.emplace(client, Port{Role::client, owner, n->second, 0, eff_limit});
        const Message id = next_message_++;
        pending_.push_back({{Call{owner, 0, tid}, n->second, 0, UINT64_MAX},
            0, id, false, std::move(data), eff_limit, std::nullopt, false, 0, {}, true, client});
        match(n->second);
        out = client;
        if (server_owner) *server_owner = listener.owner;
        return Code::ok;
    }

    Code associate(Client owner, Endpoint target) {
        auto it = ports_.find(target);
        if (it == ports_.end()) return Code::missing;
        if (it->second.owner != owner) return Code::denied;
        if (it->second.role != Role::listener && it->second.role != Role::client) return Code::invalid;
        it->second.associated = true;
        // Re-association (as done by recurring wait-completion-packet arms)
        // must replay any pending notification that raced with the previous arm.
        it->second.notified = 0;
        return Code::ok;
    }

    std::vector<Notice> notices() {
        std::vector<Notice> result;
        for (const auto& p : pending_) {
            if (p.delivered) continue;
            auto& port = ports_.at(p.wait.listener);
            if (!port.associated || p.id <= port.notified) continue;
            result.push_back({port.owner, p.wait.listener, p.id});
            port.notified = p.id;
        }
        for (const auto& r : client_replies_) {
            auto it = ports_.find(r.client_port);
            if (it == ports_.end()) continue;
            auto& port = it->second;
            if (!port.associated || r.id <= port.notified) continue;
            result.push_back({port.owner, r.client_port, r.id});
            port.notified = r.id;
        }
        return result;
    }

    Code receive(Call call, Endpoint target, size_t cap, Deadline due) {
        auto it = ports_.find(target);
        if (it == ports_.end()) return Code::missing;
        if (it->second.owner != call.client) return Code::denied;
        if (it->second.role != Role::listener && it->second.role != Role::client) return Code::invalid;
        auto code = validate(call, cap);
        if (code != Code::ok) return code;
        if (receivers_.size() >= max_entries) return Code::quota;
        receivers_.push_back({call, target, cap, due});
        if (it->second.role == Role::listener) match(target);
        else match_client(target);
        return Code::pending;
    }

    Code accept(Client owner, Endpoint listener, Message id, bool allow, Bytes body, Endpoint& out,
        uint32_t tid, size_t port_limit, uint64_t context) {
        auto code = check(owner, listener, Role::listener);
        if (code != Code::ok) return code;
        auto p = lookup(id);
        if (p == pending_.end() || p->client_port || p->wait.listener != listener) return Code::stale;
        const auto limit = std::min(port_limit, p->limit);
        if (limit < header_size) return Code::invalid;
        if (body.size() > limit - header_size) return Code::too_large;
        if (p->async_connect) {
            const Endpoint client = p->async_client;
            auto cit = ports_.find(client);
            pending_.erase(p);
            if (cit == ports_.end()) return allow ? Code::closed : Code::ok;
            if (!allow) {
                client_replies_.push_back({client, id, owner, tid, {}, std::nullopt, 0, {},
                    Event::port_closed});
                match_client(client);
                return Code::ok;
            }
            if (ports_.size() >= max_entries || !next_port_ || next_port_ == UINT64_MAX)
                return Code::quota;
            const Endpoint server = next_port_++;
            cit->second.peer = server;
            cit->second.limit = limit;
            ports_.emplace(server, Port{Role::server, owner, listener, client, limit});
            ports_.at(server).context = context;
            client_replies_.push_back({client, id, owner, tid, std::move(body), std::nullopt, 0, {},
                Event::connect_reply});
            match_client(client);
            out = server;
            return Code::ok;
        }
        const auto call = p->wait.call;
        if (!allow) {
            done_.push_back({call, Code::refused, Event::accepted, 0, id, owner, 0, {}});
        } else {
            if (ports_.size() > max_entries - 2 || !next_port_ || next_port_ == UINT64_MAX) return Code::quota;
            const size_t needed = header_size + body.size();
            if (needed > p->wait.capacity) {
                done_.push_back({call, Code::too_small, Event::accepted, 0, id, owner, needed, {}});
                pending_.erase(p);
                return Code::too_small;
            }
            const Endpoint client = next_port_++;
            const Endpoint server = next_port_++;
            ports_.emplace(client, Port{Role::client, call.client, listener, server, limit});
            ports_.emplace(server, Port{Role::server, owner, listener, client, limit});
            ports_.at(server).context = context;
            done_.push_back({call, Code::ok, Event::accepted, client, id, owner, needed, std::move(body), tid});
            out = server;
        }
        pending_.erase(p);
        return Code::ok;
    }

    Code request(Call call, Endpoint port, Bytes body, size_t cap, Deadline due, std::optional<uint64_t> ticket,
        std::optional<HandleTransfer> handle = {}, std::optional<Bytes> view = {}) {
        auto code = check(call.client, port, Role::client);
        if (code != Code::ok) return code;
        const auto& client = ports_.at(port);
        if (!client.peer) return Code::closed;
        return submit({call, client.listener, cap, due}, port, std::move(body), client.limit, ticket,
            std::move(handle), std::move(view));
    }

    Code request_async(Client owner, Endpoint port, uint32_t tid, Bytes body,
        std::optional<uint64_t> ticket, uint64_t message_context, Endpoint& out_id,
        std::optional<HandleTransfer> handle = {}, std::optional<Bytes> view = {}) {
        auto it = ports_.find(port);
        if (it == ports_.end()) return Code::missing;
        if (it->second.owner != owner) return Code::denied;
        const auto& info = it->second;
        if (info.role != Role::client && info.role != Role::listener) return Code::invalid;
        if (info.role == Role::client && !info.peer) return Code::closed;
        if (info.limit < header_size || info.limit > max_total) return Code::invalid;
        if (body.size() > info.limit - header_size) return Code::too_large;
        if (!next_message_ || pending_.size() >= max_entries) return Code::quota;
        const Message id = next_message_++;
        const bool is_self = info.role == Role::listener;
        const Endpoint listener = is_self ? port : info.listener;
        const Endpoint client_port = is_self ? 0 : port;
        pending_.push_back({{Call{owner, 0, tid}, listener, 0, UINT64_MAX},
            client_port, id, false, std::move(body), info.limit, ticket, true, message_context,
            std::move(handle), false, 0, std::move(view), is_self});
        match(listener);
        out_id = id;
        return Code::ok;
    }

    Code reply(Client owner, Endpoint server, Message id, Bytes body, uint32_t tid, std::optional<uint64_t> ticket,
        std::optional<HandleTransfer> handle = {}, std::optional<Bytes> view = {}) {
        auto port = ports_.find(server);
        if (port == ports_.end()) return Code::missing;
        if (port->second.owner != owner) return Code::denied;
        if (port->second.role == Role::client) return Code::invalid;
        auto p = lookup(id);
        if (p == pending_.end()) {
            auto closed = std::find_if(closed_replies_.begin(), closed_replies_.end(),
                [id, server](const ClosedReply& r) { return r.id == id && r.listener == server; });
            if (port->second.role != Role::listener || closed == closed_replies_.end())
                return Code::stale;
            if (body.size() > closed->limit - header_size) return Code::too_large;
            closed_replies_.erase(closed);
            return Code::ok;
        }
        if (!p->client_port) return Code::stale;
        // A listener can answer any delivered request on its own connections.
        if (port->second.role == Role::listener ? p->wait.listener != server : p->client_port != port->second.peer)
            return Code::stale;
        if (body.size() > p->limit - header_size) return Code::too_large;
        if (p->async_reply) {
            const Endpoint client_port = p->client_port;
            client_replies_.push_back({client_port, id, owner, tid, std::move(body), ticket,
                p->message_context, std::move(handle), Event::reply, std::move(view)});
            pending_.erase(p);
            match_client(client_port);
            return Code::ok;
        }
        const size_t needed = header_size + body.size();
        if (needed > p->wait.capacity) {
            done_.push_back({p->wait.call, Code::too_small, Event::reply, p->client_port, id, owner, needed, {}});
        } else {
            done_.push_back({p->wait.call, Code::ok, Event::reply, p->client_port, id, owner,
                needed, std::move(body), tid, 0, ticket, std::move(handle), std::move(view)});
        }
        pending_.erase(p);
        return Code::ok;
    }

    int poll_timeout(Deadline now) const {
        Deadline due = now + 250000;
        for (const auto& p : pending_) due = std::min(due, p.wait.deadline);
        for (const auto& r : receivers_) due = std::min(due, r.deadline);
        if (due <= now) return 0;
        return static_cast<int>((due - now + 9999) / 10000);
    }

    void expire(Deadline now) {
        abort_if(Code::timeout, [now](const InFlight& p) { return p.wait.deadline <= now; },
            [now](const Wait& w) { return w.deadline <= now; });
    }

    Code close(Client owner, Endpoint id) {
        auto it = ports_.find(id);
        if (it == ports_.end()) return Code::missing;
        if (it->second.owner != owner) return Code::denied;
        const auto port = it->second;
        if (port.role == Role::listener) {
            std::vector<Endpoint> clients;
            for (const auto& [ep, info] : ports_) {
                if (info.listener == id && info.role == Role::client) clients.push_back(ep);
            }
            abort_if(Code::closed, [id](const InFlight& p) { return p.wait.listener == id; },
                [id, &clients](const Wait& w) {
                    return w.listener == id ||
                        std::find(clients.begin(), clients.end(), w.listener) != clients.end();
                });
            client_replies_.remove_if([&clients](const ClientReply& r) {
                return std::find(clients.begin(), clients.end(), r.client_port) != clients.end();
            });
            closed_replies_.remove_if([id](const ClosedReply& r) { return r.listener == id; });
            std::erase_if(names_, [id](const auto& n) { return n.second == id; });
            std::erase_if(ports_, [id](const auto& p) { return p.second.listener == id; });
        } else {
            const auto client = port.role == Role::client ? id : port.peer;
            if (port.role == Role::client) {
                for (auto p = pending_.begin(); p != pending_.end();) {
                    if (p->client_port == id && p->async_reply && p->delivered &&
                        closed_replies_.size() < max_entries) {
                        closed_replies_.push_back({p->id, p->wait.listener, p->limit});
                        p = pending_.erase(p);
                    } else {
                        ++p;
                    }
                }
            }
            abort_if(Code::closed, [client](const InFlight& p) {
                return p.client_port == client || p.async_client == client;
            },
                [client](const Wait& w) { return w.listener == client; });
            client_replies_.remove_if([client](const ClientReply& r) { return r.client_port == client; });
            if (port.peer) ports_.erase(port.peer);
            ports_.erase(id);
        }
        return Code::ok;
    }

    void disconnect(Client owner) {
        for (;;) {
            auto it = std::find_if(ports_.begin(), ports_.end(), [owner](const auto& p) {
                return p.second.owner == owner;
            });
            if (it == ports_.end()) break;
            close(owner, it->first);
        }
        pending_.remove_if([owner](const InFlight& p) { return p.wait.call.client == owner; });
        std::erase_if(done_, [owner](const auto& d) { return d.call.client == owner; });
    }

    auto take() { return std::exchange(done_, {}); }
    size_t active() const { return ports_.size(); }
    size_t outstanding() const { return pending_.size() + receivers_.size(); }
};

}
