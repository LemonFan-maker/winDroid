#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <list>
#include <map>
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
constexpr size_t max_total = 4096;
constexpr size_t max_entries = 64;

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

struct Request {
    Deadline deadline = UINT64_MAX;
    uint32_t tid = 0;
    uint32_t capacity = 0;
    uint32_t name_size = 0;
    uint32_t message = 0;
};
static_assert(sizeof(Request) == 24);

inline Deadline now() {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count() / 100;
}

enum class Code {
    ok, pending, missing, collision, invalid, denied, quota, stale,
    refused, timeout, closed, too_small, too_large, unsupported
};

enum class Event { connection, accepted, request, reply, receive };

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
    };
    std::map<Endpoint, Port> ports_;
    std::map<std::string, Endpoint> names_;
    std::list<InFlight> pending_;
    std::list<Wait> receivers_;
    std::vector<Completion> done_;
    Endpoint next_port_ = 1;
    Message next_message_ = 1;

    Code validate(Call call, size_t capacity) const {
        if (!call.client || !call.seq || capacity > max_total) return Code::invalid;
        if (done_.size() >= max_entries) return Code::quota;
        for (const auto& p : pending_) if (p.wait.call == call) return Code::collision;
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
                const auto kind = p->client_port ? Event::request : Event::connection;
                done_.push_back({r->call, Code::ok, kind, target, p->id, p->wait.call.client,
                    required, std::move(p->body), p->wait.call.tid});
                p->delivered = true;
            }
            r = receivers_.erase(r);
        }
    }

    Code submit(Wait wait, Endpoint client, Bytes bytes) {
        auto code = validate(wait.call, wait.capacity);
        if (code != Code::ok) return code;
        if (bytes.size() > ports_.at(wait.listener).limit - header_size) return Code::too_large;
        if (!next_message_ || pending_.size() >= max_entries) return Code::quota;
        pending_.push_back({wait, client, next_message_++, false, std::move(bytes)});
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
            done_.push_back({p.wait.call, reason, p.client_port ? Event::reply : Event::accepted,
                p.client_port, p.id, 0, 0, {}});
            return true;
        });
        receivers_.remove_if([&](const Wait& w) {
            if (!wake(w)) return false;
            done_.push_back({w.call, reason, Event::receive, w.listener, 0, 0, 0, {}});
            return true;
        });
    }

public:
    Code create(Client owner, const std::string& name, size_t limit, Endpoint& out) {
        if (!owner || name.empty() || name.size() > 255 || name.find(char(0)) != std::string::npos ||
            limit < header_size || limit > max_total) return Code::invalid;
        if (names_.contains(name)) return Code::collision;
        if (ports_.size() >= max_entries || !next_port_) return Code::quota;
        const auto id = next_port_++;
        ports_.emplace(id, Port{Role::listener, owner, id, 0, limit});
        names_.emplace(name, id);
        out = id;
        return Code::ok;
    }

    Code connect(Call call, const std::string& name, Bytes data, size_t cap, Deadline due) {
        auto n = names_.find(name);
        if (n == names_.end()) return Code::missing;
        return submit({call, n->second, cap, due}, 0, std::move(data));
    }

    Code associate(Client owner, Endpoint listener) {
        auto code = check(owner, listener, Role::listener);
        if (code != Code::ok) return code;
        auto& port = ports_.at(listener);
        if (port.associated) return Code::invalid;
        port.associated = true;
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
        return result;
    }

    Code receive(Call call, Endpoint listener, size_t cap, Deadline due) {
        auto code = check(call.client, listener, Role::listener);
        if (code != Code::ok) return code;
        code = validate(call, cap);
        if (code != Code::ok) return code;
        if (receivers_.size() >= max_entries) return Code::quota;
        receivers_.push_back({call, listener, cap, due});
        match(listener);
        return Code::pending;
    }

    Code accept(Client owner, Endpoint listener, Message id, bool allow, Bytes body, Endpoint& out,
        uint32_t tid = 0) {
        auto code = check(owner, listener, Role::listener);
        if (code != Code::ok) return code;
        auto p = lookup(id);
        if (p == pending_.end() || p->client_port || p->wait.listener != listener) return Code::stale;
        const auto limit = ports_.at(listener).limit;
        if (body.size() > limit - header_size) return Code::too_large;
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
            done_.push_back({call, Code::ok, Event::accepted, client, id, owner, needed, std::move(body), tid});
            out = server;
        }
        pending_.erase(p);
        return Code::ok;
    }

    Code request(Call call, Endpoint port, Bytes body, size_t cap, Deadline due) {
        auto code = check(call.client, port, Role::client);
        if (code != Code::ok) return code;
        return submit({call, ports_.at(port).listener, cap, due}, port, std::move(body));
    }

    Code reply(Client owner, Endpoint server, Message id, Bytes body, uint32_t tid = 0) {
        auto code = check(owner, server, Role::server);
        if (code != Code::ok) return code;
        auto p = lookup(id);
        const auto& port = ports_.at(server);
        if (p == pending_.end() || p->client_port != port.peer) return Code::stale;
        if (body.size() > port.limit - header_size) return Code::too_large;
        const size_t needed = header_size + body.size();
        if (needed > p->wait.capacity) {
            done_.push_back({p->wait.call, Code::too_small, Event::reply, port.peer, id, owner, needed, {}});
        } else {
            done_.push_back({p->wait.call, Code::ok, Event::reply, port.peer, id, owner, needed, std::move(body), tid});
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
            abort_if(Code::closed, [id](const InFlight& p) { return p.wait.listener == id; },
                [id](const Wait& w) { return w.listener == id; });
            std::erase_if(names_, [id](const auto& n) { return n.second == id; });
            std::erase_if(ports_, [id](const auto& p) { return p.second.listener == id; });
        } else {
            const auto client = port.role == Role::client ? id : port.peer;
            abort_if(Code::closed, [client](const InFlight& p) { return p.client_port == client; },
                [](const Wait&) { return false; });
            ports_.erase(port.peer);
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
