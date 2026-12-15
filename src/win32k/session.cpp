#include "ntkernel/session.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/remote_display.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <errno.h>
#include <fstream>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

namespace ntkernel {
namespace {
constexpr uint32_t kSessionMagic = 0x57445331u;
constexpr uint32_t kMaxPayload = 16 * 1024 * 1024;

std::string lower_ascii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool send_msg(int fd, const SessionMsgHdr& hdr, const void* payload, uint32_t len, int pass_fd = -1) {
    if (fd < 0) return false;

    iovec iov[2];
    int iov_cnt = 1;
    iov[0].iov_base = const_cast<SessionMsgHdr*>(&hdr);
    iov[0].iov_len = sizeof(hdr);
    if (payload && len > 0) {
        iov[1].iov_base = const_cast<void*>(payload);
        iov[1].iov_len = len;
        iov_cnt = 2;
    }

    msghdr msg{};
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<size_t>(iov_cnt);

    union {
        cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } cmsg_u{};
    if (pass_fd >= 0) {
        msg.msg_control = cmsg_u.buf;
        msg.msg_controllen = sizeof(cmsg_u.buf);
        cmsghdr* cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(cm), &pass_fd, sizeof(int));
    }

    size_t total = sizeof(hdr) + len;
    ssize_t first = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
    if (first <= 0) return false;
    size_t sent = static_cast<size_t>(first);
    if (sent == total) return true;

    std::vector<uint8_t> flat(total);
    std::memcpy(flat.data(), &hdr, sizeof(hdr));
    if (payload && len > 0) std::memcpy(flat.data() + sizeof(hdr), payload, len);
    while (sent < total) {
        ssize_t n = ::send(fd, flat.data() + sent, total - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_msg(int fd, SessionMsgHdr& hdr, std::vector<uint8_t>& payload, int& out_fd) {
    out_fd = -1;
    payload.clear();
    if (fd < 0) return false;

    uint8_t* hbuf = reinterpret_cast<uint8_t*>(&hdr);
    size_t got = 0;
    while (got < sizeof(hdr)) {
        iovec iov{hbuf + got, sizeof(hdr) - got};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        union {
            cmsghdr align;
            char buf[CMSG_SPACE(sizeof(int))];
        } cmsg_u{};
        if (got == 0) {
            msg.msg_control = cmsg_u.buf;
            msg.msg_controllen = sizeof(cmsg_u.buf);
        }
        ssize_t n = ::recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (got == 0) {
            for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    std::memcpy(&out_fd, CMSG_DATA(cm), sizeof(int));
                }
            }
        }
        got += static_cast<size_t>(n);
    }

    if (hdr.magic != kSessionMagic || hdr.payload_len > kMaxPayload) {
        if (out_fd >= 0) ::close(out_fd);
        out_fd = -1;
        return false;
    }

    if (hdr.payload_len > 0) {
        payload.resize(hdr.payload_len);
        size_t pgot = 0;
        while (pgot < hdr.payload_len) {
            ssize_t n = ::recv(fd, payload.data() + pgot, hdr.payload_len - pgot, 0);
            if (n == 0) {
                if (out_fd >= 0) ::close(out_fd);
                out_fd = -1;
                return false;
            }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (out_fd >= 0) ::close(out_fd);
                out_fd = -1;
                return false;
            }
            pgot += static_cast<size_t>(n);
        }
    }
    return true;
}

uint64_t hash_pixels(const uint32_t* px, size_t count) {
    uint64_t h = 1469598103934665603ULL;
    size_t step = std::max<size_t>(1, count / 4096);
    for (size_t i = 0; i < count; i += step) {
        h ^= px[i];
        h *= 1099511628211ULL;
    }
    h ^= count;
    return h;
}
}

SessionClient& SessionClient::instance() {
    static SessionClient cli;
    return cli;
}

SessionClient::~SessionClient() {
    disconnect();
}

bool SessionClient::connect(const std::string& sock_path) {
    if (fd_ >= 0) return true;
    if (sock_path.empty()) return false;

    int s = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return false;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(s);
        return false;
    }
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(s);
        return false;
    }

    fd_ = s;
    sock_path_ = sock_path;
    quit_requested_ = false;

    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::Hello, static_cast<uint64_t>(::getpid()), 0, nullptr, 0, -1, reply, rpay) ||
        reply.p0 == 0) {
        disconnect();
        return false;
    }
    client_id_ = static_cast<uint32_t>(reply.p0);
    std::fprintf(stderr, "[ntkernel][SESSION] Connected to '%s' as client_id=%u\n",
        sock_path_.c_str(), client_id_);
    reg_pull_initial();
    return true;
}

void SessionClient::disconnect() {
    for (auto& [h, surf] : surfaces_) {
        if (surf.mapped && surf.map_bytes > 0) ::munmap(surf.mapped, surf.map_bytes);
        if (surf.memfd >= 0) ::close(surf.memfd);
    }
    surfaces_.clear();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    client_id_ = 0;
}

bool SessionClient::rpc(SessionOp op, uint64_t p0, uint64_t p1,
    const void* payload, uint32_t payload_len, int send_fd,
    SessionMsgHdr& reply_hdr, std::vector<uint8_t>& reply_payload,
    int* out_recv_fd) {
    if (out_recv_fd) *out_recv_fd = -1;
    if (fd_ < 0) return false;
    uint32_t seq = next_seq_++;
    if (seq == 0) seq = next_seq_++;

    SessionMsgHdr req{};
    req.magic = kSessionMagic;
    req.op = static_cast<uint32_t>(op);
    req.seq = seq;
    req.payload_len = payload_len;
    req.p0 = p0;
    req.p1 = p1;

    if (!send_msg(fd_, req, payload, payload_len, send_fd)) {
        quit_requested_ = true;
        disconnect();
        return false;
    }

    while (true) {
        SessionMsgHdr in_hdr{};
        std::vector<uint8_t> in_pay;
        int in_fd = -1;
        if (!recv_msg(fd_, in_hdr, in_pay, in_fd)) {
            quit_requested_ = true;
            disconnect();
            return false;
        }
        if (in_hdr.op == static_cast<uint32_t>(SessionOp::Reply) && in_hdr.seq == seq) {
            reply_hdr = in_hdr;
            reply_payload = std::move(in_pay);
            if (out_recv_fd) {
                *out_recv_fd = in_fd;
            } else if (in_fd >= 0) {
                ::close(in_fd);
            }
            return true;
        }
        if (in_fd >= 0) ::close(in_fd);
        async_q_.emplace_back(in_hdr, std::move(in_pay));
    }
}

void SessionClient::sync_surface(uint64_t hwnd, int x, int y, int w, int h,
    bool visible, uint32_t style,
    const std::string& cls_name, const std::string& title,
    const uint32_t* pixels) {
    if (fd_ < 0 || hwnd == 0 || w <= 0 || h <= 0 || !pixels) return;

    auto& surf = surfaces_[hwnd];
    size_t need_bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4ULL;
    bool need_attach = (surf.memfd < 0 || surf.w != w || surf.h != h);

    if (need_attach) {
        if (surf.mapped && surf.map_bytes > 0) ::munmap(surf.mapped, surf.map_bytes);
        if (surf.memfd >= 0) ::close(surf.memfd);
        surf.mapped = nullptr;
        surf.memfd = -1;
        surf.map_bytes = 0;

        int mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_surf", 0));
        if (mfd < 0) return;
        if (::ftruncate(mfd, static_cast<off_t>(need_bytes)) != 0) {
            ::close(mfd);
            return;
        }
        void* p = ::mmap(nullptr, need_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (p == MAP_FAILED) {
            ::close(mfd);
            return;
        }
        surf.memfd = mfd;
        surf.mapped = static_cast<uint32_t*>(p);
        surf.map_bytes = need_bytes;
        surf.w = w;
        surf.h = h;
        surf.last_hash = 0;
    }

    uint64_t px_hash = hash_pixels(pixels, static_cast<size_t>(w) * static_cast<size_t>(h));
    if (!need_attach && px_hash == surf.last_hash &&
        surf.last_x == x && surf.last_y == y &&
        surf.last_visible == visible && surf.last_title == title) {
        return;
    }

    std::memcpy(surf.mapped, pixels, need_bytes);
    surf.last_hash = px_hash;
    surf.last_x = x;
    surf.last_y = y;
    surf.last_visible = visible;
    surf.last_title = title;

    SurfaceMeta meta{};
    meta.x = x;
    meta.y = y;
    meta.w = w;
    meta.h = h;
    meta.visible = visible ? 1u : 0u;
    meta.style = style;
    meta.cls_len = static_cast<uint16_t>(std::min<size_t>(cls_name.size(), 256));
    meta.title_len = static_cast<uint16_t>(std::min<size_t>(title.size(), 512));

    std::vector<uint8_t> pay(sizeof(meta) + meta.cls_len + meta.title_len);
    std::memcpy(pay.data(), &meta, sizeof(meta));
    if (meta.cls_len > 0) std::memcpy(pay.data() + sizeof(meta), cls_name.data(), meta.cls_len);
    if (meta.title_len > 0) std::memcpy(pay.data() + sizeof(meta) + meta.cls_len, title.data(), meta.title_len);

    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    uint64_t wh_pack = (static_cast<uint64_t>(static_cast<uint32_t>(w)) << 32) | static_cast<uint32_t>(h);
    rpc(need_attach ? SessionOp::SurfaceAttach : SessionOp::SurfaceCommit,
        hwnd, wh_pack, pay.data(), static_cast<uint32_t>(pay.size()),
        need_attach ? surf.memfd : -1, reply, rpay);
}

void SessionClient::destroy_surface(uint64_t hwnd) {
    if (fd_ < 0 || hwnd == 0) return;
    auto it = surfaces_.find(hwnd);
    if (it != surfaces_.end()) {
        if (it->second.mapped && it->second.map_bytes > 0) {
            ::munmap(it->second.mapped, it->second.map_bytes);
        }
        if (it->second.memfd >= 0) ::close(it->second.memfd);
        surfaces_.erase(it);
    }
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    rpc(SessionOp::SurfaceDestroy, hwnd, 0, nullptr, 0, -1, reply, rpay);
}

void SessionClient::raise_focus(uint64_t hwnd) {
    if (fd_ < 0 || hwnd == 0) return;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    rpc(SessionOp::RaiseFocus, hwnd, 0, nullptr, 0, -1, reply, rpay);
}

uint64_t SessionClient::find_window(const std::string& cls_name, const std::string& title) {
    if (fd_ < 0) return 0;
    uint16_t cl = static_cast<uint16_t>(std::min<size_t>(cls_name.size(), 256));
    uint16_t tl = static_cast<uint16_t>(std::min<size_t>(title.size(), 512));
    std::vector<uint8_t> pay(4 + cl + tl);
    std::memcpy(pay.data(), &cl, 2);
    std::memcpy(pay.data() + 2, &tl, 2);
    if (cl > 0) std::memcpy(pay.data() + 4, cls_name.data(), cl);
    if (tl > 0) std::memcpy(pay.data() + 4 + cl, title.data(), tl);
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::FindWindow, 0, 0, pay.data(), static_cast<uint32_t>(pay.size()), -1, reply, rpay)) {
        return 0;
    }
    return reply.p0;
}

bool SessionClient::post_message(uint64_t hwnd, uint32_t msg, uint64_t wparam, uint64_t lparam) {
    if (fd_ < 0 || hwnd == 0) return false;
    uint64_t params[2] = {wparam, lparam};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::PostMsg, hwnd, msg, params, sizeof(params), -1, reply, rpay)) {
        return false;
    }
    return reply.p0 != 0;
}

bool SessionClient::set_clipboard(uint32_t fmt, const uint8_t* data, size_t len) {
    if (fd_ < 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    return rpc(SessionOp::ClipboardSet, fmt, 0, data, static_cast<uint32_t>(len), -1, reply, rpay);
}

bool SessionClient::get_clipboard(uint32_t fmt, std::vector<uint8_t>& out) {
    out.clear();
    if (fd_ < 0) return false;
    SessionMsgHdr reply{};
    if (!rpc(SessionOp::ClipboardGet, fmt, 0, nullptr, 0, -1, reply, out)) return false;
    return !out.empty();
}

uint64_t SessionClient::get_foreground() {
    if (fd_ < 0) return 0;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::GetForeground, 0, 0, nullptr, 0, -1, reply, rpay)) return 0;
    return reply.p0;
}

bool SessionClient::sync_create(uint32_t kind, const std::string& name, bool flag,
    int32_t init_val, int32_t max_val, bool open_if,
    uint64_t& out_id, uint32_t& out_status) {
    out_id = 0;
    out_status = 0xC0000001u;
    if (fd_ < 0 || name.empty()) return false;
    std::vector<uint8_t> pay(16 + name.size());
    uint32_t meta[4] = {
        kind,
        (flag ? 1u : 0u) | (open_if ? 2u : 0u),
        static_cast<uint32_t>(init_val),
        static_cast<uint32_t>(max_val),
    };
    std::memcpy(pay.data(), meta, 16);
    std::memcpy(pay.data() + 16, name.data(), name.size());
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncCreate, 0, 0, pay.data(), static_cast<uint32_t>(pay.size()), -1, reply, rpay)) {
        return false;
    }
    out_id = reply.p0;
    out_status = static_cast<uint32_t>(reply.p1);
    return true;
}

bool SessionClient::sync_open(uint32_t kind, const std::string& name, uint64_t& out_id) {
    out_id = 0;
    if (fd_ < 0 || name.empty()) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncOpen, kind, 0, name.data(), static_cast<uint32_t>(name.size()), -1, reply, rpay)) {
        return false;
    }
    out_id = reply.p0;
    return out_id != 0;
}

bool SessionClient::sync_signal(uint64_t obj_id, uint32_t op, int32_t count, int32_t& out_prev) {
    out_prev = 0;
    if (fd_ < 0 || obj_id == 0) return false;
    uint64_t p1 = (static_cast<uint64_t>(op) << 32) | static_cast<uint32_t>(count);
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncSignal, obj_id, p1, nullptr, 0, -1, reply, rpay)) return false;
    out_prev = static_cast<int32_t>(reply.p1);
    return reply.p0 != 0;
}

bool SessionClient::sync_try_acquire(uint64_t obj_id) {
    if (fd_ < 0 || obj_id == 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncWait, obj_id, 0, nullptr, 0, -1, reply, rpay)) return false;
    return reply.p0 != 0;
}

bool SessionClient::section_create(const std::string& name, uint64_t size, int memfd, bool open_if,
    int& out_fd, uint64_t& out_size, uint32_t& out_status) {
    out_fd = -1;
    out_size = 0;
    out_status = 0xC0000001u;
    if (fd_ < 0 || name.empty() || memfd < 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SectionCreate, size, open_if ? 1u : 0u,
        name.data(), static_cast<uint32_t>(name.size()), memfd, reply, rpay, &out_fd)) {
        return false;
    }
    out_size = reply.p0;
    out_status = static_cast<uint32_t>(reply.p1);
    return true;
}

bool SessionClient::section_open(const std::string& name, int& out_fd, uint64_t& out_size) {
    out_fd = -1;
    out_size = 0;
    if (fd_ < 0 || name.empty()) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SectionOpen, 0, 0,
        name.data(), static_cast<uint32_t>(name.size()), -1, reply, rpay, &out_fd)) {
        return false;
    }
    out_size = reply.p0;
    return out_fd >= 0;
}

static void encode_reg_entry(std::vector<uint8_t>& out, uint32_t op,
    const std::string& path, const std::string& val_name,
    uint32_t val_type, const uint8_t* data, size_t data_len) {
    uint32_t plen = static_cast<uint32_t>(path.size());
    uint32_t vlen = static_cast<uint32_t>(val_name.size());
    uint32_t dlen = static_cast<uint32_t>(data_len);
    size_t base = out.size();
    out.resize(base + 20 + plen + vlen + dlen);
    uint8_t* p = out.data() + base;
    std::memcpy(p + 0, &op, 4);
    std::memcpy(p + 4, &val_type, 4);
    std::memcpy(p + 8, &plen, 4);
    std::memcpy(p + 12, &vlen, 4);
    std::memcpy(p + 16, &dlen, 4);
    if (plen) std::memcpy(p + 20, path.data(), plen);
    if (vlen) std::memcpy(p + 20 + plen, val_name.data(), vlen);
    if (dlen && data) std::memcpy(p + 20 + plen + vlen, data, dlen);
}

static bool decode_reg_entry(const uint8_t* buf, size_t len, size_t& off,
    uint32_t& op, std::string& path, std::string& val_name,
    uint32_t& val_type, std::vector<uint8_t>& data) {
    if (off + 20 > len) return false;
    uint32_t plen = 0, vlen = 0, dlen = 0;
    std::memcpy(&op, buf + off + 0, 4);
    std::memcpy(&val_type, buf + off + 4, 4);
    std::memcpy(&plen, buf + off + 8, 4);
    std::memcpy(&vlen, buf + off + 12, 4);
    std::memcpy(&dlen, buf + off + 16, 4);
    off += 20;
    if (off + plen + vlen + dlen > len) return false;
    path.assign(reinterpret_cast<const char*>(buf + off), plen);
    off += plen;
    val_name.assign(reinterpret_cast<const char*>(buf + off), vlen);
    off += vlen;
    data.assign(buf + off, buf + off + dlen);
    off += dlen;
    return true;
}

void SessionClient::reg_mutate(uint32_t op, const std::string& path, const std::string& val_name,
    uint32_t val_type, const uint8_t* data, size_t data_len) {
    if (fd_ < 0 || path.empty()) return;
    std::vector<uint8_t> pay;
    encode_reg_entry(pay, op, path, val_name, val_type, data, data_len);
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    rpc(SessionOp::RegMutate, op, 0, pay.data(), static_cast<uint32_t>(pay.size()), -1, reply, rpay);
}

void SessionClient::reg_pull_initial() {
    if (fd_ < 0) return;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::RegPull, 0, 0, nullptr, 0, -1, reply, rpay)) return;
    size_t off = 0;
    while (off < rpay.size()) {
        uint32_t op = 0, vtype = 0;
        std::string path, vname;
        std::vector<uint8_t> data;
        if (!decode_reg_entry(rpay.data(), rpay.size(), off, op, path, vname, vtype, data)) break;
        RegistryManager::instance().apply_session_mutation(op, path, vname, vtype, data.data(), data.size());
    }
}

void SessionClient::handle_async_event(const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload) {
    auto op = static_cast<SessionOp>(hdr.op);
    if (op == SessionOp::EvQuit) {
        quit_requested_ = true;
        Win32kState::instance().post_quit(0);
        return;
    }
    if (op == SessionOp::EvPostMsg && payload.size() >= 16) {
        uint64_t wp = 0, lp = 0;
        std::memcpy(&wp, payload.data(), 8);
        std::memcpy(&lp, payload.data() + 8, 8);
        Win32kState::instance().post_message(hdr.p0, static_cast<uint32_t>(hdr.p1), wp, lp);
        return;
    }
    if (op == SessionOp::EvRegSync && !payload.empty()) {
        size_t off = 0;
        uint32_t rop = 0, vtype = 0;
        std::string path, vname;
        std::vector<uint8_t> data;
        if (decode_reg_entry(payload.data(), payload.size(), off, rop, path, vname, vtype, data)) {
            RegistryManager::instance().apply_session_mutation(rop, path, vname, vtype, data.data(), data.size());
        }
        return;
    }
    if (op == SessionOp::EvInput && payload.size() >= 16) {
        int32_t vals[4] = {0, 0, 0, 0};
        std::memcpy(vals, payload.data(), 16);
        std::string txt;
        if (payload.size() > 16) {
            txt.assign(reinterpret_cast<const char*>(payload.data() + 16), payload.size() - 16);
        }
        auto kind = static_cast<SessionInputKind>(hdr.p1);
        auto& w32 = Win32kState::instance();
        uint64_t target_hwnd = hdr.p0;
        if (kind == SessionInputKind::Click || kind == SessionInputKind::DblClick) {
            if (auto* win = w32.get_window(target_hwnd)) {
                int lx = vals[0];
                int ly = vals[1];
                bool has_caption = (win->style & 0x00C00000u) == 0x00C00000u;
                int title_h = has_caption ? 34 : 0;
                const auto* menu = (win->hmenu != 0) ? w32.get_menu(win->hmenu) : nullptr;
                int menu_h = (menu && !menu->items.empty()) ? 28 : 0;
                if (has_caption && ly >= 0 && ly < title_h && lx >= win->w - 40) {
                    w32.post_message(target_hwnd, 0x0010u, 0, 0);
                    return;
                }
                int cy = ly - title_h - menu_h;
                if (cy >= 0) {
                    w32.post_click_to_window(target_hwnd, lx, cy, kind == SessionInputKind::DblClick);
                }
            }
        } else if (kind == SessionInputKind::Key) {
            int vk = vals[0];
            uint32_t ch = static_cast<uint32_t>(vals[1]);
            bool ctrl = (vals[2] != 0);
            uint64_t dst = w32.find_key_target(target_hwnd);
            if (dst == 0) return;
            if (ctrl && vk > 0) {
                w32.post_message(dst, 0x0100u, 0x11, 1);
                w32.post_message(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
                w32.post_message(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
                w32.post_message(dst, 0x0101u, 0x11, 0xC0000001ULL);
            } else {
                if (vk > 0) w32.post_message(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
                if (ch >= 0x20u && ch <= 0xFFFFu) w32.post_message(dst, 0x0102u, ch, 1);
                if (vk > 0) w32.post_message(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
            }
        } else if (kind == SessionInputKind::Text) {
            uint64_t dst = w32.find_key_target(target_hwnd);
            w32.post_utf8_chars(dst, txt);
        } else if (kind == SessionInputKind::Wheel) {
            if (auto* win = w32.get_window(target_hwnd)) {
                bool has_caption = (win->style & 0x00C00000u) == 0x00C00000u;
                const auto* menu = (win->hmenu != 0) ? w32.get_menu(win->hmenu) : nullptr;
                int off_y = (has_caption ? 34 : 0) + ((menu && !menu->items.empty()) ? 28 : 0);
                int cy = std::max(0, vals[1] - off_y);
                w32.post_wheel_to_window(target_hwnd, vals[0], cy, win->x + vals[0], win->y + vals[1], vals[2]);
            }
        } else if (kind == SessionInputKind::Command) {
            if (vals[0] != 0) {
                w32.post_message(target_hwnd, 0x0111u, static_cast<uint32_t>(vals[0]), 0);
            }
        }
    }
}

void SessionClient::dispatch_pending_events() {
    while (!async_q_.empty()) {
        auto item = std::move(async_q_.front());
        async_q_.pop_front();
        handle_async_event(item.first, item.second);
    }
}

void SessionClient::pump_once(int timeout_ms) {
    dispatch_pending_events();
    if (fd_ < 0) return;

    pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = POLLIN;
    int r = ::poll(&pfd, 1, timeout_ms);
    if (r <= 0) return;
    if (pfd.revents & (POLLHUP | POLLERR)) {
        quit_requested_ = true;
        disconnect();
        return;
    }
    if (pfd.revents & POLLIN) {
        SessionMsgHdr hdr{};
        std::vector<uint8_t> pay;
        int in_fd = -1;
        if (!recv_msg(fd_, hdr, pay, in_fd)) {
            quit_requested_ = true;
            disconnect();
            return;
        }
        if (in_fd >= 0) ::close(in_fd);
        handle_async_event(hdr, pay);
    }
}

SessionServer& SessionServer::instance() {
    static SessionServer srv;
    return srv;
}

void SessionServer::raise_window(uint64_t hwnd) {
    auto it = std::find(z_order_.begin(), z_order_.end(), hwnd);
    if (it != z_order_.end()) {
        z_order_.erase(it);
        z_order_.push_back(hwnd);
    }
    focused_hwnd_ = hwnd;
}

void SessionServer::remove_client(uint32_t client_id) {
    auto cit = clients_.find(client_id);
    if (cit != clients_.end()) {
        if (cit->second.fd >= 0) ::close(cit->second.fd);
        clients_.erase(cit);
    }
    for (auto it = surfaces_.begin(); it != surfaces_.end(); ) {
        if (it->second.client_id == client_id) {
            uint64_t h = it->first;
            if (it->second.mapped && it->second.map_bytes > 0) {
                ::munmap(const_cast<uint32_t*>(it->second.mapped), it->second.map_bytes);
            }
            if (it->second.fd >= 0) ::close(it->second.fd);
            z_order_.erase(std::remove(z_order_.begin(), z_order_.end(), h), z_order_.end());
            if (focused_hwnd_ == h) focused_hwnd_ = z_order_.empty() ? 0 : z_order_.back();
            it = surfaces_.erase(it);
        } else {
            ++it;
        }
    }
    RemoteDisplayServer::instance().bump_revision();
}

void SessionServer::broadcast_quit() {
    SessionMsgHdr ev{};
    ev.magic = kSessionMagic;
    ev.op = static_cast<uint32_t>(SessionOp::EvQuit);
    ev.seq = 0;
    for (auto& [cid, cli] : clients_) {
        if (cli.fd >= 0) send_msg(cli.fd, ev, nullptr, 0, -1);
    }
}

void SessionServer::handle_client_msg(ClientConn& cli, const SessionMsgHdr& hdr,
    const std::vector<uint8_t>& payload, int recv_fd) {
    SessionMsgHdr rep{};
    rep.magic = kSessionMagic;
    rep.op = static_cast<uint32_t>(SessionOp::Reply);
    rep.seq = hdr.seq;

    auto op = static_cast<SessionOp>(hdr.op);
    if (op == SessionOp::Hello) {
        cli.pid = static_cast<uint32_t>(hdr.p0);
        rep.p0 = cli.client_id;
        send_msg(cli.fd, rep, nullptr, 0);
        std::fprintf(stderr, "[ntserver] Client id=%u connected (pid=%u)\n", cli.client_id, cli.pid);
        return;
    }

    if (op == SessionOp::SurfaceAttach || op == SessionOp::SurfaceCommit) {
        uint64_t hwnd = hdr.p0;
        if (payload.size() < sizeof(SurfaceMeta)) {
            if (recv_fd >= 0) ::close(recv_fd);
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        SurfaceMeta meta{};
        std::memcpy(&meta, payload.data(), sizeof(meta));
        std::string cls, title;
        size_t off = sizeof(meta);
        if (off + meta.cls_len <= payload.size()) {
            cls.assign(reinterpret_cast<const char*>(payload.data() + off), meta.cls_len);
            off += meta.cls_len;
        }
        if (off + meta.title_len <= payload.size()) {
            title.assign(reinterpret_cast<const char*>(payload.data() + off), meta.title_len);
        }

        bool is_new = (surfaces_.find(hwnd) == surfaces_.end());
        auto& s = surfaces_[hwnd];
        if (is_new) {
            s.hwnd = hwnd;
            s.client_id = cli.client_id;
            int tx = meta.x;
            int ty = meta.y;
            // cascade if another client already occupies the exact same top-left
            for (int guard = 0; guard < 8; ++guard) {
                bool clash = false;
                for (const auto& [oh, os] : surfaces_) {
                    if (oh != hwnd && os.visible && std::abs(os.x - tx) < 20 && std::abs(os.y - ty) < 20) {
                        clash = true;
                        break;
                    }
                }
                if (!clash) break;
                tx = std::min<int>(static_cast<int>(fb_w_) - std::max(120, meta.w), tx + 64);
                ty = std::min<int>(static_cast<int>(fb_h_) - std::max(80, meta.h), ty + 48);
                s.user_positioned = true;
            }
            s.x = tx;
            s.y = ty;
            z_order_.push_back(hwnd);
            focused_hwnd_ = hwnd;
        } else if (!s.user_positioned) {
            s.x = meta.x;
            s.y = meta.y;
        }

        if (op == SessionOp::SurfaceAttach && recv_fd >= 0) {
            if (s.mapped && s.map_bytes > 0) ::munmap(const_cast<uint32_t*>(s.mapped), s.map_bytes);
            if (s.fd >= 0) ::close(s.fd);
            size_t need = static_cast<size_t>(std::max(1, meta.w)) *
                static_cast<size_t>(std::max(1, meta.h)) * 4ULL;
            void* p = ::mmap(nullptr, need, PROT_READ, MAP_SHARED, recv_fd, 0);
            if (p != MAP_FAILED) {
                s.fd = recv_fd;
                s.mapped = static_cast<const uint32_t*>(p);
                s.map_bytes = need;
            } else {
                ::close(recv_fd);
                s.fd = -1;
                s.mapped = nullptr;
                s.map_bytes = 0;
            }
        } else if (recv_fd >= 0) {
            ::close(recv_fd);
        }

        s.w = meta.w;
        s.h = meta.h;
        s.visible = (meta.visible != 0);
        s.style = meta.style;
        s.cls_name = cls;
        s.title = title;
        if (s.visible && s.mapped) {
            cli.has_committed = true;
        }

        RemoteDisplayServer::instance().bump_revision();
        rep.p0 = 1;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SectionCreate) {
        std::string key = lower_ascii(std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
        bool open_if = (hdr.p1 != 0);
        auto it = sections_by_name_.find(key);
        if (it != sections_by_name_.end()) {
            if (recv_fd >= 0) ::close(recv_fd);
            if (open_if) {
                rep.p0 = it->second.size;
                rep.p1 = 0x40000000u; // STATUS_OBJECT_NAME_EXISTS
                send_msg(cli.fd, rep, nullptr, 0, it->second.fd);
            } else {
                rep.p0 = 0;
                rep.p1 = 0xC0000035u; // STATUS_OBJECT_NAME_COLLISION
                send_msg(cli.fd, rep, nullptr, 0);
            }
            return;
        }
        if (recv_fd < 0 || key.empty()) {
            if (recv_fd >= 0) ::close(recv_fd);
            rep.p1 = 0xC000000Du;
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        sections_by_name_[key] = SharedSectionObj{recv_fd, hdr.p0};
        rep.p0 = hdr.p0;
        rep.p1 = 0;
        send_msg(cli.fd, rep, nullptr, 0, recv_fd);
        return;
    }

    if (recv_fd >= 0) ::close(recv_fd);

    if (op == SessionOp::SurfaceDestroy) {
        uint64_t hwnd = hdr.p0;
        auto it = surfaces_.find(hwnd);
        if (it != surfaces_.end()) {
            if (it->second.mapped && it->second.map_bytes > 0) {
                ::munmap(const_cast<uint32_t*>(it->second.mapped), it->second.map_bytes);
            }
            if (it->second.fd >= 0) ::close(it->second.fd);
            surfaces_.erase(it);
            z_order_.erase(std::remove(z_order_.begin(), z_order_.end(), hwnd), z_order_.end());
            if (focused_hwnd_ == hwnd) focused_hwnd_ = z_order_.empty() ? 0 : z_order_.back();
            RemoteDisplayServer::instance().bump_revision();
        }
        rep.p0 = 1;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::RaiseFocus) {
        raise_window(hdr.p0);
        RemoteDisplayServer::instance().bump_revision();
        rep.p0 = 1;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::GetForeground) {
        rep.p0 = focused_hwnd_;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::FindWindow) {
        std::string cls_want, title_want;
        if (payload.size() >= 4) {
            uint16_t cl = 0, tl = 0;
            std::memcpy(&cl, payload.data(), 2);
            std::memcpy(&tl, payload.data() + 2, 2);
            if (4u + cl <= payload.size()) {
                cls_want = lower_ascii(std::string(reinterpret_cast<const char*>(payload.data() + 4), cl));
            }
            if (4u + cl + tl <= payload.size()) {
                title_want = lower_ascii(std::string(reinterpret_cast<const char*>(payload.data() + 4 + cl), tl));
            }
        }
        uint64_t found = 0;
        for (auto it = z_order_.rbegin(); it != z_order_.rend(); ++it) {
            auto sit = surfaces_.find(*it);
            if (sit == surfaces_.end()) continue;
            if (!cls_want.empty() && lower_ascii(sit->second.cls_name) != cls_want) continue;
            if (!title_want.empty() && lower_ascii(sit->second.title) != title_want) continue;
            found = sit->first;
            break;
        }
        rep.p0 = found;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::PostMsg) {
        uint64_t target = hdr.p0;
        uint32_t owner_cid = static_cast<uint32_t>((target >> 16) & 0xFFFFu);
        auto sit = surfaces_.find(target);
        if (sit != surfaces_.end()) owner_cid = sit->second.client_id;
        auto oit = clients_.find(owner_cid);
        if (oit != clients_.end() && oit->second.fd >= 0) {
            SessionMsgHdr ev{};
            ev.magic = kSessionMagic;
            ev.op = static_cast<uint32_t>(SessionOp::EvPostMsg);
            ev.seq = 0;
            ev.payload_len = static_cast<uint32_t>(payload.size());
            ev.p0 = target;
            ev.p1 = hdr.p1;
            send_msg(oit->second.fd, ev, payload.data(), static_cast<uint32_t>(payload.size()));
            rep.p0 = 1;
        } else {
            rep.p0 = 0;
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::ClipboardSet) {
        uint32_t fmt = static_cast<uint32_t>(hdr.p0);
        clipboard_[fmt] = payload;
        rep.p0 = 1;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::ClipboardGet) {
        uint32_t fmt = static_cast<uint32_t>(hdr.p0);
        auto it = clipboard_.find(fmt);
        if (it != clipboard_.end() && !it->second.empty()) {
            rep.payload_len = static_cast<uint32_t>(it->second.size());
            rep.p0 = 1;
            send_msg(cli.fd, rep, it->second.data(), rep.payload_len);
        } else {
            send_msg(cli.fd, rep, nullptr, 0);
        }
        return;
    }

    if (op == SessionOp::SectionOpen) {
        std::string key = lower_ascii(std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
        auto it = sections_by_name_.find(key);
        if (it != sections_by_name_.end() && it->second.fd >= 0) {
            rep.p0 = it->second.size;
            send_msg(cli.fd, rep, nullptr, 0, it->second.fd);
        } else {
            rep.p0 = 0;
            send_msg(cli.fd, rep, nullptr, 0);
        }
        return;
    }

    if (op == SessionOp::SyncCreate && payload.size() > 16) {
        uint32_t meta[4] = {};
        std::memcpy(meta, payload.data(), 16);
        uint32_t kind = meta[0];
        bool flag = (meta[1] & 1u) != 0;
        bool open_if = (meta[1] & 2u) != 0;
        int32_t init_val = static_cast<int32_t>(meta[2]);
        int32_t max_val = static_cast<int32_t>(meta[3]);
        std::string key = lower_ascii(std::string(
            reinterpret_cast<const char*>(payload.data() + 16), payload.size() - 16));
        auto it = sync_by_name_.find(key);
        if (it != sync_by_name_.end()) {
            auto oit = sync_objs_.find(it->second);
            if (oit != sync_objs_.end() && oit->second.kind == kind && open_if) {
                rep.p0 = oit->first;
                rep.p1 = 0x40000000u;
            } else {
                rep.p0 = 0;
                rep.p1 = 0xC0000035u;
            }
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        uint64_t oid = next_sync_id_++;
        SharedSyncObj obj{};
        obj.id = oid;
        obj.kind = kind;
        if (kind == 1) {
            obj.manual_reset = flag;
            obj.signaled = (init_val != 0);
        } else if (kind == 2) {
            obj.signaled = !flag;
            obj.owner_cid = flag ? cli.client_id : 0;
        } else if (kind == 3) {
            obj.count = init_val;
            obj.max_count = std::max(1, max_val);
        }
        sync_objs_[oid] = obj;
        sync_by_name_[key] = oid;
        rep.p0 = oid;
        rep.p1 = 0;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncOpen) {
        uint32_t kind = static_cast<uint32_t>(hdr.p0);
        std::string key = lower_ascii(std::string(reinterpret_cast<const char*>(payload.data()), payload.size()));
        auto it = sync_by_name_.find(key);
        if (it != sync_by_name_.end()) {
            auto oit = sync_objs_.find(it->second);
            if (oit != sync_objs_.end() && oit->second.kind == kind) {
                rep.p0 = oit->first;
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncSignal) {
        auto it = sync_objs_.find(hdr.p0);
        uint32_t sop = static_cast<uint32_t>(hdr.p1 >> 32);
        int32_t cnt = static_cast<int32_t>(hdr.p1 & 0xFFFFFFFFu);
        if (it != sync_objs_.end()) {
            auto& o = it->second;
            rep.p0 = 1;
            if (o.kind == 1 && sop == 1) {
                rep.p1 = o.signaled ? 1 : 0;
                o.signaled = true;
            } else if (o.kind == 1 && sop == 2) {
                rep.p1 = o.signaled ? 1 : 0;
                o.signaled = false;
            } else if (o.kind == 2 && sop == 3) {
                rep.p1 = o.signaled ? 1 : 0;
                o.signaled = true;
                o.owner_cid = 0;
            } else if (o.kind == 3 && sop == 4) {
                rep.p1 = static_cast<uint64_t>(o.count);
                o.count = std::min(o.max_count, o.count + std::max(0, cnt));
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncWait) {
        auto it = sync_objs_.find(hdr.p0);
        if (it != sync_objs_.end()) {
            auto& o = it->second;
            if (o.kind == 1 && o.signaled) {
                if (!o.manual_reset) o.signaled = false;
                rep.p0 = 1;
            } else if (o.kind == 2 && (o.signaled || o.owner_cid == cli.client_id)) {
                o.signaled = false;
                o.owner_cid = cli.client_id;
                rep.p0 = 1;
            } else if (o.kind == 3 && o.count > 0) {
                --o.count;
                rep.p0 = 1;
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::RegMutate && !payload.empty()) {
        size_t off = 0;
        RegLogEntry ent{};
        if (decode_reg_entry(payload.data(), payload.size(), off,
            ent.op, ent.path, ent.val_name, ent.val_type, ent.data)) {
            reg_log_.push_back(std::move(ent));
            SessionMsgHdr ev{};
            ev.magic = kSessionMagic;
            ev.op = static_cast<uint32_t>(SessionOp::EvRegSync);
            ev.seq = 0;
            ev.payload_len = static_cast<uint32_t>(payload.size());
            for (auto& [cid, other] : clients_) {
                if (cid != cli.client_id && other.fd >= 0) {
                    send_msg(other.fd, ev, payload.data(), ev.payload_len);
                }
            }
            rep.p0 = reg_log_.size();
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::RegPull) {
        std::vector<uint8_t> blob;
        for (const auto& e : reg_log_) {
            encode_reg_entry(blob, e.op, e.path, e.val_name, e.val_type, e.data.data(), e.data.size());
        }
        rep.p0 = reg_log_.size();
        rep.payload_len = static_cast<uint32_t>(blob.size());
        send_msg(cli.fd, rep, blob.empty() ? nullptr : blob.data(), rep.payload_len);
        return;
    }

    send_msg(cli.fd, rep, nullptr, 0);
}

void SessionServer::composite_to(std::vector<uint32_t>& fb, uint32_t& out_w, uint32_t& out_h) {
    out_w = fb_w_;
    out_h = fb_h_;
    const int fw = static_cast<int>(fb_w_);
    const int fh = static_cast<int>(fb_h_);
    fb.assign(static_cast<size_t>(fw) * fh, 0xFF1E1E1Eu);

    for (uint64_t hwnd : z_order_) {
        auto it = surfaces_.find(hwnd);
        if (it == surfaces_.end()) continue;
        const auto& s = it->second;
        if (!s.visible || !s.mapped || s.w <= 0 || s.h <= 0) continue;

        int x0 = std::max(0, s.x);
        int y0 = std::max(0, s.y);
        int x1 = std::min(fw, s.x + s.w);
        int y1 = std::min(fh, s.y + s.h);
        for (int py = y0; py < y1; ++py) {
            const uint32_t* srow = s.mapped + static_cast<size_t>(py - s.y) * s.w;
            uint32_t* drow = fb.data() + static_cast<size_t>(py) * fw;
            for (int px = x0; px < x1; ++px) {
                uint32_t c = srow[px - s.x];
                if ((c >> 24) != 0) drow[px] = c;
            }
        }
    }
}

void SessionServer::handle_http_input(SessionInputKind kind, int a, int b, int c, int d, const std::string& text) {
    auto hit_test = [&](int x, int y) -> RemoteSurface* {
        for (auto it = z_order_.rbegin(); it != z_order_.rend(); ++it) {
            auto sit = surfaces_.find(*it);
            if (sit == surfaces_.end() || !sit->second.visible) continue;
            auto& s = sit->second;
            if (x >= s.x && x < s.x + s.w && y >= s.y && y < s.y + s.h) {
                return &s;
            }
        }
        return nullptr;
    };

    if (kind == SessionInputKind::Drag) {
        if (auto* s = hit_test(a, b)) {
            raise_window(s->hwnd);
            if (b - s->y < 36) {
                s->x = std::clamp(s->x + (c - a), -s->w + 80, static_cast<int>(fb_w_) - 80);
                s->y = std::clamp(s->y + (d - b), 0, static_cast<int>(fb_h_) - 40);
                s->user_positioned = true;
                RemoteDisplayServer::instance().bump_revision();
            }
        }
        return;
    }

    uint64_t target_hwnd = focused_hwnd_;
    int p0 = a, p1 = b, p2 = c, p3 = d;
    if (kind == SessionInputKind::Click || kind == SessionInputKind::DblClick || kind == SessionInputKind::Wheel) {
        auto* s = hit_test(a, b);
        if (!s) return;
        raise_window(s->hwnd);
        target_hwnd = s->hwnd;
        p0 = a - s->x;
        p1 = b - s->y;
        RemoteDisplayServer::instance().bump_revision();
    }

    auto sit = surfaces_.find(target_hwnd);
    if (sit == surfaces_.end()) return;
    auto cit = clients_.find(sit->second.client_id);
    if (cit == clients_.end() || cit->second.fd < 0) return;

    std::vector<uint8_t> pay(16 + text.size());
    int32_t vals[4] = {p0, p1, p2, p3};
    std::memcpy(pay.data(), vals, 16);
    if (!text.empty()) std::memcpy(pay.data() + 16, text.data(), text.size());

    SessionMsgHdr ev{};
    ev.magic = kSessionMagic;
    ev.op = static_cast<uint32_t>(SessionOp::EvInput);
    ev.seq = 0;
    ev.payload_len = static_cast<uint32_t>(pay.size());
    ev.p0 = target_hwnd;
    ev.p1 = static_cast<uint32_t>(kind);
    send_msg(cit->second.fd, ev, pay.data(), static_cast<uint32_t>(pay.size()));
}

bool SessionServer::write_bmp(const std::string& path) {
    uint32_t w = 0, h = 0;
    composite_to(fb_, w, h);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;

    uint32_t img_bytes = w * h * 4u;
    uint32_t file_size = 54u + img_bytes;
    uint8_t hdr[54] = {0};
    hdr[0] = 'B';
    hdr[1] = 'M';
    std::memcpy(hdr + 2, &file_size, 4);
    uint32_t pix_off = 54u;
    std::memcpy(hdr + 10, &pix_off, 4);
    uint32_t dib_sz = 40u;
    std::memcpy(hdr + 14, &dib_sz, 4);
    int32_t sw = static_cast<int32_t>(w);
    int32_t sh = -static_cast<int32_t>(h);
    uint16_t planes = 1, bpp = 32;
    std::memcpy(hdr + 18, &sw, 4);
    std::memcpy(hdr + 22, &sh, 4);
    std::memcpy(hdr + 26, &planes, 2);
    std::memcpy(hdr + 28, &bpp, 2);
    std::memcpy(hdr + 34, &img_bytes, 4);
    f.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    f.write(reinterpret_cast<const char*>(fb_.data()), static_cast<std::streamsize>(img_bytes));
    return f.good();
}

bool SessionServer::write_ppm(const std::string& path) {
    uint32_t w = 0, h = 0;
    composite_to(fb_, w, h);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << "P6\n" << w << " " << h << "\n255\n";
    std::vector<uint8_t> rgb(static_cast<size_t>(w) * h * 3ULL);
    for (size_t i = 0; i < fb_.size(); ++i) {
        uint32_t px = fb_[i];
        rgb[i * 3 + 0] = static_cast<uint8_t>((px >> 16) & 0xFFu);
        rgb[i * 3 + 1] = static_cast<uint8_t>((px >> 8) & 0xFFu);
        rgb[i * 3 + 2] = static_cast<uint8_t>(px & 0xFFu);
    }
    f.write(reinterpret_cast<const char*>(rgb.data()), static_cast<std::streamsize>(rgb.size()));
    return f.good();
}

int SessionServer::run(const Config& cfg) {
    if (cfg.sock_path.empty()) return 1;
    ::unlink(cfg.sock_path.c_str());

    int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        std::fprintf(stderr, "[ntserver][ERROR] socket() failed: errno=%d\n", errno);
        return 1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (cfg.sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(lfd);
        return 1;
    }
    std::strncpy(addr.sun_path, cfg.sock_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(lfd, 32) != 0) {
        std::fprintf(stderr, "[ntserver][ERROR] bind/listen '%s' failed: errno=%d\n",
            cfg.sock_path.c_str(), errno);
        ::close(lfd);
        return 1;
    }

    active_ = true;
    if (!cfg.listen_spec.empty()) {
        if (!RemoteDisplayServer::instance().start(cfg.listen_spec)) {
            std::fprintf(stderr, "[ntserver][ERROR] Failed to bind --listen %s\n", cfg.listen_spec.c_str());
            ::close(lfd);
            active_ = false;
            return 1;
        }
    }

    std::fprintf(stderr, "[ntserver] Listening on unix:%s (wait_clients=%d)\n",
        cfg.sock_path.c_str(), cfg.wait_clients);

    auto start_tp = std::chrono::steady_clock::now();
    bool ready_armed = false;
    auto ready_tp = start_tp;

    while (true) {
        std::vector<pollfd> pfds;
        pfds.push_back(pollfd{lfd, POLLIN, 0});
        std::vector<uint32_t> cid_order;
        for (auto& [cid, cli] : clients_) {
            pfds.push_back(pollfd{cli.fd, POLLIN, 0});
            cid_order.push_back(cid);
        }

        int r = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 25);
        if (r > 0) {
            if (pfds[0].revents & POLLIN) {
                int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0) {
                    uint32_t cid = next_client_id_++;
                    if (next_client_id_ >= 0x7FFFu) next_client_id_ = 1;
                    ClientConn conn{};
                    conn.fd = cfd;
                    conn.client_id = cid;
                    clients_[cid] = conn;
                }
            }
            std::vector<uint32_t> dead;
            for (size_t i = 0; i < cid_order.size(); ++i) {
                short rev = pfds[i + 1].revents;
                if (!rev) continue;
                uint32_t cid = cid_order[i];
                auto it = clients_.find(cid);
                if (it == clients_.end()) continue;
                if (rev & (POLLHUP | POLLERR)) {
                    dead.push_back(cid);
                    continue;
                }
                if (rev & POLLIN) {
                    SessionMsgHdr hdr{};
                    std::vector<uint8_t> pay;
                    int rfd = -1;
                    if (!recv_msg(it->second.fd, hdr, pay, rfd)) {
                        dead.push_back(cid);
                        continue;
                    }
                    handle_client_msg(it->second, hdr, pay, rfd);
                }
            }
            for (uint32_t cid : dead) {
                remove_client(cid);
            }
        }

        if (RemoteDisplayServer::instance().is_active()) {
            RemoteDisplayServer::instance().pump_once(0);
            if (RemoteDisplayServer::instance().consume_quit_request()) break;
        }

        auto now = std::chrono::steady_clock::now();
        if (cfg.wait_clients > 0) {
            int committed = 0;
            for (const auto& [cid, cli] : clients_) {
                if (cli.has_committed) ++committed;
            }
            if (committed >= cfg.wait_clients) {
                if (!ready_armed) {
                    ready_armed = true;
                    ready_tp = now;
                } else if (now - ready_tp >= std::chrono::milliseconds(400)) {
                    break;
                }
            }
        }
        if (cfg.timeout_sec > 0 && now - start_tp >= std::chrono::seconds(cfg.timeout_sec)) {
            break;
        }
    }

    if (!cfg.dump_bmp_path.empty()) {
        bool ok = write_bmp(cfg.dump_bmp_path);
        std::fprintf(stderr, "[ntserver] Composited BMP (%ux%u, %zu windows) -> '%s' (%s)\n",
            fb_w_, fb_h_, z_order_.size(), cfg.dump_bmp_path.c_str(), ok ? "OK" : "FAILED");
    }
    if (!cfg.dump_ppm_path.empty()) {
        bool ok = write_ppm(cfg.dump_ppm_path);
        std::fprintf(stderr, "[ntserver] Composited PPM (%ux%u, %zu windows) -> '%s' (%s)\n",
            fb_w_, fb_h_, z_order_.size(), cfg.dump_ppm_path.c_str(), ok ? "OK" : "FAILED");
    }

    broadcast_quit();
    for (auto& [cid, cli] : clients_) {
        if (cli.fd >= 0) ::close(cli.fd);
    }
    clients_.clear();
    for (auto& [h, s] : surfaces_) {
        if (s.mapped && s.map_bytes > 0) ::munmap(const_cast<uint32_t*>(s.mapped), s.map_bytes);
        if (s.fd >= 0) ::close(s.fd);
    }
    surfaces_.clear();
    ::close(lfd);
    ::unlink(cfg.sock_path.c_str());
    active_ = false;
    return 0;
}
}
