#include "ntkernel/session.hpp"
#ifdef WINDROID_SDL2
#include "ntkernel/native_display.hpp"
#endif
#include "ntkernel/regf.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/vm.hpp"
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
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace ntkernel {
namespace {
constexpr uint32_t kSessionVersion = 13;
constexpr uint32_t kSessionMagic = 0x57445331u;
constexpr uint32_t kMaxPayload = 16 * 1024 * 1024;
constexpr NTSTATUS STATUS_PROCESS_IS_TERMINATING = static_cast<NTSTATUS>(0xC000010Au);

struct SessionVmReq {
    uint64_t addr;
    uint64_t size;
    uint32_t arg1;
    uint32_t arg2;
};

enum : uint64_t {
    kVmAlloc = 1,
    kVmFree = 2,
    kVmRead = 3,
    kVmWrite = 4,
    kVmProtect = 5,
    kVmDupToken = 6,
    kVmQueryToken = 7,
    kVmDupFrom = 8,
    kVmDupTo = 9,
    kVmQueryProcessString = 10,
};

struct SessionDupMeta {
    uint32_t kind; // 1=Section, 2=Token, 3=File, 4=Event
    uint32_t granted;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t flags;
    uint32_t data_len;
    uint64_t val0;
};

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

}

SessionClient& SessionClient::instance() {
    static SessionClient cli;
    return cli;
}

SessionClient::~SessionClient() {
    disconnect();
    if (alpc_thread_.joinable()) {
        {
            std::lock_guard lock(io_mutex_);
            alpc_thread_.request_stop();
            wake_alpc_io();
        }
        alpc_cv_.notify_all();
        alpc_thread_.join();
        ::close(alpc_wake_);
    }
}

bool SessionClient::connect(const std::string& sock_path) {
    std::lock_guard lock(io_mutex_);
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
    if (!rpc(SessionOp::Hello, static_cast<uint64_t>(::getpid()), kSessionVersion, nullptr, 0, -1, reply, rpay) ||
        reply.p0 == 0 || reply.p1 != kSessionVersion) {
        std::fprintf(stderr, "[ntkernel][SESSION] Handshake failed, expected protocol %u\n", kSessionVersion);
        disconnect();
        return false;
    }
    client_id_ = static_cast<uint32_t>(reply.p0);
    std::fprintf(stderr, "[ntkernel][SESSION] Connected to '%s' as client_id=%u\n",
        sock_path_.c_str(), client_id());
    reg_pull_initial();
    ensure_io_thread();
    alpc_cv_.notify_all();
    return true;
}

void SessionClient::disconnect() {
    std::lock_guard lock(io_mutex_);
    for (auto& item : async_q_) {
        if (item.fd >= 0) ::close(item.fd);
    }
    async_q_.clear();
    waiting_seqs_.clear();
    alpc_ready_.clear();
    for (auto& item : vm_requests_) {
        if (item.fd >= 0) ::close(item.fd);
    }
    vm_requests_.clear();
    for (auto token : wait_tokens_) wait_ready_.emplace_back(token, false);
    wait_tokens_.clear();
    for (auto& [id, endpoint_state] : alpc_bindings_)
        for (auto& binding : endpoint_state.bindings) --binding.queue->iocp_alpc_sources;
    alpc_bindings_.clear();
    wake_alpc_io();
    alpc_cv_.notify_all();
    ++generation_;
    for (auto& [h, surf] : surfaces_) {
        if (surf.mapped && surf.map_bytes > 0) host_munmap(surf.mapped, surf.map_bytes);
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
    int* out_recv_fd, TrapFrame* waiting, ReplyMode mode, uint64_t generation) {
    std::unique_lock lock(io_mutex_);
    if (out_recv_fd) *out_recv_fd = -1;
    if (fd_ < 0 || (generation && generation != generation_)) return false;
    const bool deferred = mode == ReplyMode::Deferred;
    if ((deferred && (waiting || quit_requested_)) || (waiting && out_recv_fd))
        return false;
    uint32_t seq = next_seq_++;
    while (!seq || waiting_seqs_.contains(seq)) seq = next_seq_++;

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

    if (waiting || deferred) {
        waiting_seqs_.insert(seq);
        while (fd_ >= 0 && !quit_requested_ && waiting_seqs_.contains(seq)) {
            auto item = std::find_if(async_q_.begin(), async_q_.end(), [seq, waiting](const auto& entry) {
                auto kind = static_cast<SessionOp>(entry.hdr.op);
                return (kind == SessionOp::Reply && entry.hdr.seq == seq) ||
                    (waiting && kind == SessionOp::EvSendMsg) || kind == SessionOp::EvQuit;
            });
            if (item == async_q_.end()) {
                if (alpc_thread_.joinable() &&
                    alpc_thread_.get_id() != std::this_thread::get_id()) {
                    alpc_cv_.wait_for(lock, std::chrono::milliseconds(25));
                } else {
                    lock.unlock();
                    receive_once(25);
                    lock.lock();
                }
                continue;
            }
            if (!waiting && item->hdr.op == static_cast<uint32_t>(SessionOp::EvQuit)) break;
            auto pkt = std::move(*item);
            async_q_.erase(item);
            if (pkt.hdr.op == static_cast<uint32_t>(SessionOp::Reply)) {
                waiting_seqs_.erase(seq);
                reply_hdr = pkt.hdr;
                reply_payload = std::move(pkt.bytes);
                if (out_recv_fd) {
                    *out_recv_fd = pkt.fd;
                } else if (pkt.fd >= 0) {
                    ::close(pkt.fd);
                }
                return true;
            }
            if (pkt.fd >= 0) ::close(pkt.fd);
            lock.unlock();
            handle_async_event(*waiting, pkt.hdr, pkt.bytes);
            lock.lock();
        }
        waiting_seqs_.erase(seq);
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
        enqueue_event(in_hdr, std::move(in_pay), in_fd);
    }
}

void SessionClient::enqueue_event(const SessionMsgHdr& hdr, std::vector<uint8_t> bytes, int in_fd) {
    const auto kind = static_cast<SessionOp>(hdr.op);
    if (kind == SessionOp::EvWaitReady) {
        if (in_fd >= 0) ::close(in_fd);
        if (!bytes.empty() || hdr.seq || hdr.p1 || !wait_tokens_.erase(hdr.p0)) return;
        wait_ready_.emplace_back(hdr.p0, true);
        wake_alpc_io();
        return;
    }
    if (kind == SessionOp::EvAlpcReady) {
        if (in_fd >= 0) ::close(in_fd);
        auto it = alpc_bindings_.find(hdr.p0);
        if (!bytes.empty() || hdr.seq || it == alpc_bindings_.end() ||
            it->second.bindings.empty() || hdr.p1 <= it->second.last ||
            hdr.p1 > UINT32_MAX) return;
        it->second.last = static_cast<uint32_t>(hdr.p1);
        alpc_ready_.push_back(hdr.p0);
        wake_alpc_io();
        return;
    }
    if (kind == SessionOp::EvVmOp) {
        vm_requests_.push_back(AsyncPacket{hdr, std::move(bytes), in_fd});
        wake_alpc_io();
        alpc_cv_.notify_all();
        return;
    }
    if (kind != SessionOp::Reply || waiting_seqs_.contains(hdr.seq)) {
        async_q_.push_back(AsyncPacket{hdr, std::move(bytes), in_fd});
        alpc_cv_.notify_all();
    } else if (in_fd >= 0) {
        ::close(in_fd);
    }
}

void SessionClient::wake_alpc_io() {
    if (alpc_wake_ < 0 || alpc_thread_.get_id() == std::this_thread::get_id()) return;
    uint64_t one = 1;
    while (::write(alpc_wake_, &one, sizeof(one)) < 0 && errno == EINTR) {}
}

void SessionClient::run_alpc_io(std::stop_token stop) {
    std::unique_lock lock(io_mutex_);
    while (!stop.stop_requested()) {
        if (!vm_requests_.empty()) {
            auto pkt = std::move(vm_requests_.front());
            vm_requests_.pop_front();
            auto& hdr = pkt.hdr;
            auto& bytes = pkt.bytes;
            int in_fd = pkt.fd;
            lock.unlock();
            NTSTATUS st = STATUS_INVALID_PARAMETER;
            uint64_t out_base = 0;
            uint64_t out_size = 0;
            int out_fd = -1;
            std::vector<uint8_t> out_pay(sizeof(uint64_t), 0);
            if (bytes.size() >= sizeof(SessionVmReq)) {
                SessionVmReq req{};
                std::memcpy(&req, bytes.data(), sizeof(req));
                if (hdr.p0 == kVmAlloc) {
                    uint64_t base = req.addr;
                    size_t sz = static_cast<size_t>(req.size);
                    st = VirtualMemoryManager::instance().allocate(base, sz, req.arg1, req.arg2);
                    out_base = base;
                    out_size = sz;
                } else if (hdr.p0 == kVmFree) {
                    uint64_t base = req.addr;
                    size_t sz = static_cast<size_t>(req.size);
                    st = VirtualMemoryManager::instance().free(base, sz, req.arg1);
                    out_base = base;
                    out_size = sz;
                } else if (hdr.p0 == kVmProtect) {
                    uint64_t base = req.addr;
                    size_t sz = static_cast<size_t>(req.size);
                    ULONG old_prot = 0;
                    st = VirtualMemoryManager::instance().protect(base, sz, req.arg1, old_prot);
                    out_base = base;
                    out_size = sz;
                    out_pay.resize(sizeof(uint64_t) + sizeof(ULONG));
                    std::memcpy(out_pay.data() + sizeof(uint64_t), &old_prot, sizeof(old_prot));
                } else if (hdr.p0 == kVmRead) {
                    if (req.size > kMaxPayload - sizeof(uint64_t)) {
                        st = STATUS_INVALID_PARAMETER;
                    } else if (req.size == 0) {
                        st = STATUS_SUCCESS;
                    } else if (!req.addr || !readable_user_buffer(
                        reinterpret_cast<const void*>(req.addr), static_cast<size_t>(req.size))) {
                        st = STATUS_ACCESS_VIOLATION;
                    } else {
                        out_pay.resize(sizeof(uint64_t) + static_cast<size_t>(req.size));
                        std::memcpy(out_pay.data() + sizeof(uint64_t),
                            reinterpret_cast<const void*>(req.addr), static_cast<size_t>(req.size));
                        out_size = req.size;
                        st = STATUS_SUCCESS;
                    }
                } else if (hdr.p0 == kVmWrite) {
                    const size_t wlen = bytes.size() - sizeof(SessionVmReq);
                    if (wlen == 0) {
                        st = STATUS_SUCCESS;
                    } else if (!req.addr || !writable_user_buffer(
                        reinterpret_cast<void*>(req.addr), wlen)) {
                        st = STATUS_ACCESS_VIOLATION;
                    } else {
                        std::memcpy(reinterpret_cast<void*>(req.addr),
                            bytes.data() + sizeof(SessionVmReq), wlen);
                        out_size = wlen;
                        st = STATUS_SUCCESS;
                    }
                } else if (hdr.p0 == kVmDupToken) {
                    const size_t blen = bytes.size() - sizeof(SessionVmReq);
                    ULONG granted = 0;
                    if (auto tok = deserialize_token_blob(
                        bytes.data() + sizeof(SessionVmReq), blen, &granted)) {
                        tok->name = "\\Token\\Duplicated";
                        out_base = static_cast<uint64_t>(
                            ObjectManager::instance().insert(std::move(tok), granted));
                        st = STATUS_SUCCESS;
                    }
                } else if (hdr.p0 == kVmQueryToken) {
                    auto blob = serialize_effective_token_blob(static_cast<int>(req.arg1));
                    out_size = blob.size();
                    out_pay.resize(sizeof(uint64_t) + blob.size());
                    if (!blob.empty()) {
                        std::memcpy(out_pay.data() + sizeof(uint64_t), blob.data(), blob.size());
                    }
                    st = STATUS_SUCCESS;
                } else if (hdr.p0 == kVmQueryProcessString) {
                    std::string text;
                    const uint64_t peb_va = kernel_launch_config().peb_addr;
                    if (peb_va && readable_user_buffer(reinterpret_cast<const void*>(peb_va), sizeof(PEB))) {
                        const auto* peb = reinterpret_cast<const PEB*>(peb_va);
                        const auto* pp = reinterpret_cast<const RTL_USER_PROCESS_PARAMETERS*>(peb->ProcessParameters);
                        if (pp && readable_user_buffer(pp, sizeof(*pp))) {
                            const UNICODE_STRING* us = nullptr;
                            if (req.arg1 == 60) us = &pp->CommandLine;
                            else if (req.arg1 == 27 || req.arg1 == 43) us = &pp->ImagePathName;
                            if (us && us->Buffer && us->Length > 0 &&
                                readable_user_buffer(reinterpret_cast<const void*>(us->Buffer), us->Length)) {
                                text = NtVfs::utf16_to_utf8(*us);
                            }
                        }
                    }
                    if (text.size() > kMaxPayload - sizeof(uint64_t)) {
                        st = STATUS_INFO_LENGTH_MISMATCH;
                    } else {
                        out_size = text.size();
                        out_pay.resize(sizeof(uint64_t) + text.size());
                        if (!text.empty()) {
                            std::memcpy(out_pay.data() + sizeof(uint64_t), text.data(), text.size());
                        }
                        st = STATUS_SUCCESS;
                    }
                } else if (hdr.p0 == kVmDupFrom) {
                    HANDLE src_h = static_cast<HANDLE>(req.addr);
                    ULONG src_granted = 0;
                    auto obj = ObjectManager::instance().get(src_h, &src_granted);
                    if (!obj) {
                        st = STATUS_INVALID_HANDLE;
                    } else {
                        const ULONG desired = req.arg1;
                        const ULONG options = req.arg2;
                        const ULONG dup_acc = (options & 2u) ? src_granted : desired;
                        SessionDupMeta meta{};
                        std::vector<uint8_t> extra;
                        if (obj->type == NtObjectType::Section) {
                            meta.kind = 1;
                            meta.granted = dup_acc;
                            meta.arg0 = obj->section_protect;
                            meta.flags = obj->section_is_image ? 1u : 0u;
                            meta.val0 = obj->section_size;
                            extra.assign(obj->name.begin(), obj->name.end());
                            if (obj->fd >= 0) out_fd = ::dup(obj->fd);
                            st = (obj->fd < 0 || out_fd >= 0) ? STATUS_SUCCESS : STATUS_NO_MEMORY;
                        } else if (obj->type == NtObjectType::Token) {
                            if (const auto* tok = as_token(obj.get())) {
                                meta.kind = 2;
                                meta.granted = dup_acc;
                                extra = serialize_token_blob(*tok, dup_acc);
                                st = STATUS_SUCCESS;
                            } else {
                                st = STATUS_INVALID_HANDLE;
                            }
                        } else if (obj->type == NtObjectType::File && obj->fd >= 0) {
                            meta.kind = 3;
                            meta.granted = dup_acc;
                            meta.arg0 = obj->file_access;
                            auto loc = obj->file_location();
                            extra.assign(loc.name.begin(), loc.name.end());
                            out_fd = ::dup(obj->fd);
                            st = out_fd >= 0 ? STATUS_SUCCESS : STATUS_NO_MEMORY;
                        } else if (obj->type == NtObjectType::Event) {
                            meta.kind = 4;
                            meta.granted = dup_acc;
                            meta.arg0 = obj->manual_reset ? 1u : 0u;
                            meta.arg1 = obj->signaled ? 1u : 0u;
                            meta.val0 = obj->session_sync_id;
                            extra.assign(obj->name.begin(), obj->name.end());
                            st = STATUS_SUCCESS;
                        } else {
                            st = STATUS_NOT_SUPPORTED;
                        }
                        if (st == STATUS_SUCCESS) {
                            meta.data_len = static_cast<uint32_t>(extra.size());
                            out_size = sizeof(meta) + extra.size();
                            out_pay.resize(sizeof(uint64_t) + out_size);
                            std::memcpy(out_pay.data() + sizeof(uint64_t), &meta, sizeof(meta));
                            if (!extra.empty()) {
                                std::memcpy(out_pay.data() + sizeof(uint64_t) + sizeof(meta),
                                    extra.data(), extra.size());
                            }
                            if (options & 1u) ObjectManager::instance().close(src_h);
                        }
                    }
                } else if (hdr.p0 == kVmDupTo) {
                    if (bytes.size() >= sizeof(SessionVmReq) + sizeof(SessionDupMeta)) {
                        SessionDupMeta meta{};
                        std::memcpy(&meta, bytes.data() + sizeof(SessionVmReq), sizeof(meta));
                        const size_t avail = bytes.size() - sizeof(SessionVmReq) - sizeof(meta);
                        if (meta.data_len <= avail) {
                            const uint8_t* dp = bytes.data() + sizeof(SessionVmReq) + sizeof(meta);
                            std::shared_ptr<NtObject> obj;
                            if (meta.kind == 1) {
                                obj = std::make_shared<NtObject>();
                                obj->type = NtObjectType::Section;
                                obj->fd = in_fd;
                                in_fd = -1;
                                obj->section_protect = meta.arg0;
                                obj->section_is_image = meta.flags != 0;
                                obj->section_size = meta.val0;
                                obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
                            } else if (meta.kind == 2) {
                                ULONG granted = meta.granted;
                                auto tok = deserialize_token_blob(dp, meta.data_len, &granted);
                                if (tok) {
                                    tok->name = "\\Token\\Duplicated";
                                    meta.granted = granted;
                                    obj = std::move(tok);
                                }
                            } else if (meta.kind == 3 && in_fd >= 0) {
                                obj = std::make_shared<NtObject>();
                                obj->type = NtObjectType::File;
                                obj->fd = in_fd;
                                in_fd = -1;
                                obj->file_access = meta.arg0;
                                obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
                            } else if (meta.kind == 4) {
                                obj = std::make_shared<NtObject>();
                                obj->type = NtObjectType::Event;
                                obj->manual_reset = meta.arg0 != 0;
                                obj->signaled = meta.arg1 != 0;
                                obj->session_sync_id = meta.val0;
                                obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
                            }
                            if (obj) {
                                out_base = static_cast<uint64_t>(
                                    ObjectManager::instance().insert(std::move(obj), meta.granted));
                                st = STATUS_SUCCESS;
                            }
                        }
                    }
                }
            }
            if (in_fd >= 0) ::close(in_fd);
            std::memcpy(out_pay.data(), &out_size, sizeof(out_size));
            lock.lock();
            if (fd_ >= 0) {
                SessionMsgHdr rep{};
                rep.magic = kSessionMagic;
                rep.op = static_cast<uint32_t>(SessionOp::VmReply);
                rep.seq = hdr.seq;
                rep.payload_len = static_cast<uint32_t>(out_pay.size());
                rep.p0 = static_cast<uint32_t>(st);
                rep.p1 = out_base;
                send_msg(fd_, rep, out_pay.data(), rep.payload_len, out_fd);
            }
            if (out_fd >= 0) ::close(out_fd);
            continue;
        }
        if (!wait_ready_.empty()) {
            lock.unlock();
            dispatch_session_waits();
            lock.lock();
            continue;
        }
        if (fd_ < 0 || quit_requested_) {
            alpc_cv_.wait(lock, [&] {
                return stop.stop_requested() || (fd_ >= 0 && !quit_requested_) ||
                    !vm_requests_.empty() || !wait_ready_.empty();
            });
            continue;
        }
        if (alpc_ready_.empty()) {
            lock.unlock();
            receive_once(-1, alpc_wake_);
            lock.lock();
            continue;
        }
        const auto id = alpc_ready_.front();
        alpc_ready_.pop_front();
        auto it = alpc_bindings_.find(id);
        if (it == alpc_bindings_.end()) continue;
        if (it->second.bindings.empty()) {
            alpc_bindings_.erase(it);
            std::erase(alpc_ready_, id);
            continue;
        }
        const bool one_shot = it->second.bindings.front().one_shot;
        std::vector<AlpcBinding> bindings;
        if (one_shot) {
            bindings = std::move(it->second.bindings);
            for (auto& binding : bindings) --binding.queue->iocp_alpc_sources;
            alpc_bindings_.erase(it);
            std::erase(alpc_ready_, id);
        } else {
            bindings.push_back(it->second.bindings.front());
        }
        alpc_dispatching_ = id;
        lock.unlock();
        for (auto& binding : bindings) {
            IoCompletionPacket packet{binding.key, binding.apc, binding.status, binding.info};
            if (binding.one_shot) {
                packet.wait_packet = binding.wait_packet;
                packet.wait_association = binding.wait_association;
            }
            post_io_completion(binding.queue, std::move(packet),
                kernel_launch_config().main_teb_addr);
        }
        lock.lock();
        alpc_dispatching_ = 0;
        alpc_cv_.notify_all();
    }
}

NTSTATUS SessionClient::ensure_io_thread() {
    if (!alpc_thread_.joinable()) {
        alpc_wake_ = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (alpc_wake_ < 0) return STATUS_NO_MEMORY;
        try {
            alpc_thread_ = std::jthread([this](std::stop_token stop) { run_alpc_io(stop); });
        } catch (const std::system_error&) {
            ::close(alpc_wake_);
            alpc_wake_ = -1;
            return STATUS_NO_MEMORY;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS SessionClient::alpc_associate(uint64_t endpoint, uint64_t generation,
    std::shared_ptr<NtObject> queue, uint64_t key) {
    std::lock_guard lock(io_mutex_);
    if (!endpoint || generation != generation_ || fd_ < 0) return STATUS_PORT_DISCONNECTED;
    if (auto it = alpc_bindings_.find(endpoint);
        it != alpc_bindings_.end() && !it->second.bindings.empty())
        return STATUS_INVALID_PARAMETER;
    if (auto status = ensure_io_thread()) return status;
    uint64_t ignored = 0;
    alpc::Bytes reply;
    auto status = alpc_request(SessionOp::AlpcAssociate, endpoint, 0, {}, {}, {},
        ignored, reply, generation);
    if (status != STATUS_SUCCESS) return status;
    auto& entry = alpc_bindings_[endpoint];
    entry.last = 0;
    entry.bindings.push_back(AlpcBinding{queue, key, 0, 0, 0, false, {}, 0});
    ++queue->iocp_alpc_sources;
    alpc_cv_.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS SessionClient::alpc_associate_wait(uint64_t endpoint, uint64_t generation,
    std::shared_ptr<NtObject> queue, std::shared_ptr<NtObject> wait_packet,
    uint64_t wait_association, uint64_t key, uint64_t apc,
    NTSTATUS status, uint64_t info) {
    std::lock_guard lock(io_mutex_);
    if (!endpoint || generation != generation_ || fd_ < 0) return STATUS_PORT_DISCONNECTED;
    if (auto err = ensure_io_thread()) return err;
    uint64_t ignored = 0;
    alpc::Bytes reply;
    auto st = alpc_request(SessionOp::AlpcAssociate, endpoint, 0, {}, {}, {},
        ignored, reply, generation);
    if (st != STATUS_SUCCESS) return st;
    auto& entry = alpc_bindings_[endpoint];
    for (auto it = entry.bindings.begin(); it != entry.bindings.end();) {
        if (it->one_shot) {
            ++it;
            continue;
        }
        --it->queue->iocp_alpc_sources;
        it = entry.bindings.erase(it);
    }
    std::erase(alpc_ready_, endpoint);
    entry.last = 0;
    entry.bindings.push_back(AlpcBinding{queue, key, apc, status, info, true,
        wait_packet, wait_association});
    ++queue->iocp_alpc_sources;
    alpc_cv_.notify_all();
    wake_alpc_io();
    return STATUS_SUCCESS;
}

void SessionClient::alpc_cancel_wait(uint64_t endpoint, uint64_t wait_association,
    const NtObject* wait_packet) {
    if (!endpoint) return;
    std::lock_guard lock(io_mutex_);
    auto it = alpc_bindings_.find(endpoint);
    if (it == alpc_bindings_.end()) return;
    auto& bindings = it->second.bindings;
    auto binding = std::find_if(bindings.begin(), bindings.end(), [&](const AlpcBinding& entry) {
        return entry.one_shot && entry.wait_association == wait_association &&
            entry.wait_packet.get() == wait_packet;
    });
    if (binding == bindings.end()) return;
    --binding->queue->iocp_alpc_sources;
    bindings.erase(binding);
    if (!bindings.empty()) return;
    alpc_bindings_.erase(it);
    std::erase(alpc_ready_, endpoint);
    if (alpc_bindings_.empty()) wake_alpc_io();
}

void SessionClient::alpc_cancel_queue(const NtObject* queue) {
    if (!queue) return;
    std::lock_guard lock(io_mutex_);
    bool removed = false;
    for (auto it = alpc_bindings_.begin(); it != alpc_bindings_.end();) {
        auto& bindings = it->second.bindings;
        for (auto binding = bindings.begin(); binding != bindings.end();) {
            if (binding->queue.get() != queue) {
                ++binding;
                continue;
            }
            --binding->queue->iocp_alpc_sources;
            binding = bindings.erase(binding);
            removed = true;
        }
        if (bindings.empty()) {
            std::erase(alpc_ready_, it->first);
            it = alpc_bindings_.erase(it);
        } else {
            ++it;
        }
    }
    if (removed) {
        if (alpc_bindings_.empty()) wake_alpc_io();
        alpc_cv_.notify_all();
    }
}

NTSTATUS SessionClient::alpc_request(SessionOp op, uint64_t endpoint, uint32_t flags,
    alpc::Request req, const std::string& name, const alpc::Bytes& body,
    uint64_t& info, alpc::Bytes& output, uint64_t generation) {
    if (op == SessionOp::AlpcClose) {
        struct Detach {
            uint64_t association;
            std::shared_ptr<NtObject> wait_packet;
        };
        std::vector<Detach> detached;
        {
            std::unique_lock close_lock(io_mutex_);
            if (generation != generation_) return STATUS_PORT_DISCONNECTED;
            auto it = alpc_bindings_.find(endpoint);
            if (it != alpc_bindings_.end()) {
                for (auto& binding : it->second.bindings) {
                    --binding.queue->iocp_alpc_sources;
                    if (binding.one_shot && binding.wait_packet)
                        detached.push_back({binding.wait_association, binding.wait_packet});
                }
                alpc_bindings_.erase(it);
                if (alpc_bindings_.empty()) wake_alpc_io();
                std::erase(alpc_ready_, endpoint);
                alpc_cv_.wait(close_lock, [&] { return alpc_dispatching_ != endpoint; });
            }
        }
        for (auto& item : detached)
            alpc_detach_wait_packet(endpoint, item.association, item.wait_packet);
    }
    if (name.size() > 255 || req.handle_blob_size > 4096 || req.view_size > alpc::max_view_bytes ||
        body.size() > (alpc::max_total - alpc::header_size) + req.handle_blob_size + req.view_size)
        return STATUS_INVALID_PARAMETER;
    req.tid = static_cast<uint32_t>(::gettid());
    req.name_size = static_cast<uint32_t>(name.size());
    alpc::Bytes pay(sizeof(req) + name.size() + body.size());
    std::memcpy(pay.data(), &req, sizeof(req));
    if (!name.empty()) std::memcpy(pay.data() + sizeof(req), name.data(), name.size());
    if (!body.empty()) std::memcpy(pay.data() + sizeof(req) + name.size(), body.data(), body.size());
    SessionMsgHdr reply{};
    auto mode = op == SessionOp::AlpcConnect || op == SessionOp::AlpcExchange ?
        ReplyMode::Deferred : ReplyMode::Immediate;
    if (!rpc(op, endpoint, flags, pay.data(), pay.size(), -1, reply, output,
        nullptr, nullptr, mode, generation))
        return STATUS_PORT_DISCONNECTED;
    info = reply.p1;
    return static_cast<NTSTATUS>(reply.p0);
}

NTSTATUS SessionClient::remote_vm_alloc(uint32_t target_pid, uint64_t& base, size_t& size,
    ULONG alloc_type, ULONG protect) {
    SessionVmReq req{base, size, alloc_type, protect};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmAlloc, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t out_sz = 0;
        std::memcpy(&out_sz, rpay.data(), sizeof(out_sz));
        base = reply.p1;
        size = static_cast<size_t>(out_sz);
    }
    return st;
}

NTSTATUS SessionClient::remote_vm_free(uint32_t target_pid, uint64_t& base, size_t& size,
    ULONG free_type) {
    SessionVmReq req{base, size, free_type, 0};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmFree, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t out_sz = 0;
        std::memcpy(&out_sz, rpay.data(), sizeof(out_sz));
        base = reply.p1;
        size = static_cast<size_t>(out_sz);
    }
    return st;
}

NTSTATUS SessionClient::remote_vm_protect(uint32_t target_pid, uint64_t& base, size_t& size,
    ULONG new_prot, ULONG& old_prot) {
    SessionVmReq req{base, size, new_prot, 0};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmProtect, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t) + sizeof(ULONG)) {
        uint64_t out_sz = 0;
        std::memcpy(&out_sz, rpay.data(), sizeof(out_sz));
        std::memcpy(&old_prot, rpay.data() + sizeof(uint64_t), sizeof(old_prot));
        base = reply.p1;
        size = static_cast<size_t>(out_sz);
    }
    return st;
}

NTSTATUS SessionClient::remote_vm_read(uint32_t target_pid, uint64_t addr, void* buf, size_t len,
    size_t& out_read) {
    out_read = 0;
    if (len > kMaxPayload - sizeof(uint64_t)) return STATUS_INVALID_PARAMETER;
    SessionVmReq req{addr, len, 0, 0};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmRead, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t got = 0;
        std::memcpy(&got, rpay.data(), sizeof(got));
        size_t copy_len = std::min<size_t>(static_cast<size_t>(got),
            std::min<size_t>(len, rpay.size() - sizeof(uint64_t)));
        if (copy_len) std::memcpy(buf, rpay.data() + sizeof(uint64_t), copy_len);
        out_read = copy_len;
    }
    return st;
}

NTSTATUS SessionClient::remote_vm_write(uint32_t target_pid, uint64_t addr, const void* buf,
    size_t len, size_t& out_written) {
    out_written = 0;
    if (len > kMaxPayload - sizeof(SessionVmReq)) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> pay(sizeof(SessionVmReq) + len);
    SessionVmReq req{addr, len, 0, 0};
    std::memcpy(pay.data(), &req, sizeof(req));
    if (len) std::memcpy(pay.data() + sizeof(req), buf, len);
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmWrite, pay.data(), static_cast<uint32_t>(pay.size()), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t done = 0;
        std::memcpy(&done, rpay.data(), sizeof(done));
        out_written = static_cast<size_t>(done);
    }
    return st;
}

NTSTATUS SessionClient::remote_dup_token(uint32_t target_pid, const std::vector<uint8_t>& blob,
    ULONG granted_access, HANDLE& out_handle) {
    out_handle = 0;
    if (blob.size() > kMaxPayload - sizeof(SessionVmReq)) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> pay(sizeof(SessionVmReq) + blob.size());
    SessionVmReq req{0, blob.size(), granted_access, 0};
    std::memcpy(pay.data(), &req, sizeof(req));
    if (!blob.empty()) std::memcpy(pay.data() + sizeof(req), blob.data(), blob.size());
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmDupToken, pay.data(),
        static_cast<uint32_t>(pay.size()), -1, reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS) out_handle = static_cast<HANDLE>(reply.p1);
    return st;
}

NTSTATUS SessionClient::remote_query_token(uint32_t target_pid, uint32_t target_tid,
    std::vector<uint8_t>& out_blob) {
    out_blob.clear();
    SessionVmReq req{0, 0, target_tid, 0};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmQueryToken, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t blen = 0;
        std::memcpy(&blen, rpay.data(), sizeof(blen));
        if (blen <= rpay.size() - sizeof(uint64_t)) {
            out_blob.assign(rpay.begin() + sizeof(uint64_t),
                rpay.begin() + sizeof(uint64_t) + static_cast<size_t>(blen));
        }
    }
    return st;
}

NTSTATUS SessionClient::remote_query_process_string(uint32_t target_pid, uint32_t info_class,
    std::string& out_text) {
    out_text.clear();
    SessionVmReq req{0, 0, info_class, 0};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, target_pid, kVmQueryProcessString, &req, sizeof(req), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS && rpay.size() >= sizeof(uint64_t)) {
        uint64_t slen = 0;
        std::memcpy(&slen, rpay.data(), sizeof(slen));
        if (slen <= rpay.size() - sizeof(uint64_t)) {
            out_text.assign(reinterpret_cast<const char*>(rpay.data() + sizeof(uint64_t)),
                static_cast<size_t>(slen));
        }
    }
    return st;
}

NTSTATUS SessionClient::remote_dup_from(uint32_t src_pid, HANDLE src_handle, ULONG desired_access,
    ULONG options, std::shared_ptr<NtObject>& out_obj, ULONG& out_access) {
    out_obj.reset();
    out_access = 0;
    SessionVmReq req{static_cast<uint64_t>(src_handle), 0, desired_access, options};
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    int recv_fd = -1;
    if (!rpc(SessionOp::VmOp, src_pid, kVmDupFrom, &req, sizeof(req), -1,
        reply, rpay, &recv_fd, nullptr, ReplyMode::Deferred)) {
        if (recv_fd >= 0) ::close(recv_fd);
        return STATUS_PROCESS_IS_TERMINATING;
    }
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st != STATUS_SUCCESS || rpay.size() < sizeof(uint64_t) + sizeof(SessionDupMeta)) {
        if (recv_fd >= 0) ::close(recv_fd);
        return st != STATUS_SUCCESS ? st : STATUS_INVALID_HANDLE;
    }
    SessionDupMeta meta{};
    std::memcpy(&meta, rpay.data() + sizeof(uint64_t), sizeof(meta));
    const size_t avail = rpay.size() - sizeof(uint64_t) - sizeof(meta);
    if (meta.data_len > avail) {
        if (recv_fd >= 0) ::close(recv_fd);
        return STATUS_INVALID_PARAMETER;
    }
    const uint8_t* dp = rpay.data() + sizeof(uint64_t) + sizeof(meta);
    if (meta.kind == 1) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Section;
        obj->fd = recv_fd;
        recv_fd = -1;
        obj->section_protect = meta.arg0;
        obj->section_is_image = meta.flags != 0;
        obj->section_size = meta.val0;
        obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
        out_obj = std::move(obj);
        out_access = meta.granted;
    } else if (meta.kind == 2) {
        ULONG granted = meta.granted;
        auto tok = deserialize_token_blob(dp, meta.data_len, &granted);
        if (!tok) {
            if (recv_fd >= 0) ::close(recv_fd);
            return STATUS_INVALID_HANDLE;
        }
        tok->name = "\\Token\\Duplicated";
        out_obj = std::move(tok);
        out_access = granted;
    } else if (meta.kind == 3 && recv_fd >= 0) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::File;
        obj->fd = recv_fd;
        recv_fd = -1;
        obj->file_access = meta.arg0;
        obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
        out_obj = std::move(obj);
        out_access = meta.granted;
    } else if (meta.kind == 4) {
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Event;
        obj->manual_reset = meta.arg0 != 0;
        obj->signaled = meta.arg1 != 0;
        obj->session_sync_id = meta.val0;
        obj->name.assign(reinterpret_cast<const char*>(dp), meta.data_len);
        out_obj = std::move(obj);
        out_access = meta.granted;
    } else {
        if (recv_fd >= 0) ::close(recv_fd);
        return STATUS_NOT_SUPPORTED;
    }
    if (recv_fd >= 0) ::close(recv_fd);
    return STATUS_SUCCESS;
}

NTSTATUS SessionClient::remote_dup_to(uint32_t dst_pid, const std::shared_ptr<NtObject>& obj,
    ULONG granted_access, HANDLE& out_handle) {
    out_handle = 0;
    if (!obj) return STATUS_INVALID_HANDLE;
    SessionDupMeta meta{};
    std::vector<uint8_t> extra;
    int pass_fd = -1;
    if (obj->type == NtObjectType::Section) {
        meta.kind = 1;
        meta.granted = granted_access;
        meta.arg0 = obj->section_protect;
        meta.flags = obj->section_is_image ? 1u : 0u;
        meta.val0 = obj->section_size;
        extra.assign(obj->name.begin(), obj->name.end());
        pass_fd = obj->fd;
    } else if (obj->type == NtObjectType::Token) {
        const auto* tok = as_token(obj.get());
        if (!tok) return STATUS_INVALID_HANDLE;
        meta.kind = 2;
        meta.granted = granted_access;
        extra = serialize_token_blob(*tok, granted_access);
    } else if (obj->type == NtObjectType::File && obj->fd >= 0) {
        meta.kind = 3;
        meta.granted = granted_access;
        meta.arg0 = obj->file_access;
        auto loc = obj->file_location();
        extra.assign(loc.name.begin(), loc.name.end());
        pass_fd = obj->fd;
    } else if (obj->type == NtObjectType::Event) {
        meta.kind = 4;
        meta.granted = granted_access;
        meta.arg0 = obj->manual_reset ? 1u : 0u;
        meta.arg1 = obj->signaled ? 1u : 0u;
        meta.val0 = obj->session_sync_id;
        extra.assign(obj->name.begin(), obj->name.end());
    } else {
        return STATUS_NOT_SUPPORTED;
    }
    if (sizeof(SessionVmReq) + sizeof(meta) + extra.size() > kMaxPayload)
        return STATUS_INVALID_PARAMETER;
    meta.data_len = static_cast<uint32_t>(extra.size());
    std::vector<uint8_t> pay(sizeof(SessionVmReq) + sizeof(meta) + extra.size());
    SessionVmReq req{0, sizeof(meta) + extra.size(), granted_access, 0};
    std::memcpy(pay.data(), &req, sizeof(req));
    std::memcpy(pay.data() + sizeof(req), &meta, sizeof(meta));
    if (!extra.empty()) {
        std::memcpy(pay.data() + sizeof(req) + sizeof(meta), extra.data(), extra.size());
    }
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::VmOp, dst_pid, kVmDupTo, pay.data(),
        static_cast<uint32_t>(pay.size()), pass_fd, reply, rpay, nullptr, nullptr, ReplyMode::Deferred))
        return STATUS_PROCESS_IS_TERMINATING;
    auto st = static_cast<NTSTATUS>(static_cast<uint32_t>(reply.p0));
    if (st == STATUS_SUCCESS) out_handle = static_cast<HANDLE>(reply.p1);
    return st;
}

bool SessionClient::register_user_api_hook(const std::string& dll, const std::string& func) {
    if (fd_ < 0 || dll.empty() || func.empty()) return false;
    std::vector<uint8_t> pay;
    pay.reserve(dll.size() + 1 + func.size());
    pay.insert(pay.end(), dll.begin(), dll.end());
    pay.push_back(0);
    pay.insert(pay.end(), func.begin(), func.end());
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    return rpc(SessionOp::UserApiHook, 1, 0, pay.data(), static_cast<uint32_t>(pay.size()), -1,
        reply, rpay) && reply.p0 != 0;
}

bool SessionClient::query_user_api_hook(std::string& dll, std::string& func) {
    dll.clear();
    func.clear();
    if (fd_ < 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::UserApiHook, 0, 0, nullptr, 0, -1, reply, rpay) || !reply.p0)
        return false;
    auto nul = std::find(rpay.begin(), rpay.end(), uint8_t(0));
    if (nul == rpay.end()) return false;
    dll.assign(reinterpret_cast<const char*>(rpay.data()), static_cast<size_t>(nul - rpay.begin()));
    const size_t fn_off = static_cast<size_t>(nul - rpay.begin()) + 1;
    func.assign(reinterpret_cast<const char*>(rpay.data() + fn_off), rpay.size() - fn_off);
    return !dll.empty() && !func.empty();
}

bool SessionClient::register_session_bitmap(const SessionBitmapMeta& meta, int section_fd) {
    if (fd_ < 0 || !meta.handle || section_fd < 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    return rpc(SessionOp::SessionBitmap, 1, 0, &meta, static_cast<uint32_t>(sizeof(meta)),
        section_fd, reply, rpay) && reply.p0 != 0;
}

bool SessionClient::query_session_bitmap(uint64_t handle, SessionBitmapMeta& out_meta, int& out_fd) {
    out_meta = {};
    out_fd = -1;
    if (fd_ < 0 || !handle) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SessionBitmap, 0, handle, nullptr, 0, -1, reply, rpay, &out_fd) ||
        !reply.p0 || rpay.size() != sizeof(out_meta) || out_fd < 0) {
        if (out_fd >= 0) {
            ::close(out_fd);
            out_fd = -1;
        }
        return false;
    }
    std::memcpy(&out_meta, rpay.data(), sizeof(out_meta));
    return true;
}

void SessionClient::sync_surface(uint64_t hwnd, int x, int y, int w, int h,
    bool visible, uint32_t style, SurfaceBand band,
    const std::string& cls_name, const std::string& title,
    const uint32_t* pixels, bool minimized, bool maximized) {
    std::lock_guard lock(io_mutex_);
    if (fd_ < 0 || hwnd == 0 || w <= 0 || h <= 0) return;
    if (!visible && !surfaces_.contains(hwnd)) return;
    if (!pixels && visible && !minimized) return;

    auto& surf = surfaces_[hwnd];
    if (!pixels && surf.memfd >= 0) {
        w = surf.w;
        h = surf.h;
    }
    size_t need_bytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4ULL;
    bool need_attach = (surf.memfd < 0 || surf.w != w || surf.h != h);

    if (need_attach) {
        if (surf.mapped && surf.map_bytes > 0) host_munmap(surf.mapped, surf.map_bytes);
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
        void* p = host_mmap(nullptr, need_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (p == MAP_FAILED) {
            ::close(mfd);
            return;
        }
        surf.memfd = mfd;
        surf.mapped = static_cast<uint32_t*>(p);
        surf.map_bytes = need_bytes;
        surf.w = w;
        surf.h = h;
    }

    SurfaceMeta meta{};
    int left = w, top = h, right = 0, bottom = 0;
    if (need_attach) {
        if (pixels) std::memcpy(surf.mapped, pixels, need_bytes);
        left = top = 0;
        right = w;
        bottom = h;
    } else if (pixels) {
        for (int row = 0; row < h; ++row) {
            size_t offset = static_cast<size_t>(row) * w;
            const auto* src = pixels + offset;
            auto* dst = surf.mapped + offset;
            if (std::memcmp(src, dst, w * sizeof(*src)) == 0) continue;
            int start = 0, end = w;
            while (start < end && src[start] == dst[start]) ++start;
            while (end > start && src[end - 1] == dst[end - 1]) --end;
            std::memcpy(dst + start, src + start, (end - start) * sizeof(*src));
            left = std::min(left, start);
            right = std::max(right, end);
            top = std::min(top, row);
            bottom = row + 1;
        }
    }
    if (bottom > top) {
        meta.dirty_x = left;
        meta.dirty_y = top;
        meta.dirty_w = right - left;
        meta.dirty_h = bottom - top;
    } else if (surf.last_x == x && surf.last_y == y && surf.last_visible == visible &&
        surf.last_minimized == minimized && surf.last_maximized == maximized &&
        surf.last_style == style && surf.last_band == band && surf.last_title == title) {
        return;
    }

    surf.last_x = x;
    surf.last_y = y;
    surf.last_visible = visible;
    surf.last_minimized = minimized;
    surf.last_maximized = maximized;
    surf.last_style = style;
    surf.last_band = band;
    surf.last_title = title;

    meta.x = x;
    meta.y = y;
    meta.w = w;
    meta.h = h;
    if (visible) meta.state |= SurfaceMeta::Visible;
    if (minimized) meta.state |= SurfaceMeta::Minimized;
    if (maximized) meta.state |= SurfaceMeta::Maximized;
    if (band == SurfaceBand::Desktop) meta.state |= SurfaceMeta::Desktop;
    if (band == SurfaceBand::Topmost) meta.state |= SurfaceMeta::Topmost;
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
    if (!rpc(need_attach ? SessionOp::SurfaceAttach : SessionOp::SurfaceCommit,
        hwnd, wh_pack, pay.data(), static_cast<uint32_t>(pay.size()),
        need_attach ? surf.memfd : -1, reply, rpay) || !reply.p0) {
        std::fprintf(stderr, "[ntkernel][SESSION] Surface update failed for hwnd=%llx\n",
            static_cast<unsigned long long>(hwnd));
        destroy_surface(hwnd);
    }
}

void SessionClient::destroy_surface(uint64_t hwnd) {
    std::lock_guard lock(io_mutex_);
    if (fd_ < 0 || hwnd == 0) return;
    auto it = surfaces_.find(hwnd);
    if (it != surfaces_.end()) {
        if (it->second.mapped && it->second.map_bytes > 0) {
            host_munmap(it->second.mapped, it->second.map_bytes);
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

bool SessionClient::send_message(TrapFrame& tf, SessionMessage& message, uint64_t& result) {
    const uint64_t params[] = {message.wparam, message.lparam};
    size_t bytes = message.text_w.size() * sizeof(uint16_t);
    std::vector<uint8_t> data(sizeof(params) + bytes);
    std::memcpy(data.data(), params, sizeof(params));
    if (bytes) std::memcpy(data.data() + sizeof(params), message.text_w.data(), bytes);

    SessionMsgHdr reply{};
    std::vector<uint8_t> text;
    if (!rpc(SessionOp::SendMsg, message.hwnd, message.msg, data.data(), data.size(),
             -1, reply, text, nullptr, &tf) || !reply.p0) return false;
    if (message.msg == 0x000d && message.wparam) {
        if (text.empty() || text.size() % 2 || text.size() > message.wparam * 2) return false;
        message.text_w.resize(text.size() / 2);
        std::memcpy(message.text_w.data(), text.data(), text.size());
        message.text_w.back() = 0;
    }
    result = reply.p1;
    return true;
}

void SessionClient::deliver_send(TrapFrame& tf, const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload) {
    if (payload.size() < 16 || payload.size() % 2 || payload.size() > 16 + kMaxMessageChars * 2) return;
    SessionMessage message{};
    message.hwnd = hdr.p0;
    message.msg = static_cast<uint32_t>(hdr.p1);
    std::memcpy(&message.wparam, payload.data(), 8);
    std::memcpy(&message.lparam, payload.data() + 8, 8);
    if (message.msg == 0x000c) {
        message.text_w.resize((payload.size() - 16) / 2);
        std::memcpy(message.text_w.data(), payload.data() + 16, payload.size() - 16);
    } else if (message.msg == 0x000d) {
        if (message.wparam > kMaxMessageChars) return;
        message.text_w.resize(message.wparam);
    }

    SessionMsgHdr reply{};
    reply.op = static_cast<uint32_t>(SessionOp::SendMsgReply);
    reply.p0 = hdr.seq;
    reply.p1 = dispatch_session_message(tf, message);
    if (message.msg == 0x000d && !message.text_w.empty()) {
        reply.p1 = std::min<uint64_t>(reply.p1, message.text_w.size() - 1);
        message.text_w[reply.p1] = 0;
        reply.payload_len = (reply.p1 + 1) * 2;
    }
    std::lock_guard lock(io_mutex_);
    if (!send_msg(fd_, reply, message.text_w.data(), reply.payload_len)) {
        quit_requested_ = true;
        disconnect();
    }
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
    uint64_t& out_id, uint32_t& out_status, bool ignore_case, uint64_t generation) {
    out_id = 0;
    out_status = 0xC0000001u;
    if (fd_ < 0 || name.empty()) return false;
    std::vector<uint8_t> pay(16 + name.size());
    uint32_t meta[4] = {
        kind,
        (flag ? 1u : 0u) | (open_if ? 2u : 0u) | (ignore_case ? 4u : 0u),
        static_cast<uint32_t>(init_val),
        static_cast<uint32_t>(max_val),
    };
    std::memcpy(pay.data(), meta, 16);
    std::memcpy(pay.data() + 16, name.data(), name.size());
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncCreate, 0, 0, pay.data(), static_cast<uint32_t>(pay.size()), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Immediate, generation)) {
        return false;
    }
    out_id = reply.p0;
    out_status = static_cast<uint32_t>(reply.p1);
    return true;
}

bool SessionClient::sync_open(uint32_t kind, const std::string& name, uint64_t& out_id,
    bool ignore_case, uint64_t generation) {
    out_id = 0;
    if (fd_ < 0 || name.empty()) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncOpen, kind, ignore_case, name.data(), static_cast<uint32_t>(name.size()), -1,
        reply, rpay, nullptr, nullptr, ReplyMode::Immediate, generation)) {
        return false;
    }
    out_id = reply.p0;
    return out_id != 0;
}

NTSTATUS SessionClient::event_request(uint64_t id, uint64_t generation, EventOp op, uint32_t* state) {
    SessionMsgHdr reply{};
    std::vector<uint8_t> data;
    if (!rpc(SessionOp::SyncEvent, id, static_cast<uint64_t>(op), nullptr, 0, -1, reply, data,
        nullptr, nullptr, ReplyMode::Immediate, generation)) return STATUS_PORT_DISCONNECTED;
    if (!reply.p0 && state) *state = static_cast<uint32_t>(reply.p1);
    return static_cast<NTSTATUS>(reply.p0);
}

NTSTATUS SessionClient::arm_wait(uint64_t id, uint64_t generation, uint64_t token, bool& ready) {
    std::lock_guard lock(io_mutex_);
    if (auto status = ensure_io_thread()) return status;
    SessionMsgHdr reply{};
    std::vector<uint8_t> data;
    if (!rpc(SessionOp::SyncArmWait, id, token, nullptr, 0, -1, reply, data,
        nullptr, nullptr, ReplyMode::Immediate, generation)) return STATUS_PORT_DISCONNECTED;
    if (reply.p0) return static_cast<NTSTATUS>(reply.p0);
    ready = reply.p1 != 0;
    if (!ready) {
        wait_tokens_.insert(token);
        alpc_cv_.notify_all();
    }
    return STATUS_SUCCESS;
}

bool SessionClient::cancel_wait(uint64_t id, uint64_t generation, uint64_t token) {
    std::lock_guard lock(io_mutex_);
    if (wait_tokens_.contains(token)) {
        SessionMsgHdr reply{};
        std::vector<uint8_t> data;
        rpc(SessionOp::SyncCancelWait, id, token, nullptr, 0, -1, reply, data,
            nullptr, nullptr, ReplyMode::Immediate, generation);
        wait_tokens_.erase(token);
        if (wait_tokens_.empty()) wake_alpc_io();
    }
    return std::find(wait_ready_.begin(), wait_ready_.end(), std::pair{token, true}) == wait_ready_.end();
}

std::vector<std::pair<uint64_t, bool>> SessionClient::take_waits() {
    std::lock_guard lock(io_mutex_);
    return std::exchange(wait_ready_, {});
}

NTSTATUS SessionClient::wait_events(const uint64_t* ids, ULONG count, bool all, uint64_t generation) {
    if (!ids || !count || count > 64) return STATUS_INVALID_PARAMETER;
    SessionMsgHdr reply{};
    std::vector<uint8_t> data;
    if (!rpc(SessionOp::SyncWaitEvents, all, 0, ids, count * sizeof(*ids), -1, reply, data,
        nullptr, nullptr, ReplyMode::Immediate, generation)) return STATUS_PORT_DISCONNECTED;
    return static_cast<NTSTATUS>(reply.p0);
}

bool SessionClient::sync_signal(uint64_t obj_id, uint32_t op, int32_t count, int32_t& out_prev,
    uint32_t* status) {
    if (status) *status = 0xC0000001u;
    if (fd_ < 0 || obj_id == 0) return false;
    uint64_t p1 = (static_cast<uint64_t>(op) << 32) | static_cast<uint32_t>(count);
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    if (!rpc(SessionOp::SyncSignal, obj_id, p1, nullptr, 0, -1, reply, rpay)) return false;
    if (!reply.p0) {
        if (status) *status = reply.p1 ? static_cast<uint32_t>(reply.p1) : 0xC0000008u;
        return false;
    }
    if (status) *status = 0;
    out_prev = static_cast<int32_t>(reply.p1);
    return true;
}

void SessionClient::close_mutant(uint64_t id, uint64_t generation) {
    SessionMsgHdr reply{};
    std::vector<uint8_t> data;
    rpc(SessionOp::SyncCloseMutant, id, 0, nullptr, 0, -1, reply, data,
        nullptr, nullptr, ReplyMode::Immediate, generation);
}

bool SessionClient::sync_try_acquire(uint64_t obj_id) {
    if (fd_ < 0 || obj_id == 0) return false;
    SessionMsgHdr reply{};
    std::vector<uint8_t> rpay;
    const uint64_t tid = static_cast<uint32_t>(::gettid());
    if (!rpc(SessionOp::SyncWait, obj_id, tid, nullptr, 0, -1, reply, rpay)) return false;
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

void SessionClient::handle_async_event(TrapFrame& tf, const SessionMsgHdr& hdr, const std::vector<uint8_t>& payload) {
    auto op = static_cast<SessionOp>(hdr.op);
    if (op == SessionOp::EvSendMsg) {
        deliver_send(tf, hdr, payload);
        return;
    }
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
        if (kind == SessionInputKind::WinAction) {
            w32.apply_window_action(tf, target_hwnd, static_cast<WindowAction>(vals[0]), vals[1], vals[2]);
        } else if (kind == SessionInputKind::Click || kind == SessionInputKind::DblClick) {
            if (auto* win = w32.get_window(target_hwnd)) {
                const auto insets = w32.window_insets(*win);
                const int cx = vals[0] - insets.left;
                const int cy = vals[1] - insets.top;
                if (cx >= 0 && cy >= 0 && cx < win->w && cy < win->h) {
                    bool dbl = kind == SessionInputKind::DblClick;
                    w32.post_click_to_window(target_hwnd, cx, cy, dbl, dbl && vals[2] != 0);
                }
            }
        } else if (kind == SessionInputKind::Key) {
            int vk = vals[0];
            uint32_t ch = static_cast<uint32_t>(vals[1]);
            bool ctrl = (vals[2] != 0);
            uint64_t dst = w32.find_key_target(target_hwnd);
            if (dst == 0) return;
            if (ctrl && vk > 0) {
                w32.post_input(dst, 0x0100u, 0x11, 1);
                w32.post_input(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
                w32.post_input(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
                w32.post_input(dst, 0x0101u, 0x11, 0xC0000001ULL);
            } else {
                if (vk > 0) w32.post_input(dst, 0x0100u, static_cast<uint64_t>(vk), 1);
                if (ch >= 0x20u && ch <= 0xFFFFu) w32.post_message(dst, 0x0102u, ch, 1);
                if (vk > 0) w32.post_input(dst, 0x0101u, static_cast<uint64_t>(vk), 0xC0000001ULL);
            }
        } else if (kind == SessionInputKind::Text) {
            uint64_t dst = w32.find_key_target(target_hwnd);
            w32.post_utf8_chars(dst, txt);
        } else if (kind == SessionInputKind::Wheel) {
            if (auto* win = w32.get_window(target_hwnd)) {
                const auto insets = w32.window_insets(*win);
                const int cx = std::max(0, vals[0] - insets.left);
                const int cy = std::max(0, vals[1] - insets.top);
                w32.post_wheel_to_window(target_hwnd, cx, cy, win->x + vals[0], win->y + vals[1], vals[2]);
            }
        } else if (kind == SessionInputKind::Command) {
            if (vals[0] != 0) {
                w32.post_message(target_hwnd, 0x0111u, static_cast<uint32_t>(vals[0]), 0);
            }
        }
    }
}

void SessionClient::dispatch_pending_events(TrapFrame& tf) {
    std::unique_lock lock(io_mutex_);
    while (true) {
        auto event = std::find_if(async_q_.begin(), async_q_.end(), [](const auto& item) {
            return item.hdr.op != static_cast<uint32_t>(SessionOp::Reply);
        });
        if (event == async_q_.end()) break;
        auto item = std::move(*event);
        async_q_.erase(event);
        if (item.fd >= 0) ::close(item.fd);
        lock.unlock();
        handle_async_event(tf, item.hdr, item.bytes);
        lock.lock();
    }
}

void SessionClient::pump_once(TrapFrame& tf, int timeout_ms) {
    dispatch_pending_events(tf);
    receive_once(timeout_ms);
    dispatch_pending_events(tf);
}

void SessionClient::receive_once(int timeout_ms, int wake_fd) {
    const auto epoch = generation();
    pollfd fds[] = {{fd_.load(), POLLIN, 0}, {wake_fd, POLLIN, 0}};
    auto& pfd = fds[0];
    if (pfd.fd < 0 || ::poll(fds, wake_fd < 0 ? 1 : 2, timeout_ms) <= 0) return;
    if (fds[1].revents & POLLIN) {
        uint64_t count = 0;
        while (::read(wake_fd, &count, sizeof(count)) < 0 && errno == EINTR) {}
        return;
    }
    std::unique_lock lock(io_mutex_);
    if (generation_ != epoch || fd_ != pfd.fd || ::poll(&pfd, 1, 0) <= 0) return;
    if (!(pfd.revents & POLLIN) && (pfd.revents & (POLLHUP | POLLERR))) {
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
        enqueue_event(hdr, std::move(pay), in_fd);
    }
}

SessionServer& SessionServer::instance() {
    static SessionServer srv;
    return srv;
}

void SessionServer::refocus() {
    focused_hwnd_ = 0;
    for (auto it = z_order_.rbegin(); it != z_order_.rend(); ++it) {
        if (surfaces_.at(*it).drawable()) {
            focused_hwnd_ = *it;
            break;
        }
    }
}

void SessionServer::raise_window(uint64_t hwnd) {
    auto sit = surfaces_.find(hwnd);
    if (sit == surfaces_.end() || !sit->second.drawable()) return;
    auto it = std::find(z_order_.begin(), z_order_.end(), hwnd);
    const auto& s = sit->second;
    auto next = it;
    while (next != z_order_.end() && surfaces_.at(*next).band == s.band) ++next;
    if (it != next && it + 1 != next) {
        mark_damage(s.x, s.y, s.w, s.h);
        std::rotate(it, it + 1, next);
    }
    focused_hwnd_ = hwnd;
}

void SessionServer::release_sync(uint64_t id, uint32_t count) {
    auto it = sync_objs_.find(id);
    if (it == sync_objs_.end() || it->second.refs < count) return;
    auto& obj = it->second;
    obj.refs -= count;
    if (!obj.refs && !obj.owner_cid) {
        sync_by_name_.erase(obj.name);
        sync_objs_.erase(it);
    }
}

NTSTATUS SessionServer::wait_events(const ClientConn& cli, const std::vector<uint8_t>& payload, bool all) {
    const size_t count = payload.size() / sizeof(uint64_t);
    if (!count || count > 64 || payload.size() % sizeof(uint64_t)) return STATUS_INVALID_PARAMETER;
    SharedSyncObj* events[64];
    size_t ready = 0;
    size_t first = count;
    for (size_t i = 0; i < count; ++i) {
        uint64_t id;
        std::memcpy(&id, payload.data() + i * sizeof(id), sizeof(id));
        auto it = sync_objs_.find(id);
        if (!cli.sync_refs.contains(id) || it == sync_objs_.end() || it->second.kind != 1)
            return STATUS_INVALID_HANDLE;
        events[i] = &it->second;
        if (all && std::find(events, events + i, events[i]) != events + i) return STATUS_INVALID_PARAMETER;
        if (events[i]->signaled) {
            if (!ready) first = i;
            ++ready;
        }
    }
    if (!ready || (all && ready != count)) return STATUS_TIMEOUT;
    for (size_t i = first; i < (all ? count : first + 1); ++i) {
        if (!events[i]->manual_reset) events[i]->signaled = false;
    }
    return static_cast<NTSTATUS>(STATUS_WAIT_0 + first);
}

void SessionServer::remove_client(uint32_t client_id) {
    for (auto& [id, obj] : sync_objs_) {
        std::erase_if(obj.waiters, [client_id](auto pair) { return pair.first == client_id; });
    }
    alpc_.disconnect(client_id);
    flush_alpc();
    for (auto it = pending_sends_.begin(); it != pending_sends_.end();) {
        const auto& pending = it->second;
        if (pending.target_cid == client_id) {
            auto caller = clients_.find(pending.caller_cid);
            if (caller != clients_.end()) {
                SessionMsgHdr failed{};
                failed.op = static_cast<uint32_t>(SessionOp::Reply);
                failed.seq = pending.caller_seq;
                send_msg(caller->second.fd, failed, nullptr, 0);
            }
        } else if (pending.caller_cid != client_id) {
            ++it;
            continue;
        }
        it = pending_sends_.erase(it);
    }
    for (auto it = pending_vm_.begin(); it != pending_vm_.end();) {
        const auto& pending = it->second;
        if (pending.target_cid == client_id) {
            auto caller = clients_.find(pending.caller_cid);
            if (caller != clients_.end()) {
                SessionMsgHdr failed{};
                failed.op = static_cast<uint32_t>(SessionOp::Reply);
                failed.seq = pending.caller_seq;
                failed.p0 = static_cast<uint32_t>(STATUS_PROCESS_IS_TERMINATING);
                send_msg(caller->second.fd, failed, nullptr, 0);
            }
        } else if (pending.caller_cid != client_id) {
            ++it;
            continue;
        }
        it = pending_vm_.erase(it);
    }
    auto cit = clients_.find(client_id);
    for (auto& [id, obj] : sync_objs_) {
        if (obj.kind == 2 && obj.owner_cid == client_id) {
            obj.signaled = true;
            obj.owner_cid = 0;
            obj.owner_tid = 0;
            obj.recursion = 0;
        }
    }
    if (cit != clients_.end()) {
        for (auto [id, count] : cit->second.sync_refs) release_sync(id, count);
        if (cit->second.fd >= 0) ::close(cit->second.fd);
        clients_.erase(cit);
    }
    for (auto it = surfaces_.begin(); it != surfaces_.end(); ) {
        if (it->second.client_id == client_id) {
            const auto& s = it->second;
            if (s.drawable()) mark_damage(s.x, s.y, s.w, s.h);
            uint64_t h = it->first;
            if (it->second.mapped && it->second.map_bytes > 0) {
                host_munmap(const_cast<uint32_t*>(it->second.mapped), it->second.map_bytes);
            }
            if (it->second.fd >= 0) ::close(it->second.fd);
            z_order_.erase(std::remove(z_order_.begin(), z_order_.end(), h), z_order_.end());
            if (focused_hwnd_ == h) refocus();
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

static NTSTATUS alpc_status(alpc::Code code) {
    using enum alpc::Code;
    switch (code) {
        case ok: return STATUS_SUCCESS;
        case pending: return STATUS_PENDING;
        case collision: return STATUS_OBJECT_NAME_COLLISION;
        case missing: return STATUS_OBJECT_NAME_NOT_FOUND;
        case denied: return STATUS_ACCESS_DENIED;
        case quota: return STATUS_NO_MEMORY;
        case refused: return STATUS_PORT_CONNECTION_REFUSED;
        case timeout: return STATUS_TIMEOUT;
        case closed: return STATUS_PORT_DISCONNECTED;
        case too_small: return STATUS_BUFFER_TOO_SMALL;
        case too_large: return STATUS_PORT_MESSAGE_TOO_LONG;
        case unsupported: return STATUS_NOT_SUPPORTED;
        default: return STATUS_INVALID_PARAMETER;
    }
}

void SessionServer::flush_alpc() {
    for (const auto& notice : alpc_.notices()) {
        auto target = clients_.find(notice.client);
        if (target == clients_.end()) continue;
        SessionMsgHdr event{};
        event.op = static_cast<uint32_t>(SessionOp::EvAlpcReady);
        event.p0 = notice.listener;
        event.p1 = notice.message;
        int fd = target->second.fd;
        if (!send_msg(fd, event, nullptr, 0)) ::shutdown(fd, SHUT_RDWR);
    }
    for (auto& item : alpc_.take()) {
        auto target = clients_.find(item.call.client);
        if (target == clients_.end()) continue;
        SessionMsgHdr rep{};
        rep.op = static_cast<uint32_t>(SessionOp::Reply);
        rep.seq = item.call.seq;
        rep.p0 = static_cast<uint32_t>(alpc_status(item.status));
        if (item.status == alpc::Code::too_small) rep.p1 = item.required;
        alpc::Bytes bytes;
        if (item.status == alpc::Code::ok) {
            auto sender = clients_.find(item.sender);
            if (sender == clients_.end()) {
                rep.p0 = static_cast<uint32_t>(STATUS_PORT_DISCONNECTED);
            } else {
                alpc::PortMessage msg{};
                msg.length = static_cast<uint16_t>(item.body.size());
                msg.total = static_cast<uint16_t>(sizeof(msg) + msg.length);
                msg.id = item.message;
                msg.pid = sender->second.pid;
                msg.tid = item.sender_tid;
                if (item.event == alpc::Event::accepted) rep.p1 = item.endpoint;
                if (item.event == alpc::Event::request || item.event == alpc::Event::reply)
                    rep.p1 = item.port_context;
                msg.type = item.event == alpc::Event::connection ? 10 :
                    item.event == alpc::Event::connect_reply ? 11 :
                    item.event == alpc::Event::port_closed ? 5 :
                    item.event == alpc::Event::request ? 1 : 2;
                // The optional ticket/handle/view trailer follows the guest frame.
                const size_t ticket_bytes = item.work_ticket ? sizeof(uint64_t) : 0;
                if (!item.handle && !item.view) {
                    bytes.resize(msg.total + ticket_bytes);
                    std::memcpy(bytes.data(), &msg, sizeof(msg));
                    if (msg.length) std::memcpy(bytes.data() + sizeof(msg), item.body.data(), msg.length);
                    if (item.work_ticket) std::memcpy(bytes.data() + msg.total, &*item.work_ticket, sizeof(uint64_t));
                } else {
                    const uint32_t blob_len = item.handle ? static_cast<uint32_t>(item.handle->blob.size()) : 0u;
                    const uint32_t view_len = item.view ? static_cast<uint32_t>(item.view->size()) : 0u;
                    const uint32_t tflags = (item.work_ticket ? 1u : 0u) |
                        (item.handle ? 2u : 0u) | (item.view ? 4u : 0u);
                    const uint32_t hobj = item.handle ? item.handle->object_type : 0u;
                    const uint32_t hacc = item.handle ? item.handle->access : 0u;
                    const uint32_t magic = 0x564C5041u;
                    const size_t extra = ticket_bytes + 20 + blob_len + view_len + 8;
                    bytes.resize(msg.total + extra);
                    std::memcpy(bytes.data(), &msg, sizeof(msg));
                    if (msg.length) std::memcpy(bytes.data() + sizeof(msg), item.body.data(), msg.length);
                    size_t off = msg.total;
                    if (item.work_ticket) {
                        std::memcpy(bytes.data() + off, &*item.work_ticket, sizeof(uint64_t));
                        off += sizeof(uint64_t);
                    }
                    std::memcpy(bytes.data() + off + 0, &tflags, 4);
                    std::memcpy(bytes.data() + off + 4, &hobj, 4);
                    std::memcpy(bytes.data() + off + 8, &hacc, 4);
                    std::memcpy(bytes.data() + off + 12, &blob_len, 4);
                    std::memcpy(bytes.data() + off + 16, &view_len, 4);
                    off += 20;
                    if (blob_len) std::memcpy(bytes.data() + off, item.handle->blob.data(), blob_len);
                    off += blob_len;
                    if (view_len) std::memcpy(bytes.data() + off, item.view->data(), view_len);
                    off += view_len;
                    const uint32_t extra_u32 = static_cast<uint32_t>(extra);
                    std::memcpy(bytes.data() + off + 0, &extra_u32, 4);
                    std::memcpy(bytes.data() + off + 4, &magic, 4);
                }
            }
        }
        rep.payload_len = static_cast<uint32_t>(bytes.size());
        int fd = target->second.fd;
        if (!send_msg(fd, rep, bytes.data(), rep.payload_len)) ::shutdown(fd, SHUT_RDWR);
    }
}

void SessionServer::handle_alpc(ClientConn& cli, const SessionMsgHdr& hdr,
    const std::vector<uint8_t>& payload, int recv_fd) {
    alpc_.expire(alpc::now());
    flush_alpc();
    auto finish = [&](NTSTATUS status, uint64_t endpoint = 0, const void* data = nullptr,
        uint32_t data_len = 0) {
        SessionMsgHdr rep{};
        rep.op = static_cast<uint32_t>(SessionOp::Reply);
        rep.seq = hdr.seq;
        rep.p0 = static_cast<uint32_t>(status);
        rep.p1 = endpoint;
        rep.payload_len = data_len;
        if (!send_msg(cli.fd, rep, data, data_len)) ::shutdown(cli.fd, SHUT_RDWR);
    };
    if (recv_fd >= 0) ::close(recv_fd);
    alpc::Request req{};
    if (!cli.pid || !hdr.seq || recv_fd >= 0 || payload.size() < sizeof(req)) {
        return finish(STATUS_INVALID_PARAMETER);
    }
    std::memcpy(&req, payload.data(), sizeof(req));
    if (!req.tid || req.name_size > 255 || req.capacity > alpc::max_total ||
        req.has_work_ticket > 1 || req.limit < alpc::header_size || req.limit > alpc::max_total ||
        req.handle_blob_size > 65536 || req.view_size > alpc::max_view_bytes ||
        sizeof(req) + req.name_size + req.handle_blob_size + req.view_size > payload.size() ||
        payload.size() - sizeof(req) - req.name_size - req.handle_blob_size - req.view_size > alpc::max_total - alpc::header_size)
        return finish(STATUS_INVALID_PARAMETER);
    const auto op = static_cast<SessionOp>(hdr.op);
    const auto port = hdr.p0;
    const auto flags = hdr.p1;
    std::optional<uint64_t> ticket;
    if (req.has_work_ticket) {
        const bool async_req = (flags == 0 || flags == 0x10000) && !req.message && !req.capacity;
        if (op != SessionOp::AlpcExchange || (flags != 0x20000 && flags != 1 && !async_req))
            return finish(STATUS_INVALID_PARAMETER);
        ticket = req.work_ticket;
    }
    const bool named = op == SessionOp::AlpcCreate || op == SessionOp::AlpcConnect;
    if (named != (req.name_size > 0) || named != (port == 0))
        return finish(STATUS_INVALID_PARAMETER);
    std::string name(reinterpret_cast<const char*>(payload.data() + sizeof(req)), req.name_size);
    name = lower_ascii(name);
    constexpr char rpc_prefix[] = "\\rpc control\\";
    constexpr char umdf_prefix[] = "\\umdfcommunicationports\\";
    constexpr char coremsg_prefix[] = "\\basenamedobjects\\coremessagingregistrar-";
    const bool valid_name = (name.starts_with(rpc_prefix) && name.size() >= sizeof(rpc_prefix)) ||
        (name.starts_with(umdf_prefix) && name.size() >= sizeof(umdf_prefix)) ||
        (name.starts_with(coremsg_prefix) && name.size() >= sizeof(coremsg_prefix)) ||
        name == "\\themeapiport" || name == "\\basenamedobjects\\fontcacheport";
    if (named && (!valid_name || name.find(char(0)) != std::string::npos))
        return finish(STATUS_INVALID_PARAMETER);
    const size_t view_off = payload.size() - req.view_size;
    const size_t body_end = view_off - req.handle_blob_size;
    alpc::Bytes body(payload.begin() + sizeof(req) + req.name_size, payload.begin() + body_end);
    std::optional<alpc::HandleTransfer> hxfer;
    if (req.handle_blob_size) {
        alpc::HandleTransfer h{};
        h.object_type = req.handle_object_type;
        h.access = req.handle_access;
        h.blob.assign(payload.begin() + body_end, payload.begin() + view_off);
        hxfer = std::move(h);
    }
    std::optional<alpc::Bytes> vxfer;
    if (req.view_size) {
        vxfer.emplace(payload.begin() + view_off, payload.end());
    }
    alpc::Call call{cli.client_id, hdr.seq, req.tid};
    alpc::Endpoint endpoint = 0;
    auto code = alpc::Code::invalid;
    uint32_t async_server_pid = 0;
    bool has_async_server_pid = false;
    if (op == SessionOp::AlpcCreate && flags <= 1) {
        std::vector<alpc::Bytes> server_sids;
        bool ok_sids = true;
        if (!body.empty()) {
            if (body.size() < 4) {
                ok_sids = false;
            } else {
                uint32_t count = 0;
                std::memcpy(&count, body.data(), 4);
                size_t off = 4;
                if (count > 256) ok_sids = false;
                for (uint32_t i = 0; ok_sids && i < count; ++i) {
                    if (body.size() - off < 4) { ok_sids = false; break; }
                    uint32_t len = 0;
                    std::memcpy(&len, body.data() + off, 4);
                    off += 4;
                    if (!len || len > 68 || body.size() - off < len) { ok_sids = false; break; }
                    server_sids.emplace_back(body.begin() + static_cast<ptrdiff_t>(off),
                        body.begin() + static_cast<ptrdiff_t>(off + len));
                    off += len;
                }
                if (off != body.size()) ok_sids = false;
            }
        }
        code = ok_sids ? alpc_.create(call.client, name, req.limit, endpoint, flags != 0,
            std::move(server_sids)) : alpc::Code::invalid;
    } else if (op == SessionOp::AlpcConnect && flags <= 3 && req.required_sid_len <= sizeof(req.required_sid)) {
        const bool deny_connect = (flags & 1u) != 0;
        const bool async_connect = (flags & 2u) != 0;
        if (async_connect) {
            alpc::Client server_owner = 0;
            code = alpc_.connect_async(call.client, call.tid, name, std::move(body), req.limit,
                deny_connect, endpoint, std::span<const uint8_t>(req.required_sid, req.required_sid_len),
                &server_owner);
            if (code == alpc::Code::ok) {
                auto sit = clients_.find(server_owner);
                if (sit != clients_.end()) {
                    async_server_pid = sit->second.pid;
                    has_async_server_pid = true;
                }
            }
        } else {
            code = alpc_.connect(call, name, std::move(body), req.capacity, req.deadline, req.limit,
                deny_connect, std::span<const uint8_t>(req.required_sid, req.required_sid_len));
        }
    } else if (op == SessionOp::AlpcAccept && flags <= 1 && req.message) {
        code = alpc_.accept(call.client, port, req.message, flags != 0, std::move(body),
            endpoint, call.tid, req.limit, req.port_context);
    } else if (op == SessionOp::AlpcExchange) {
        if (!flags && body.empty() && !req.message && !hxfer && !vxfer) {
            code = alpc_.receive(call, port, req.capacity, req.deadline);
        } else if ((flags == 0 || flags == 0x10000) && !req.message && !req.capacity) {
            code = alpc_.request_async(call.client, port, call.tid, std::move(body), ticket,
                req.port_context, endpoint, std::move(hxfer), std::move(vxfer));
        } else if (flags == 0x20000 && !req.message) {
            code = alpc_.request(call, port, std::move(body), req.capacity, req.deadline, ticket,
                std::move(hxfer), std::move(vxfer));
        } else if (flags == 1 && req.message && !req.capacity) {
            code = alpc_.reply(call.client, port, req.message, std::move(body), call.tid, ticket,
                std::move(hxfer), std::move(vxfer));
        }
    } else if (op == SessionOp::AlpcAssociate && !flags && body.empty() &&
        !req.message && !req.capacity) {
        code = alpc_.associate(call.client, port);
    } else if (op == SessionOp::AlpcClose && !flags && body.empty()) {
        code = alpc_.close(call.client, port);
    }
    if (code == alpc::Code::missing && !named) code = alpc::Code::closed;
    if (code != alpc::Code::pending) {
        finish(alpc_status(code), endpoint,
            has_async_server_pid ? &async_server_pid : nullptr,
            has_async_server_pid ? static_cast<uint32_t>(sizeof(async_server_pid)) : 0u);
    }
    alpc_.expire(alpc::now());
    flush_alpc();
}

void SessionServer::handle_client_msg(ClientConn& cli, const SessionMsgHdr& hdr,
    const std::vector<uint8_t>& payload, int recv_fd) {
    SessionMsgHdr rep{};
    rep.magic = kSessionMagic;
    rep.op = static_cast<uint32_t>(SessionOp::Reply);
    rep.seq = hdr.seq;

    auto op = static_cast<SessionOp>(hdr.op);
    if (op == SessionOp::Hello) {
        if (recv_fd >= 0) ::close(recv_fd);
        rep.p1 = kSessionVersion;
        if (hdr.p1 != kSessionVersion || recv_fd >= 0) {
            std::fprintf(stderr, "[ntserver] Incompatible session protocol, rebuild client and server together\n");
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        ucred peer{};
        socklen_t size = sizeof(peer);
        if (::getsockopt(cli.fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
            size != sizeof(peer) || peer.uid != ::getuid() || peer.pid <= 0 ||
            hdr.p0 != static_cast<uint64_t>(peer.pid) || cli.pid != 0) {
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        cli.pid = static_cast<uint32_t>(peer.pid);
        rep.p0 = cli.client_id;
        send_msg(cli.fd, rep, nullptr, 0);
        std::fprintf(stderr, "[ntserver] Client id=%u connected (pid=%u)\n", cli.client_id, cli.pid);
        return;
    }

    if (op >= SessionOp::AlpcCreate && op <= SessionOp::AlpcAssociate) {
        handle_alpc(cli, hdr, payload, recv_fd);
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

        auto existing = surfaces_.find(hwnd);
        bool is_new = existing == surfaces_.end();
        bool attach = op == SessionOp::SurfaceAttach;
        struct stat statbuf{};
        if (cli.pid == 0 || (hwnd >> 16) != cli.client_id ||
            meta.w <= 0 || meta.h <= 0 || meta.w > 4096 || meta.h > 4096 + 62 ||
            meta.dirty_x < 0 || meta.dirty_y < 0 || meta.dirty_w < 0 || meta.dirty_h < 0 ||
            meta.dirty_x > meta.w - meta.dirty_w || meta.dirty_y > meta.h - meta.dirty_h ||
            sizeof(meta) + meta.cls_len + meta.title_len != payload.size() ||
            (attach && (recv_fd < 0 || ::fstat(recv_fd, &statbuf) != 0 ||
             statbuf.st_size < static_cast<int64_t>(meta.w) * meta.h * 4)) ||
            (!attach && (is_new || existing->second.w != meta.w || existing->second.h != meta.h)) ||
            (!is_new && existing->second.client_id != cli.client_id)) {
            if (recv_fd >= 0) ::close(recv_fd);
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        meta.x = std::clamp(meta.x, -meta.w, static_cast<int>(fb_w_));
        meta.y = std::clamp(meta.y, -meta.h, static_cast<int>(fb_h_));
        auto& s = surfaces_[hwnd];
        bool was_drawable = s.drawable();
        int old_x = s.x, old_y = s.y, old_w = s.w, old_h = s.h;
        bool maximized = meta.state & SurfaceMeta::Maximized;
        auto band = SurfaceBand::Normal;
        if (meta.state & SurfaceMeta::Desktop) band = SurfaceBand::Desktop;
        else if (meta.state & SurfaceMeta::Topmost) band = SurfaceBand::Topmost;
        bool band_changed = s.band != band;
        if (is_new || band_changed) {
            if (!is_new) std::erase(z_order_, hwnd);
            s.band = band;
            auto pos = std::find_if(z_order_.begin(), z_order_.end(), [&](uint64_t other) {
                return surfaces_.at(other).band > band;
            });
            z_order_.insert(pos, hwnd);
        }
        if (is_new) {
            s.hwnd = hwnd;
            s.client_id = cli.client_id;
            int tx = meta.x;
            int ty = meta.y;
            // cascade if another client already occupies the exact same top-left
            for (int guard = 0; !maximized && guard < 8; ++guard) {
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
        } else if (s.maximized && !maximized && s.user_positioned) {
            s.x = s.restore_x;
            s.y = s.restore_y;
        } else if (!s.user_positioned) {
            s.x = meta.x;
            s.y = meta.y;
        }

        if (maximized) {
            if (!s.maximized) {
                s.restore_x = old_x;
                s.restore_y = old_y;
            }
            s.x = meta.x;
            s.y = meta.y;
        }

        if (attach) {
            if (s.mapped && s.map_bytes > 0) host_munmap(const_cast<uint32_t*>(s.mapped), s.map_bytes);
            if (s.fd >= 0) ::close(s.fd);
            size_t need = static_cast<size_t>(std::max(1, meta.w)) *
                static_cast<size_t>(std::max(1, meta.h)) * 4ULL;
            void* p = host_mmap(nullptr, need, PROT_READ, MAP_SHARED, recv_fd, 0);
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
        s.visible = meta.state & SurfaceMeta::Visible;
        s.minimized = meta.state & SurfaceMeta::Minimized;
        s.maximized = meta.state & SurfaceMeta::Maximized;
        s.style = meta.style;
        s.cls_name = cls;
        s.title = title;
        bool changed_bounds = old_x != s.x || old_y != s.y || old_w != s.w || old_h != s.h;
        if (was_drawable && (changed_bounds || !s.drawable())) {
            mark_damage(old_x, old_y, old_w, old_h);
        }
        if (s.drawable()) {
            if (changed_bounds || !was_drawable || attach || band_changed) {
                mark_damage(s.x, s.y, s.w, s.h);
            } else if (meta.dirty_w > 0 && meta.dirty_h > 0) {
                mark_damage(s.x + meta.dirty_x, s.y + meta.dirty_y, meta.dirty_w, meta.dirty_h);
            }
            cli.has_committed = true;
            if (!was_drawable) raise_window(hwnd);
        } else if (focused_hwnd_ == hwnd) {
            refocus();
        }

        RemoteDisplayServer::instance().bump_revision();
        rep.p0 = s.mapped != nullptr;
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

    if (op != SessionOp::VmOp && op != SessionOp::VmReply && op != SessionOp::SessionBitmap &&
        recv_fd >= 0) {
        ::close(recv_fd);
        recv_fd = -1;
    }

    if (op == SessionOp::SurfaceDestroy) {
        uint64_t hwnd = hdr.p0;
        auto it = surfaces_.find(hwnd);
        if (it != surfaces_.end() && it->second.client_id == cli.client_id) {
            const auto& s = it->second;
            if (s.drawable()) mark_damage(s.x, s.y, s.w, s.h);
            if (it->second.mapped && it->second.map_bytes > 0) {
                host_munmap(const_cast<uint32_t*>(it->second.mapped), it->second.map_bytes);
            }
            if (it->second.fd >= 0) ::close(it->second.fd);
            surfaces_.erase(it);
            z_order_.erase(std::remove(z_order_.begin(), z_order_.end(), hwnd), z_order_.end());
            if (focused_hwnd_ == hwnd) refocus();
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

    if (op == SessionOp::SendMsg) {
        auto surface = surfaces_.find(hdr.p0);
        if (surface == surfaces_.end() || surface->second.client_id == cli.client_id ||
            hdr.p1 > UINT32_MAX || !SessionMessage::supported(static_cast<uint32_t>(hdr.p1)) ||
            payload.size() < 16 || payload.size() > 16 + 2 * kMaxMessageChars || payload.size() % 2) {
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        uint64_t wp = 0, lp = 0;
        std::memcpy(&wp, payload.data(), 8);
        std::memcpy(&lp, payload.data() + 8, 8);
        const bool set_text = hdr.p1 == 0x000c, get_text = hdr.p1 == 0x000d;
        if ((get_text && wp > kMaxMessageChars) || ((set_text || get_text) && lp) ||
            (set_text && (payload.size() < 18 || payload.back() || payload[payload.size() - 2])) ||
            (!set_text && payload.size() != 16)) {
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        uint32_t owner = surface->second.client_id;
        while (!next_send_req_id_ || pending_sends_.contains(next_send_req_id_)) ++next_send_req_id_;
        SessionMsgHdr ev = hdr;
        ev.op = static_cast<uint32_t>(SessionOp::EvSendMsg);
        ev.seq = next_send_req_id_++;
        if (!send_msg(clients_.at(owner).fd, ev, payload.data(), ev.payload_len)) {
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        pending_sends_[ev.seq] = {cli.client_id, hdr.seq, owner, get_text ? static_cast<uint32_t>(wp * 2) : 0};
        return;
    }

    if (op == SessionOp::SendMsgReply) {
        auto it = pending_sends_.find(static_cast<uint32_t>(hdr.p0));
        if (it == pending_sends_.end() || it->second.target_cid != cli.client_id) return;
        const auto pending = it->second;
        pending_sends_.erase(it);
        auto caller = clients_.find(pending.caller_cid);
        if (caller == clients_.end()) return;
        rep.seq = pending.caller_seq;
        if (payload.size() <= pending.max_reply_bytes && payload.size() % 2 == 0) {
            rep.p0 = 1;
            rep.p1 = hdr.p1;
            rep.payload_len = payload.size();
        }
        send_msg(caller->second.fd, rep, payload.data(), rep.payload_len);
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

    if (op == SessionOp::SyncArmWait || op == SessionOp::SyncCancelWait) {
        if (recv_fd >= 0) ::close(recv_fd);
        auto it = sync_objs_.find(hdr.p0);
        if (!cli.pid || !hdr.seq || recv_fd >= 0 || !hdr.p1 || !payload.empty()) {
            rep.p0 = STATUS_INVALID_PARAMETER;
        } else if (it == sync_objs_.end() || it->second.kind != 1) {
            rep.p0 = STATUS_INVALID_HANDLE;
        } else {
            auto& obj = it->second;
            const auto waiter = std::pair{cli.client_id, hdr.p1};
            if (op == SessionOp::SyncCancelWait) {
                std::erase(obj.waiters, waiter);
            } else if (!cli.sync_refs.contains(hdr.p0)) {
                rep.p0 = STATUS_INVALID_HANDLE;
            } else if (obj.signaled) {
                rep.p1 = 1;
                if (!obj.manual_reset) obj.signaled = false;
            } else if (obj.waiters.size() >= 4096) {
                rep.p0 = STATUS_NO_MEMORY;
            } else if (std::find(obj.waiters.begin(), obj.waiters.end(), waiter) != obj.waiters.end()) {
                rep.p0 = STATUS_INVALID_PARAMETER;
            } else {
                obj.waiters.push_back(waiter);
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncWaitEvents) {
        if (recv_fd >= 0) ::close(recv_fd);
        rep.p0 = !cli.pid || !hdr.seq || recv_fd >= 0 || hdr.p0 > 1 || hdr.p1
            ? STATUS_INVALID_PARAMETER : wait_events(cli, payload, hdr.p0 != 0);
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncEvent || op == SessionOp::SyncCreate || op == SessionOp::SyncOpen) {
        if (!cli.pid || recv_fd >= 0 || !hdr.seq) {
            if (recv_fd >= 0) ::close(recv_fd);
            rep.p0 = op == SessionOp::SyncEvent ? STATUS_INVALID_PARAMETER : 0;
            rep.p1 = STATUS_INVALID_PARAMETER;
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
    }

    if (op == SessionOp::VmOp) {
        if (recv_fd >= 0) ::close(recv_fd);
        ClientConn* target = nullptr;
        for (auto& [cid, conn] : clients_) {
            if (conn.pid == static_cast<uint32_t>(hdr.p0)) {
                target = &conn;
                break;
            }
        }
        if (!target || payload.size() < sizeof(SessionVmReq)) {
            if (recv_fd >= 0) ::close(recv_fd);
            rep.p0 = static_cast<uint32_t>(
                target ? STATUS_INVALID_PARAMETER : STATUS_PROCESS_IS_TERMINATING);
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        uint32_t ticket = next_vm_req_id_++;
        if (!ticket) ticket = next_vm_req_id_++;
        pending_vm_[ticket] = PendingSend{cli.client_id, hdr.seq, target->client_id};
        SessionMsgHdr fwd{};
        fwd.magic = kSessionMagic;
        fwd.op = static_cast<uint32_t>(SessionOp::EvVmOp);
        fwd.seq = ticket;
        fwd.payload_len = static_cast<uint32_t>(payload.size());
        fwd.p0 = hdr.p1;
        send_msg(target->fd, fwd, payload.data(), fwd.payload_len, recv_fd);
        if (recv_fd >= 0) ::close(recv_fd);
        return;
    }

    if (op == SessionOp::VmReply) {
        auto it = pending_vm_.find(hdr.seq);
        if (it == pending_vm_.end()) {
            if (recv_fd >= 0) ::close(recv_fd);
            return;
        }
        const auto pending = it->second;
        pending_vm_.erase(it);
        auto caller = clients_.find(pending.caller_cid);
        if (caller == clients_.end()) {
            if (recv_fd >= 0) ::close(recv_fd);
            return;
        }
        SessionMsgHdr fwd{};
        fwd.magic = kSessionMagic;
        fwd.op = static_cast<uint32_t>(SessionOp::Reply);
        fwd.seq = pending.caller_seq;
        fwd.payload_len = static_cast<uint32_t>(payload.size());
        fwd.p0 = hdr.p0;
        fwd.p1 = hdr.p1;
        send_msg(caller->second.fd, fwd, payload.data(), fwd.payload_len, recv_fd);
        if (recv_fd >= 0) ::close(recv_fd);
        return;
    }

    if (op == SessionOp::UserApiHook) {
        if (hdr.p0 == 1) {
            auto nul = std::find(payload.begin(), payload.end(), uint8_t(0));
            if (nul != payload.end()) {
                user_api_hook_dll_.assign(reinterpret_cast<const char*>(payload.data()),
                    static_cast<size_t>(nul - payload.begin()));
                const size_t fn_off = static_cast<size_t>(nul - payload.begin()) + 1;
                user_api_hook_func_.assign(reinterpret_cast<const char*>(payload.data() + fn_off),
                    payload.size() - fn_off);
                rep.p0 = (!user_api_hook_dll_.empty() && !user_api_hook_func_.empty()) ? 1 : 0;
            }
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        if (!user_api_hook_dll_.empty() && !user_api_hook_func_.empty()) {
            std::vector<uint8_t> out;
            out.reserve(user_api_hook_dll_.size() + 1 + user_api_hook_func_.size());
            out.insert(out.end(), user_api_hook_dll_.begin(), user_api_hook_dll_.end());
            out.push_back(0);
            out.insert(out.end(), user_api_hook_func_.begin(), user_api_hook_func_.end());
            rep.p0 = 1;
            rep.payload_len = static_cast<uint32_t>(out.size());
            send_msg(cli.fd, rep, out.data(), rep.payload_len);
        } else {
            rep.p0 = 0;
            send_msg(cli.fd, rep, nullptr, 0);
        }
        return;
    }

    if (op == SessionOp::SessionBitmap) {
        if (hdr.p0 == 1) {
            if (payload.size() == sizeof(SessionBitmapMeta) && recv_fd >= 0) {
                SessionBitmapMeta meta{};
                std::memcpy(&meta, payload.data(), sizeof(meta));
                struct stat st{};
                if (::fstat(recv_fd, &st) == 0 && S_ISREG(st.st_mode)) {
                    uint64_t fd_key = (static_cast<uint64_t>(st.st_dev) << 32) ^
                        static_cast<uint64_t>(st.st_ino);
                    if (session_bitmap_fds_.contains(fd_key)) {
                        ::close(recv_fd);
                    } else {
                        session_bitmap_fds_[fd_key] = recv_fd;
                    }
                    recv_fd = -1;
                    session_bitmaps_[meta.handle & ~0x800000ULL] = SharedBitmapObj{meta, fd_key};
                    rep.p0 = 1;
                }
            }
            if (recv_fd >= 0) ::close(recv_fd);
            send_msg(cli.fd, rep, nullptr, 0);
            return;
        }
        if (recv_fd >= 0) ::close(recv_fd);
        auto it = session_bitmaps_.find(hdr.p1 & ~0x800000ULL);
        if (it != session_bitmaps_.end()) {
            auto fdit = session_bitmap_fds_.find(it->second.fd_key);
            if (fdit != session_bitmap_fds_.end() && fdit->second >= 0) {
                rep.p0 = 1;
                rep.payload_len = static_cast<uint32_t>(sizeof(SessionBitmapMeta));
                send_msg(cli.fd, rep, &it->second.meta, rep.payload_len, fdit->second);
                return;
            }
        }
        rep.p0 = 0;
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncCloseMutant) {
        if (recv_fd >= 0) ::close(recv_fd);
        auto it = sync_objs_.find(hdr.p0);
        auto ref = cli.sync_refs.find(hdr.p0);
        if (!cli.pid || !hdr.seq || recv_fd >= 0 || hdr.p1 || !payload.empty()) {
            rep.p0 = STATUS_INVALID_PARAMETER;
        } else if (it == sync_objs_.end() || it->second.kind != 2 || ref == cli.sync_refs.end()) {
            rep.p0 = STATUS_INVALID_HANDLE;
        } else {
            if (!--ref->second) cli.sync_refs.erase(ref);
            release_sync(hdr.p0, 1);
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncEvent) {
        auto it = sync_objs_.find(hdr.p0);
        auto ref = cli.sync_refs.find(hdr.p0);
        if (it == sync_objs_.end() || ref == cli.sync_refs.end() || it->second.kind != 1) {
            rep.p0 = STATUS_INVALID_HANDLE;
        } else if (!payload.empty()) {
            rep.p0 = STATUS_INVALID_PARAMETER;
        } else {
            auto& obj = it->second;
            rep.p1 = (obj.signaled ? 1u : 0u) | (obj.manual_reset ? 2u : 0u);
            switch (static_cast<EventOp>(hdr.p1)) {
                case EventOp::Query: break;
                case EventOp::Set:
                    obj.signaled = true;
                    while (obj.signaled && !obj.waiters.empty()) {
                        auto [cid, token] = obj.waiters.front();
                        obj.waiters.pop_front();
                        auto target = clients_.find(cid);
                        if (target == clients_.end()) continue;
                        SessionMsgHdr event{};
                        event.op = static_cast<uint32_t>(SessionOp::EvWaitReady);
                        event.p0 = token;
                        const int fd = target->second.fd;
                        if (!send_msg(fd, event, nullptr, 0)) ::shutdown(fd, SHUT_RDWR);
                        else if (!obj.manual_reset) obj.signaled = false;
                    }
                    break;
                case EventOp::Reset: obj.signaled = false; break;
                case EventOp::Wait:
                    if (!obj.signaled) rep.p0 = STATUS_TIMEOUT;
                    else if (!obj.manual_reset) obj.signaled = false;
                    break;
                case EventOp::Close:
                    if (!--ref->second) cli.sync_refs.erase(ref);
                    release_sync(hdr.p0, 1);
                    break;
                default: rep.p0 = STATUS_INVALID_PARAMETER; break;
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    auto sync_lookup = [&](std::string& key, uint32_t kind, bool ignore_case) {
        if (kind != 1) key = lower_ascii(key);
        auto it = sync_by_name_.find(key);
        if (kind == 1 && ignore_case && it == sync_by_name_.end()) {
            it = std::find_if(sync_by_name_.begin(), sync_by_name_.end(), [&](const auto& entry) {
                return ObjectManager::equal_name_ci(entry.first, key);
            });
        }
        return it;
    };

    if (op == SessionOp::SyncCreate && payload.size() > 16) {
        uint32_t meta[4] = {};
        std::memcpy(meta, payload.data(), 16);
        uint32_t kind = meta[0];
        bool flag = (meta[1] & 1u) != 0;
        bool open_if = (meta[1] & 2u) != 0;
        int32_t init_val = static_cast<int32_t>(meta[2]);
        int32_t max_val = static_cast<int32_t>(meta[3]);
        std::string key(reinterpret_cast<const char*>(payload.data() + 16), payload.size() - 16);
        auto it = sync_lookup(key, kind, meta[1] & 4);
        if (it != sync_by_name_.end()) {
            auto oit = sync_objs_.find(it->second);
            if (oit != sync_objs_.end() && oit->second.kind == kind && open_if) {
                if (kind == 1 || kind == 2) {
                    ++cli.sync_refs[oit->first];
                    ++oit->second.refs;
                }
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
        if (kind == 1 || kind == 2) {
            obj.name = key;
            obj.refs = 1;
            cli.sync_refs[oid] = 1;
        }
        if (kind == 1) {
            obj.manual_reset = flag;
            obj.signaled = (init_val != 0);
        } else if (kind == 2) {
            obj.signaled = !flag;
            obj.owner_cid = flag ? cli.client_id : 0;
            obj.owner_tid = flag ? static_cast<uint32_t>(init_val) : 0;
            obj.recursion = flag ? 1 : 0;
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
        std::string key(reinterpret_cast<const char*>(payload.data()), payload.size());
        auto it = sync_lookup(key, kind, hdr.p1 != 0);
        if (it != sync_by_name_.end()) {
            auto oit = sync_objs_.find(it->second);
            if (oit != sync_objs_.end() && oit->second.kind == kind) {
                if (kind == 1 || kind == 2) {
                    ++cli.sync_refs[oit->first];
                    ++oit->second.refs;
                }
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
        if (it != sync_objs_.end() && it->second.kind != 1) {
            auto& o = it->second;
            rep.p0 = 1;
            if (o.kind == 2 && sop == 3) {
                const uint32_t tid = static_cast<uint32_t>(hdr.p1 & 0xFFFFFFFFu);
                if (o.signaled || o.owner_cid != cli.client_id ||
                    o.owner_tid != tid || o.recursion <= 0) {
                    rep.p0 = 0;
                    rep.p1 = 0xC0000046u; // STATUS_MUTANT_NOT_OWNED
                } else {
                    rep.p1 = static_cast<uint64_t>(static_cast<uint32_t>(1 - o.recursion));
                    if (--o.recursion == 0) {
                        o.signaled = true;
                        o.owner_cid = 0;
                        o.owner_tid = 0;
                    }
                }
            } else if (o.kind == 3 && sop == 4) {
                if (cnt <= 0 || static_cast<int64_t>(o.count) + cnt > o.max_count) {
                    rep.p0 = 0;
                    rep.p1 = cnt <= 0 ? 0xC000000Du : 0xC0000047u;
                } else {
                    rep.p1 = static_cast<uint64_t>(o.count);
                    o.count += cnt;
                }
            }
        }
        send_msg(cli.fd, rep, nullptr, 0);
        return;
    }

    if (op == SessionOp::SyncWait) {
        auto it = sync_objs_.find(hdr.p0);
        if (it != sync_objs_.end()) {
            auto& o = it->second;
            const uint32_t tid = static_cast<uint32_t>(hdr.p1 & 0xFFFFFFFFu);
            if (o.kind == 2) {
                if (o.signaled) {
                    o.signaled = false;
                    o.owner_cid = cli.client_id;
                    o.owner_tid = tid;
                    o.recursion = 1;
                    rep.p0 = 1;
                } else if (o.owner_cid == cli.client_id && o.owner_tid == tid) {
                    ++o.recursion;
                    rep.p0 = 1;
                }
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

bool SessionServer::handle_window_action(uint64_t hwnd, WindowAction action, int w, int h) {
    auto it = surfaces_.find(hwnd);
    if (it == surfaces_.end()) return false;
    const auto& s = it->second;
    if (!s.visible || !s.mapped) return false;
    auto client = clients_.find(s.client_id);
    if (client == clients_.end()) return false;
    switch (action) {
    case WindowAction::Resize:
        if (!(s.style & 0x00040000u) || s.maximized || s.minimized || w <= 0 || h <= 0) return false;
        break;
    case WindowAction::Minimize:
        if (!(s.style & 0x00020000u) || s.minimized) return false;
        break;
    case WindowAction::Maximize:
        if (!(s.style & 0x00010000u) || (s.maximized && !s.minimized)) return false;
        break;
    case WindowAction::Restore:
        if (!s.minimized && !s.maximized) return false;
        break;
    case WindowAction::Close:
    case WindowAction::Activate:
        break;
    default:
        return false;
    }
    const int32_t values[] = {static_cast<int32_t>(action), w, h, 0};
    SessionMsgHdr ev{};
    ev.op = static_cast<uint32_t>(SessionOp::EvInput);
    ev.p0 = hwnd;
    ev.p1 = static_cast<uint32_t>(SessionInputKind::WinAction);
    ev.payload_len = sizeof(values);
    if (!send_msg(client->second.fd, ev, values, sizeof(values))) return false;
    if (s.drawable() && action != WindowAction::Minimize && action != WindowAction::Close) {
        raise_window(hwnd);
        RemoteDisplayServer::instance().bump_revision();
    }
    return true;
}

void SessionServer::handle_input(SessionInputKind kind, int a, int b, int c, int d, const std::string& text) {
    auto hit_test = [&](int x, int y) -> RemoteSurface* {
        for (auto it = z_order_.rbegin(); it != z_order_.rend(); ++it) {
            auto sit = surfaces_.find(*it);
            if (sit == surfaces_.end() || !sit->second.drawable()) continue;
            auto& s = sit->second;
            if (x >= s.x && x < s.x + s.w && y >= s.y && y < s.y + s.h) {
                return &s;
            }
        }
        return nullptr;
    };

    if (kind == SessionInputKind::Drag) {
        if (auto* s = hit_test(a, b)) {
            if (s->maximized) return;
            int dx = std::clamp(c, -4096, 8192) - a;
            int dy = std::clamp(d, -4096, 8192) - b;
            if ((s->style & 0x00040000u) && a >= s->x + s->w - 14 && b >= s->y + s->h - 14) {
                handle_window_action(s->hwnd, WindowAction::Resize, std::max(1, s->w + dx), std::max(1, s->h + dy));
            } else if ((s->style & 0x00c00000u) == 0x00c00000u && b - s->y < 34) {
                raise_window(s->hwnd);
                mark_damage(s->x, s->y, s->w, s->h);
                s->x = std::clamp(s->x + dx, -s->w + 80, static_cast<int>(fb_w_) - 80);
                s->y = std::clamp(s->y + dy, 0, static_cast<int>(fb_h_) - 40);
                s->user_positioned = true;
                mark_damage(s->x, s->y, s->w, s->h);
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
        if (kind != SessionInputKind::Wheel && (s->style & 0x00c00000u) == 0x00c00000u && p1 < 34) {
            int right = s->w - p0;
            if (right <= 46) {
                if (kind == SessionInputKind::Click) handle_window_action(target_hwnd, WindowAction::Close);
            } else if ((right <= 92 && kind == SessionInputKind::Click) ||
                       (right > 138 && kind == SessionInputKind::DblClick)) {
                handle_window_action(target_hwnd, s->maximized ? WindowAction::Restore : WindowAction::Maximize);
            } else if (right > 92 && right <= 138 && kind == SessionInputKind::Click) {
                handle_window_action(target_hwnd, WindowAction::Minimize);
            }
            return;
        }
    }

    auto sit = surfaces_.find(target_hwnd);
    if (sit == surfaces_.end() || !sit->second.drawable()) return;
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
    composite_frame(w, h);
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
    composite_frame(w, h);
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
#ifdef WINDROID_SDL2
    NativeDisplay display;
    if (cfg.native_display && !display.open(fb_w_, fb_h_)) return 1;
#endif
    cfg_ = cfg;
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
    for (const char* boot_event : {
        "\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED",
        "\\BaseNamedObjects\\TermSrvReadyEvent"
    }) {
        SharedSyncObj ev{};
        ev.id = next_sync_id_++;
        ev.kind = 1;
        ev.manual_reset = true;
        ev.signaled = false;
        ev.name = boot_event;
        ev.refs = 1; // kernel-owned reference keeps the boot event alive
        sync_objs_[ev.id] = ev;
        sync_by_name_[ev.name] = ev.id;
    }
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

        int ms = alpc_.poll_timeout(alpc::now());
        int r = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), ms);
        alpc_.expire(alpc::now());
        flush_alpc();
        if (r > 0) {
            if (pfds[0].revents & POLLIN) {
                int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd >= 0 && clients_.size() >= 0x7ffe) {
                    ::close(cfd);
                } else if (cfd >= 0) {
                    uint32_t cid;
                    do {
                        cid = next_client_id_++;
                        if (next_client_id_ >= 0x7fffu) next_client_id_ = 1;
                    } while (clients_.contains(cid));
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
                if (!(rev & POLLIN) && (rev & (POLLHUP | POLLERR))) {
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

        for (auto it = launched_.begin(); it != launched_.end(); ) {
            int status = 0;
            if (::waitpid(it->second, &status, WNOHANG) > 0) {
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                    std::fprintf(stderr, "[ntserver] Launcher child '%s' exited with status %d\n",
                        it->first.c_str(), status);
                }
                it = launched_.erase(it);
            } else {
                ++it;
            }
        }
#ifdef WINDROID_SDL2
        if (cfg.native_display && !display.pump(*this)) break;
#endif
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
    alpc_ = {};
    for (auto& [h, s] : surfaces_) {
        if (s.mapped && s.map_bytes > 0) host_munmap(const_cast<uint32_t*>(s.mapped), s.map_bytes);
        if (s.fd >= 0) ::close(s.fd);
    }
    surfaces_.clear();
    ::close(lfd);
    ::unlink(cfg.sock_path.c_str());
    active_ = false;
#ifdef WINDROID_SDL2
    if (display.failed()) return 1;
#endif
    return 0;
}
}
