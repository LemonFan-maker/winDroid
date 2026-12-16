#include "ntkernel/directory_changes.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <poll.h>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>

namespace ntkernel {
namespace {
constexpr NTSTATUS cancelled = static_cast<NTSTATUS>(0xc0000120u);
constexpr NTSTATUS not_found = static_cast<NTSTATUS>(0xc0000225u);
constexpr NTSTATUS no_resources = static_cast<NTSTATUS>(0xc000009au);

struct Request {
    PendingUserWrite data;
    PendingUserWrite result;
    uint64_t iosb = 0;
    uint64_t context = 0;
    uint64_t key = 0;
    size_t length = 0;
    pid_t tid = 0;
    HANDLE event_handle = 0;
    bool trace = false;
    std::shared_ptr<NtObject> event;
    std::shared_ptr<NtObject> queue;

    void finish(NTSTATUS status, const std::vector<uint8_t>& bytes = {}) {
        if (status == STATUS_SUCCESS && !data.put(bytes.data(), bytes.size()))
            status = STATUS_ACCESS_VIOLATION;
        IO_STATUS_BLOCK io{};
        io.Information = status == STATUS_SUCCESS ? bytes.size() : 0;
        io.Status = status;
        bool stored = result.put(&io.Information, sizeof(io.Information), offsetof(IO_STATUS_BLOCK, Information));
        std::atomic_thread_fence(std::memory_order_release);
        if (!stored || !result.put(&io, sizeof(ULONG_PTR))) {
            io.Status = STATUS_ACCESS_VIOLATION;
            io.Information = 0;
        }
        if (trace) {
            static std::atomic_uint count{0};
            if (count.fetch_add(1, std::memory_order_relaxed) < 64) {
                ULONG action = 0;
                if (io.Information >= 12) std::memcpy(&action, bytes.data() + 4, 4);
                std::fprintf(stderr, "[DESKTOPWATCHDONE] tid=%d event=0x%llx status=0x%08x "
                    "bytes=%zu action=%u iocp=%d\n",
                    tid, static_cast<unsigned long long>(event_handle), static_cast<ULONG>(io.Status),
                    static_cast<size_t>(io.Information), action, queue != nullptr);
            }
        }
        const auto teb = kernel_launch_config().main_teb_addr;
        signal_local_event(event, teb);
        --event->pending_io;
        if (queue) {
            post_io_completion(queue, {key, context, io.Status, io.Information}, teb);
            --queue->pending_io;
        }
    }
};

struct Watch {
    DirectoryChanges source;
    ULONG filter = 0;
    bool tree = false;
    size_t capacity = 0;
    std::unique_ptr<Request> pending;
};

class Notifications {
    std::mutex mutex_;
    std::thread worker_;
    int wake_ = -1;
    bool stopping_ = false;
    uint64_t generation_ = 0;
    std::unordered_map<NtObject*, Watch> watches_;

    void wake() {
        ++generation_;
        uint64_t value = 1;
        while (::write(wake_, &value, sizeof(value)) < 0 && errno == EINTR) {}
    }

    void run() {
        std::unique_lock lock(mutex_);
        while (!stopping_) {
            std::vector<pollfd> pollset{{wake_, POLLIN, 0}};
            for (auto& [file, watch] : watches_) {
                if (watch.pending) pollset.push_back({watch.source.descriptor(), POLLIN, 0});
            }
            const auto snapshot = generation_;
            lock.unlock();
            int ready;
            do ready = ::poll(pollset.data(), pollset.size(), -1);
            while (ready < 0 && errno == EINTR);
            lock.lock();
            if (stopping_) return;
            if (snapshot != generation_) continue;
            if (ready < 0) {
                for (auto& [file, watch] : watches_) {
                    if (watch.pending) watch.pending->finish(STATUS_UNSUCCESSFUL);
                }
                watches_.clear();
                stopping_ = true;
                return;
            }
            if (pollset.front().revents) {
                uint64_t value;
                while (::read(wake_, &value, sizeof(value)) < 0 && errno == EINTR) {}
                continue;
            }
            for (size_t i = 1; i < pollset.size(); ++i) {
                auto& p = pollset[i];
                if (!p.revents) continue;
                auto it = std::find_if(watches_.begin(), watches_.end(),
                    [&](auto& pair) { return pair.second.source.descriptor() == p.fd; });
                if (it == watches_.end() || !it->second.pending) continue;
                auto& watch = it->second;
                std::vector<uint8_t> bytes;
                const size_t limit = std::min(watch.capacity, watch.pending->length);
                const auto status = p.revents & POLLIN ? watch.source.collect(bytes, limit)
                    : STATUS_UNSUCCESSFUL;
                if (status == STATUS_PENDING) continue;
                watch.pending->finish(status, bytes);
                watch.pending.reset();
                if (status != STATUS_SUCCESS) watches_.erase(it);
            }
        }
    }

public:
    static Notifications& instance() {
        static Notifications manager;
        return manager;
    }

    ~Notifications() {
        if (worker_.joinable()) {
            {
                std::lock_guard lock(mutex_);
                stopping_ = true;
                wake();
            }
            worker_.join();
        }
        if (wake_ >= 0) ::close(wake_);
    }

    static void close(NtObject* file) {
        auto& manager = instance();
        std::lock_guard lock(manager.mutex_);
        auto it = manager.watches_.find(file);
        if (it == manager.watches_.end()) return;
        if (it->second.pending) it->second.pending->finish(cancelled);
        manager.watches_.erase(it);
        manager.wake();
    }

    NTSTATUS cancel(NtObject* file, uint64_t iosb, bool current_thread) {
        std::lock_guard lock(mutex_);
        auto it = watches_.find(file);
        if (it == watches_.end() || !it->second.pending) return not_found;
        auto& pending = it->second.pending;
        if ((iosb && pending->iosb != iosb) || (current_thread && pending->tid != ::gettid()))
            return not_found;
        pending->finish(cancelled);
        pending.reset();
        wake();
        return STATUS_SUCCESS;
    }

    NTSTATUS submit(HANDLE handle, NtObject* file, ULONG filter, bool tree,
        std::unique_ptr<Request> request) {
        std::lock_guard lock(mutex_);
        if (stopping_) return no_resources;
        auto& io = *file->directory_io;
        io.on_close.store(close);
        if (ObjectManager::instance().get(handle).get() != file) return STATUS_INVALID_HANDLE;
        auto [it, fresh] = watches_.try_emplace(file);
        auto& watch = it->second;
        if (fresh) {
            auto status = watch.source.start(file->fd, filter, tree);
            if (status != STATUS_SUCCESS) {
                watches_.erase(it);
                return status;
            }
            watch.filter = filter;
            watch.tree = tree;
            watch.capacity = request->length;
        } else if (watch.pending || watch.filter != filter || watch.tree != tree) {
            return STATUS_NOT_SUPPORTED;
        }
        if (!worker_.joinable()) {
            wake_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (wake_ < 0) {
                watches_.erase(it);
                return no_resources;
            }
            try {
                worker_ = std::thread(&Notifications::run, this);
            } catch (const std::system_error&) {
                ::close(wake_);
                wake_ = -1;
                watches_.erase(it);
                return no_resources;
            }
        }
        if (request->context) {
            std::lock_guard binding(io.mutex);
            request->queue = io.queue;
            request->key = io.key;
        }
        {
            std::lock_guard sync(global_sync_mutex());
            request->event->signaled = false;
            ++request->event->pending_io;
            if (request->queue) ++request->queue->pending_io;
        }
        watch.pending = std::move(request);
        wake();
        return STATUS_PENDING;
    }
};

NTSTATUS begin_notify(TrapFrame& tf, bool extended) {
    const auto* stack = reinterpret_cast<const void*>(tf.sp);
    if (!readable_user_buffer(stack, extended ? 16 : 8)) return STATUS_ACCESS_VIOLATION;
    const bool tree = (arg_at(tf, 8) & 0xffu) != 0;
    const ULONG kind = extended ? static_cast<ULONG>(arg_at(tf, 9)) : 1;
    if (kind == 2 || kind == 3) return STATUS_NOT_SUPPORTED;
    if (kind != 1) return STATUS_INVALID_INFO_CLASS;
    auto& objects = ObjectManager::instance();
    ULONG access = 0;
    auto file = objects.get(tf.x[0], &access);
    if (!file || file->type != NtObjectType::File) return STATUS_INVALID_HANDLE;
    if (!file->directory_io) return STATUS_INVALID_DEVICE_REQUEST;
    if (!(access & 1)) return STATUS_ACCESS_DENIED;
    if ((file->directory_io->options & 0x30u) || tf.x[2] || !tf.x[1]) return STATUS_NOT_SUPPORTED;
    auto event = objects.get(tf.x[1] & ~HANDLE{1});
    if (!event || event->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (event->session_sync_id) return STATUS_NOT_SUPPORTED;
    const ULONG length = static_cast<ULONG>(tf.x[6]);
    const ULONG filter = static_cast<ULONG>(tf.x[7]);
    if (!length || !filter || (tf.x[5] & 3)) return STATUS_INVALID_PARAMETER;
    if (length > 65536) return STATUS_NOT_SUPPORTED;
    auto request = std::make_unique<Request>();
    auto status = request->result.bind(reinterpret_cast<void*>(tf.x[4]), sizeof(IO_STATUS_BLOCK));
    if (status != STATUS_SUCCESS) return status;
    status = request->data.bind(reinterpret_cast<void*>(tf.x[5]), length);
    if (status != STATUS_SUCCESS) return status;
    if (tf.x[4] < tf.x[5] + length && tf.x[5] < tf.x[4] + sizeof(IO_STATUS_BLOCK))
        return STATUS_INVALID_PARAMETER;
    request->event_handle = tf.x[1];
    request->trace = shell_flow_enabled() && is_desktop_path(file->host_path);
    request->event = event;
    request->context = (tf.x[1] & 1) ? 0 : tf.x[3];
    request->iosb = tf.x[4];
    request->length = length;
    request->tid = ::gettid();
    return Notifications::instance().submit(tf.x[0], file.get(), filter, tree, std::move(request));
}

NTSTATUS notify(TrapFrame& tf, bool extended) {
    auto status = begin_notify(tf, extended);
    if (!shell_flow_enabled()) return status;
    auto file = ObjectManager::instance().get(tf.x[0]);
    if (!file || !is_desktop_path(file->host_path)) return status;
    static std::atomic_uint entries{0};
    if (entries.fetch_add(1, std::memory_order_relaxed) >= 64) return status;
    int tree = -1;
    ULONG kind = 0;
    if (readable_user_buffer(reinterpret_cast<const void*>(tf.sp), extended ? 16 : 8)) {
        tree = (arg_at(tf, 8) & 0xffu) != 0;
        kind = extended ? static_cast<ULONG>(arg_at(tf, 9)) : 1;
    }
    std::fprintf(stderr, "[DESKTOPWATCH] api=%s tid=%ld event=0x%llx apc=%d "
        "context=%d len=%u filter=0x%x tree=%d class=%u "
        "lr=0x%llx status=0x%08x name='%s'\n",
        extended ? "NtNotifyChangeDirectoryFileEx" : "NtNotifyChangeDirectoryFile",
        ::syscall(SYS_gettid), static_cast<unsigned long long>(tf.x[1]),
        tf.x[2] != 0, tf.x[3] != 0, static_cast<ULONG>(tf.x[6]),
        static_cast<ULONG>(tf.x[7]), tree, kind, static_cast<unsigned long long>(tf.x[30]),
        static_cast<ULONG>(status), file->name.c_str());
    return status;
}

NTSTATUS cancel_io(TrapFrame& tf, bool extended) {
    auto file = ObjectManager::instance().get(tf.x[0]);
    if (!file || file->type != NtObjectType::File) return STATUS_INVALID_HANDLE;
    if (!file->directory_io) return STATUS_NOT_SUPPORTED;
    PendingUserWrite result;
    auto status = result.bind(reinterpret_cast<void*>(tf.x[extended ? 2 : 1]), sizeof(IO_STATUS_BLOCK));
    if (status != STATUS_SUCCESS) return status;
    IO_STATUS_BLOCK io{};
    io.Status = Notifications::instance().cancel(file.get(), extended ? tf.x[1] : 0, !extended);
    if (!result.put(&io, sizeof(io))) return STATUS_ACCESS_VIOLATION;
    return io.Status;
}

NTSTATUS sys_NtNotifyChangeDirectoryFile(TrapFrame& tf) { return notify(tf, false); }
NTSTATUS sys_NtNotifyChangeDirectoryFileEx(TrapFrame& tf) { return notify(tf, true); }
NTSTATUS sys_NtCancelIoFile(TrapFrame& tf) { return cancel_io(tf, false); }
NTSTATUS sys_NtCancelIoFileEx(TrapFrame& tf) { return cancel_io(tf, true); }

REGISTER_NT_SYSCALL(NtNotifyChangeDirectoryFile, 0xffff, sys_NtNotifyChangeDirectoryFile);
REGISTER_NT_SYSCALL(NtNotifyChangeDirectoryFileEx, 0x0122, sys_NtNotifyChangeDirectoryFileEx);
REGISTER_NT_SYSCALL(NtCancelIoFile, 0xffff, sys_NtCancelIoFile);
REGISTER_NT_SYSCALL(NtCancelIoFileEx, 0x0094, sys_NtCancelIoFileEx);
}
}
