#include "ntkernel/object.hpp"
#include "ntkernel/pe_loader.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/vm.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <ctime>
#include <linux/futex.h>
#include <mutex>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace ntkernel {
namespace {
constexpr NTSTATUS kStatusObjectNameExists = 0x40000000u;
constexpr NTSTATUS kStatusObjectNameCollision = 0xC0000035u;
constexpr NTSTATUS kStatusSemaphoreLimitExceeded = static_cast<NTSTATUS>(0xC0000047u);
constexpr NTSTATUS kStatusAlerted = 0x00000101u;
constexpr ULONG kObjOpenIf = 0x00000080u;

std::mutex g_sync_mu;
std::condition_variable g_sync_cv;
std::atomic<uint32_t> g_spawned_threads{0};
std::atomic<uint32_t> g_active_threads{0};

constexpr NTSTATUS kStatusCancelled = static_cast<NTSTATUS>(0xC0000120u);
constexpr NTSTATUS kStatusObjectTypeMismatch = static_cast<NTSTATUS>(0xC0000024u);

enum class WaitPacketState { Idle, Armed, Queued };

struct WaitPacket final : NtObject {
    WaitPacketState state = WaitPacketState::Idle;
    bool closed = false;
    uint64_t token = 0;
    uint64_t generation = 0;
    uint64_t alpc_endpoint = 0;
    std::shared_ptr<NtObject> event;
    std::weak_ptr<NtObject> queue;
    IoCompletionPacket values;
    void on_last_handle() override;
};

struct CompletionOwner final : NtObject {
    void on_last_handle() override;
};

std::mutex session_wait_mu;
uint64_t next_wait_token = 1;
std::unordered_map<uint64_t, std::weak_ptr<WaitPacket>> session_waits;

bool disarm_session(WaitPacket& wait, bool remove) {
    if (!wait.token) return true;
    const bool cancelled = SessionClient::instance().cancel_wait(wait.event->session_sync_id,
        wait.generation, wait.token);
    if (!cancelled && !remove) return false;
    session_waits.erase(wait.token);
    wait.token = 0;
    return true;
}

void forget_timer_unlocked(NtObject* timer);

void unlink_wait_packet(WaitPacket& wait) {
    if (auto queue = wait.queue.lock()) {
        if (wait.state == WaitPacketState::Armed) {
            --queue->iocp_wait_sources;
        } else if (wait.state == WaitPacketState::Queued) {
            std::erase_if(queue->iocp_queue,
                [&](const IoCompletionPacket& packet) { return packet.wait_packet.get() == &wait; });
            queue->signaled = !queue->iocp_queue.empty();
        }
    }
    if (wait.event) {
        std::erase_if(wait.event->event_wait_packets, [&](const std::weak_ptr<NtObject>& entry) {
            auto obj = entry.lock();
            return !obj || obj.get() == &wait;
        });
        if (wait.event->type == NtObjectType::Timer && wait.event->event_wait_packets.empty())
            forget_timer_unlocked(wait.event.get());
        wait.event.reset();
    }
    wait.queue.reset();
    wait.state = WaitPacketState::Idle;
}

void CompletionOwner::on_last_handle() {
    auto* queue = type == NtObjectType::IoCompletion ? this : wf_iocp.get();
    if (!queue) return;
    std::lock_guard serial(session_wait_mu);
    {
        std::lock_guard lock(g_sync_mu);
        auto owner = ObjectManager::instance().completion_consumer(queue);
        if (owner.get() == queue) queue->iocp_worker_factory.reset();
        else queue->iocp_worker_factory = owner;
        if (owner) return;
    }
    for (auto it = session_waits.begin(); it != session_waits.end();) {
        auto wait = (it++)->second.lock();
        if (!wait || wait->queue.lock().get() != queue) continue;
        disarm_session(*wait, true);
        std::lock_guard lock(g_sync_mu);
        unlink_wait_packet(*wait);
    }
}

void WaitPacket::on_last_handle() {
    std::lock_guard serial(session_wait_mu);
    disarm_session(*this, true);
    std::lock_guard lock(g_sync_mu);
    closed = true;
    unlink_wait_packet(*this);
}

IoCompletionPacket take_io_packet(NtObject& queue) {
    auto packet = std::move(queue.iocp_queue.front());
    queue.iocp_queue.pop_front();
    if (packet.wait_packet) {
        auto& wait = static_cast<WaitPacket&>(*packet.wait_packet);
        wait.state = WaitPacketState::Idle;
        wait.queue.reset();
    }
    return packet;
}

void enqueue_wait_packet(const std::shared_ptr<WaitPacket>& wait, NtObject& queue) {
    auto packet = wait->values;
    packet.wait_packet = wait;
    queue.iocp_queue.push_back(std::move(packet));
    queue.signaled = true;
    --queue.iocp_wait_sources;
    wait->event.reset();
    wait->state = WaitPacketState::Queued;
}

void maybe_spawn_wf_worker(const std::shared_ptr<NtObject>& wf, uint64_t caller_teb_va);

void signal_wait_packets_unlocked(NtObject& target, bool consume,
    std::vector<std::shared_ptr<NtObject>>& factories) {
    auto& pending = target.event_wait_packets;
    size_t keep = 0;
    for (size_t i = 0; i < pending.size(); ++i) {
        auto entry = pending[i].lock();
        if (!entry) continue;
        auto wait = std::static_pointer_cast<WaitPacket>(entry);
        auto queue = wait->queue.lock();
        if (!queue) {
            wait->event.reset();
            wait->state = WaitPacketState::Idle;
            continue;
        }
        if (!target.signaled) {
            pending[keep++] = wait;
            continue;
        }
        enqueue_wait_packet(wait, *queue);
        if (consume) target.signaled = false;
        if (auto wf = queue->iocp_worker_factory.lock()) {
            if (std::find(factories.begin(), factories.end(), wf) == factories.end())
                factories.push_back(std::move(wf));
        }
    }
    pending.resize(keep);
}

bool change_local_event(const std::shared_ptr<NtObject>& event, bool pulse, uint64_t teb,
    LONG* previous) {
    if (!event || event->type != NtObjectType::Event || event->session_sync_id) return false;
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard lock(g_sync_mu);
        if (previous) *previous = event->signaled ? 1 : 0;
        event->signaled = true;
        signal_wait_packets_unlocked(*event, !event->manual_reset, factories);
        if (pulse) event->signaled = false;
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
    return true;
}

std::mutex g_alert_mu;
std::unordered_map<uint32_t, std::unique_ptr<uint32_t>> g_thread_alerts;

uint32_t* get_thread_alert_word(uint32_t tid) {
    std::lock_guard<std::mutex> lk(g_alert_mu);
    auto& ptr = g_thread_alerts[tid];
    if (!ptr) {
        ptr = std::make_unique<uint32_t>(0);
    }
    return ptr.get();
}

struct ExtractedObjAttr {
    std::string full_name;
    ULONG attributes = 0;
    NTSTATUS status = STATUS_SUCCESS;
};

NTSTATUS resolve_event_alias(std::string& name, bool ignore_case) {
    constexpr std::string_view local = R"(\Sessions\1\BaseNamedObjects\)";
    constexpr std::string_view global = R"(\BaseNamedObjects\)";
    auto match = [&](std::string_view a, std::string_view b) {
        return a == b || (ignore_case && ObjectManager::equal_name_ci(a, b));
    };
    auto relative = std::string_view(name);
    if (!match(relative.substr(0, local.size()), local)) return STATUS_SUCCESS;
    relative.remove_prefix(local.size());
    const size_t separator = relative.find('\\');
    if (separator == std::string_view::npos) return STATUS_SUCCESS;
    auto prefix = relative.substr(0, separator);
    auto leaf = relative.substr(separator + 1);
    if (leaf.empty() || leaf.find('\\') != std::string_view::npos) return STATUS_OBJECT_PATH_NOT_FOUND;
    if (match(prefix, "Global")) name = std::string(global) + std::string(leaf);
    else if (match(prefix, "Local")) name = std::string(local) + std::string(leaf);
    else return STATUS_OBJECT_PATH_NOT_FOUND;
    return STATUS_SUCCESS;
}

ExtractedObjAttr parse_sync_obj_attr(uint64_t oa_va, bool event = false) {
    ExtractedObjAttr res{};
    if (oa_va < 0x10000ULL) return res;
    const auto* oa = reinterpret_cast<const OBJECT_ATTRIBUTES*>(oa_va);
    res.attributes = oa->Attributes;
    if (oa->ObjectName < 0x10000ULL) return res;
    const auto* us = reinterpret_cast<const UNICODE_STRING*>(oa->ObjectName);
    if (us->Length == 0 || us->Buffer < 0x10000ULL) return res;
    std::string rel = NtVfs::utf16_to_utf8(*us);
    while (!rel.empty() && rel.back() == '\0') rel.pop_back();
    if (rel.empty()) return res;

    if (oa->RootDirectory != 0) {
        auto root = ObjectManager::instance().get(oa->RootDirectory);
        if (event && (!root || root->type != NtObjectType::Directory || rel.front() == '\\')) {
            res.status = root ? STATUS_INVALID_PARAMETER : STATUS_INVALID_HANDLE;
            return res;
        }
        if (root && !root->name.empty()) {
            res.full_name = root->name;
            if (res.full_name.back() != '\\' && rel.front() != '\\') {
                res.full_name.push_back('\\');
            }
        }
    }
    res.full_name += rel;
    if (event) res.status = resolve_event_alias(res.full_name, res.attributes & 0x40);
    return res;
}

using TimerClock = std::chrono::steady_clock;

TimerClock::time_point timer_after(TimerClock::time_point now, std::chrono::nanoseconds delay) {
    auto limit = TimerClock::time_point::max();
    return delay > limit - now ? limit : now + delay;
}

void expire_timer(NtObject& timer, TimerClock::time_point now) {
    refresh_kuser_shared_data_time(reinterpret_cast<KUSER_SHARED_DATA*>(KUSER_SHARED_DATA_ADDR));
    timer.signaled = true;
    if (timer.timer_period.count() > 0) {
        auto late = now - timer.timer_deadline;
        timer.timer_deadline = timer_after(now, timer.timer_period - late % timer.timer_period);
    } else {
        timer.timer_armed = false;
    }
}

void refresh_timer_state_unlocked(const std::shared_ptr<NtObject>& obj) {
    if (obj->type != NtObjectType::Timer || !obj->timer_armed || !obj->event_wait_packets.empty())
        return;
    auto now = TimerClock::now();
    if (now >= obj->timer_deadline) expire_timer(*obj, now);
}

bool poll_child_exited_unlocked(NtObject& proc) {
    if (proc.child_exited) return true;
    if (proc.child_pid <= 0) {
        if (proc.name == "\\Process\\Self" || proc.has_process_session_id) return false;
        if (proc.sender_pid > 0 && proc.sender_pid <= static_cast<uint64_t>(INT_MAX)) {
            if (::kill(static_cast<pid_t>(proc.sender_pid), 0) == 0 || errno == EPERM)
                return false;
            proc.child_exited = true;
            proc.signaled = true;
            proc.child_exit_status = STATUS_SUCCESS;
            return true;
        }
        return true;
    }
    int wstatus = 0;
    pid_t r = ::waitpid(static_cast<pid_t>(proc.child_pid), &wstatus, WNOHANG);
    if (r == static_cast<pid_t>(proc.child_pid)) {
        proc.child_exited = true;
        proc.signaled = true;
        if (WIFEXITED(wstatus)) {
            proc.child_exit_status = static_cast<NTSTATUS>(WEXITSTATUS(wstatus));
        } else if (WIFSIGNALED(wstatus)) {
            proc.child_exit_status = static_cast<NTSTATUS>(0xC0000005u);
        } else {
            proc.child_exit_status = STATUS_SUCCESS;
        }
        return true;
    }
    return false;
}

struct TimerDispatcher {
    std::unordered_map<NtObject*, std::weak_ptr<NtObject>> timers;
    std::unordered_map<NtObject*, std::weak_ptr<NtObject>> processes;
    std::condition_variable changed;
    std::thread worker;
    bool stopping = false;
    bool dispatching = false;

    ~TimerDispatcher() {
        if (!worker.joinable()) return;
        {
            std::lock_guard lock(g_sync_mu);
            stopping = true;
        }
        changed.notify_one();
        worker.join();
    }

    void run() {
        std::unique_lock lock(g_sync_mu);
        while (!stopping) {
            auto next = TimerClock::time_point::max();
            auto now = TimerClock::now();
            std::vector<std::shared_ptr<NtObject>> factories;
            bool expired = false;
            for (auto i = timers.begin(); i != timers.end();) {
                auto timer = i->second.lock();
                if (timer && timer->timer_armed && timer->timer_deadline <= now) {
                    expire_timer(*timer, now);
                    signal_wait_packets_unlocked(*timer, !timer->manual_reset, factories);
                    expired = true;
                }
                if (!timer || !timer->timer_armed || timer->event_wait_packets.empty()) {
                    i = timers.erase(i);
                } else {
                    next = std::min(next, timer->timer_deadline);
                    ++i;
                }
            }
            for (auto i = processes.begin(); i != processes.end();) {
                auto proc = i->second.lock();
                if (!proc || proc->event_wait_packets.empty()) {
                    i = processes.erase(i);
                } else if (poll_child_exited_unlocked(*proc)) {
                    signal_wait_packets_unlocked(*proc, false, factories);
                    expired = true;
                    i = processes.erase(i);
                } else {
                    next = std::min(next, now + std::chrono::milliseconds(50));
                    ++i;
                }
            }
            if (expired) {
                dispatching = true;
                lock.unlock();
                g_sync_cv.notify_all();
                for (const auto& wf : factories)
                    maybe_spawn_wf_worker(wf, kernel_launch_config().main_teb_addr);
                lock.lock();
                dispatching = false;
            } else if (next == TimerClock::time_point::max()) {
                changed.wait(lock);
            } else {
                changed.wait_until(lock, next);
            }
        }
    }

    bool watch(const std::shared_ptr<NtObject>& timer) {
        if (!worker.joinable()) {
            try {
                worker = std::thread(&TimerDispatcher::run, this);
            } catch (const std::system_error&) {
                return false;
            }
        }
        timers[timer.get()] = timer;
        changed.notify_one();
        return true;
    }

    bool watch_process(const std::shared_ptr<NtObject>& proc) {
        if (!worker.joinable()) {
            try {
                worker = std::thread(&TimerDispatcher::run, this);
            } catch (const std::system_error&) {
                return false;
            }
        }
        processes[proc.get()] = proc;
        changed.notify_one();
        return true;
    }

    bool active() const {
        return dispatching || !timers.empty() || !processes.empty();
    }
};

TimerDispatcher& timer_dispatcher() {
    static TimerDispatcher dispatcher;
    return dispatcher;
}

void forget_timer_unlocked(NtObject* timer) {
    auto& dispatcher = timer_dispatcher();
    if (dispatcher.timers.erase(timer)) dispatcher.changed.notify_one();
}

NTSTATUS wait_on_child_process(const std::shared_ptr<NtObject>& proc, const int64_t* timeout_ptr) {
    if (!proc) return STATUS_WAIT_0;
    if (poll_child_exited_unlocked(*proc)) return STATUS_WAIT_0;
    if (timeout_ptr && *timeout_ptr == 0) return STATUS_TIMEOUT;
    if (!timeout_ptr) {
        if (proc->child_pid <= 0) {
            while (!poll_child_exited_unlocked(*proc)) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            return STATUS_WAIT_0;
        }
        int wstatus = 0;
        pid_t r = ::waitpid(static_cast<pid_t>(proc->child_pid), &wstatus, 0);
        if (r == static_cast<pid_t>(proc->child_pid)) {
            proc->child_exited = true;
            proc->signaled = true;
            if (WIFEXITED(wstatus)) {
                proc->child_exit_status = static_cast<NTSTATUS>(WEXITSTATUS(wstatus));
            } else if (WIFSIGNALED(wstatus)) {
                proc->child_exit_status = static_cast<NTSTATUS>(0xC0000005u);
            } else {
                proc->child_exit_status = STATUS_SUCCESS;
            }
        }
        return STATUS_WAIT_0;
    }
    int64_t raw = *timeout_ptr;
    auto budget = (raw < 0)
        ? std::chrono::nanoseconds(static_cast<uint64_t>(0ULL - static_cast<uint64_t>(raw)) * 100ULL)
        : std::chrono::nanoseconds(0);
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    while (std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        if (poll_child_exited_unlocked(*proc)) return STATUS_WAIT_0;
    }
    return poll_child_exited_unlocked(*proc) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
}

std::chrono::nanoseconds clamp_rel_100ns(int64_t due, uint64_t max_100ns) {
    if (due >= 0) return std::chrono::nanoseconds(0);
    uint64_t mag = 0ULL - static_cast<uint64_t>(due);
    if (mag > max_100ns) mag = max_100ns;
    return std::chrono::nanoseconds(mag * 100ULL);
}

std::chrono::nanoseconds compute_wait_budget(const int64_t* timeout_ptr, bool has_timer_or_threads) {
    if (timeout_ptr && *timeout_ptr == 0) {
        return std::chrono::nanoseconds(0);
    }
    if (!has_timer_or_threads) {
        return std::chrono::nanoseconds(0);
    }
    if (!timeout_ptr) {
        return std::chrono::seconds(10);
    }
    int64_t raw = *timeout_ptr;
    if (raw < 0) {
        return clamp_rel_100ns(raw, 10ULL * 10000000ULL);
    }
    auto now_sys = std::chrono::system_clock::now().time_since_epoch();
    uint64_t now_100ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now_sys).count() / 100ULL) +
        116444736000000000ULL;
    uint64_t target = static_cast<uint64_t>(raw);
    if (target <= now_100ns) return std::chrono::nanoseconds(0);
    uint64_t diff = std::min<uint64_t>(target - now_100ns, 10ULL * 10000000ULL);
    return std::chrono::nanoseconds(diff * 100ULL);
}

bool try_consume_object_unlocked(const std::shared_ptr<NtObject>& obj) {
    if (!obj) return true;
    if (obj->type == NtObjectType::Timer) {
        refresh_timer_state_unlocked(obj);
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return true;
        }
        return false;
    }
    if (obj->type == NtObjectType::Process) {
        return poll_child_exited_unlocked(*obj);
    }
    if (obj->type == NtObjectType::Thread && obj->owner_process) {
        return poll_child_exited_unlocked(*obj->owner_process);
    }
    if (obj->type == NtObjectType::Thread && obj->thread_is_local) {
        return obj->thread_exited;
    }
    if (obj->type == NtObjectType::Event) {
        if (obj->signaled) {
            if (!obj->manual_reset) obj->signaled = false;
            return true;
        }
        return false;
    }
    if (obj->type == NtObjectType::IoCompletion) {
        return obj->signaled || !obj->iocp_queue.empty();
    }
    if (obj->type == NtObjectType::Pipe) {
        if (obj->signaled) {
            obj->signaled = false;
            return true;
        }
        return false;
    }
    if (obj->type == NtObjectType::AlpcPort) {
        return obj->signaled;
    }
    if (obj->type == NtObjectType::Mutant) {
        obj->signaled = false;
        return true;
    }
    if (obj->type == NtObjectType::Semaphore) {
        if (obj->sem_count > 0) {
            --obj->sem_count;
            return true;
        }
        return false;
    }
    return true;
}

NTSTATUS sys_NtAlertThreadByThreadId(TrapFrame& tf) {
    uint32_t tid = static_cast<uint32_t>(arg_at(tf, 0));
    if (tid == 0) return STATUS_INVALID_CID;
    alert_thread_by_tid(tid);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForAlertByThreadId(TrapFrame& tf) {
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    uint32_t tid = static_cast<uint32_t>(::gettid());
    uint32_t* word = get_thread_alert_word(tid);

    if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) {
        return kStatusAlerted;
    }
    if (timeout_ptr && *timeout_ptr == 0) {
        return STATUS_TIMEOUT;
    }

    if (!timeout_ptr) {
        for (;;) {
            ::syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, 0u, nullptr, nullptr, 0);
            if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) {
                return kStatusAlerted;
            }
        }
    }

    auto budget = compute_wait_budget(timeout_ptr, true);
    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    for (;;) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            return (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u)
                ? kStatusAlerted
                : STATUS_TIMEOUT;
        }
        auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now);
        struct timespec ts{};
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(rem);
        auto nsecs = rem - secs;
        ts.tv_sec = static_cast<time_t>(secs.count());
        ts.tv_nsec = static_cast<long>(nsecs.count());

        long rc = ::syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, 0u, &ts, nullptr, 0);
        if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) {
            return kStatusAlerted;
        }
        if (rc < 0 && errno == ETIMEDOUT) {
            return STATUS_TIMEOUT;
        }
    }
}

NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (!interval_ptr) return STATUS_INVALID_PARAMETER;
    int64_t interval = *interval_ptr;
    if (interval < 0) {
        auto ns = clamp_rel_100ns(interval, 200ULL * 10000ULL); // cap sleep at 200ms
        std::this_thread::sleep_for(ns);
    } else if (interval == 0) {
        std::this_thread::yield();
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySystemTime(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    if (!out) return STATUS_INVALID_PARAMETER;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    *out = (ns / 100ULL) + kEpochDiff100ns;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryPerformanceCounter(TrapFrame& tf) {
    auto* counter = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    auto* freq = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    if (!counter) return STATUS_INVALID_PARAMETER;
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    auto us = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(now).count());
    *counter = us * 10ULL;
    if (freq) *freq = 10000000ULL;
    return STATUS_SUCCESS;
}

struct SessionEvent final : NtObject {
    uint64_t generation;

    SessionEvent(uint64_t id, uint64_t epoch) : generation(epoch) {
        type = NtObjectType::Event;
        session_sync_id = id;
    }

    NTSTATUS request(EventOp op, uint32_t* state = nullptr) const {
        return SessionClient::instance().event_request(session_sync_id, generation, op, state);
    }

    NTSTATUS signal(EventOp op, LONG* previous) const {
        uint32_t state = 0;
        NTSTATUS result = request(op, &state);
        if (result == STATUS_SUCCESS && previous) *previous = state & 1;
        if (result == STATUS_SUCCESS && op == EventOp::Set) dispatch_session_waits();
        return result;
    }

    void on_last_handle() override {
        request(EventOp::Close);
    }
};

NTSTATUS sys_NtCreateEvent(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const auto access = static_cast<ULONG>(arg_at(tf, 1));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    const bool ignore_case = (oa.attributes & 0x40) != 0;
    ULONG event_type = static_cast<ULONG>(arg_at(tf, 3));
    BOOLEAN init_state = static_cast<BOOLEAN>(arg_at(tf, 4));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    if (SyscallTable::instance().trace_enabled() && !oa.full_name.empty())
        std::fprintf(stderr, "    [CreateEvent] '%s' type=%u init=%u\n", oa.full_name.c_str(),
            event_type, init_state ? 1u : 0u);

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        const auto epoch = SessionClient::instance().generation();
        if (!SessionClient::instance().sync_create(1, oa.full_name, event_type == 0,
            init_state != 0 ? 1 : 0, 1, open_if, sid, st, ignore_case, epoch)) return STATUS_PORT_DISCONNECTED;
        if (!sid) return static_cast<NTSTATUS>(st);
        auto obj = std::make_shared<SessionEvent>(sid, epoch);
        obj->name = oa.full_name;
        obj->manual_reset = event_type == 0;
        obj->signaled = init_state != 0;
        *out_h = ObjectManager::instance().insert(std::move(obj), access);
        return static_cast<NTSTATUS>(st);
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Event, ignore_case)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->name = oa.full_name;
    obj->manual_reset = (event_type == 0);
    obj->signaled = (init_state != 0);
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenEvent(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const auto access = static_cast<ULONG>(arg_at(tf, 1));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    const bool ignore_case = (oa.attributes & 0x40) != 0;
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenEvent] '%s'\n", oa.full_name.c_str());
    }
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        const auto epoch = SessionClient::instance().generation();
        if (SessionClient::instance().sync_open(1, oa.full_name, sid, ignore_case, epoch)) {
            auto obj = std::make_shared<SessionEvent>(sid, epoch);
            obj->name = oa.full_name;
            *out_h = ObjectManager::instance().insert(std::move(obj), access);
            return STATUS_SUCCESS;
        }
        if (SessionClient::instance().generation() != epoch) return STATUS_PORT_DISCONNECTED;
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Event, ignore_case);
    if (!existing) {
        std::string lower = oa.full_name;
        for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        static const char* const kLowConds[] = {
            "\\kernelobjects\\maximumcommitcondition",
            "\\kernelobjects\\lowmemorycondition",
            "\\kernelobjects\\lowcommitcondition",
            "\\kernelobjects\\lowpagedpoolcondition",
            "\\kernelobjects\\lownonpagedpoolcondition",
        };
        static const char* const kHighConds[] = {
            "\\kernelobjects\\highmemorycondition",
            "\\kernelobjects\\highcommitcondition",
            "\\kernelobjects\\highpagedpoolcondition",
            "\\kernelobjects\\highnonpagedpoolcondition",
        };
        bool matched = false;
        bool init_sig = false;
        for (const char* s : kLowConds) {
            if (lower == s) {
                matched = true;
                init_sig = false;
                break;
            }
        }
        if (!matched) {
            for (const char* s : kHighConds) {
                if (lower == s) {
                    matched = true;
                    init_sig = true;
                    break;
                }
            }
        }
        if (!matched) return STATUS_OBJECT_NAME_NOT_FOUND;
        auto obj = std::make_shared<NtObject>();
        obj->type = NtObjectType::Event;
        obj->name = oa.full_name;
        obj->manual_reset = true;
        obj->signaled = init_sig;
        ObjectManager::instance().register_named(oa.full_name, obj);
        existing = std::move(obj);
    }
    *out_h = ObjectManager::instance().insert(existing, access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id)
        return static_cast<SessionEvent&>(*obj).signal(EventOp::Set, prev_ptr);
    LONG previous = 0;
    if (!signal_local_event(obj, tf.x[18], &previous)) return STATUS_NOT_SUPPORTED;
    if (prev_ptr) *prev_ptr = previous;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtResetEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id)
        return static_cast<SessionEvent&>(*obj).signal(EventOp::Reset, prev_ptr);
    std::lock_guard<std::mutex> lk(g_sync_mu);
    if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClearEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id)
        return static_cast<SessionEvent&>(*obj).signal(EventOp::Reset, nullptr);
    std::lock_guard<std::mutex> lk(g_sync_mu);
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPulseEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    LONG previous = 0;
    if (!change_local_event(obj, true, tf.x[18], &previous)) return STATUS_NOT_SUPPORTED;
    if (prev_ptr) *prev_ptr = previous;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (cls != 0 || !buf || len < 8) return STATUS_INVALID_PARAMETER;
    uint32_t ev_type = 0;
    int32_t ev_state = 0;
    if (obj->session_sync_id) {
        uint32_t state = 0;
        auto status = static_cast<SessionEvent&>(*obj).request(EventOp::Query, &state);
        if (status != STATUS_SUCCESS) return status;
        ev_type = (state & 2) ? 0 : 1;
        ev_state = state & 1;
    } else {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        ev_type = obj->manual_reset ? 0u : 1u;
        ev_state = obj->signaled ? 1 : 0;
    }
    std::memcpy(buf, &ev_type, 4);
    std::memcpy(buf + 4, &ev_state, 4);
    if (ret_len) *ret_len = 8;
    return STATUS_SUCCESS;
}

struct SessionMutant final : NtObject {
    uint64_t generation;

    SessionMutant(uint64_t id, uint64_t epoch) : generation(epoch) {
        type = NtObjectType::Mutant;
        session_sync_id = id;
    }

    void on_last_handle() override {
        SessionClient::instance().close_mutant(session_sync_id, generation);
    }
};

NTSTATUS sys_NtCreateMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    BOOLEAN initial_owner = static_cast<BOOLEAN>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        const auto epoch = SessionClient::instance().generation();
        if (SessionClient::instance().sync_create(2, oa.full_name, initial_owner != 0,
            0, 1, open_if, sid, st, false, epoch)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0) return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<SessionMutant>(sid, epoch);
            obj->name = oa.full_name;
            obj->signaled = (initial_owner == 0);
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Mutant;
    obj->name = oa.full_name;
    obj->signaled = (initial_owner == 0);
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [OpenMutant] '%s'\n", oa.full_name.c_str());
    }
    if (!out_h || oa.full_name.empty()) return STATUS_INVALID_PARAMETER;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        const auto epoch = SessionClient::instance().generation();
        if (SessionClient::instance().sync_open(2, oa.full_name, sid, false, epoch)) {
            auto obj = std::make_shared<SessionMutant>(sid, epoch);
            obj->name = oa.full_name;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseMutant(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Mutant) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        SessionClient::instance().sync_signal(obj->session_sync_id, 3, 0, prev);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (prev_ptr) *prev_ptr = obj->signaled ? 1 : 0;
        obj->signaled = true;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    int32_t init_count = static_cast<int32_t>(arg_at(tf, 3));
    int32_t max_count = static_cast<int32_t>(arg_at(tf, 4));
    if (!out_h || max_count <= 0 || init_count < 0 || init_count > max_count) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        if (SessionClient::instance().sync_create(3, oa.full_name, false,
            init_count, max_count, open_if, sid, st)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0) return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->sem_count = init_count;
            obj->sem_max = max_count;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Semaphore;
    obj->name = oa.full_name;
    obj->sem_count = init_count;
    obj->sem_max = max_count;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        if (SessionClient::instance().sync_open(3, oa.full_name, sid) && sid != 0) {
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj));
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseSemaphore(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    int32_t rel_count = static_cast<int32_t>(arg_at(tf, 1));
    if (rel_count <= 0) return STATUS_INVALID_PARAMETER;
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Semaphore) return STATUS_INVALID_HANDLE;
    if (obj->session_sync_id != 0) {
        int32_t prev = 0;
        uint32_t status = 0;
        if (!SessionClient::instance().sync_signal(obj->session_sync_id, 4, rel_count, prev, &status)) {
            return static_cast<NTSTATUS>(status);
        }
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (rel_count > obj->sem_max - obj->sem_count) return kStatusSemaphoreLimitExceeded;
        if (prev_ptr) *prev_ptr = obj->sem_count;
        obj->sem_count += rel_count;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    ULONG timer_type = static_cast<ULONG>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->name = oa.full_name;
    obj->manual_reset = (timer_type == 0);
    obj->signaled = false;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer2(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    ULONG attrs = static_cast<ULONG>(arg_at(tf, 3));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->manual_reset = (attrs & 1u) != 0;
    obj->signaled = false;
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

std::chrono::nanoseconds timer_interval(uint64_t ticks) {
    using Ns = std::chrono::nanoseconds;
    if (ticks > static_cast<uint64_t>(Ns::max().count()) / 100) return Ns::max();
    return Ns(ticks * 100);
}

std::chrono::nanoseconds timer_delay(int64_t due) {
    if (due < 0) return timer_interval(0ULL - static_cast<uint64_t>(due));
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto ticks = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count() / 100
        + 116444736000000000LL;
    return timer_interval(due > ticks ? due - ticks : 0);
}

NTSTATUS set_timer(const std::shared_ptr<NtObject>& obj, int64_t due,
    std::chrono::nanoseconds period, BOOLEAN* previous, uint64_t teb) {
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard lock(g_sync_mu);
        auto delay = timer_delay(due);
        bool immediate = delay.count() == 0;
        if (!obj->event_wait_packets.empty() && (!immediate || period.count() > 0)
            && !timer_dispatcher().watch(obj)) return STATUS_NO_MEMORY;
        refresh_timer_state_unlocked(obj);
        if (previous) *previous = obj->signaled;
        auto now = TimerClock::now();
        obj->timer_armed = true;
        obj->signaled = false;
        obj->timer_period = period;
        obj->timer_deadline = timer_after(now, delay);
        if (immediate) {
            expire_timer(*obj, now);
            signal_wait_packets_unlocked(*obj, !obj->manual_reset, factories);
            if (!obj->timer_armed || obj->event_wait_packets.empty()) forget_timer_unlocked(obj.get());
        }
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    auto* due = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    int32_t period = static_cast<int32_t>(arg_at(tf, 5));
    auto* previous = reinterpret_cast<BOOLEAN*>(arg_at(tf, 6));
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    if (!due || period < 0) return STATUS_INVALID_PARAMETER;
    return set_timer(obj, *due, std::chrono::milliseconds(period), previous, tf.x[18]);
}

NTSTATUS sys_NtSetTimer2(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    auto* due = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    auto* period = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    if (!due || (period && *period < 0)) return STATUS_INVALID_PARAMETER;
    return set_timer(obj, *due, timer_interval(period ? *period : 0), nullptr, tf.x[18]);
}

NTSTATUS sys_NtSetTimerEx(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* info = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    if (cls != 0 || !info || len < 8) return STATUS_INVALID_PARAMETER;
    return set_timer(obj, info[0], {}, nullptr, tf.x[18]);
}

NTSTATUS cancel_timer(HANDLE h, BOOLEAN* previous) {
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::Timer) return STATUS_INVALID_HANDLE;
    std::lock_guard lock(g_sync_mu);
    refresh_timer_state_unlocked(obj);
    if (previous) *previous = obj->signaled;
    obj->timer_armed = false;
    forget_timer_unlocked(obj.get());
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer(TrapFrame& tf) {
    return cancel_timer(arg_at(tf, 0), reinterpret_cast<BOOLEAN*>(arg_at(tf, 1)));
}

NTSTATUS sys_NtCancelTimer2(TrapFrame& tf) {
    return cancel_timer(arg_at(tf, 0), nullptr);
}

NTSTATUS sys_NtSetTimerResolution(TrapFrame& tf) {
    ULONG desired = static_cast<ULONG>(arg_at(tf, 0));
    BOOLEAN set_res = static_cast<BOOLEAN>(arg_at(tf, 1));
    auto* current = reinterpret_cast<ULONG*>(arg_at(tf, 2));
    static std::atomic<ULONG> s_resolution{156250u};
    if (set_res && desired >= 5000u && desired <= 156250u) {
        s_resolution.store(desired, std::memory_order_relaxed);
    }
    if (current) *current = s_resolution.load(std::memory_order_relaxed);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForSingleObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    auto obj = ObjectManager::instance().get(h);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (SyscallTable::instance().trace_enabled() && timeout_ptr &&
        readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr))) {
        std::fprintf(stderr, "    [Wait] h=0x%llx timeout=%lld chain:", static_cast<unsigned long long>(h),
            static_cast<long long>(*timeout_ptr));
        uint64_t fp = tf.x[29];
        for (int i = 0; i < 10; ++i) {
            if (fp < 0x10000ULL || (fp & 7) || !readable_user_buffer(reinterpret_cast<const void*>(fp), 16)) break;
            const uint64_t next = *reinterpret_cast<const uint64_t*>(fp);
            const uint64_t ret = *reinterpret_cast<const uint64_t*>(fp + 8);
            std::fprintf(stderr, " 0x%llx", static_cast<unsigned long long>(ret));
            if (next <= fp || next - fp > 0x4000000ULL) break;
            fp = next;
        }
        std::fprintf(stderr, "\n");
    }

    if (obj->type == NtObjectType::Process) {
        return wait_on_child_process(obj, timeout_ptr);
    }
    if (obj->type == NtObjectType::Thread && obj->owner_process) {
        return wait_on_child_process(obj->owner_process, timeout_ptr);
    }
    if (obj->session_sync_id && (obj->type == NtObjectType::Event || SessionClient::instance().is_connected())) {
        auto try_acquire = [&]() {
            if (obj->type == NtObjectType::Event)
                return static_cast<SessionEvent&>(*obj).request(EventOp::Wait);
            return SessionClient::instance().sync_try_acquire(obj->session_sync_id) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
        };
        NTSTATUS result = try_acquire();
        if (result != STATUS_TIMEOUT) return result;
        auto budget = compute_wait_budget(timeout_ptr, true);
        if (budget.count() == 0) return STATUS_TIMEOUT;
        auto deadline = std::chrono::steady_clock::now() +
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            result = try_acquire();
            if (result != STATUS_TIMEOUT) return result;
        }
        return STATUS_TIMEOUT;
    }

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (try_consume_object_unlocked(obj)) {
        return STATUS_WAIT_0;
    }

    bool can_block = (g_spawned_threads.load(std::memory_order_acquire) > 0) ||
        timer_dispatcher().active() ||
        obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0 ||
        (obj->type == NtObjectType::Timer && obj->timer_armed) ||
        (obj->type == NtObjectType::Thread && obj->thread_is_local);
    auto budget = compute_wait_budget(timeout_ptr, can_block);
    if (budget <= std::chrono::nanoseconds(0)) {
        return STATUS_TIMEOUT;
    }

    if (!timeout_ptr && can_block && SessionClient::instance().is_connected()) {
        while (!try_consume_object_unlocked(obj)) {
            if (obj->type == NtObjectType::Timer && obj->timer_armed && obj->event_wait_packets.empty()) {
                g_sync_cv.wait_until(lk, obj->timer_deadline);
            } else {
                g_sync_cv.wait_for(lk, std::chrono::milliseconds(50));
            }
        }
        return STATUS_WAIT_0;
    }

    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    while (std::chrono::steady_clock::now() < deadline) {
        auto wake_at = deadline;
        if (obj->type == NtObjectType::Timer && obj->timer_armed && obj->event_wait_packets.empty()
            && obj->timer_deadline < wake_at) {
            wake_at = obj->timer_deadline;
        }
        g_sync_cv.wait_until(lk, wake_at);
        if (try_consume_object_unlocked(obj)) {
            return STATUS_WAIT_0;
        }
    }
    return try_consume_object_unlocked(obj) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
}

NTSTATUS wait_session_events(const std::vector<std::shared_ptr<NtObject>>& objs, bool all,
    std::chrono::nanoseconds budget) {
    auto& client = SessionClient::instance();
    const auto generation = client.generation();
    for (auto& obj : objs) {
        if (obj->session_sync_id && static_cast<SessionEvent&>(*obj).generation != generation)
            return STATUS_PORT_DISCONNECTED;
    }
    auto acquire = [&]() -> NTSTATUS {
        uint64_t ids[64];
        ULONG positions[64];
        ULONG count = 0;
        ULONG local = objs.size();
        for (ULONG i = 0; i < objs.size(); ++i) {
            const auto& obj = objs[i];
            if (obj->session_sync_id) {
                ids[count] = obj->session_sync_id;
                positions[count++] = i;
            } else if (all && !obj->signaled) {
                return STATUS_TIMEOUT;
            } else if (!all && obj->signaled) {
                local = i;
                break;
            }
        }
        if (count) {
            auto result = client.wait_events(ids, count, all, generation);
            if (result == STATUS_TIMEOUT) {
                if (all || local == objs.size()) return STATUS_TIMEOUT;
            } else {
                if (result < 0) return result;
                if (static_cast<ULONG>(result) >= count) return STATUS_UNSUCCESSFUL;
                if (!all) return static_cast<NTSTATUS>(STATUS_WAIT_0 + positions[result]);
            }
        }
        if (all) {
            for (auto& obj : objs) {
                if (!obj->session_sync_id) try_consume_object_unlocked(obj);
            }
            return STATUS_WAIT_0;
        }
        if (local == objs.size()) return STATUS_TIMEOUT;
        try_consume_object_unlocked(objs[local]);
        return static_cast<NTSTATUS>(STATUS_WAIT_0 + local);
    };

    auto deadline = std::chrono::steady_clock::now() + budget;
    std::unique_lock lock(g_sync_mu);
    for (;;) {
        auto status = acquire();
        if (status != STATUS_TIMEOUT) return status;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return STATUS_TIMEOUT;
        g_sync_cv.wait_until(lock, std::min(deadline, now + std::chrono::milliseconds(5)));
    }
}

NTSTATUS sys_NtWaitForMultipleObjects(TrapFrame& tf) {
    ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    auto* handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    ULONG wait_type = static_cast<ULONG>(arg_at(tf, 2));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    if (count == 0 || count > 64 || !handles) return STATUS_INVALID_PARAMETER;

    std::vector<std::shared_ptr<NtObject>> objs(count);
    bool any_timer = false;
    bool any_alpc = false;
    bool any_child_proc = false;
    for (ULONG i = 0; i < count; ++i) {
        objs[i] = ObjectManager::instance().get(handles[i]);
        if (!objs[i]) return STATUS_INVALID_HANDLE;
        if (objs[i]->iocp_alpc_sources != 0 || objs[i]->iocp_wait_sources != 0 ||
            objs[i]->pending_io != 0) any_alpc = true;
        if (objs[i]->type == NtObjectType::Process && objs[i]->child_pid > 0) {
            any_child_proc = true;
        } else if (objs[i]->type == NtObjectType::Thread && objs[i]->owner_process &&
            objs[i]->owner_process->child_pid > 0) {
            any_child_proc = true;
        } else if (objs[i]->type == NtObjectType::Timer) {
            any_timer = true;
        }
    }

    if (std::any_of(objs.begin(), objs.end(), [](const auto& obj) { return obj->session_sync_id; }) &&
        std::all_of(objs.begin(), objs.end(), [](const auto& obj) { return obj->type == NtObjectType::Event; }))
        return wait_session_events(objs, wait_type == 0, compute_wait_budget(timeout_ptr, true));

    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (wait_type == 0) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Process && !poll_child_exited_unlocked(*o)) return false;
                if (o->type == NtObjectType::Thread && o->owner_process &&
                    !poll_child_exited_unlocked(*o->owner_process)) return false;
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Pipe && !o->signaled) return false;
                if (o->type == NtObjectType::AlpcPort && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            for (ULONG i = 0; i < count; ++i) {
                try_consume_object_unlocked(objs[i]);
            }
            out_status = STATUS_WAIT_0;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            if (try_consume_object_unlocked(objs[i])) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
                return true;
            }
        }
        return false;
    };

    std::unique_lock<std::mutex> lk(g_sync_mu);
    NTSTATUS ready_status = STATUS_WAIT_0;
    if (check_ready(ready_status)) return ready_status;

    if (timeout_ptr && std::all_of(objs.begin(), objs.end(), [](const auto& obj) {
        return obj->type == NtObjectType::Event && !obj->session_sync_id;
    })) {
        auto budget = compute_wait_budget(timeout_ptr, true);
        if (!budget.count()) return STATUS_TIMEOUT;
        return g_sync_cv.wait_for(lk, budget, [&] { return check_ready(ready_status); })
            ? ready_status : STATUS_TIMEOUT;
    }

    bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
        timer_dispatcher().active() || any_timer || any_alpc || any_child_proc;
    auto budget = compute_wait_budget(timeout_ptr, can_block);
    if (budget <= std::chrono::nanoseconds(0)) {
        return can_block ? STATUS_TIMEOUT : STATUS_WAIT_0;
    }

    if (!timeout_ptr && can_block && SessionClient::instance().is_connected()) {
        while (!check_ready(ready_status)) {
            g_sync_cv.wait_for(lk, std::chrono::milliseconds(50));
        }
        return ready_status;
    }

    auto deadline = std::chrono::steady_clock::now() +
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
    while (std::chrono::steady_clock::now() < deadline) {
        g_sync_cv.wait_for(lk, std::chrono::milliseconds(10));
        if (check_ready(ready_status)) return ready_status;
    }
    return check_ready(ready_status) ? ready_status : STATUS_TIMEOUT;
}

NTSTATUS sys_NtCreateIoCompletion(TrapFrame& tf) {
    std::lock_guard serial(session_wait_mu);
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h) return STATUS_INVALID_PARAMETER;

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<CompletionOwner>();
    obj->type = NtObjectType::IoCompletion;
    obj->name = oa.full_name.empty() ? "\\IoCompletion" : oa.full_name;
    obj->signaled = false;
    if (!oa.full_name.empty()) {
        ObjectManager::instance().register_named(oa.full_name, obj);
    }
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenIoCompletion(TrapFrame& tf) {
    std::lock_guard serial(session_wait_mu);
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    if (!out_h || oa.full_name.empty()) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion);
    if (!existing) return STATUS_OBJECT_NAME_NOT_FOUND;
    *out_h = ObjectManager::instance().insert(existing);
    return STATUS_SUCCESS;
}

void maybe_spawn_wf_worker(const std::shared_ptr<NtObject>& wf, uint64_t caller_teb_va) {
    if (!wf) return;
    uint64_t start_fn = 0;
    uint64_t start_param = 0;
    size_t s_res = 0, s_com = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (wf->wf_shutdown || wf->wf_paused || wf->wf_start_routine < 0x10000ULL) return;
        uint32_t cap = std::min<uint32_t>(std::max<uint32_t>(wf->wf_max_threads, 1u), 32u);
        if (wf->wf_waiting_workers > 0 || wf->wf_live_workers >= cap) return;
        ++wf->wf_live_workers;
        start_fn = wf->wf_start_routine;
        start_param = wf->wf_start_parameter;
        s_res = static_cast<size_t>(wf->wf_stack_reserve);
        s_com = static_cast<size_t>(wf->wf_stack_commit);
    }
    if (spawn_worker_guest_thread(start_fn, start_param, caller_teb_va, s_res, s_com) != STATUS_SUCCESS) {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (wf->wf_live_workers > 0) --wf->wf_live_workers;
    }
}

NTSTATUS sys_NtSetIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 1);
    uint64_t apc = arg_at(tf, 2);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 3));
    uint64_t info = arg_at(tf, 4);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    post_io_completion(obj, {key, apc, status, info}, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetIoCompletionEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 2);
    uint64_t apc = arg_at(tf, 3);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 4));
    uint64_t info = arg_at(tf, 5);
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    post_io_completion(obj, {key, apc, status, info}, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* out_key = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* out_apc = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    auto* out_ios = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
            obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0;
        auto budget = compute_wait_budget(timeout_ptr, can_block);
        if (budget > std::chrono::nanoseconds(0)) {
            g_sync_cv.wait_for(lk, budget, [&]() { return !obj->iocp_queue.empty(); });
        }
        if (obj->iocp_queue.empty()) {
            obj->signaled = false;
            return STATUS_TIMEOUT;
        }
    }

    IoCompletionPacket pkt = take_io_packet(*obj);
    obj->signaled = !obj->iocp_queue.empty();
    lk.unlock();

    if (out_key) *out_key = pkt.key_context;
    if (out_apc) *out_apc = pkt.apc_context;
    if (out_ios) {
        out_ios->Status = pkt.status;
        out_ios->Information = pkt.information;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletionEx(TrapFrame& tf) {
    struct GuestFileIoCompletionInfo {
        uint64_t KeyContext;
        uint64_t ApcContext;
        IO_STATUS_BLOCK IoStatusBlock;
    };
    HANDLE h = arg_at(tf, 0);
    auto* entries = reinterpret_cast<GuestFileIoCompletionInfo*>(arg_at(tf, 1));
    ULONG max_count = static_cast<ULONG>(arg_at(tf, 2));
    auto* num_removed = reinterpret_cast<ULONG*>(arg_at(tf, 3));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion || !entries || !num_removed || max_count == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
            obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0;
        auto budget = compute_wait_budget(timeout_ptr, can_block);
        if (budget > std::chrono::nanoseconds(0)) {
            g_sync_cv.wait_for(lk, budget, [&]() { return !obj->iocp_queue.empty(); });
        }
        if (obj->iocp_queue.empty()) {
            *num_removed = 0;
            obj->signaled = false;
            return STATUS_TIMEOUT;
        }
    }

    ULONG removed = 0;
    while (removed < max_count && !obj->iocp_queue.empty()) {
        IoCompletionPacket pkt = take_io_packet(*obj);
        entries[removed].KeyContext = pkt.key_context;
        entries[removed].ApcContext = pkt.apc_context;
        entries[removed].IoStatusBlock.Status = pkt.status;
        entries[removed].IoStatusBlock.Information = pkt.information;
        ++removed;
    }
    obj->signaled = !obj->iocp_queue.empty();
    *num_removed = removed;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint32_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::IoCompletion) return STATUS_INVALID_HANDLE;
    if (cls != 0 || !buf || len < 4) return STATUS_INVALID_PARAMETER;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        *buf = static_cast<uint32_t>(obj->iocp_queue.size());
    }
    if (ret_len) *ret_len = 4;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWaitCompletionPacket(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return STATUS_ACCESS_VIOLATION;
    auto obj = std::make_shared<WaitPacket>();
    obj->type = NtObjectType::WaitCompletionPacket;
    obj->name = "\\WaitCompletionPacket";
    *out_h = ObjectManager::instance().insert(std::move(obj), static_cast<ULONG>(arg_at(tf, 1)));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAssociateWaitCompletionPacket(TrapFrame& tf) {
    std::unique_lock serial(session_wait_mu);
    auto& manager = ObjectManager::instance();
    ULONG access = 0;
    auto packet = manager.get(arg_at(tf, 0), &access);
    auto queue = manager.get(arg_at(tf, 1));
    ULONG target_access = 0;
    auto event = manager.get(arg_at(tf, 2), &target_access);
    auto* already = reinterpret_cast<BOOLEAN*>(arg_at(tf, 7));
    if (!packet || !queue || !event) return STATUS_INVALID_HANDLE;
    if (packet->type != NtObjectType::WaitCompletionPacket || queue->type != NtObjectType::IoCompletion)
        return kStatusObjectTypeMismatch;
    if (!(access & 1)) return STATUS_ACCESS_DENIED;
    const bool event_target = event->type == NtObjectType::Event;
    const bool remote = event_target && event->session_sync_id;
    constexpr ULONG wait_access = 0x00100000u | 0x20000000u | 0x10000000u;
    if (remote && !(target_access & wait_access)) return STATUS_ACCESS_DENIED;
    const bool thread_target = event->type == NtObjectType::Thread && event->thread_is_local;
    const bool timer_target = event->type == NtObjectType::Timer;
    const bool process_target = event->type == NtObjectType::Process;
    const bool alpc_target = event->type == NtObjectType::AlpcPort;
    if (!event_target && !thread_target && !timer_target && !process_target && !alpc_target)
        return STATUS_NOT_SUPPORTED;
    if (already && !writable_user_buffer(already, sizeof(*already))) return STATUS_ACCESS_VIOLATION;

    auto wait = std::static_pointer_cast<WaitPacket>(packet);
    std::shared_ptr<NtObject> wf;
    {
        std::unique_lock lock(g_sync_mu);
        if (wait->closed) return STATUS_INVALID_HANDLE;
        if (wait->state != WaitPacketState::Idle && wait->queue.expired()) {
            lock.unlock();
            disarm_session(*wait, true);
            lock.lock();
            unlink_wait_packet(*wait);
        }
        if (wait->state != WaitPacketState::Idle) return STATUS_INVALID_PARAMETER;
        if (timer_target) {
            refresh_timer_state_unlocked(event);
            if (!event->signaled && event->timer_armed && !timer_dispatcher().watch(event))
                return STATUS_NO_MEMORY;
        }
        bool ready = thread_target ? event->thread_completion_observed :
            process_target ? poll_child_exited_unlocked(*event) : event->signaled;
        if (process_target && !ready && !timer_dispatcher().watch_process(event)) {
            return STATUS_NO_MEMORY;
        }
        if (remote) {
            auto token = next_wait_token++;
            if (!token) token = next_wait_token++;
            const auto generation = static_cast<SessionEvent&>(*event).generation;
            lock.unlock();
            auto result = SessionClient::instance().arm_wait(event->session_sync_id, generation, token, ready);
            if (result != STATUS_SUCCESS) return result;
            if (!ready) {
                wait->token = token;
                wait->generation = generation;
                session_waits.emplace(token, wait);
            }
            lock.lock();
        }
        uint64_t alpc_ep = 0, alpc_gen = 0;
        const bool remote_alpc = alpc_target && alpc_port_endpoint(*event, alpc_ep, alpc_gen);
        if (remote_alpc) {
            const auto key = arg_at(tf, 3);
            const auto apc = arg_at(tf, 4);
            const auto st = static_cast<NTSTATUS>(arg_at(tf, 5));
            const auto info = arg_at(tf, 6);
            lock.unlock();
            auto result = SessionClient::instance().alpc_associate_wait(
                alpc_ep, alpc_gen, queue, key, apc, st, info);
            if (result != STATUS_SUCCESS) return result;
            lock.lock();
            wait->alpc_endpoint = alpc_ep;
        }
        wait->state = WaitPacketState::Armed;
        wait->queue = queue;
        wait->event = event;
        wait->values = {arg_at(tf, 3), arg_at(tf, 4), static_cast<NTSTATUS>(arg_at(tf, 5)), arg_at(tf, 6)};
        ++queue->iocp_wait_sources;
        if (already) *already = ready ? 1 : 0;
        if (ready) {
            enqueue_wait_packet(wait, *queue);
            if (!remote && !thread_target && !alpc_target && !event->manual_reset) event->signaled = false;
            wf = queue->iocp_worker_factory.lock();
        } else if (!remote && !remote_alpc) {
            event->event_wait_packets.push_back(wait);
        }
    }
    serial.unlock();
    g_sync_cv.notify_all();
    if (wf) maybe_spawn_wf_worker(wf, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelWaitCompletionPacket(TrapFrame& tf) {
    ULONG access = 0;
    auto packet = ObjectManager::instance().get(arg_at(tf, 0), &access);
    if (!packet) return STATUS_INVALID_HANDLE;
    if (packet->type != NtObjectType::WaitCompletionPacket) return kStatusObjectTypeMismatch;
    if (!(access & 1)) return STATUS_ACCESS_DENIED;
    auto& wait = static_cast<WaitPacket&>(*packet);
    std::unique_lock serial(session_wait_mu);
    const bool remove = (arg_at(tf, 1) & 0xffu) != 0;
    if (!disarm_session(wait, remove)) {
        serial.unlock();
        dispatch_session_waits();
        return STATUS_PENDING;
    }
    uint64_t alpc_ep = 0;
    {
        std::lock_guard lock(g_sync_mu);
        if (wait.closed) return STATUS_INVALID_HANDLE;
        if (wait.state != WaitPacketState::Idle && wait.queue.expired()) unlink_wait_packet(wait);
        if (wait.state == WaitPacketState::Idle) return kStatusCancelled;
        if (wait.state == WaitPacketState::Queued && !remove) return STATUS_PENDING;
        alpc_ep = wait.alpc_endpoint;
        wait.alpc_endpoint = 0;
        unlink_wait_packet(wait);
    }
    if (alpc_ep) SessionClient::instance().alpc_cancel_wait(alpc_ep);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateReserveObject(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!out_h) return STATUS_INVALID_PARAMETER;
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::ReserveObject;
    obj->name = "\\ReserveObject";
    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWorkerFactory(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2));
    HANDLE iocp_h = arg_at(tf, 3);
    HANDLE proc_h = arg_at(tf, 4);
    uint64_t start_routine = arg_at(tf, 5);
    uint64_t start_parameter = arg_at(tf, 6);
    uint32_t max_threads = static_cast<uint32_t>(arg_at(tf, 7));
    uint64_t stack_reserve = arg_at(tf, 8);
    uint64_t stack_commit = arg_at(tf, 9);
    if (!out_h) return STATUS_INVALID_PARAMETER;

    auto obj = std::make_shared<CompletionOwner>();
    obj->type = NtObjectType::WorkerFactory;
    obj->name = oa.full_name.empty() ? "\\WorkerFactory" : oa.full_name;
    obj->wf_process_handle = proc_h;
    obj->wf_start_routine = start_routine;
    obj->wf_start_parameter = start_parameter;
    obj->wf_max_threads = (max_threads > 0) ? max_threads : 32u;
    obj->wf_stack_reserve = stack_reserve;
    obj->wf_stack_commit = stack_commit;

    std::lock_guard serial(session_wait_mu);
    if (auto iocp = ObjectManager::instance().get(iocp_h)) {
        if (iocp->type == NtObjectType::IoCompletion) {
            std::lock_guard<std::mutex> lk(g_sync_mu);
            obj->wf_iocp = iocp;
            iocp->iocp_worker_factory = obj;
        }
    }

    *out_h = ObjectManager::instance().insert(std::move(obj));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;

    if (buf && len >= 4) {
        uint32_t val = 0;
        std::memcpy(&val, buf, 4);
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "    [WF] set cls=%u val=0x%x (handle=0x%llx)\n",
                cls, val, static_cast<unsigned long long>(h));
        if (cls == 4) {
            obj->wf_min_threads = val;
        } else if (cls == 5) {
            obj->wf_max_threads = val;
        } else if (cls == 6) {
            obj->wf_paused = (val != 0);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    auto obj = ObjectManager::instance().get(h);
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    if (!buf || len == 0) return STATUS_INVALID_PARAMETER;

    std::memset(buf, 0, len);
    if (cls == 7 && len >= 0x78) {
        buf[0x10] = obj->wf_paused ? 1 : 0;
        buf[0x12] = obj->wf_shutdown ? 1 : 0;
        std::memcpy(buf + 0x20, &obj->wf_min_threads, 4);
        std::memcpy(buf + 0x24, &obj->wf_max_threads, 4);
        std::memcpy(buf + 0x40, &obj->wf_start_routine, 8);
        std::memcpy(buf + 0x48, &obj->wf_start_parameter, 8);
        uint64_t pid = static_cast<uint64_t>(::getpid());
        std::memcpy(buf + 0x50, &pid, 8);
        std::memcpy(buf + 0x58, &obj->wf_stack_reserve, 8);
        std::memcpy(buf + 0x60, &obj->wf_stack_commit, 8);
    }
    if (ret_len) *ret_len = len;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseWorkerFactoryWorker(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        ++obj->wf_pending_releases;
    }
    g_sync_cv.notify_one();
    maybe_spawn_wf_worker(obj, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWorkerFactoryWorkerReady(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtShutdownWorkerFactory(TrapFrame& tf) {
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        obj->wf_shutdown = true;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForWorkViaWorkerFactory(TrapFrame& tf) {
    struct GuestFileIoCompletionInfo {
        uint64_t KeyContext;
        uint64_t ApcContext;
        IO_STATUS_BLOCK IoStatusBlock;
    };
    struct GuestDeferredWork {
        uint64_t AlpcSendMessage;
        uint64_t AlpcSendMessagePort;
        ULONG AlpcSendMessageFlags;
        ULONG Flags;
    };
    static_assert(sizeof(GuestDeferredWork) == 24);
    auto obj = ObjectManager::instance().get(arg_at(tf, 0));
    auto* packets = reinterpret_cast<GuestFileIoCompletionInfo*>(arg_at(tf, 1));
    ULONG max_count = static_cast<ULONG>(arg_at(tf, 2));
    auto* returned_ptr = reinterpret_cast<ULONG*>(arg_at(tf, 3));
    if (!obj || obj->type != NtObjectType::WorkerFactory) return STATUS_INVALID_HANDLE;
    if (!packets || max_count == 0 || !returned_ptr) return STATUS_INVALID_PARAMETER;

    GuestDeferredWork deferred{};
    const auto deferred_ptr = reinterpret_cast<const void*>(arg_at(tf, 4));
    if (deferred_ptr) {
        if (!readable_user_buffer(deferred_ptr, sizeof(deferred))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&deferred, deferred_ptr, sizeof(deferred));
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "    [WF] wait h=0x%llx count=%u deferred=%p msg=0x%llx port=0x%llx flags=0x%x wf=0x%x\n",
                static_cast<unsigned long long>(arg_at(tf, 0)), max_count, deferred_ptr,
                static_cast<unsigned long long>(deferred.AlpcSendMessage),
                static_cast<unsigned long long>(deferred.AlpcSendMessagePort),
                deferred.AlpcSendMessageFlags, deferred.Flags);
        if (deferred.Flags & 1) {
            auto status = alpc_deferred_send(deferred.AlpcSendMessagePort,
                deferred.AlpcSendMessageFlags,
                reinterpret_cast<const void*>(deferred.AlpcSendMessage));
            if (status != STATUS_SUCCESS) {
                *returned_ptr = 0;
                if (SyscallTable::instance().trace_enabled())
                    std::fprintf(stderr, "    [WF] deferred send failed status=0x%x\n",
                        static_cast<unsigned>(status));
                return status;
            }
        }
    }
    auto iocp = obj->wf_iocp;

    std::unique_lock<std::mutex> lk(g_sync_mu);
    ++obj->wf_waiting_workers;
    auto ready = [&]() {
        return obj->wf_shutdown || obj->wf_pending_releases > 0 ||
            (iocp && !iocp->iocp_queue.empty());
    };
    g_sync_cv.wait(lk, ready);
    if (obj->wf_waiting_workers > 0) --obj->wf_waiting_workers;

    if (obj->wf_shutdown) {
        if (obj->wf_live_workers > 0) --obj->wf_live_workers;
        *returned_ptr = 0;
        return static_cast<NTSTATUS>(0x00000080u);
    }

    if (iocp && !iocp->iocp_queue.empty()) {
        ULONG n = 0;
        while (n < max_count && !iocp->iocp_queue.empty()) {
            IoCompletionPacket pkt = take_io_packet(*iocp);
            packets[n].KeyContext = pkt.key_context;
            packets[n].ApcContext = pkt.apc_context;
            packets[n].IoStatusBlock.Status = pkt.status;
            packets[n].IoStatusBlock.Information = pkt.information;
            ++n;
        }
        iocp->signaled = !iocp->iocp_queue.empty();
        *returned_ptr = n;
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "    [WF] ret n=%u p0={key=0x%llx apc=0x%llx st=0x%x info=0x%llx}\n",
                n, static_cast<unsigned long long>(packets[0].KeyContext),
                static_cast<unsigned long long>(packets[0].ApcContext),
                static_cast<unsigned>(packets[0].IoStatusBlock.Status),
                static_cast<unsigned long long>(packets[0].IoStatusBlock.Information));
        return STATUS_SUCCESS;
    }

    if (obj->wf_pending_releases > 0) {
        --obj->wf_pending_releases;
        std::memset(&packets[0], 0, sizeof(GuestFileIoCompletionInfo));
        *returned_ptr = 1;
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "    [WF] ret release\n");
        return STATUS_SUCCESS;
    }

    *returned_ptr = 0;
    return STATUS_UNSUCCESSFUL;
}

REGISTER_NT_SYSCALL(NtWorkerFactoryWorkerReady, 0x0001, sys_NtWorkerFactoryWorkerReady);
REGISTER_NT_SYSCALL(NtWaitForSingleObject, 0x0004, sys_NtWaitForSingleObject);
REGISTER_NT_SYSCALL(NtRemoveIoCompletion, 0x0009, sys_NtRemoveIoCompletion);
REGISTER_NT_SYSCALL(NtReleaseSemaphore, 0x000A, sys_NtReleaseSemaphore);
REGISTER_NT_SYSCALL(NtSetEvent, 0x000E, sys_NtSetEvent);
REGISTER_NT_SYSCALL(NtReleaseMutant, 0x0020, sys_NtReleaseMutant);
REGISTER_NT_SYSCALL(NtQueryPerformanceCounter, 0x0031, sys_NtQueryPerformanceCounter);
REGISTER_NT_SYSCALL(NtDelayExecution, 0x0034, sys_NtDelayExecution);
REGISTER_NT_SYSCALL(NtClearEvent, 0x003E, sys_NtClearEvent);
REGISTER_NT_SYSCALL(NtOpenEvent, 0x0040, sys_NtOpenEvent);
REGISTER_NT_SYSCALL(NtCreateEvent, 0x0048, sys_NtCreateEvent);
REGISTER_NT_SYSCALL(NtQueryEvent, 0x0056, sys_NtQueryEvent);
REGISTER_NT_SYSCALL(NtQuerySystemTime, 0x005A, sys_NtQuerySystemTime);
REGISTER_NT_SYSCALL(NtWaitForMultipleObjects, 0x005B, sys_NtWaitForMultipleObjects);
REGISTER_NT_SYSCALL(NtCancelTimer, 0x0061, sys_NtCancelTimer);
REGISTER_NT_SYSCALL(NtSetTimer, 0x0062, sys_NtSetTimer);
REGISTER_NT_SYSCALL(NtAlertThreadByThreadId, 0x0071, sys_NtAlertThreadByThreadId);
REGISTER_NT_SYSCALL(NtAlertThreadByThreadIdEx, 0x0072, sys_NtAlertThreadByThreadId);
REGISTER_NT_SYSCALL(NtAssociateWaitCompletionPacket, 0xFFFF, sys_NtAssociateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCancelTimer2, 0x0085, sys_NtCancelTimer2);
REGISTER_NT_SYSCALL(NtCancelWaitCompletionPacket, 0xFFFF, sys_NtCancelWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtCreateIoCompletion, 0x00B2, sys_NtCreateIoCompletion);
REGISTER_NT_SYSCALL(NtCreateMutant, 0x00B3, sys_NtCreateMutant);
REGISTER_NT_SYSCALL(NtCreateSemaphore, 0x00C2, sys_NtCreateSemaphore);
REGISTER_NT_SYSCALL(NtCreateTimer, 0x00CB, sys_NtCreateTimer);
REGISTER_NT_SYSCALL(NtCreateTimer2, 0x00CC, sys_NtCreateTimer2);
REGISTER_NT_SYSCALL(NtCreateWaitCompletionPacket, 0x00D2, sys_NtCreateWaitCompletionPacket);
REGISTER_NT_SYSCALL(NtAllocateReserveObject, 0x0074, sys_NtAllocateReserveObject);
REGISTER_NT_SYSCALL(NtCreateWorkerFactory, 0x00D5, sys_NtCreateWorkerFactory);
REGISTER_NT_SYSCALL(NtOpenIoCompletion, 0xFFFF, sys_NtOpenIoCompletion);
REGISTER_NT_SYSCALL(NtOpenMutant, 0x012F, sys_NtOpenMutant);
REGISTER_NT_SYSCALL(NtOpenSemaphore, 0x0136, sys_NtOpenSemaphore);
REGISTER_NT_SYSCALL(NtOpenTimer, 0x013A, sys_NtOpenTimer);
REGISTER_NT_SYSCALL(NtPulseEvent, 0x0144, sys_NtPulseEvent);
REGISTER_NT_SYSCALL(NtQueryInformationWorkerFactory, 0x015B, sys_NtQueryInformationWorkerFactory);
REGISTER_NT_SYSCALL(NtQueryIoCompletion, 0x015E, sys_NtQueryIoCompletion);
REGISTER_NT_SYSCALL(NtReleaseWorkerFactoryWorker, 0x017E, sys_NtReleaseWorkerFactoryWorker);
REGISTER_NT_SYSCALL(NtRemoveIoCompletionEx, 0x017F, sys_NtRemoveIoCompletionEx);
REGISTER_NT_SYSCALL(NtResetEvent, 0x0184, sys_NtResetEvent);
REGISTER_NT_SYSCALL(NtSetInformationWorkerFactory, 0x01B1, sys_NtSetInformationWorkerFactory);
REGISTER_NT_SYSCALL(NtSetIoCompletion, 0x01B3, sys_NtSetIoCompletion);
REGISTER_NT_SYSCALL(NtSetIoCompletionEx, 0x01B4, sys_NtSetIoCompletionEx);
REGISTER_NT_SYSCALL(NtSetTimer2, 0x01C0, sys_NtSetTimer2);
REGISTER_NT_SYSCALL(NtSetTimerEx, 0x01C1, sys_NtSetTimerEx);
REGISTER_NT_SYSCALL(NtSetTimerResolution, 0x01C2, sys_NtSetTimerResolution);
REGISTER_NT_SYSCALL(NtShutdownWorkerFactory, 0x01C7, sys_NtShutdownWorkerFactory);
REGISTER_NT_SYSCALL(NtWaitForAlertByThreadId, 0x01E3, sys_NtWaitForAlertByThreadId);
REGISTER_NT_SYSCALL(NtWaitForWorkViaWorkerFactory, 0x01E6, sys_NtWaitForWorkViaWorkerFactory);
}

void dispatch_session_waits() {
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard serial(session_wait_mu);
        auto notices = SessionClient::instance().take_waits();
        if (notices.empty()) return;
        std::lock_guard lock(g_sync_mu);
        for (auto [token, signaled] : notices) {
            auto entry = session_waits.extract(token);
            if (!entry) continue;
            auto wait = entry.mapped().lock();
            if (!wait || wait->token != token) continue;
            wait->token = 0;
            auto queue = wait->queue.lock();
            if (!signaled || !queue) {
                unlink_wait_packet(*wait);
                continue;
            }
            enqueue_wait_packet(wait, *queue);
            if (auto wf = queue->iocp_worker_factory.lock()) {
                if (std::find(factories.begin(), factories.end(), wf) == factories.end())
                    factories.push_back(std::move(wf));
            }
        }
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, kernel_launch_config().main_teb_addr);
}

std::mutex& global_sync_mutex() {
    return g_sync_mu;
}

std::condition_variable& global_sync_cv() {
    return g_sync_cv;
}

void post_io_completion(const std::shared_ptr<NtObject>& queue, IoCompletionPacket packet,
    uint64_t teb) {
    std::shared_ptr<NtObject> wf;
    {
        std::lock_guard lock(g_sync_mu);
        queue->iocp_queue.push_back(packet);
        queue->signaled = true;
        wf = queue->iocp_worker_factory.lock();
    }
    g_sync_cv.notify_all();
    maybe_spawn_wf_worker(wf, teb);
}

bool signal_local_event(const std::shared_ptr<NtObject>& event, uint64_t teb, LONG* previous) {
    return change_local_event(event, false, teb, previous);
}

void complete_local_thread_waits(const std::shared_ptr<NtObject>& thread, uint64_t teb) {
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard lock(g_sync_mu);
        thread->thread_completion_observed = true;
        signal_wait_packets_unlocked(*thread, false, factories);
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
}

void notify_all_sync_waiters() {
    g_sync_cv.notify_all();
}

void on_guest_thread_started() {
    g_spawned_threads.fetch_add(1, std::memory_order_acq_rel);
    g_active_threads.fetch_add(1, std::memory_order_acq_rel);
}

void on_guest_thread_exited() {
    g_active_threads.fetch_sub(1, std::memory_order_acq_rel);
    g_sync_cv.notify_all();
}

uint32_t spawned_guest_thread_count() {
    return g_spawned_threads.load(std::memory_order_acquire);
}

uint32_t active_guest_thread_count() {
    return g_active_threads.load(std::memory_order_acquire);
}

void alert_thread_by_tid(uint32_t tid) {
    uint32_t* word = get_thread_alert_word(tid);
    __atomic_store_n(word, 1u, __ATOMIC_SEQ_CST);
    ::syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

NTSTATUS wait_for_objects_timeout_ms(ULONG count, const HANDLE* handles,
    bool wait_all, uint32_t timeout_ms) {
    if (count == 0 || count > 64 || !handles) return STATUS_INVALID_PARAMETER;
    std::vector<std::shared_ptr<NtObject>> objs(count);
    for (ULONG i = 0; i < count; ++i) {
        objs[i] = ObjectManager::instance().get(handles[i]);
        if (!objs[i]) return STATUS_INVALID_HANDLE;
    }

    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (wait_all) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Pipe && !o->signaled) return false;
                if (o->type == NtObjectType::AlpcPort && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            for (ULONG i = 0; i < count; ++i) try_consume_object_unlocked(objs[i]);
            out_status = STATUS_WAIT_0;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            if (try_consume_object_unlocked(objs[i])) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i);
                return true;
            }
        }
        return false;
    };

    std::unique_lock<std::mutex> lk(g_sync_mu);
    NTSTATUS ready_status = STATUS_WAIT_0;
    if (check_ready(ready_status)) return ready_status;
    if (timeout_ms == 0) return STATUS_TIMEOUT;

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (rem <= std::chrono::milliseconds(0)) break;
        g_sync_cv.wait_for(lk, std::min(rem, std::chrono::milliseconds(10)));
        if (check_ready(ready_status)) return ready_status;
    }
    return check_ready(ready_status) ? ready_status : STATUS_TIMEOUT;
}

void link_syscalls_sync() {}
}
