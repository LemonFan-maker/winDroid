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
constexpr NTSTATUS kStatusAccessViolation = static_cast<NTSTATUS>(0xC0000005u);
constexpr NTSTATUS kStatusAccessDenied = static_cast<NTSTATUS>(0xC0000022u);
constexpr NTSTATUS kStatusDatatypeMisalignment = static_cast<NTSTATUS>(0x80000002u);
constexpr NTSTATUS kStatusInvalidInfoClass = static_cast<NTSTATUS>(0xC0000003u);
constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004u);
constexpr NTSTATUS kStatusInvalidHandle = static_cast<NTSTATUS>(0xC0000008u);
constexpr NTSTATUS kStatusInvalidCid = static_cast<NTSTATUS>(0xC000000Bu);
constexpr NTSTATUS kStatusInvalidParameter = static_cast<NTSTATUS>(0xC000000Du);
constexpr NTSTATUS kStatusInvalidParameter1 = static_cast<NTSTATUS>(0xC00000EFu);
constexpr NTSTATUS kStatusInvalidParameter2 = static_cast<NTSTATUS>(0xC00000F0u);
constexpr NTSTATUS kStatusInvalidParameter3 = static_cast<NTSTATUS>(0xC00000F1u);
constexpr NTSTATUS kStatusInvalidParameter4 = static_cast<NTSTATUS>(0xC00000F2u);
constexpr NTSTATUS kStatusInvalidParameter6 = static_cast<NTSTATUS>(0xC00000F4u);
constexpr NTSTATUS kStatusInvalidParameterMix = static_cast<NTSTATUS>(0xC0000030u);
constexpr NTSTATUS kStatusObjectNameInvalid = static_cast<NTSTATUS>(0xC0000033u);
constexpr NTSTATUS kStatusObjectNameNotFound = static_cast<NTSTATUS>(0xC0000034u);
constexpr NTSTATUS kStatusObjectPathNotFound = static_cast<NTSTATUS>(0xC000003Au);
constexpr NTSTATUS kStatusObjectPathSyntaxBad = static_cast<NTSTATUS>(0xC000003Bu);
constexpr NTSTATUS kStatusMutantNotOwned = static_cast<NTSTATUS>(0xC0000046u);
constexpr NTSTATUS kStatusTimerResolutionNotSet = static_cast<NTSTATUS>(0xC0000245u);
constexpr NTSTATUS kStatusTimerResumeIgnored = static_cast<NTSTATUS>(0x40000025u);
constexpr NTSTATUS kStatusAbandoned = static_cast<NTSTATUS>(0x00000080u);
constexpr NTSTATUS kStatusTimeout = static_cast<NTSTATUS>(0x00000102u);
constexpr NTSTATUS kStatusPending = static_cast<NTSTATUS>(0x00000103u);

constexpr ULONG kAccessQuery = 0x00000001u;
constexpr ULONG kAccessModify = 0x00000002u;
constexpr ULONG kAccessSynchronize = 0x00100000u;
constexpr ULONG kGenericRead = 0x80000000u;
constexpr ULONG kGenericWrite = 0x40000000u;
constexpr ULONG kGenericExecute = 0x20000000u;
constexpr ULONG kGenericAll = 0x10000000u;
constexpr ULONG kMaximumAllowed = 0x02000000u;
constexpr ULONG kGenericMask = kGenericRead | kGenericWrite | kGenericExecute | kGenericAll |
    kMaximumAllowed;

void report_unsupported_once(std::atomic<uint64_t>& bits, unsigned bit, const char* what) {
    const uint64_t mask = uint64_t{1} << (bit < 63 ? bit : 63);
    if (!(bits.fetch_or(mask, std::memory_order_relaxed) & mask))
        std::fprintf(stderr, "[ntkernel] %s not implemented\n", what);
}

ULONG map_sync_access(NtObjectType type, ULONG access) {
    ULONG out = access & ~kGenericMask;
    const bool all = (access & kMaximumAllowed) != 0;
    switch (type) {
    case NtObjectType::Event:
    case NtObjectType::Semaphore:
    case NtObjectType::Timer:
    case NtObjectType::IoCompletion:
        if (access & kGenericRead) out |= 0x00020001u;
        if (access & kGenericWrite) out |= 0x00020002u;
        if (access & kGenericExecute) out |= 0x00120000u;
        if ((access & kGenericAll) || all) out |= 0x001F0003u;
        break;
    case NtObjectType::Mutant:
        if (access & kGenericRead) out |= 0x00020001u;
        if (access & kGenericWrite) out |= 0x00020000u;
        if (access & kGenericExecute) out |= 0x00120000u;
        if ((access & kGenericAll) || all) out |= 0x001F0001u;
        break;
    case NtObjectType::ReserveObject:
        if (access & kGenericRead) out |= 0x00020001u;
        if (access & kGenericWrite) out |= 0x00020002u;
        if (access & kGenericExecute) out |= 0x00020000u;
        if ((access & kGenericAll) || all) out |= 0x001F0003u;
        break;
    case NtObjectType::WaitCompletionPacket:
        if (access & (kGenericRead | kGenericWrite | kGenericExecute | kGenericAll | kMaximumAllowed))
            out |= 1u;
        break;
    case NtObjectType::WorkerFactory:
        if (access & kGenericRead) out |= 0x000F00FFu & ~0x00000001u;
        if (access & kGenericWrite) out |= 0x000F00FFu & ~0x00000001u;
        if (access & kGenericExecute) out |= 0x000F0000u;
        if ((access & kGenericAll) || all) out |= 0x001F00FFu;
        break;
    default:
        break;
    }
    return out;
}

struct LocalMutant final : NtObject {
    int owner_pid = 0;
    int owner_tid = 0;
    LONG recursion = 0;
    bool abandoned = false;
};

std::unordered_map<NtObject*, std::weak_ptr<LocalMutant>> g_local_mutants;

enum class WaitPacketState { Idle, Armed, Queued };

struct WaitPacket final : NtObject {
    WaitPacketState state = WaitPacketState::Idle;
    bool closed = false;
    uint64_t token = 0;
    uint64_t generation = 0;
    uint64_t alpc_endpoint = 0;
    uint64_t association = 0;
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
uint64_t next_wait_association = 1;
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
        std::erase_if(queue->iocp_alpc_wait_packets, [&](const std::weak_ptr<NtObject>& entry) {
            auto obj = entry.lock();
            return !obj || obj.get() == &wait;
        });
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
    std::vector<std::shared_ptr<WaitPacket>> alpc_waits;
    {
        std::lock_guard lock(g_sync_mu);
        for (auto& weak : queue->iocp_alpc_wait_packets) {
            auto obj = weak.lock();
            if (!obj) continue;
            auto wait = std::static_pointer_cast<WaitPacket>(obj);
            if (wait->state == WaitPacketState::Idle ||
                wait->queue.lock().get() != queue) continue;
            alpc_waits.push_back(std::move(wait));
        }
        queue->iocp_alpc_wait_packets.clear();
    }
    for (auto& wait : alpc_waits) {
        uint64_t alpc_ep = 0;
        uint64_t alpc_assoc = 0;
        {
            std::lock_guard lock(g_sync_mu);
            if (wait->state == WaitPacketState::Idle ||
                wait->queue.lock().get() != queue) continue;
            alpc_ep = wait->alpc_endpoint;
            alpc_assoc = wait->association;
            wait->alpc_endpoint = 0;
            wait->association = 0;
            unlink_wait_packet(*wait);
        }
        if (alpc_ep)
            SessionClient::instance().alpc_cancel_wait(alpc_ep, alpc_assoc, wait.get());
    }
    SessionClient::instance().alpc_cancel_queue(queue);
}

void WaitPacket::on_last_handle() {
    std::lock_guard serial(session_wait_mu);
    disarm_session(*this, true);
    uint64_t alpc_ep = 0;
    uint64_t alpc_assoc = 0;
    {
        std::lock_guard lock(g_sync_mu);
        closed = true;
        alpc_ep = alpc_endpoint;
        alpc_assoc = association;
        alpc_endpoint = 0;
        association = 0;
        unlink_wait_packet(*this);
    }
    if (alpc_ep)
        SessionClient::instance().alpc_cancel_wait(alpc_ep, alpc_assoc, this);
}

IoCompletionPacket take_io_packet(NtObject& queue) {
    auto packet = std::move(queue.iocp_queue.front());
    queue.iocp_queue.pop_front();
    if (packet.wait_packet) {
        auto& wait = static_cast<WaitPacket&>(*packet.wait_packet);
        wait.state = WaitPacketState::Idle;
        wait.queue.reset();
        wait.alpc_endpoint = 0;
        wait.association = 0;
        std::erase_if(queue.iocp_alpc_wait_packets, [&](const std::weak_ptr<NtObject>& entry) {
            auto obj = entry.lock();
            return !obj || obj.get() == &wait;
        });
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

uint64_t g_next_pulse_waiter = 1;
std::unordered_map<NtObject*, std::vector<uint64_t>> g_pulse_waiters_by_obj;
std::unordered_map<uint64_t, std::vector<NtObject*>> g_pulse_waiter_objects;
std::unordered_map<uint64_t, NtObject*> g_pulse_delivered;

uint64_t register_pulse_waiter(const std::vector<std::shared_ptr<NtObject>>& objects) {
    const uint64_t id = g_next_pulse_waiter++;
    std::vector<NtObject*> raw;
    raw.reserve(objects.size());
    for (const auto& obj : objects) {
        if (!obj) continue;
        raw.push_back(obj.get());
        g_pulse_waiters_by_obj[obj.get()].push_back(id);
    }
    g_pulse_waiter_objects.emplace(id, std::move(raw));
    return id;
}

void unregister_pulse_waiter(uint64_t id) {
    if (!id) return;
    auto it = g_pulse_waiter_objects.find(id);
    if (it != g_pulse_waiter_objects.end()) {
        for (NtObject* obj : it->second) {
            auto map_it = g_pulse_waiters_by_obj.find(obj);
            if (map_it == g_pulse_waiters_by_obj.end()) continue;
            std::erase(map_it->second, id);
            if (map_it->second.empty()) g_pulse_waiters_by_obj.erase(map_it);
        }
        g_pulse_waiter_objects.erase(it);
    }
    g_pulse_delivered.erase(id);
}

bool take_pulsed_waiter(uint64_t id, NtObject* object) {
    if (!id) return false;
    auto it = g_pulse_delivered.find(id);
    if (it == g_pulse_delivered.end() || it->second != object) return false;
    g_pulse_delivered.erase(it);
    return true;
}

int take_pulsed_waiter_index(uint64_t id, const std::vector<std::shared_ptr<NtObject>>& objs) {
    if (!id) return -1;
    auto it = g_pulse_delivered.find(id);
    if (it == g_pulse_delivered.end()) return -1;
    NtObject* target = it->second;
    int found = -1;
    for (size_t i = 0; i < objs.size(); ++i) {
        if (objs[i].get() == target) { found = static_cast<int>(i); break; }
    }
    g_pulse_delivered.erase(it);
    return found;
}

struct PulseWaiterGuard {
    uint64_t id = 0;
    explicit PulseWaiterGuard(const std::shared_ptr<NtObject>& obj) {
        if (obj) id = register_pulse_waiter({obj});
    }
    explicit PulseWaiterGuard(const std::vector<std::shared_ptr<NtObject>>& objs) {
        if (!objs.empty()) id = register_pulse_waiter(objs);
    }
    ~PulseWaiterGuard() { unregister_pulse_waiter(id); }
    PulseWaiterGuard(const PulseWaiterGuard&) = delete;
    PulseWaiterGuard& operator=(const PulseWaiterGuard&) = delete;
};

bool pulse_local_event(const std::shared_ptr<NtObject>& event, uint64_t teb, LONG* previous) {
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard lock(g_sync_mu);
        if (previous) *previous = event->signaled ? 1 : 0;
        auto waiters = g_pulse_waiters_by_obj.find(event.get());
        if (waiters != g_pulse_waiters_by_obj.end()) {
            std::vector<uint64_t> keep;
            bool delivered = false;
            for (uint64_t id : waiters->second) {
                if (!event->manual_reset && delivered) {
                    keep.push_back(id);
                    continue;
                }
                if (g_pulse_delivered.contains(id)) {
                    keep.push_back(id);
                    continue;
                }
                auto obj_it = g_pulse_waiter_objects.find(id);
                if (obj_it == g_pulse_waiter_objects.end()) continue;
                g_pulse_delivered[id] = event.get();
                delivered = true;
            }
            waiters->second = std::move(keep);
        }
        event->signaled = true;
        signal_wait_packets_unlocked(*event, !event->manual_reset, factories);
        event->signaled = false;
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
    return true;
}

bool change_local_event(const std::shared_ptr<NtObject>& event, bool pulse, uint64_t teb,
    LONG* previous) {
    if (!event || event->type != NtObjectType::Event || event->session_sync_id) return false;
    if (pulse) return pulse_local_event(event, teb, previous);
    std::vector<std::shared_ptr<NtObject>> factories;
    {
        std::lock_guard lock(g_sync_mu);
        if (previous) *previous = event->signaled ? 1 : 0;
        event->signaled = true;
        signal_wait_packets_unlocked(*event, !event->manual_reset, factories);
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
    return true;
}

struct ThreadAlertState {
    uint32_t wait_alert = 0;
    uint32_t id_alert = 0;
};

std::mutex g_alert_mu;
std::unordered_map<uint32_t, std::unique_ptr<ThreadAlertState>> g_thread_alerts;

ThreadAlertState* thread_alert_state(uint32_t tid) {
    std::lock_guard<std::mutex> lk(g_alert_mu);
    auto& ptr = g_thread_alerts[tid];
    if (!ptr) ptr = std::make_unique<ThreadAlertState>();
    return ptr.get();
}

uint32_t* get_thread_alert_word(uint32_t tid) {
    return &thread_alert_state(tid)->wait_alert;
}

uint32_t* get_thread_id_alert_word(uint32_t tid) {
    return &thread_alert_state(tid)->id_alert;
}

struct ExtractedObjAttr {
    std::string full_name;
    ULONG attributes = 0;
    NTSTATUS status = STATUS_SUCCESS;
};

NTSTATUS resolve_sync_alias(std::string& name, bool ignore_case, bool* aliased) {
    if (aliased) *aliased = false;
    constexpr std::string_view local = R"(\Sessions\1\BaseNamedObjects\)";
    constexpr std::string_view global = R"(\BaseNamedObjects\)";
    auto match = [&](std::string_view a, std::string_view b) {
        return a == b || (ignore_case && ObjectManager::equal_name_ci(a, b));
    };
    auto relative = std::string_view(name);
    if (relative.size() <= local.size() || !match(relative.substr(0, local.size()), local))
        return STATUS_SUCCESS;
    relative.remove_prefix(local.size());
    const size_t separator = relative.find('\\');
    if (separator == std::string_view::npos) return STATUS_SUCCESS;
    auto prefix = relative.substr(0, separator);
    auto leaf = relative.substr(separator + 1);
    if (leaf.empty() || leaf.find('\\') != std::string_view::npos)
        return kStatusObjectPathNotFound;
    if (match(prefix, "Global")) name = std::string(global) + std::string(leaf);
    else if (match(prefix, "Local")) name = std::string(local) + std::string(leaf);
    else return kStatusObjectPathNotFound;
    if (aliased) *aliased = true;
    return STATUS_SUCCESS;
}

ExtractedObjAttr parse_sync_obj_attr(uint64_t oa_va, bool opening) {
    ExtractedObjAttr res{};
    if (!oa_va) {
        if (opening) res.status = kStatusInvalidParameter;
        return res;
    }
    const auto* oa_ptr = reinterpret_cast<const OBJECT_ATTRIBUTES*>(oa_va);
    if (!readable_user_buffer(oa_ptr, sizeof(*oa_ptr))) {
        res.status = kStatusAccessViolation;
        return res;
    }
    OBJECT_ATTRIBUTES oa{};
    std::memcpy(&oa, oa_ptr, sizeof(oa));
    res.attributes = oa.Attributes;
    if (oa.Length != sizeof(oa)) {
        res.status = kStatusInvalidParameter;
        return res;
    }
    if (!oa.ObjectName) {
        if (oa.RootDirectory) {
            res.status = kStatusObjectNameInvalid;
        } else if (opening) {
            res.status = kStatusObjectPathSyntaxBad;
        }
        return res;
    }
    const auto* us_ptr = reinterpret_cast<const UNICODE_STRING*>(oa.ObjectName);
    if (!readable_user_buffer(us_ptr, sizeof(*us_ptr))) {
        res.status = kStatusAccessViolation;
        return res;
    }
    UNICODE_STRING us{};
    std::memcpy(&us, us_ptr, sizeof(us));
    if (us.Length == 0) {
        if (!opening) return res;
        if (!oa.RootDirectory) {
            res.status = kStatusObjectPathSyntaxBad;
            return res;
        }
        auto root = ObjectManager::instance().get(oa.RootDirectory);
        res.status = root ? kStatusObjectTypeMismatch : kStatusInvalidHandle;
        return res;
    }
    if (reinterpret_cast<uintptr_t>(us.Buffer) & 1u) {
        res.status = kStatusDatatypeMisalignment;
        return res;
    }
    if ((us.Length & 1u) || us.Length > 65532u) {
        res.status = kStatusObjectNameInvalid;
        return res;
    }
    if (!us.Buffer || !readable_user_buffer(reinterpret_cast<const void*>(us.Buffer), us.Length)) {
        res.status = kStatusAccessViolation;
        return res;
    }
    std::string rel = NtVfs::utf16_to_utf8(us);
    while (!rel.empty() && rel.back() == '\0') rel.pop_back();
    if (rel.empty()) {
        res.status = kStatusObjectNameInvalid;
        return res;
    }

    if (oa.RootDirectory) {
        auto root = ObjectManager::instance().get(oa.RootDirectory);
        if (!root) {
            res.status = kStatusInvalidHandle;
            return res;
        }
        if (root->type != NtObjectType::Directory) {
            res.status = kStatusObjectTypeMismatch;
            return res;
        }
        if (rel.front() == '\\') {
            res.status = kStatusObjectPathSyntaxBad;
            return res;
        }
        res.full_name = root->name;
        if (!res.full_name.empty() && res.full_name.back() != '\\')
            res.full_name.push_back('\\');
        res.full_name += rel;
        bool aliased = false;
        res.status = resolve_sync_alias(res.full_name, (res.attributes & 0x40u) != 0, &aliased);
        if (res.status != STATUS_SUCCESS) return res;
        if (!aliased && !root->name.empty() && rel.find('\\') != std::string::npos) {
            const size_t slash = res.full_name.rfind('\\');
            if (slash != std::string::npos) {
                std::string parent = res.full_name.substr(0, slash);
                if (parent.empty()) parent = "\\";
                if (!ObjectManager::instance().find_named(parent, NtObjectType::Directory, false)) {
                    res.status = kStatusObjectPathNotFound;
                    return res;
                }
            }
        }
    } else {
        res.full_name = rel;
        res.status = resolve_sync_alias(res.full_name, (res.attributes & 0x40u) != 0, nullptr);
    }
    return res;
}

std::shared_ptr<NtObject> find_named_other_type(const std::string& name,
    NtObjectType expected, bool ignore_case) {
    const int last = static_cast<int>(NtObjectType::DxgkSharedObject);
    for (int i = 0; i <= last; ++i) {
        const auto type = static_cast<NtObjectType>(i);
        if (type == expected) continue;
        auto obj = ObjectManager::instance().find_named(name, type,
            type == NtObjectType::Event ? ignore_case : false);
        if (!obj) continue;
        if (ignore_case ? ObjectManager::equal_name_ci(obj->name, name) : obj->name == name)
            return obj;
    }
    return nullptr;
}

NTSTATUS check_typed_handle(HANDLE h, NtObjectType type,
    std::shared_ptr<NtObject>& out, ULONG* access = nullptr) {
    out = ObjectManager::instance().get(h, access);
    if (!out) return kStatusInvalidHandle;
    if (out->type != type) return kStatusObjectTypeMismatch;
    return STATUS_SUCCESS;
}

NTSTATUS check_sync_access(const std::shared_ptr<NtObject>& obj, ULONG access, ULONG required) {
    if (!obj) return kStatusInvalidHandle;
    switch (obj->type) {
    case NtObjectType::Event:
    case NtObjectType::Mutant:
    case NtObjectType::Semaphore:
    case NtObjectType::Timer:
    case NtObjectType::IoCompletion:
        if (!(access & required)) return kStatusAccessDenied;
        break;
    default:
        break;
    }
    return STATUS_SUCCESS;
}

bool is_waitable_type(NtObjectType type) {
    switch (type) {
    case NtObjectType::Event:
    case NtObjectType::Mutant:
    case NtObjectType::Semaphore:
    case NtObjectType::Process:
    case NtObjectType::Thread:
    case NtObjectType::Timer:
    case NtObjectType::IoCompletion:
    case NtObjectType::Pipe:
    case NtObjectType::AlpcPort:
        return true;
    default:
        return false;
    }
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
    return poll_child_process(proc);
}

bool poll_remote_thread_exited_unlocked(NtObject& th) {
    if (th.thread_exited) return true;
    if (th.sender_pid == 0 || th.sender_pid > static_cast<uint64_t>(INT_MAX) ||
        th.thread_tid <= 0 || th.thread_tid > INT_MAX)
        return false;
    const long rc = ::syscall(SYS_tgkill, static_cast<pid_t>(th.sender_pid),
        static_cast<pid_t>(th.thread_tid), 0);
    if (rc == 0 || errno == EPERM) return false;
    if (errno == ESRCH) {
        th.thread_exited = true;
        th.thread_exit_status = STATUS_SUCCESS;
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

std::chrono::nanoseconds compute_wait_budget(const int64_t* timeout_ptr) {
    if (!timeout_ptr) return std::chrono::nanoseconds::max();
    const int64_t raw = *timeout_ptr;
    if (raw == 0) return std::chrono::nanoseconds(0);
    const uint64_t max_ns = static_cast<uint64_t>(std::chrono::nanoseconds::max().count());
    if (raw < 0) {
        const uint64_t mag = raw == INT64_MIN ? (uint64_t{1} << 63)
            : 0ULL - static_cast<uint64_t>(raw);
        if (mag > max_ns / 100ULL) return std::chrono::nanoseconds::max();
        return std::chrono::nanoseconds(static_cast<int64_t>(mag * 100ULL));
    }
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const uint64_t now_100ns = static_cast<uint64_t>(now_ns / 100) + 116444736000000000ULL;
    const uint64_t target = static_cast<uint64_t>(raw);
    if (target <= now_100ns) return std::chrono::nanoseconds(0);
    const uint64_t diff = target - now_100ns;
    if (diff > max_ns / 100ULL) return std::chrono::nanoseconds::max();
    return std::chrono::nanoseconds(static_cast<int64_t>(diff * 100ULL));
}

bool take_thread_alert(uint32_t tid);

NTSTATUS wait_on_child_process(const std::shared_ptr<NtObject>& proc, const int64_t* timeout_ptr,
    bool alertable = false, uint32_t tid = 0) {
    if (!proc) return STATUS_WAIT_0;
    if (poll_child_exited_unlocked(*proc)) return STATUS_WAIT_0;
    if (alertable && take_thread_alert(tid)) return kStatusAlerted;
    auto budget = compute_wait_budget(timeout_ptr);
    if (budget <= std::chrono::nanoseconds::zero()) return STATUS_TIMEOUT;
    const bool infinite = !timeout_ptr;
    auto deadline = infinite ? TimerClock::time_point::max()
        : timer_after(TimerClock::now(), budget);
    for (;;) {
        if (poll_child_exited_unlocked(*proc)) return STATUS_WAIT_0;
        if (alertable && take_thread_alert(tid)) return kStatusAlerted;
        auto now = TimerClock::now();
        if (!infinite && now >= deadline) break;
        auto nap = std::chrono::milliseconds(5);
        if (!infinite) {
            auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now);
            if (rem < nap) nap = std::chrono::duration_cast<std::chrono::milliseconds>(rem);
            if (nap <= std::chrono::milliseconds(0)) nap = std::chrono::milliseconds(1);
        }
        std::this_thread::sleep_for(nap);
    }
    return poll_child_exited_unlocked(*proc) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
}

bool mutant_ready_unlocked(const std::shared_ptr<NtObject>& obj) {
    if (!obj || obj->type != NtObjectType::Mutant) return false;
    auto it = g_local_mutants.find(obj.get());
    auto local = it == g_local_mutants.end() ? nullptr : it->second.lock();
    if (local && local.get() == obj.get() &&
        local->owner_tid == static_cast<int>(::gettid()) && local->recursion > 0)
        return true;
    return obj->signaled;
}

bool try_consume_object_unlocked(const std::shared_ptr<NtObject>& obj,
    NTSTATUS* wait_status = nullptr) {
    if (wait_status) *wait_status = STATUS_WAIT_0;
    if (!obj) return false;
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
    if (obj->type == NtObjectType::Thread) {
        return poll_remote_thread_exited_unlocked(*obj);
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
        const int tid = static_cast<int>(::gettid());
        auto it = g_local_mutants.find(obj.get());
        auto local = it == g_local_mutants.end() ? nullptr : it->second.lock();
        if (local && local.get() == obj.get()) {
            if (local->owner_tid == tid && local->recursion > 0) {
                ++local->recursion;
                return true;
            }
            if (!obj->signaled) return false;
            local->owner_pid = static_cast<int>(::getpid());
            local->owner_tid = tid;
            local->recursion = 1;
            local->signaled = false;
            const bool abandoned = local->abandoned;
            local->abandoned = false;
            if (abandoned && wait_status) *wait_status = kStatusAbandoned;
            return true;
        }
        if (!obj->signaled) return false;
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
    return false;
}

bool take_thread_alert(uint32_t tid) {
    uint32_t* word = get_thread_alert_word(tid);
    return __atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u;
}

NTSTATUS sys_NtAlertThreadByThreadId(TrapFrame& tf) {
    uint64_t raw_tid = arg_at(tf, 0);
    if (raw_tid == 0 || raw_tid > static_cast<uint64_t>(INT_MAX)) return kStatusInvalidCid;
    const auto tid = static_cast<uint32_t>(raw_tid);
    const long rc = ::syscall(SYS_tgkill, ::getpid(), static_cast<pid_t>(tid), 0);
    if (rc != 0) {
        const int err = errno;
        if (err == EPERM) {
            // Thread exists but belongs to a different credential set.
        } else if (err == ESRCH || err == EINVAL) {
            return kStatusInvalidCid;
        } else {
            return kStatusInvalidCid;
        }
    }
    uint32_t* word = get_thread_id_alert_word(tid);
    __atomic_store_n(word, 1u, __ATOMIC_SEQ_CST);
    ::syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForAlertByThreadId(TrapFrame& tf) {
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (timeout_ptr && !readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr)))
        return kStatusAccessViolation;
    const uint32_t tid = static_cast<uint32_t>(::gettid());
    uint32_t* word = get_thread_id_alert_word(tid);

    if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) return kStatusAlerted;
    if (timeout_ptr && *timeout_ptr == 0) return kStatusTimeout;

    if (!timeout_ptr) {
        for (;;) {
            ::syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, 0u, nullptr, nullptr, 0);
            if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) return kStatusAlerted;
        }
    }

    auto budget = compute_wait_budget(timeout_ptr);
    if (budget <= std::chrono::nanoseconds::zero()) return kStatusTimeout;
    auto deadline = timer_after(TimerClock::now(), budget);
    for (;;) {
        if (__atomic_exchange_n(word, 0u, __ATOMIC_SEQ_CST) != 0u) return kStatusAlerted;
        auto now = TimerClock::now();
        if (now >= deadline) return kStatusTimeout;
        auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now);
        const auto cap = std::chrono::milliseconds(50);
        if (rem > cap) rem = cap;
        struct timespec ts{};
        auto secs = std::chrono::duration_cast<std::chrono::seconds>(rem);
        auto nsecs = rem - secs;
        ts.tv_sec = static_cast<time_t>(secs.count());
        ts.tv_nsec = static_cast<long>(nsecs.count());
        ::syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, 0u, &ts, nullptr, 0);
    }
}

NTSTATUS sys_NtDelayExecution(TrapFrame& tf) {
    const bool alertable = arg_at(tf, 0) != 0;
    auto* interval_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    if (reinterpret_cast<uintptr_t>(interval_ptr) & 3u) return kStatusDatatypeMisalignment;
    if (!readable_user_buffer(interval_ptr, sizeof(*interval_ptr))) return kStatusAccessViolation;
    const uint32_t tid = static_cast<uint32_t>(::gettid());
    if (alertable && take_thread_alert(tid)) return kStatusAlerted;
    const int64_t interval = *interval_ptr;
    auto budget = compute_wait_budget(&interval);
    if (budget <= std::chrono::nanoseconds::zero()) {
        std::this_thread::yield();
        return STATUS_SUCCESS;
    }
    if (!alertable) {
        std::this_thread::sleep_for(budget);
        return STATUS_SUCCESS;
    }
    auto deadline = timer_after(TimerClock::now(), budget);
    std::unique_lock<std::mutex> lk(g_sync_mu);
    for (;;) {
        if (take_thread_alert(tid)) return kStatusAlerted;
        auto now = TimerClock::now();
        if (now >= deadline) return STATUS_SUCCESS;
        auto wake_at = std::min(deadline, now + std::chrono::milliseconds(5));
        g_sync_cv.wait_until(lk, wake_at);
    }
}

NTSTATUS sys_NtQuerySystemTime(TrapFrame& tf) {
    auto* out = reinterpret_cast<uint64_t*>(arg_at(tf, 0));
    if (!writable_user_buffer(out, sizeof(*out))) return kStatusAccessViolation;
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
    if (!writable_user_buffer(counter, sizeof(*counter)) ||
        (freq && !writable_user_buffer(freq, sizeof(*freq))))
        return kStatusAccessViolation;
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
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Event, static_cast<ULONG>(arg_at(tf, 1)));
    ULONG event_type = static_cast<ULONG>(arg_at(tf, 3));
    BOOLEAN init_state = static_cast<BOOLEAN>(arg_at(tf, 4));
    if (event_type > 1) return kStatusInvalidParameter;
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    const bool ignore_case = (oa.attributes & 0x40) != 0;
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
        if (find_named_other_type(oa.full_name, NtObjectType::Event, ignore_case)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Event;
    obj->name = oa.full_name;
    obj->manual_reset = (event_type == 0);
    obj->signaled = (init_state != 0);
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenEvent(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Event, static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    const bool ignore_case = (oa.attributes & 0x40) != 0;
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "    [OpenEvent] '%s'\n", oa.full_name.c_str());
    if (oa.full_name.empty()) return kStatusObjectNameNotFound;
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
        if (find_named_other_type(oa.full_name, NtObjectType::Event, ignore_case))
            return kStatusObjectTypeMismatch;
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
            if (lower == s) { matched = true; init_sig = false; break; }
        }
        if (!matched) {
            for (const char* s : kHighConds) {
                if (lower == s) { matched = true; init_sig = true; break; }
            }
        }
        if (!matched) return kStatusObjectNameNotFound;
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Event, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (prev_ptr && !writable_user_buffer(prev_ptr, sizeof(*prev_ptr))) return kStatusAccessViolation;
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Event, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (prev_ptr && !writable_user_buffer(prev_ptr, sizeof(*prev_ptr))) return kStatusAccessViolation;
    if (obj->session_sync_id)
        return static_cast<SessionEvent&>(*obj).signal(EventOp::Reset, prev_ptr);
    std::lock_guard<std::mutex> lk(g_sync_mu);
    const LONG previous = obj->signaled ? 1 : 0;
    obj->signaled = false;
    if (prev_ptr) *prev_ptr = previous;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtClearEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Event, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (obj->session_sync_id)
        return static_cast<SessionEvent&>(*obj).signal(EventOp::Reset, nullptr);
    std::lock_guard<std::mutex> lk(g_sync_mu);
    obj->signaled = false;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtPulseEvent(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Event, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (prev_ptr && !writable_user_buffer(prev_ptr, sizeof(*prev_ptr))) return kStatusAccessViolation;
    if (obj->session_sync_id) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtPulseEvent session event");
        return STATUS_NOT_SUPPORTED;
    }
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Event, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (cls != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQueryEvent class");
        return kStatusInvalidInfoClass;
    }
    if (len != 8) return kStatusInfoLengthMismatch;
    if (!(access & kAccessQuery)) return kStatusAccessDenied;
    if (!writable_user_buffer(buf, 8) ||
        (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))))
        return kStatusAccessViolation;
    uint32_t ev_type = 0;
    int32_t ev_state = 0;
    if (obj->session_sync_id) {
        uint32_t state = 0;
        auto request_status = static_cast<SessionEvent&>(*obj).request(EventOp::Query, &state);
        if (request_status != STATUS_SUCCESS) return request_status;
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
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Mutant, static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    BOOLEAN initial_owner = static_cast<BOOLEAN>(arg_at(tf, 3));

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        const auto epoch = SessionClient::instance().generation();
        if (SessionClient::instance().sync_create(2, oa.full_name, initial_owner != 0,
            static_cast<int32_t>(::gettid()), 1, open_if, sid, st, false, epoch)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0)
                return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<SessionMutant>(sid, epoch);
            obj->name = oa.full_name;
            obj->signaled = (initial_owner == 0);
            *out_h = ObjectManager::instance().insert(std::move(obj), access);
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::Mutant, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<LocalMutant>();
    obj->type = NtObjectType::Mutant;
    obj->name = oa.full_name;
    if (initial_owner != 0) {
        obj->owner_pid = static_cast<int>(::getpid());
        obj->owner_tid = static_cast<int>(::gettid());
        obj->recursion = 1;
        obj->signaled = false;
    } else {
        obj->owner_pid = 0;
        obj->owner_tid = 0;
        obj->recursion = 0;
        obj->signaled = true;
    }
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    g_local_mutants[obj.get()] = obj;
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenMutant(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Mutant, static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "    [OpenMutant] '%s'\n", oa.full_name.c_str());
    if (oa.full_name.empty()) return kStatusObjectNameNotFound;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        const auto epoch = SessionClient::instance().generation();
        if (SessionClient::instance().sync_open(2, oa.full_name, sid, false, epoch)) {
            auto obj = std::make_shared<SessionMutant>(sid, epoch);
            obj->name = oa.full_name;
            *out_h = ObjectManager::instance().insert(std::move(obj), access);
            return STATUS_SUCCESS;
        }
        if (SessionClient::instance().generation() != epoch) return STATUS_PORT_DISCONNECTED;
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Mutant);
    if (!existing) {
        if (find_named_other_type(oa.full_name, NtObjectType::Mutant, false))
            return kStatusObjectTypeMismatch;
        return kStatusObjectNameNotFound;
    }
    *out_h = ObjectManager::instance().insert(existing, access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseMutant(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 1));
    std::shared_ptr<NtObject> obj;
    auto status = check_typed_handle(h, NtObjectType::Mutant, obj);
    if (status != STATUS_SUCCESS) return status;
    if (prev_ptr && !writable_user_buffer(prev_ptr, sizeof(*prev_ptr))) return kStatusAccessViolation;
    if (obj->session_sync_id != 0 && SessionClient::instance().is_connected()) {
        int32_t prev = 0;
        uint32_t status_code = 0;
        if (!SessionClient::instance().sync_signal(obj->session_sync_id, 3,
            static_cast<int32_t>(::gettid()), prev, &status_code))
            return status_code ? static_cast<NTSTATUS>(status_code) : STATUS_UNSUCCESSFUL;
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    LONG previous = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        auto it = g_local_mutants.find(obj.get());
        auto local = it == g_local_mutants.end() ? nullptr : it->second.lock();
        if (local && local.get() == obj.get()) {
            if (local->owner_tid == static_cast<int>(::gettid()) && local->recursion > 0) {
                previous = 1 - local->recursion;
                --local->recursion;
                if (local->recursion == 0) {
                    local->owner_pid = 0;
                    local->owner_tid = 0;
                    local->signaled = true;
                }
            } else if (local->abandoned && local->owner_tid == 0 && local->recursion == 0) {
                return kStatusAbandoned;
            } else {
                return kStatusMutantNotOwned;
            }
        } else {
            previous = obj->signaled ? 1 : 0;
            obj->signaled = true;
        }
    }
    g_sync_cv.notify_all();
    if (prev_ptr) *prev_ptr = previous;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryMutant(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Mutant, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessQuery)) return kStatusAccessDenied;
    if (cls > 1) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, cls, "NtQueryMutant class");
        return kStatusInvalidInfoClass;
    }
    const ULONG expected_len = cls == 0 ? 8u : 16u;
    if (len != expected_len) return kStatusInfoLengthMismatch;
    if (!writable_user_buffer(buf, expected_len) ||
        (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))))
        return kStatusAccessViolation;
    if (obj->session_sync_id) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQueryMutant session object");
        return STATUS_NOT_IMPLEMENTED;
    }
    int32_t current_count = 0;
    uint8_t owned = 0;
    uint8_t abandoned = 0;
    uint64_t owner_pid = 0;
    uint64_t owner_tid = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        auto it = g_local_mutants.find(obj.get());
        auto local = it == g_local_mutants.end() ? nullptr : it->second.lock();
        if (local && local.get() == obj.get()) {
            current_count = 1 - local->recursion;
            owned = (local->owner_tid == static_cast<int>(::gettid()) && local->recursion > 0) ? 1 : 0;
            abandoned = local->abandoned ? 1 : 0;
            if (local->recursion > 0) {
                owner_pid = static_cast<uint64_t>(local->owner_pid);
                owner_tid = static_cast<uint64_t>(local->owner_tid);
            }
        }
    }
    if (cls == 0) {
        std::memcpy(buf, &current_count, 4);
        buf[4] = owned;
        buf[5] = abandoned;
    } else {
        std::memcpy(buf, &owner_pid, 8);
        std::memcpy(buf + 8, &owner_tid, 8);
    }
    if (ret_len) *ret_len = expected_len;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Semaphore, static_cast<ULONG>(arg_at(tf, 1)));
    int32_t init_count = static_cast<int32_t>(arg_at(tf, 3));
    int32_t max_count = static_cast<int32_t>(arg_at(tf, 4));
    if (max_count <= 0 || init_count < 0 || init_count > max_count) return kStatusInvalidParameter;
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;

    if (!oa.full_name.empty() && SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        uint32_t st = 0;
        bool open_if = (oa.attributes & kObjOpenIf) != 0;
        if (SessionClient::instance().sync_create(3, oa.full_name, false,
            init_count, max_count, open_if, sid, st)) {
            if (static_cast<NTSTATUS>(st) == kStatusObjectNameCollision || sid == 0)
                return static_cast<NTSTATUS>(st);
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->sem_count = init_count;
            obj->sem_max = max_count;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj), access);
            return static_cast<NTSTATUS>(st);
        }
    }

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::Semaphore, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Semaphore;
    obj->name = oa.full_name;
    obj->sem_count = init_count;
    obj->sem_max = max_count;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenSemaphore(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Semaphore, static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (oa.full_name.empty()) return kStatusObjectNameNotFound;
    if (SessionClient::instance().is_connected()) {
        uint64_t sid = 0;
        if (SessionClient::instance().sync_open(3, oa.full_name, sid) && sid != 0) {
            auto obj = std::make_shared<NtObject>();
            obj->type = NtObjectType::Semaphore;
            obj->name = oa.full_name;
            obj->session_sync_id = sid;
            *out_h = ObjectManager::instance().insert(std::move(obj), access);
            return STATUS_SUCCESS;
        }
    }
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Semaphore);
    if (!existing) {
        if (find_named_other_type(oa.full_name, NtObjectType::Semaphore, false))
            return kStatusObjectTypeMismatch;
        return kStatusObjectNameNotFound;
    }
    *out_h = ObjectManager::instance().insert(existing, access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseSemaphore(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    int32_t rel_count = static_cast<int32_t>(arg_at(tf, 1));
    if (rel_count <= 0) return kStatusInvalidParameter;
    auto* prev_ptr = reinterpret_cast<LONG*>(arg_at(tf, 2));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Semaphore, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (prev_ptr && !writable_user_buffer(prev_ptr, sizeof(*prev_ptr))) return kStatusAccessViolation;
    if (obj->session_sync_id != 0) {
        int32_t prev = 0;
        uint32_t status_code = 0;
        if (!SessionClient::instance().sync_signal(obj->session_sync_id, 4, rel_count, prev, &status_code))
            return static_cast<NTSTATUS>(status_code);
        if (prev_ptr) *prev_ptr = prev;
        return STATUS_SUCCESS;
    }
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        if (static_cast<int64_t>(rel_count) >
            static_cast<int64_t>(obj->sem_max) - static_cast<int64_t>(obj->sem_count))
            return kStatusSemaphoreLimitExceeded;
        const LONG previous = obj->sem_count;
        obj->sem_count += rel_count;
        if (prev_ptr) *prev_ptr = previous;
    }
    g_sync_cv.notify_all();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQuerySemaphore(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Semaphore, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessQuery)) return kStatusAccessDenied;
    if (reinterpret_cast<uintptr_t>(buf) & 3u) return kStatusDatatypeMisalignment;
    if (!writable_user_buffer(buf, 8)) return kStatusAccessViolation;
    if (ret_len) {
        if (reinterpret_cast<uintptr_t>(ret_len) & 3u) return kStatusDatatypeMisalignment;
        if (!writable_user_buffer(ret_len, sizeof(*ret_len))) return kStatusAccessViolation;
    }
    if (cls != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQuerySemaphore class");
        return kStatusInvalidInfoClass;
    }
    if (len != 8) return kStatusInfoLengthMismatch;
    if (obj->session_sync_id) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQuerySemaphore session object");
        return STATUS_NOT_IMPLEMENTED;
    }
    int32_t current_count = 0;
    int32_t maximum_count = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        current_count = obj->sem_count;
        maximum_count = obj->sem_max;
    }
    std::memcpy(buf, &current_count, 4);
    std::memcpy(buf + 4, &maximum_count, 4);
    if (ret_len) *ret_len = 8;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Timer, static_cast<ULONG>(arg_at(tf, 1)));
    ULONG timer_type = static_cast<ULONG>(arg_at(tf, 3));
    if (timer_type > 1) return kStatusInvalidParameter4;
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;

    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::Timer, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->name = oa.full_name;
    obj->manual_reset = (timer_type == 0);
    obj->signaled = false;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateTimer2(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    auto* timer_id = reinterpret_cast<const ULONG*>(arg_at(tf, 1));
    const uint64_t oa_ptr = arg_at(tf, 2);
    const ULONG attrs = static_cast<ULONG>(arg_at(tf, 3));
    const ULONG desired_access = static_cast<ULONG>(arg_at(tf, 4));
    constexpr ULONG kNotification = 0x80000000u;
    constexpr ULONG kIrTimer = 0x00000002u;
    constexpr ULONG kHighResolution = 0x00000004u;
    constexpr ULONG kNoWake = 0x00000008u;
    constexpr ULONG kKnownMask = kNotification | kIrTimer | kHighResolution | kNoWake;
    if (attrs & ~kKnownMask) return kStatusInvalidParameter4;
    const ULONG base = attrs & ~kNotification;
    if (base != 0 && base != kIrTimer && base != kHighResolution && base != kNoWake &&
        base != (kIrTimer | kHighResolution) && base != (kHighResolution | kNoWake))
        return kStatusInvalidParameter4;
    if (oa_ptr != 0) return kStatusInvalidParameter3;
    if (base & kIrTimer) {
        if (!timer_id) return kStatusInvalidParameter2;
        if (reinterpret_cast<uintptr_t>(timer_id) & 3u) return kStatusDatatypeMisalignment;
        if (!readable_user_buffer(timer_id, sizeof(*timer_id))) return kStatusAccessViolation;
        const ULONG id = *timer_id;
        const ULONG provider = id & 0xFFFFu;
        const ULONG selector = id >> 16;
        if (provider == 0 || provider > 19) return kStatusInvalidParameter2;
        static constexpr uint32_t kProviderCounts[20] = {
            0, 1, 1, 1, 11, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        };
        if (kProviderCounts[provider] == 0 || selector >= kProviderCounts[provider])
            return kStatusInvalidParameter2;
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtCreateTimer2 IR timer");
        return STATUS_NOT_IMPLEMENTED;
    }
    if (timer_id) return kStatusInvalidParameter2;
    const ULONG access = map_sync_access(NtObjectType::Timer, desired_access);
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::Timer;
    obj->timer2_compat = true;
    obj->manual_reset = (attrs & kNotification) != 0;
    obj->signaled = false;
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenTimer(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::Timer, static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (oa.full_name.empty()) return kStatusObjectNameNotFound;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::Timer);
    if (!existing) {
        if (find_named_other_type(oa.full_name, NtObjectType::Timer, false))
            return kStatusObjectTypeMismatch;
        return kStatusObjectNameNotFound;
    }
    *out_h = ObjectManager::instance().insert(existing, access);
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
        const BOOLEAN prev_state = obj->signaled ? 1 : 0;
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
        if (previous) *previous = prev_state;
    }
    g_sync_cv.notify_all();
    for (const auto& wf : factories) maybe_spawn_wf_worker(wf, teb);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* due = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    uint64_t apc = arg_at(tf, 2);
    uint64_t ctx = arg_at(tf, 3);
    bool resume = arg_at(tf, 4) != 0;
    int32_t period = static_cast<int32_t>(arg_at(tf, 5));
    auto* previous = reinterpret_cast<BOOLEAN*>(arg_at(tf, 6));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Timer, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (!due) return kStatusInvalidParameter2;
    if (period < 0) return kStatusInvalidParameter6;
    if (!readable_user_buffer(due, sizeof(*due))) return kStatusAccessViolation;
    if (previous && !writable_user_buffer(previous, sizeof(*previous)))
        return kStatusAccessViolation;
    (void)ctx;
    if (apc != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtSetTimer APC callback");
        return STATUS_NOT_IMPLEMENTED;
    }
    const int64_t due_val = *due;
    status = set_timer(obj, due_val, std::chrono::milliseconds(period), previous, tf.x[18]);
    if (status != STATUS_SUCCESS) return status;
    return resume ? kStatusTimerResumeIgnored : STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimer2(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* due = reinterpret_cast<const int64_t*>(arg_at(tf, 1));
    auto* period = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    auto* params = reinterpret_cast<const uint8_t*>(arg_at(tf, 3));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Timer, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (!due) return kStatusInvalidParameter2;
    if (!readable_user_buffer(due, sizeof(*due)) ||
        (period && !readable_user_buffer(period, sizeof(*period))))
        return kStatusAccessViolation;
    if (params) {
        if (!readable_user_buffer(params, 16)) return kStatusAccessViolation;
        uint32_t version = 0;
        int64_t no_wake_tolerance = 0;
        std::memcpy(&version, params, 4);
        std::memcpy(&no_wake_tolerance, params + 8, 8);
        if (version != 0 || no_wake_tolerance < -1) return kStatusInvalidParameter3;
    }
    const int64_t due_val = *due;
    const int64_t period_val = period ? *period : 0;
    if (period_val < 0) return kStatusInvalidParameter3;
    return set_timer(obj, due_val, timer_interval(static_cast<uint64_t>(period_val)),
        nullptr, tf.x[18]);
}

NTSTATUS sys_NtSetTimerEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* raw_info = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Timer, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (cls != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtSetTimerEx class");
        return kStatusInvalidInfoClass;
    }
    if (len != 48) return kStatusInfoLengthMismatch;
    if (reinterpret_cast<uintptr_t>(raw_info) & 3u) return kStatusDatatypeMisalignment;
    if (!readable_user_buffer(raw_info, 48)) return kStatusAccessViolation;
    int64_t due_val = 0;
    uint64_t apc_routine = 0;
    uint64_t timer_context = 0;
    uint64_t wake_context = 0;
    uint32_t period_ms = 0;
    uint32_t tolerable_delay = 0;
    uint64_t previous_ptr = 0;
    std::memcpy(&due_val, raw_info, 8);
    std::memcpy(&apc_routine, raw_info + 8, 8);
    std::memcpy(&timer_context, raw_info + 16, 8);
    std::memcpy(&wake_context, raw_info + 24, 8);
    std::memcpy(&period_ms, raw_info + 32, 4);
    std::memcpy(&tolerable_delay, raw_info + 36, 4);
    std::memcpy(&previous_ptr, raw_info + 40, 8);
    (void)timer_context;
    (void)tolerable_delay;
    if (period_ms > 0x7FFFFFFFu) return kStatusInvalidParameter3;
    auto* previous = reinterpret_cast<BOOLEAN*>(previous_ptr);
    if (previous && !writable_user_buffer(previous, sizeof(*previous)))
        return kStatusAccessViolation;
    if (apc_routine != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtSetTimerEx APC callback");
        return STATUS_NOT_IMPLEMENTED;
    }
    if (wake_context != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtSetTimerEx wake context");
        return STATUS_NOT_IMPLEMENTED;
    }
    return set_timer(obj, due_val, std::chrono::milliseconds(period_ms), previous, tf.x[18]);
}

NTSTATUS cancel_timer(HANDLE h, BOOLEAN* previous) {
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Timer, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (obj->timer2_compat && previous) return kStatusInvalidParameter2;
    if (previous && !writable_user_buffer(previous, sizeof(*previous)))
        return kStatusAccessViolation;
    std::lock_guard lock(g_sync_mu);
    refresh_timer_state_unlocked(obj);
    const BOOLEAN prev_state = obj->signaled ? 1 : 0;
    obj->timer_armed = false;
    forget_timer_unlocked(obj.get());
    if (previous) *previous = prev_state;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCancelTimer(TrapFrame& tf) {
    return cancel_timer(arg_at(tf, 0), reinterpret_cast<BOOLEAN*>(arg_at(tf, 1)));
}

NTSTATUS sys_NtCancelTimer2(TrapFrame& tf) {
    return cancel_timer(arg_at(tf, 0), nullptr);
}

NTSTATUS sys_NtQueryTimer(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto status = check_typed_handle(h, NtObjectType::Timer, obj, &access);
    if (status != STATUS_SUCCESS) return status;
    if (!(access & kAccessQuery)) return kStatusAccessDenied;
    if (cls != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQueryTimer class");
        return kStatusInvalidInfoClass;
    }
    if (len != 16) return kStatusInfoLengthMismatch;
    if (reinterpret_cast<uintptr_t>(buf) & 3u) return kStatusDatatypeMisalignment;
    if (!writable_user_buffer(buf, 16)) return kStatusAccessViolation;
    if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
        return kStatusAccessViolation;
    int64_t remaining = 0;
    uint8_t state = 0;
    {
        std::lock_guard lock(g_sync_mu);
        refresh_timer_state_unlocked(obj);
        state = obj->signaled ? 1 : 0;
        auto now = TimerClock::now();
        auto diff = obj->timer_deadline - now;
        auto ticks = std::chrono::duration_cast<std::chrono::nanoseconds>(diff).count() / 100;
        remaining = static_cast<int64_t>(ticks);
    }
    std::memcpy(buf, &remaining, 8);
    buf[8] = state;
    if (ret_len) *ret_len = 16;
    return STATUS_SUCCESS;
}

struct TimerResolutionState {
    ULONG minimum = 156250u;
    ULONG maximum = 5000u;
    ULONG current = 156250u;
    bool active = false;
};

std::mutex& timer_resolution_mutex() {
    static std::mutex mu;
    return mu;
}

TimerResolutionState& timer_resolution_state() {
    static TimerResolutionState state;
    return state;
}

NTSTATUS sys_NtQueryTimerResolution(TrapFrame& tf) {
    auto* minimum = reinterpret_cast<ULONG*>(arg_at(tf, 0));
    auto* maximum = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    auto* current = reinterpret_cast<ULONG*>(arg_at(tf, 2));
    if (!writable_user_buffer(minimum, sizeof(*minimum)) ||
        !writable_user_buffer(maximum, sizeof(*maximum)) ||
        !writable_user_buffer(current, sizeof(*current)))
        return kStatusAccessViolation;
    std::lock_guard lock(timer_resolution_mutex());
    auto& state = timer_resolution_state();
    *minimum = state.minimum;
    *maximum = state.maximum;
    *current = state.current;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetTimerResolution(TrapFrame& tf) {
    ULONG desired = static_cast<ULONG>(arg_at(tf, 0));
    BOOLEAN set_res = static_cast<BOOLEAN>(arg_at(tf, 1));
    auto* current = reinterpret_cast<ULONG*>(arg_at(tf, 2));
    if (!writable_user_buffer(current, sizeof(*current))) return kStatusAccessViolation;
    std::lock_guard lock(timer_resolution_mutex());
    auto& state = timer_resolution_state();
    if (set_res) {
        const ULONG clamped = desired < state.maximum ? state.maximum
            : (desired > state.minimum ? state.minimum : desired);
        state.active = true;
        state.current = std::min(state.current, clamped);
        *current = state.current;
        return STATUS_SUCCESS;
    }
    if (!state.active) {
        state.current = state.minimum;
        *current = state.current;
        return kStatusTimerResolutionNotSet;
    }
    state.active = false;
    state.current = state.minimum;
    *current = state.current;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWaitForSingleObject(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    const bool alertable = arg_at(tf, 1) != 0;
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 2));
    ULONG access = 0;
    auto obj = ObjectManager::instance().get(h, &access);
    if (!obj) return kStatusInvalidHandle;
    if (!is_waitable_type(obj->type)) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, static_cast<unsigned>(obj->type),
            "NtWaitForSingleObject object type");
        return kStatusObjectTypeMismatch;
    }
    auto access_status = check_sync_access(obj, access, kAccessSynchronize);
    if (access_status != STATUS_SUCCESS) return access_status;
    if (timeout_ptr && !readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr)))
        return kStatusAccessViolation;
    const uint32_t tid = static_cast<uint32_t>(::gettid());
    if (alertable && take_thread_alert(tid)) return kStatusAlerted;
    if (SyscallTable::instance().trace_enabled() && timeout_ptr) {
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

    if (obj->type == NtObjectType::Process)
        return wait_on_child_process(obj, timeout_ptr, alertable, tid);
    if (obj->type == NtObjectType::Thread && obj->owner_process)
        return wait_on_child_process(obj->owner_process, timeout_ptr, alertable, tid);
    if (obj->session_sync_id && (obj->type == NtObjectType::Event || SessionClient::instance().is_connected())) {
        auto try_acquire = [&]() {
            if (obj->type == NtObjectType::Event)
                return static_cast<SessionEvent&>(*obj).request(EventOp::Wait);
            return SessionClient::instance().sync_try_acquire(obj->session_sync_id)
                ? STATUS_WAIT_0 : kStatusTimeout;
        };
        NTSTATUS result = try_acquire();
        if (result != kStatusTimeout) return result;
        auto budget = compute_wait_budget(timeout_ptr);
        const bool infinite = !timeout_ptr;
        if (!infinite && budget <= std::chrono::nanoseconds::zero()) return kStatusTimeout;
        auto deadline = infinite ? TimerClock::time_point::max()
            : timer_after(TimerClock::now(), budget);
        for (;;) {
            if (alertable && take_thread_alert(tid)) return kStatusAlerted;
            result = try_acquire();
            if (result != kStatusTimeout) return result;
            auto now = TimerClock::now();
            if (!infinite && now >= deadline) return kStatusTimeout;
            auto nap = std::chrono::milliseconds(5);
            if (!infinite) {
                auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
                if (rem < nap) nap = rem;
                if (nap <= std::chrono::milliseconds(0)) nap = std::chrono::milliseconds(1);
            }
            std::this_thread::sleep_for(nap);
        }
    }

    const bool remote_thread = obj->type == NtObjectType::Thread &&
        !obj->owner_process && !obj->thread_is_local;
    std::unique_lock<std::mutex> lk(g_sync_mu);
    NTSTATUS wait_status = STATUS_WAIT_0;
    if (try_consume_object_unlocked(obj, &wait_status)) return wait_status;
    PulseWaiterGuard pulse_guard(obj);

    bool can_block = (g_spawned_threads.load(std::memory_order_acquire) > 0) ||
        timer_dispatcher().active() ||
        obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0 ||
        (obj->type == NtObjectType::Timer && obj->timer_armed) ||
        (obj->type == NtObjectType::Thread && obj->thread_is_local) ||
        remote_thread || SessionClient::instance().is_connected();
    auto budget = compute_wait_budget(timeout_ptr);
    const bool infinite = !timeout_ptr;
    if (infinite && !can_block) return kStatusTimeout;
    if (!infinite && budget <= std::chrono::nanoseconds::zero()) return kStatusTimeout;
    auto deadline = infinite ? TimerClock::time_point::max()
        : timer_after(TimerClock::now(), budget);
    for (;;) {
        if (alertable && take_thread_alert(tid)) return kStatusAlerted;
        if (take_pulsed_waiter(pulse_guard.id, obj.get())) return STATUS_WAIT_0;
        if (try_consume_object_unlocked(obj, &wait_status)) return wait_status;
        auto now = TimerClock::now();
        if (!infinite && now >= deadline) return kStatusTimeout;
        auto wake_at = deadline;
        if (obj->type == NtObjectType::Timer && obj->timer_armed && obj->event_wait_packets.empty()
            && obj->timer_deadline < wake_at) {
            wake_at = obj->timer_deadline;
        }
        if (remote_thread || alertable || SessionClient::instance().is_connected()) {
            auto poll_at = now + std::chrono::milliseconds(alertable ? 5 : 10);
            if (poll_at < wake_at) wake_at = poll_at;
        }
        if (wake_at == TimerClock::time_point::max()) g_sync_cv.wait(lk);
        else g_sync_cv.wait_until(lk, wake_at);
    }
}

NTSTATUS wait_session_events(const std::vector<std::shared_ptr<NtObject>>& objs, bool all,
    const int64_t* timeout_ptr, bool alertable, uint32_t tid) {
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
        ULONG local = static_cast<ULONG>(objs.size());
        for (ULONG i = 0; i < objs.size(); ++i) {
            const auto& obj = objs[i];
            if (obj->session_sync_id) {
                ids[count] = obj->session_sync_id;
                positions[count++] = i;
            } else if (all && !obj->signaled) {
                return kStatusTimeout;
            } else if (!all && obj->signaled) {
                local = i;
                break;
            }
        }
        if (count) {
            auto result = client.wait_events(ids, count, all, generation);
            if (result == kStatusTimeout) {
                if (all || local == objs.size()) return kStatusTimeout;
            } else {
                if (result < 0) return static_cast<NTSTATUS>(result);
                if (static_cast<ULONG>(result) >= count) return STATUS_UNSUCCESSFUL;
                if (!all) return static_cast<NTSTATUS>(STATUS_WAIT_0 + positions[result]);
            }
        }
        if (all) {
            NTSTATUS combined = STATUS_WAIT_0;
            for (auto& obj : objs) {
                if (!obj->session_sync_id) {
                    NTSTATUS st = STATUS_WAIT_0;
                    try_consume_object_unlocked(obj, &st);
                    if (st == kStatusAbandoned) combined = kStatusAbandoned;
                }
            }
            return combined;
        }
        if (local == objs.size()) return kStatusTimeout;
        NTSTATUS st = STATUS_WAIT_0;
        try_consume_object_unlocked(objs[local], &st);
        if (st == kStatusAbandoned)
            return static_cast<NTSTATUS>(STATUS_WAIT_0 + local + 0x80u);
        return static_cast<NTSTATUS>(STATUS_WAIT_0 + local);
    };

    auto budget = compute_wait_budget(timeout_ptr);
    const bool infinite = !timeout_ptr;
    auto deadline = infinite ? TimerClock::time_point::max()
        : timer_after(TimerClock::now(), budget);
    std::unique_lock lock(g_sync_mu);
    for (;;) {
        if (alertable && take_thread_alert(tid)) return kStatusAlerted;
        auto status = acquire();
        if (status != kStatusTimeout) return status;
        auto now = TimerClock::now();
        if (!infinite && now >= deadline) return kStatusTimeout;
        auto wake_at = deadline;
        if (infinite) wake_at = now + std::chrono::milliseconds(5);
        else if (now + std::chrono::milliseconds(5) < wake_at)
            wake_at = now + std::chrono::milliseconds(5);
        if (wake_at == TimerClock::time_point::max()) g_sync_cv.wait(lock);
        else g_sync_cv.wait_until(lock, wake_at);
    }
}

NTSTATUS sys_NtWaitForMultipleObjects(TrapFrame& tf) {
    ULONG count = static_cast<ULONG>(arg_at(tf, 0));
    auto* handles = reinterpret_cast<const HANDLE*>(arg_at(tf, 1));
    ULONG wait_type = static_cast<ULONG>(arg_at(tf, 2));
    const bool alertable = arg_at(tf, 3) != 0;
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    if (count == 0 || count > 64) return kStatusInvalidParameter1;
    if (wait_type > 1) return kStatusInvalidParameter3;
    if (!handles || !readable_user_buffer(handles, count * sizeof(*handles)) ||
        (timeout_ptr && !readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr))))
        return kStatusAccessViolation;

    std::vector<std::shared_ptr<NtObject>> objs(count);
    bool any_timer = false;
    bool any_alpc = false;
    bool any_child_proc = false;
    bool any_remote_thread = false;
    bool any_local_thread = false;
    for (ULONG i = 0; i < count; ++i) {
        ULONG access = 0;
        objs[i] = ObjectManager::instance().get(handles[i], &access);
        if (!objs[i]) return kStatusInvalidHandle;
        if (!is_waitable_type(objs[i]->type)) {
            static std::atomic<uint64_t> reported{0};
            report_unsupported_once(reported, static_cast<unsigned>(objs[i]->type),
                "NtWaitForMultipleObjects object type");
            return kStatusObjectTypeMismatch;
        }
        auto access_status = check_sync_access(objs[i], access, kAccessSynchronize);
        if (access_status != STATUS_SUCCESS) return access_status;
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
        if (objs[i]->type == NtObjectType::Thread && objs[i]->thread_is_local)
            any_local_thread = true;
        if (objs[i]->type == NtObjectType::Thread && !objs[i]->owner_process &&
            !objs[i]->thread_is_local)
            any_remote_thread = true;
    }
    if (wait_type == 0) {
        for (ULONG i = 0; i < count; ++i) {
            if (objs[i]->type == NtObjectType::IoCompletion) return kStatusInvalidHandle;
            for (ULONG j = 0; j < i; ++j) {
                if (objs[i].get() == objs[j].get()) return kStatusInvalidParameterMix;
            }
        }
    }

    const uint32_t tid = static_cast<uint32_t>(::gettid());
    if (alertable && take_thread_alert(tid)) return kStatusAlerted;

    if (std::any_of(objs.begin(), objs.end(), [](const auto& obj) { return obj->session_sync_id; }) &&
        std::all_of(objs.begin(), objs.end(), [](const auto& obj) { return obj->type == NtObjectType::Event; }))
        return wait_session_events(objs, wait_type == 0, timeout_ptr, alertable, tid);

    std::unique_lock<std::mutex> lk(g_sync_mu);
    std::unique_ptr<PulseWaiterGuard> pulse_guard;
    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (wait_type != 0 && pulse_guard && pulse_guard->id) {
            int pulsed = take_pulsed_waiter_index(pulse_guard->id, objs);
            if (pulsed >= 0) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + pulsed);
                return true;
            }
        }
        if (wait_type == 0) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Process && !poll_child_exited_unlocked(*o)) return false;
                if (o->type == NtObjectType::Thread && o->owner_process &&
                    !poll_child_exited_unlocked(*o->owner_process)) return false;
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if (o->type == NtObjectType::Thread && !o->owner_process &&
                    !o->thread_is_local && !poll_remote_thread_exited_unlocked(*o)) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Mutant && !mutant_ready_unlocked(o)) return false;
                if (o->type == NtObjectType::Pipe && !o->signaled) return false;
                if (o->type == NtObjectType::AlpcPort && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            NTSTATUS combined = STATUS_WAIT_0;
            for (ULONG i = 0; i < count; ++i) {
                NTSTATUS st = STATUS_WAIT_0;
                try_consume_object_unlocked(objs[i], &st);
                if (st == kStatusAbandoned) combined = kStatusAbandoned;
            }
            out_status = combined;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            NTSTATUS st = STATUS_WAIT_0;
            if (try_consume_object_unlocked(objs[i], &st)) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i +
                    (st == kStatusAbandoned ? 0x80u : 0u));
                return true;
            }
        }
        return false;
    };

    if (wait_type != 0) pulse_guard = std::make_unique<PulseWaiterGuard>(objs);
    NTSTATUS ready_status = STATUS_WAIT_0;
    if (check_ready(ready_status)) return ready_status;

    bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
        timer_dispatcher().active() || any_timer || any_alpc || any_child_proc ||
        any_remote_thread || any_local_thread || SessionClient::instance().is_connected();
    auto budget = compute_wait_budget(timeout_ptr);
    const bool infinite = !timeout_ptr;
    if (infinite && !can_block) return kStatusTimeout;
    if (!infinite && budget <= std::chrono::nanoseconds::zero()) return kStatusTimeout;
    auto deadline = infinite ? TimerClock::time_point::max()
        : timer_after(TimerClock::now(), budget);
    for (;;) {
        if (alertable && take_thread_alert(tid)) return kStatusAlerted;
        if (check_ready(ready_status)) return ready_status;
        auto now = TimerClock::now();
        if (!infinite && now >= deadline) return kStatusTimeout;
        auto wake_at = deadline;
        if (any_timer) {
            for (auto& o : objs) {
                if (o->type == NtObjectType::Timer && o->timer_armed &&
                    o->event_wait_packets.empty() && o->timer_deadline < wake_at)
                    wake_at = o->timer_deadline;
            }
        }
        if (any_remote_thread || alertable || SessionClient::instance().is_connected()) {
            auto poll_at = now + std::chrono::milliseconds(alertable ? 5 : 10);
            if (poll_at < wake_at) wake_at = poll_at;
        }
        if (wake_at == TimerClock::time_point::max()) g_sync_cv.wait(lk);
        else g_sync_cv.wait_until(lk, wake_at);
    }
}

NTSTATUS sys_NtCreateIoCompletion(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::IoCompletion,
        static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    std::lock_guard serial(session_wait_mu);
    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::IoCompletion, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }
    auto obj = std::make_shared<CompletionOwner>();
    obj->type = NtObjectType::IoCompletion;
    obj->name = oa.full_name.empty() ? "\\IoCompletion" : oa.full_name;
    obj->signaled = false;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenIoCompletion(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::IoCompletion,
        static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), true);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (oa.full_name.empty()) return kStatusObjectNameNotFound;
    auto existing = ObjectManager::instance().find_named(oa.full_name, NtObjectType::IoCompletion);
    if (!existing) {
        if (find_named_other_type(oa.full_name, NtObjectType::IoCompletion, false))
            return kStatusObjectTypeMismatch;
        return kStatusObjectNameNotFound;
    }
    *out_h = ObjectManager::instance().insert(existing, access);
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::IoCompletion, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    post_io_completion(obj, {key, apc, status, info}, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetIoCompletionEx(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    uint64_t key = arg_at(tf, 2);
    uint64_t apc = arg_at(tf, 3);
    NTSTATUS status = static_cast<NTSTATUS>(arg_at(tf, 4));
    uint64_t info = arg_at(tf, 5);
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::IoCompletion, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    post_io_completion(obj, {key, apc, status, info}, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRemoveIoCompletion(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    auto* out_key = reinterpret_cast<uint64_t*>(arg_at(tf, 1));
    auto* out_apc = reinterpret_cast<uint64_t*>(arg_at(tf, 2));
    auto* out_ios = reinterpret_cast<IO_STATUS_BLOCK*>(arg_at(tf, 3));
    auto* timeout_ptr = reinterpret_cast<const int64_t*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::IoCompletion, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if ((out_key && !writable_user_buffer(out_key, sizeof(*out_key))) ||
        (out_apc && !writable_user_buffer(out_apc, sizeof(*out_apc))) ||
        (out_ios && !writable_user_buffer(out_ios, sizeof(*out_ios))) ||
        (timeout_ptr && !readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr))))
        return kStatusAccessViolation;

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
            obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0;
        auto budget = compute_wait_budget(timeout_ptr);
        const bool infinite = !timeout_ptr;
        if (infinite && can_block) {
            g_sync_cv.wait(lk, [&]() { return !obj->iocp_queue.empty(); });
        } else if (!infinite && budget > std::chrono::nanoseconds::zero()) {
            auto deadline = timer_after(TimerClock::now(), budget);
            g_sync_cv.wait_until(lk, deadline, [&]() { return !obj->iocp_queue.empty(); });
        }
        if (obj->iocp_queue.empty()) {
            obj->signaled = false;
            return kStatusTimeout;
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
    const bool alertable = arg_at(tf, 5) != 0;
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::IoCompletion, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & kAccessModify)) return kStatusAccessDenied;
    if (max_count == 0) return kStatusInvalidParameter;
    if (!entries || !num_removed) return kStatusAccessViolation;
    const size_t entries_bytes = static_cast<size_t>(max_count) * sizeof(GuestFileIoCompletionInfo);
    if (!writable_user_buffer(entries, entries_bytes) ||
        !writable_user_buffer(num_removed, sizeof(*num_removed)) ||
        (timeout_ptr && !readable_user_buffer(timeout_ptr, sizeof(*timeout_ptr))))
        return kStatusAccessViolation;
    const uint32_t tid = static_cast<uint32_t>(::gettid());
    if (alertable && take_thread_alert(tid)) return kStatusAlerted;

    std::unique_lock<std::mutex> lk(g_sync_mu);
    if (obj->iocp_queue.empty()) {
        bool can_block = g_spawned_threads.load(std::memory_order_acquire) > 0 ||
            obj->iocp_alpc_sources != 0 || obj->iocp_wait_sources != 0 || obj->pending_io != 0;
        auto budget = compute_wait_budget(timeout_ptr);
        const bool infinite = !timeout_ptr;
        auto deadline = infinite ? TimerClock::time_point::max()
            : timer_after(TimerClock::now(), budget);
        while (obj->iocp_queue.empty()) {
            if (alertable && take_thread_alert(tid)) return kStatusAlerted;
            auto now = TimerClock::now();
            if (!infinite && (budget <= std::chrono::nanoseconds::zero() || now >= deadline))
                break;
            if (infinite && !can_block) break;
            auto wake_at = deadline;
            if (infinite) wake_at = now + std::chrono::milliseconds(5);
            else if (alertable && now + std::chrono::milliseconds(5) < wake_at)
                wake_at = now + std::chrono::milliseconds(5);
            if (wake_at == TimerClock::time_point::max()) g_sync_cv.wait(lk);
            else g_sync_cv.wait_until(lk, wake_at);
        }
        if (obj->iocp_queue.empty()) {
            *num_removed = 0;
            obj->signaled = false;
            return kStatusTimeout;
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::IoCompletion, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (cls != 0) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQueryIoCompletion class");
        return kStatusInvalidInfoClass;
    }
    if (len != 4) return kStatusInfoLengthMismatch;
    if (!(access & kAccessQuery)) return kStatusAccessDenied;
    if (!writable_user_buffer(buf, sizeof(*buf)) ||
        (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))))
        return kStatusAccessViolation;
    uint32_t depth = 0;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        depth = static_cast<uint32_t>(obj->iocp_queue.size());
    }
    *buf = depth;
    if (ret_len) *ret_len = 4;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWaitCompletionPacket(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::WaitCompletionPacket,
        static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(
                oa.full_name, NtObjectType::WaitCompletionPacket)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::WaitCompletionPacket, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }
    auto obj = std::make_shared<WaitPacket>();
    obj->type = NtObjectType::WaitCompletionPacket;
    obj->name = oa.full_name.empty() ? "\\WaitCompletionPacket" : oa.full_name;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAssociateWaitCompletionPacket(TrapFrame& tf) {
    std::unique_lock serial(session_wait_mu);
    auto& manager = ObjectManager::instance();
    ULONG access = 0;
    auto packet = manager.get(arg_at(tf, 0), &access);
    if (!packet) return kStatusInvalidHandle;
    if (packet->type != NtObjectType::WaitCompletionPacket) return kStatusObjectTypeMismatch;
    if (!(access & 1)) return kStatusAccessDenied;
    auto queue = manager.get(arg_at(tf, 1));
    if (!queue) return kStatusInvalidHandle;
    if (queue->type != NtObjectType::IoCompletion) return kStatusObjectTypeMismatch;
    ULONG target_access = 0;
    auto event = manager.get(arg_at(tf, 2), &target_access);
    if (!event) return kStatusInvalidHandle;
    auto* already = reinterpret_cast<BOOLEAN*>(arg_at(tf, 7));

    const bool event_target = event->type == NtObjectType::Event;
    const bool thread_target = event->type == NtObjectType::Thread && event->thread_is_local;
    const bool timer_target = event->type == NtObjectType::Timer;
    const bool process_target = event->type == NtObjectType::Process;
    const bool alpc_target = event->type == NtObjectType::AlpcPort;
    if (!event_target && !thread_target && !timer_target && !process_target && !alpc_target) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, static_cast<unsigned>(event->type),
            "NtAssociateWaitCompletionPacket target type");
        return kStatusObjectTypeMismatch;
    }
    const bool remote = event_target && event->session_sync_id;
    constexpr ULONG wait_access = 0x00100000u | 0x20000000u | 0x10000000u;
    if (remote && !(target_access & wait_access)) return kStatusAccessDenied;
    if (!remote && (event_target || timer_target)) {
        auto access_status = check_sync_access(event, target_access, kAccessSynchronize);
        if (access_status != STATUS_SUCCESS) return access_status;
    }
    if (already && !writable_user_buffer(already, sizeof(*already)))
        return kStatusAccessViolation;

    auto wait = std::static_pointer_cast<WaitPacket>(packet);
    std::shared_ptr<NtObject> wf;
    {
        std::unique_lock lock(g_sync_mu);
        if (wait->closed) return kStatusInvalidHandle;
        if (wait->state != WaitPacketState::Idle && wait->queue.expired()) {
            uint64_t old_ep = wait->alpc_endpoint;
            uint64_t old_assoc = wait->association;
            wait->alpc_endpoint = 0;
            wait->association = 0;
            lock.unlock();
            disarm_session(*wait, true);
            if (old_ep)
                SessionClient::instance().alpc_cancel_wait(old_ep, old_assoc, wait.get());
            lock.lock();
            unlink_wait_packet(*wait);
        }
        if (wait->state != WaitPacketState::Idle) return kStatusInvalidParameter;
        if (timer_target) {
            refresh_timer_state_unlocked(event);
            if (!event->signaled && event->timer_armed && !timer_dispatcher().watch(event))
                return STATUS_NO_MEMORY;
        }
        bool ready = !alpc_target && (thread_target ? event->thread_completion_observed :
            process_target ? poll_child_exited_unlocked(*event) : event->signaled);
        if (process_target && !ready && !timer_dispatcher().watch_process(event))
            return STATUS_NO_MEMORY;
        if (remote) {
            auto token = next_wait_token++;
            if (!token) token = next_wait_token++;
            const auto generation = static_cast<SessionEvent&>(*event).generation;
            lock.unlock();
            auto result = SessionClient::instance().arm_wait(
                event->session_sync_id, generation, token, ready);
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
        uint64_t association = 0;
        if (remote_alpc) {
            const auto key = arg_at(tf, 3);
            const auto apc = arg_at(tf, 4);
            const auto st = static_cast<NTSTATUS>(arg_at(tf, 5));
            const auto info = arg_at(tf, 6);
            association = next_wait_association++;
            if (!association) association = next_wait_association++;
            wait->association = association;
            wait->alpc_endpoint = alpc_ep;
            lock.unlock();
            auto result = SessionClient::instance().alpc_associate_wait(
                alpc_ep, alpc_gen, queue, wait, association, key, apc, st, info);
            if (result != STATUS_SUCCESS) {
                lock.lock();
                wait->association = 0;
                wait->alpc_endpoint = 0;
                return result;
            }
            lock.lock();
            std::erase_if(queue->iocp_alpc_wait_packets, [&](const std::weak_ptr<NtObject>& entry) {
                auto obj = entry.lock();
                return !obj || obj.get() == wait.get();
            });
            queue->iocp_alpc_wait_packets.push_back(wait);
        }
        wait->state = WaitPacketState::Armed;
        wait->queue = queue;
        wait->event = event;
        wait->values = {arg_at(tf, 3), arg_at(tf, 4), static_cast<NTSTATUS>(arg_at(tf, 5)), arg_at(tf, 6)};
        ++queue->iocp_wait_sources;
        if (already) *already = ready ? 1 : 0;
        if (ready) {
            enqueue_wait_packet(wait, *queue);
            if (!remote && !thread_target && !alpc_target && !process_target && !event->manual_reset)
                event->signaled = false;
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
    if (!packet) return kStatusInvalidHandle;
    if (packet->type != NtObjectType::WaitCompletionPacket) return kStatusObjectTypeMismatch;
    if (!(access & 1)) return kStatusAccessDenied;
    const uint64_t raw_flags = arg_at(tf, 1);
    if (raw_flags & ~uint64_t{1}) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtCancelWaitCompletionPacket flags");
        return kStatusInvalidParameter;
    }
    auto& wait = static_cast<WaitPacket&>(*packet);
    std::unique_lock serial(session_wait_mu);
    const bool remove = (raw_flags & 1u) != 0;
    if (!disarm_session(wait, remove)) {
        serial.unlock();
        dispatch_session_waits();
        return kStatusPending;
    }
    uint64_t alpc_ep = 0;
    uint64_t alpc_assoc = 0;
    {
        std::unique_lock lock(g_sync_mu);
        if (wait.closed) return kStatusInvalidHandle;
        if (wait.state != WaitPacketState::Idle && wait.queue.expired()) {
            alpc_ep = wait.alpc_endpoint;
            alpc_assoc = wait.association;
            wait.alpc_endpoint = 0;
            wait.association = 0;
            unlink_wait_packet(wait);
            lock.unlock();
            if (alpc_ep)
                SessionClient::instance().alpc_cancel_wait(alpc_ep, alpc_assoc, &wait);
            return kStatusCancelled;
        }
        if (wait.state == WaitPacketState::Idle) return kStatusCancelled;
        if (wait.state == WaitPacketState::Queued && !remove) return kStatusPending;
        alpc_ep = wait.alpc_endpoint;
        alpc_assoc = wait.association;
        wait.alpc_endpoint = 0;
        wait.association = 0;
        unlink_wait_packet(wait);
    }
    if (alpc_ep)
        SessionClient::instance().alpc_cancel_wait(alpc_ep, alpc_assoc, &wait);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAllocateReserveObject(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const uint64_t reserve_type = arg_at(tf, 2);
    if (reserve_type > 1) return kStatusInvalidParameter;
    auto oa = parse_sync_obj_attr(arg_at(tf, 1), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(
                oa.full_name, NtObjectType::ReserveObject)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, 0x001F0003u);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::ReserveObject, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }
    auto obj = std::make_shared<NtObject>();
    obj->type = NtObjectType::ReserveObject;
    obj->name = oa.full_name.empty() ? "\\ReserveObject" : oa.full_name;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);
    *out_h = ObjectManager::instance().insert(std::move(obj),
        map_sync_access(NtObjectType::ReserveObject, 0x001F0003u));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWorkerFactory(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return kStatusAccessViolation;
    const ULONG access = map_sync_access(NtObjectType::WorkerFactory,
        static_cast<ULONG>(arg_at(tf, 1)));
    auto oa = parse_sync_obj_attr(arg_at(tf, 2), false);
    if (oa.status != STATUS_SUCCESS) return oa.status;
    HANDLE iocp_h = arg_at(tf, 3);
    HANDLE proc_h = arg_at(tf, 4);
    uint64_t start_routine = arg_at(tf, 5);
    uint64_t start_parameter = arg_at(tf, 6);
    uint32_t max_threads = static_cast<uint32_t>(arg_at(tf, 7));
    uint64_t stack_reserve = arg_at(tf, 8);
    uint64_t stack_commit = arg_at(tf, 9);

    std::shared_ptr<NtObject> iocp;
    if (iocp_h != 0) {
        iocp = ObjectManager::instance().get(iocp_h);
        if (!iocp) return kStatusInvalidHandle;
        if (iocp->type != NtObjectType::IoCompletion) return kStatusObjectTypeMismatch;
    }
    if (!oa.full_name.empty()) {
        if (auto existing = ObjectManager::instance().find_named(
                oa.full_name, NtObjectType::WorkerFactory)) {
            if ((oa.attributes & kObjOpenIf) != 0) {
                *out_h = ObjectManager::instance().insert(existing, access);
                return kStatusObjectNameExists;
            }
            return kStatusObjectNameCollision;
        }
        if (find_named_other_type(oa.full_name, NtObjectType::WorkerFactory, false)) {
            if ((oa.attributes & kObjOpenIf) != 0) return kStatusObjectTypeMismatch;
            return kStatusObjectNameCollision;
        }
    }

    auto obj = std::make_shared<CompletionOwner>();
    obj->type = NtObjectType::WorkerFactory;
    obj->name = oa.full_name.empty() ? "\\WorkerFactory" : oa.full_name;
    obj->wf_process_handle = proc_h;
    obj->wf_start_routine = start_routine;
    obj->wf_start_parameter = start_parameter;
    obj->wf_max_threads = (max_threads > 0) ? max_threads : 32u;
    obj->wf_stack_reserve = stack_reserve;
    obj->wf_stack_commit = stack_commit;
    if (!oa.full_name.empty()) ObjectManager::instance().register_named(oa.full_name, obj);

    std::lock_guard serial(session_wait_mu);
    if (iocp) {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        obj->wf_iocp = iocp;
        iocp->iocp_worker_factory = obj;
    }
    *out_h = ObjectManager::instance().insert(std::move(obj), access);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x4u)) return kStatusAccessDenied;

    if (cls == 4 || cls == 5 || cls == 6 || cls == 9) {
        if (len != sizeof(uint32_t)) return kStatusInfoLengthMismatch;
        if (!buf || !readable_user_buffer(buf, sizeof(uint32_t)))
            return kStatusAccessViolation;
        uint32_t val = 0;
        std::memcpy(&val, buf, sizeof(val));
        if (SyscallTable::instance().trace_enabled())
            std::fprintf(stderr, "    [WF] set cls=%u val=0x%x (handle=0x%llx)\n",
                cls, val, static_cast<unsigned long long>(h));
        if (cls == 9) {
            if (val == 0 || val == 2) {
                obj->wf_callback_type = val;
                return STATUS_SUCCESS;
            }
            static std::atomic<uint64_t> reported_callback{0};
            const uint64_t bit = uint64_t{1} << (val < 63 ? val : 63);
            if (!(reported_callback.fetch_or(bit) & bit))
                std::fprintf(stderr, "[ntkernel] NtSetInformationWorkerFactory callback type %u not implemented\n", val);
            return STATUS_NOT_IMPLEMENTED;
        }
        if (cls == 4) obj->wf_min_threads = val;
        else if (cls == 5) obj->wf_max_threads = val;
        else obj->wf_paused = (val != 0);
        return STATUS_SUCCESS;
    }
    if (cls == 2) {
        if (len != sizeof(uint64_t)) return kStatusInfoLengthMismatch;
        if (!buf || !readable_user_buffer(buf, sizeof(uint64_t)))
            return kStatusAccessViolation;
        std::memcpy(&obj->wf_idle_timeout, buf, sizeof(uint64_t));
        return STATUS_SUCCESS;
    }
    if (cls == 3 || cls == 13 || cls == 14) {
        if (len != sizeof(uint32_t)) return kStatusInfoLengthMismatch;
        if (!buf || !readable_user_buffer(buf, sizeof(uint32_t)))
            return kStatusAccessViolation;
        uint32_t val = 0;
        std::memcpy(&val, buf, sizeof(uint32_t));
        if (cls == 3) obj->wf_binding_count = val;
        else if (cls == 13) obj->wf_flags = val;
        else obj->wf_soft_max_threads = val;
        return STATUS_SUCCESS;
    }
    if (cls >= 8 && cls <= 15) {
        static std::atomic<uint64_t> reported_valid{0};
        const uint64_t bit = uint64_t{1} << cls;
        if (!(reported_valid.fetch_or(bit) & bit))
            std::fprintf(stderr, "[ntkernel] NtSetInformationWorkerFactory class %u not implemented\n", cls);
        return STATUS_NOT_IMPLEMENTED;
    }
    static std::atomic<uint64_t> reported_invalid{0};
    const uint64_t bit = uint64_t{1} << (cls < 63 ? cls : 63);
    if (!(reported_invalid.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtSetInformationWorkerFactory class %u not implemented\n", cls);
    return kStatusInvalidInfoClass;
}

NTSTATUS sys_NtQueryInformationWorkerFactory(TrapFrame& tf) {
    HANDLE h = arg_at(tf, 0);
    ULONG cls = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(h, NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x8u)) return kStatusAccessDenied;
    if (cls != 7) {
        static std::atomic<uint64_t> reported{0};
        report_unsupported_once(reported, 0, "NtQueryInformationWorkerFactory class");
        return kStatusInvalidInfoClass;
    }
    if (!writable_user_buffer(buf, 0x78) ||
        (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len))))
        return kStatusAccessViolation;
    if (len < 0x78) return kStatusInfoLengthMismatch;
    if (!writable_user_buffer(buf, len)) return kStatusAccessViolation;

    std::memset(buf, 0, len);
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
    if (ret_len) *ret_len = len;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtReleaseWorkerFactoryWorker(TrapFrame& tf) {
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(arg_at(tf, 0), NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x1u)) return kStatusAccessDenied;
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        ++obj->wf_pending_releases;
    }
    g_sync_cv.notify_one();
    maybe_spawn_wf_worker(obj, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtWorkerFactoryWorkerReady(TrapFrame& tf) {
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(arg_at(tf, 0), NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x10u)) return kStatusAccessDenied;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtShutdownWorkerFactory(TrapFrame& tf) {
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(arg_at(tf, 0), NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x20u)) return kStatusAccessDenied;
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
    std::shared_ptr<NtObject> obj;
    ULONG access = 0;
    auto check = check_typed_handle(arg_at(tf, 0), NtObjectType::WorkerFactory, obj, &access);
    if (check != STATUS_SUCCESS) return check;
    if (!(access & 0x2u)) return kStatusAccessDenied;
    auto* packets = reinterpret_cast<GuestFileIoCompletionInfo*>(arg_at(tf, 1));
    ULONG max_count = static_cast<ULONG>(arg_at(tf, 2));
    auto* returned_ptr = reinterpret_cast<ULONG*>(arg_at(tf, 3));
    if (max_count == 0) return kStatusInvalidParameter;
    if (!packets || !returned_ptr) return kStatusAccessViolation;
    if (!writable_user_buffer(packets,
            static_cast<size_t>(max_count) * sizeof(GuestFileIoCompletionInfo)) ||
        !writable_user_buffer(returned_ptr, sizeof(*returned_ptr)))
        return kStatusAccessViolation;

    GuestDeferredWork deferred{};
    const auto deferred_ptr = reinterpret_cast<const void*>(arg_at(tf, 4));
    if (deferred_ptr) {
        if (!readable_user_buffer(deferred_ptr, sizeof(deferred))) return kStatusAccessViolation;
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
REGISTER_NT_SYSCALL(NtQueryMutant, 0xFFFF, sys_NtQueryMutant);
REGISTER_NT_SYSCALL(NtQuerySemaphore, 0xFFFF, sys_NtQuerySemaphore);
REGISTER_NT_SYSCALL(NtQueryTimer, 0xFFFF, sys_NtQueryTimer);
REGISTER_NT_SYSCALL(NtQueryTimerResolution, 0xFFFF, sys_NtQueryTimerResolution);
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

void alpc_detach_wait_packet(uint64_t endpoint, uint64_t association,
    const std::shared_ptr<NtObject>& packet) {
    if (!packet || packet->type != NtObjectType::WaitCompletionPacket) return;
    std::lock_guard serial(session_wait_mu);
    std::lock_guard lock(g_sync_mu);
    auto& wait = static_cast<WaitPacket&>(*packet);
    if (wait.state == WaitPacketState::Idle || wait.alpc_endpoint != endpoint ||
        wait.association != association) return;
    wait.alpc_endpoint = 0;
    wait.association = 0;
    unlink_wait_packet(wait);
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
    bool stored = true;
    {
        std::unique_lock<std::mutex> serial(session_wait_mu, std::defer_lock);
        if (packet.wait_packet) serial.lock();
        std::lock_guard lock(g_sync_mu);
        if (packet.wait_packet) {
            auto wait = std::static_pointer_cast<WaitPacket>(packet.wait_packet);
            if (wait->closed || wait->state != WaitPacketState::Armed ||
                wait->association != packet.wait_association ||
                wait->queue.lock().get() != queue.get()) {
                stored = false;
            } else {
                wait->state = WaitPacketState::Queued;
                wait->event.reset();
                wait->alpc_endpoint = 0;
                wait->association = 0;
                if (queue->iocp_wait_sources) --queue->iocp_wait_sources;
                queue->iocp_queue.push_back(std::move(packet));
                queue->signaled = true;
                wf = queue->iocp_worker_factory.lock();
            }
        } else {
            queue->iocp_queue.push_back(std::move(packet));
            queue->signaled = true;
            wf = queue->iocp_worker_factory.lock();
        }
    }
    if (!stored) return;
    g_sync_cv.notify_all();
    maybe_spawn_wf_worker(wf, teb);
}

bool signal_local_event(const std::shared_ptr<NtObject>& event, uint64_t teb, LONG* previous) {
    return change_local_event(event, false, teb, previous);
}

NTSTATUS signal_sync_event(const std::shared_ptr<NtObject>& event, uint64_t teb) {
    if (!event || event->type != NtObjectType::Event) return STATUS_INVALID_HANDLE;
    if (event->session_sync_id)
        return static_cast<SessionEvent&>(*event).signal(EventOp::Set, nullptr);
    return signal_local_event(event, teb) ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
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
    const int tid = static_cast<int>(::gettid());
    {
        std::lock_guard<std::mutex> lk(g_sync_mu);
        for (auto it = g_local_mutants.begin(); it != g_local_mutants.end();) {
            auto local = it->second.lock();
            if (!local) {
                it = g_local_mutants.erase(it);
                continue;
            }
            if (local->recursion > 0 && local->owner_tid == tid) {
                local->owner_pid = 0;
                local->owner_tid = 0;
                local->recursion = 0;
                local->abandoned = true;
                local->signaled = true;
            }
            ++it;
        }
    }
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
    g_sync_cv.notify_all();
}

namespace {
NTSTATUS wait_for_objects_impl(const std::vector<std::shared_ptr<NtObject>>& objs,
    bool wait_all, uint32_t timeout_ms) {
    const ULONG count = static_cast<ULONG>(objs.size());
    std::unique_lock<std::mutex> lk(g_sync_mu);
    std::unique_ptr<PulseWaiterGuard> pulse_guard;
    auto check_ready = [&](NTSTATUS& out_status) -> bool {
        if (!wait_all && pulse_guard && pulse_guard->id) {
            int pulsed = take_pulsed_waiter_index(pulse_guard->id, objs);
            if (pulsed >= 0) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + pulsed);
                return true;
            }
        }
        if (wait_all) {
            for (ULONG i = 0; i < count; ++i) {
                auto& o = objs[i];
                if (o->type == NtObjectType::Timer) refresh_timer_state_unlocked(o);
                if (o->type == NtObjectType::Process && !poll_child_exited_unlocked(*o)) return false;
                if (o->type == NtObjectType::Thread && o->owner_process &&
                    !poll_child_exited_unlocked(*o->owner_process)) return false;
                if (o->type == NtObjectType::Thread && o->thread_is_local && !o->thread_exited) return false;
                if (o->type == NtObjectType::Thread && !o->owner_process &&
                    !o->thread_is_local && !poll_remote_thread_exited_unlocked(*o)) return false;
                if ((o->type == NtObjectType::Event || o->type == NtObjectType::Timer) && !o->signaled) return false;
                if (o->type == NtObjectType::Mutant && !mutant_ready_unlocked(o)) return false;
                if (o->type == NtObjectType::Pipe && !o->signaled) return false;
                if (o->type == NtObjectType::AlpcPort && !o->signaled) return false;
                if (o->type == NtObjectType::Semaphore && o->sem_count <= 0) return false;
                if (o->type == NtObjectType::IoCompletion && !o->signaled && o->iocp_queue.empty()) return false;
            }
            NTSTATUS combined = STATUS_WAIT_0;
            for (ULONG i = 0; i < count; ++i) {
                NTSTATUS st = STATUS_WAIT_0;
                if (!try_consume_object_unlocked(objs[i], &st)) return false;
                if (st == kStatusAbandoned) combined = kStatusAbandoned;
            }
            out_status = combined;
            return true;
        }
        for (ULONG i = 0; i < count; ++i) {
            NTSTATUS st = STATUS_WAIT_0;
            if (try_consume_object_unlocked(objs[i], &st)) {
                out_status = static_cast<NTSTATUS>(STATUS_WAIT_0 + i +
                    (st == kStatusAbandoned ? 0x80u : 0u));
                return true;
            }
        }
        return false;
    };

    if (!wait_all) pulse_guard = std::make_unique<PulseWaiterGuard>(objs);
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
}

NTSTATUS wait_for_objects_timeout_ms(ULONG count, const HANDLE* handles,
    bool wait_all, uint32_t timeout_ms) {
    if (count == 0 || count > 64 || !handles) return STATUS_INVALID_PARAMETER;
    std::vector<std::shared_ptr<NtObject>> objs(count);
    for (ULONG i = 0; i < count; ++i) {
        objs[i] = ObjectManager::instance().get(handles[i]);
        if (!objs[i]) return STATUS_INVALID_HANDLE;
    }
    return wait_for_objects_impl(objs, wait_all, timeout_ms);
}

NTSTATUS wait_for_objects_timeout_ms(ULONG count,
    const std::shared_ptr<NtObject>* objects, bool wait_all,
    uint32_t timeout_ms) {
    if (count == 0 || count > 64 || !objects) return STATUS_INVALID_PARAMETER;
    std::vector<std::shared_ptr<NtObject>> objs(objects, objects + count);
    for (const auto& o : objs) {
        if (!o) return STATUS_INVALID_HANDLE;
    }
    return wait_for_objects_impl(objs, wait_all, timeout_ms);
}

void link_syscalls_sync() {}
}
