#include "ntkernel/object.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/vm.hpp"

#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace ntkernel {
namespace {
std::mutex wnf_mutex;
std::shared_ptr<NtObject> wnf_event;

struct State {
    uint64_t id = 0;
    uint64_t ready = 0;
    ULONG stamp = 0;
    bool active = false;
    bool delivered = false;
    std::vector<uint8_t> data;
};

struct NameMetadata {
    ULONG maximum;
    ULONG scope = 0;
    bool has_type = false;
    uint8_t type[16]{};
};

struct Delivery {
    uint64_t id;
    uint64_t name;
    ULONG stamp;
    ULONG size;
    ULONG mask;
    uint8_t type[16];
    ULONG offset;
};
static_assert(sizeof(Delivery) == 48);

uint64_t last_id = 0;
uint64_t next_order = 0;
uint64_t next_temp_tag = 1;
std::unordered_map<uint64_t, State> states;
std::unordered_map<uint64_t, NameMetadata> created_names;

template<class T> T read(const void* p) {
    T value;
    std::memcpy(&value, p, sizeof(value));
    return value;
}

ULONG map_wnf_generic(ULONG mask) {
    ULONG mapped = mask;
    if (mask & 0x80000000u) mapped |= 0x00020001u;
    if (mask & 0x40000000u) mapped |= 0x00020002u;
    if (mask & 0x10000000u) mapped |= 0x000F0003u;
    return mapped & ~0xF0000000u;
}

NTSTATUS public_access(const char* operation, uint64_t name, ULONG desired, ULONG& maximum,
    bool* created = nullptr, bool* has_type = nullptr, uint8_t* type_out = nullptr) {
    if (has_type) *has_type = false;
    const auto unsupported = [&](const char* reason) {
        std::fprintf(stderr, "[WNF] %s unsupported state=0x%llx access=0x%x reason=%s\n",
            operation, static_cast<unsigned long long>(name), desired, reason);
        return STATUS_NOT_SUPPORTED;
    };
    {
        std::lock_guard lock(wnf_mutex);
        auto it = created_names.find(name);
        if (created) *created = it != created_names.end();
        if (it != created_names.end()) {
            maximum = it->second.maximum;
            return STATUS_SUCCESS;
        }
    }
    // Nonpersistent well-known names
    constexpr uint64_t key = 0x41C64E6DA3BC0074ULL;
    const auto decoded = name ^ key;
    if ((decoded & 0x43F) != 1 || ((decoded >> 6) & 15) > 1)
        return unsupported("name lifetime, scope or persistence");

    auto& reg = RegistryManager::instance();
    uint32_t hive = 0, cell = 0;
    RegistryValue value;
    if (!reg.open_key(0, 0, R"(\Registry\Machine\System\Select)", hive, cell) ||
        !reg.query_value(hive, cell, "Current", value) ||
        value.type != 4 || value.data.size() != sizeof(ULONG)) return unsupported("Select Current metadata");
    const auto current = read<ULONG>(value.data.data());
    if (!current || current > 999) return unsupported("Select Current value");
    char path[80], field[17];
    std::snprintf(path, sizeof(path), R"(\Registry\Machine\System\ControlSet%03u\Control\Notifications)", current);
    std::snprintf(field, sizeof(field), "%016llX", static_cast<unsigned long long>(name));
    if (!reg.open_key(0, 0, path, hive, cell)) return unsupported("Notifications key");
    if (!reg.query_value(hive, cell, field, value)) return STATUS_OBJECT_NAME_NOT_FOUND;

    const auto* sd = value.data.data();
    const auto size = value.data.size();
    if (value.type != 3 || size < 32) return unsupported("notification security descriptor layout");
    const ULONG rev_ctrl = read<ULONG>(sd);
    if ((rev_ctrl != 0x80040001u && rev_ctrl != 0x80140001u) ||
        read<uint64_t>(sd + 4))
        return unsupported("notification security descriptor layout");
    const ULONG sacl_off = read<ULONG>(sd + 12);
    const ULONG dacl_off = read<ULONG>(sd + 16);
    size_t sd_end = 20;
    size_t sacl_end = 0;
    if (rev_ctrl & 0x00100000u) {
        if (sacl_off < 20 || sacl_off + 8 > size || read<USHORT>(sd + sacl_off) != 2)
            return unsupported("notification SACL layout");
        const ULONG sacl_len = read<USHORT>(sd + sacl_off + 2);
        if (sacl_len < 8 || sacl_off + sacl_len > size)
            return unsupported("notification SACL bounds");
        sacl_end = sacl_off + sacl_len;
        if (sacl_end > sd_end) sd_end = sacl_end;
    } else if (sacl_off != 0) {
        return unsupported("notification security descriptor layout");
    }
    if (dacl_off < 20 || dacl_off + 8 > size || read<USHORT>(sd + dacl_off) != 2)
        return unsupported("notification security descriptor layout");
    const ULONG dacl_len = read<USHORT>(sd + dacl_off + 2);
    if (dacl_len < 8 || dacl_off + dacl_len > size)
        return unsupported("notification security descriptor layout");
    const size_t end = dacl_off + dacl_len;
    if (sacl_end && !(sacl_end <= dacl_off || end <= sacl_off))
        return unsupported("notification ACL overlap");
    if (end > sd_end) sd_end = end;
    const size_t trailer = size - sd_end;
    if (trailer != 4 && trailer != 20)
        return unsupported("notification security descriptor layout");
    const auto count = read<USHORT>(sd + dacl_off + 4);
    size_t pos = dacl_off + 8;
    ULONG granted = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (end - pos < 16) return unsupported("notification ACE bounds");
        const auto* ace = sd + pos;
        const auto length = read<USHORT>(ace + 2);
        if (read<USHORT>(ace) || ace[8] != 1 || ace[9] > 15 ||
            length != 16 + 4 * ace[9] || length > end - pos)
            return unsupported("notification ACE layout");
        if (caller_has_sid(ace + 8))
            granted |= map_wnf_generic(read<ULONG>(ace + 4));
        pos += length;
    }
    if (pos != end) return unsupported("notification ACL length");
    maximum = read<ULONG>(sd + sd_end);
    if (trailer == 20 && has_type && type_out) {
        *has_type = true;
        std::memcpy(type_out, sd + sd_end + 4, 16);
    }
    return (granted & desired) == desired ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

// Called with wnf_mutex held, before touching state or query outputs.
NTSTATUS data_contract(const char* operation, uint64_t name, bool created, const uint8_t* type,
    uint64_t scope, bool has_wk_type = false, const uint8_t* wk_type = nullptr) {
    auto it = created_names.find(name);
    if (created && it == created_names.end()) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (scope && (scope != NT_CURRENT_PROCESS || it == created_names.end() || it->second.scope != 3)) {
        std::fprintf(stderr, "[WNF] %s unsupported ExplicitScope=0x%llx for state 0x%llx\n",
            operation, static_cast<unsigned long long>(scope), static_cast<unsigned long long>(name));
        return STATUS_NOT_SUPPORTED;
    }
    if (!type) return STATUS_SUCCESS;
    if (it != created_names.end()) {
        if (!it->second.has_type) {
            std::fprintf(stderr, "[WNF] %s unsupported TypeId without local type metadata for state 0x%llx\n",
                operation, static_cast<unsigned long long>(name));
            return STATUS_NOT_SUPPORTED;
        }
        if (std::memcmp(type, it->second.type, sizeof(it->second.type))) {
            std::fprintf(stderr, "[WNF] %s unsupported TypeId mismatch for state 0x%llx\n",
                operation, static_cast<unsigned long long>(name));
            return STATUS_NOT_SUPPORTED;
        }
        return STATUS_SUCCESS;
    }
    if (!has_wk_type || !wk_type) {
        std::fprintf(stderr, "[WNF] %s unsupported TypeId without local type metadata for state 0x%llx\n",
            operation, static_cast<unsigned long long>(name));
        return STATUS_NOT_SUPPORTED;
    }
    if (std::memcmp(type, wk_type, 16)) {
        std::fprintf(stderr, "[WNF] %s unsupported TypeId mismatch for state 0x%llx\n",
            operation, static_cast<unsigned long long>(name));
        return STATUS_NOT_SUPPORTED;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetWnfProcessNotificationEvent(TrapFrame& tf) {
    ULONG granted = 0;
    auto event = ObjectManager::instance().get(arg_at(tf, 0), &granted);
    if (!event) return STATUS_INVALID_HANDLE;
    if (event->type != NtObjectType::Event) return static_cast<NTSTATUS>(0xC0000024u);
    constexpr ULONG event_modify_state = 2;
    if (!(granted & event_modify_state)) return STATUS_ACCESS_DENIED;
    if (event->session_sync_id) return STATUS_NOT_SUPPORTED;

    std::lock_guard lock(wnf_mutex);
    if (wnf_event) return STATUS_NOT_SUPPORTED;
    wnf_event = std::move(event);
    return STATUS_SUCCESS;
}

NTSTATUS input_name(TrapFrame& tf, uint64_t& name) {
    const auto* p = reinterpret_cast<const void*>(arg_at(tf, 0));
    if (!readable_user_buffer(p, sizeof(name))) return STATUS_ACCESS_VIOLATION;
    name = read<uint64_t>(p);
    return STATUS_SUCCESS;
}

void ready(State& state) {
    if (!state.ready) state.ready = ++next_order;
}

NTSTATUS sys_NtSubscribeWnfStateChange(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    const auto stamp = static_cast<ULONG>(arg_at(tf, 1));
    const auto mask = static_cast<ULONG>(arg_at(tf, 2));
    if (mask != 0 && mask != 1 && mask != 0x11) {
        std::fprintf(stderr, "[WNF] NtSubscribeWnfStateChange unsupported mask=0x%x state=0x%llx\n",
            mask, static_cast<unsigned long long>(name));
        return STATUS_NOT_SUPPORTED;
    }
    ULONG maximum;
    if (auto error = public_access(__func__, name, 1, maximum)) return error;
    auto* output = reinterpret_cast<void*>(arg_at(tf, 3));
    if (!writable_user_buffer(output, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
    if (arg_at(tf, 0) + 8 > arg_at(tf, 3) && arg_at(tf, 3) + 8 > arg_at(tf, 0))
        return STATUS_INVALID_PARAMETER;
    std::shared_ptr<NtObject> event;
    {
        std::lock_guard lock(wnf_mutex);
        if (!wnf_event) {
            std::fprintf(stderr, "[WNF] NtSubscribeWnfStateChange missing process event state=0x%llx mask=0x%x\n",
                static_cast<unsigned long long>(name), mask);
            return STATUS_NOT_SUPPORTED;
        }
        if (!mask) {
            auto it = states.find(name);
            if (it == states.end() || !it->second.id) return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        auto& state = states[name];
        state.active = mask != 0;
        if (!state.active) state.ready = 0;
        if (!state.id) state.id = ++last_id;
        std::memcpy(output, &state.id, sizeof(state.id));
        if (state.active && state.stamp && !state.delivered &&
            static_cast<LONG>(state.stamp - stamp) > 0) {
            ready(state);
            event = wnf_event;
        }
    }
    if (event) signal_local_event(event, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUnsubscribeWnfStateChange(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    std::lock_guard lock(wnf_mutex);
    auto it = states.find(name);
    if (it == states.end() || !it->second.id) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto& state = it->second;
    state.id = 0;
    state.active = false;
    state.ready = 0;
    state.delivered = false;
    if (!state.stamp) states.erase(it);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryWnfStateNameInformation(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    const auto cls = static_cast<ULONG>(arg_at(tf, 1));
    const auto scope = arg_at(tf, 2);
    if (cls > 2 || (cls == 0 && scope)) {
        std::fprintf(stderr, "[WNF] NtQueryWnfStateNameInformation unsupported class=%u state=0x%llx scope=0x%llx\n",
            cls, static_cast<unsigned long long>(name), static_cast<unsigned long long>(scope));
        return STATUS_NOT_SUPPORTED;
    }
    ULONG maximum;
    bool created;
    if (auto error = public_access(__func__, name, 1, maximum, &created)) return error;
    if (static_cast<ULONG>(arg_at(tf, 4)) != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    auto* output = reinterpret_cast<void*>(arg_at(tf, 3));
    if (!writable_user_buffer(output, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
    if (arg_at(tf, 0) + 8 > arg_at(tf, 3) && arg_at(tf, 3) + 4 > arg_at(tf, 0))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard lock(wnf_mutex);
    if (auto error = data_contract(__func__, name, created, nullptr, scope)) return error;
    auto it = states.find(name);
    ULONG value = 1;
    if (cls == 1) value = it != states.end() && it->second.active;
    if (cls == 2) value = it == states.end() || (!it->second.ready && !it->second.delivered);
    std::memcpy(output, &value, sizeof(value));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryWnfStateData(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    const auto* type_id = reinterpret_cast<const void*>(arg_at(tf, 1));
    uint8_t type[16];
    if (type_id) {
        if (!readable_user_buffer(type_id, sizeof(type))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(type, type_id, sizeof(type));
    }
    ULONG maximum;
    bool created, has_wk_type = false;
    uint8_t wk_type[16]{};
    if (auto error = public_access(__func__, name, 1, maximum, &created, &has_wk_type, wk_type)) return error;
    auto* stamp = reinterpret_cast<void*>(arg_at(tf, 3));
    auto* buffer = reinterpret_cast<void*>(arg_at(tf, 4));
    auto* count = reinterpret_cast<void*>(arg_at(tf, 5));
    if (!writable_user_buffer(stamp, 4) || !readable_user_buffer(count, 4) ||
        !writable_user_buffer(count, 4)) return STATUS_ACCESS_VIOLATION;
    // A readable well-known name exists before its first publication.
    std::lock_guard lock(wnf_mutex);
    if (auto error = data_contract(__func__, name, created, type_id ? type : nullptr, arg_at(tf, 2),
        has_wk_type, wk_type))
        return error;
    auto it = states.find(name);
    const State* state = it == states.end() ? nullptr : &it->second;
    const ULONG size = state ? static_cast<ULONG>(state->data.size()) : 0;
    const ULONG change = state ? state->stamp : 0;
    if (read<ULONG>(count) < size) {
        std::memcpy(count, &size, sizeof(size));
        std::memcpy(stamp, &change, sizeof(change));
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (size && !writable_user_buffer(buffer, size)) return STATUS_ACCESS_VIOLATION;
    if (size) std::memcpy(buffer, state->data.data(), size);
    std::memcpy(count, &size, sizeof(size));
    std::memcpy(stamp, &change, sizeof(change));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtUpdateWnfStateData(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    const auto* type_id = reinterpret_cast<const void*>(arg_at(tf, 3));
    uint8_t type[16];
    if (type_id) {
        if (!readable_user_buffer(type_id, sizeof(type))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(type, type_id, sizeof(type));
    }
    ULONG maximum;
    bool created, has_wk_type = false;
    uint8_t wk_type[16]{};
    if (auto error = public_access(__func__, name, 3, maximum, &created, &has_wk_type, wk_type)) return error;
    const auto size = static_cast<ULONG>(arg_at(tf, 2));
    if (size > maximum || size > 4096) return STATUS_INVALID_PARAMETER;
    const auto* buffer = reinterpret_cast<const void*>(arg_at(tf, 1));
    if (size && !readable_user_buffer(buffer, size)) return STATUS_ACCESS_VIOLATION;
    const auto matching_stamp = static_cast<ULONG>(arg_at(tf, 5));
    const bool check_stamp = static_cast<ULONG>(arg_at(tf, 6)) != 0;
    std::shared_ptr<NtObject> event;
    {
        std::lock_guard lock(wnf_mutex);
        if (auto error = data_contract(__func__, name, created, type_id ? type : nullptr, arg_at(tf, 4),
            has_wk_type, wk_type))
            return error;
        auto it = states.find(name);
        const auto current_stamp = it == states.end() ? 0 : it->second.stamp;
        if (check_stamp && current_stamp != matching_stamp) return STATUS_UNSUCCESSFUL;
        auto& state = states[name];
        state.data.resize(size);
        if (size) std::memcpy(state.data.data(), buffer, size);
        if (++state.stamp == 0) ++state.stamp;
        if (state.active) {
            ready(state);
            if (!state.delivered) event = wnf_event;
        }
    }
    if (event) signal_local_event(event, tf.x[18]);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteWnfStateData(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    const auto scope = arg_at(tf, 1);
    if (scope) {
        std::lock_guard lock(wnf_mutex);
        if (auto error = data_contract(__func__, name, false, nullptr, scope)) return error;
    }
    ULONG maximum;
    bool created;
    if (auto error = public_access(__func__, name, 2, maximum, &created)) return error;
    std::lock_guard lock(wnf_mutex);
    if (auto error = data_contract(__func__, name, created, nullptr, scope)) return error;
    auto it = states.find(name);
    if (it != states.end()) {
        it->second.data.clear();
        it->second.stamp = 0;
        it->second.ready = 0;
        it->second.delivered = false;
        if (!it->second.id) states.erase(it);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtGetCompleteWnfStateSubscription(TrapFrame& tf) {
    auto* output = reinterpret_cast<uint8_t*>(arg_at(tf, 4));
    const auto capacity = static_cast<ULONG>(arg_at(tf, 5));
    const auto mask = static_cast<ULONG>(arg_at(tf, 2));
    const auto status = static_cast<ULONG>(arg_at(tf, 3));
    if (arg_at(tf, 0)) {
        if (output || capacity || mask != 1 || (status && status != 0xC000022Du))
            return STATUS_NOT_SUPPORTED;
        uint64_t name;
        if (auto error = input_name(tf, name)) return error;
        const auto* id = reinterpret_cast<const void*>(arg_at(tf, 1));
        if (!readable_user_buffer(id, 8)) return STATUS_ACCESS_VIOLATION;
        std::shared_ptr<NtObject> event;
        {
            std::lock_guard lock(wnf_mutex);
            auto it = states.find(name);
            if (it == states.end() || !it->second.delivered ||
                it->second.id != read<uint64_t>(id)) return STATUS_INVALID_PARAMETER;
            auto& state = it->second;
            state.delivered = false;
            if (status && state.active) ready(state);
            if (state.ready) event = wnf_event;
        }
        if (event) signal_local_event(event, tf.x[18]);
        return STATUS_SUCCESS;
    }
    if (arg_at(tf, 1) || mask || status) return STATUS_INVALID_PARAMETER;
    std::lock_guard lock(wnf_mutex);
    auto selected = states.end();
    for (auto it = states.begin(); it != states.end(); ++it) {
        const auto& state = it->second;
        if (!state.ready || state.delivered) continue;
        if (selected == states.end() || state.ready < selected->second.ready)
            selected = it;
    }
    if (selected == states.end()) return STATUS_NO_MORE_ENTRIES;
    auto& state = selected->second;
    const auto size = static_cast<ULONG>(state.data.size());
    if (capacity < sizeof(Delivery) + size) return STATUS_BUFFER_TOO_SMALL;
    if (!writable_user_buffer(output, sizeof(Delivery) + size)) return STATUS_ACCESS_VIOLATION;
    Delivery packet{state.id, selected->first, state.stamp, size, 1, {}, sizeof(Delivery)};
    auto metadata = created_names.find(selected->first);
    if (metadata != created_names.end())
        std::memcpy(packet.type, metadata->second.type, sizeof(packet.type));
    std::memcpy(output, &packet, sizeof(packet));
    if (size) std::memcpy(output + sizeof(packet), state.data.data(), size);
    state.ready = 0;
    state.delivered = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateWnfStateName(TrapFrame& tf) {
    auto* out = reinterpret_cast<void*>(arg_at(tf, 0));
    const auto lifetime = static_cast<ULONG>(arg_at(tf, 1));
    const auto scope = static_cast<ULONG>(arg_at(tf, 2));
    const bool persist = static_cast<BOOLEAN>(arg_at(tf, 3)) != 0;
    const auto* type_id = reinterpret_cast<const void*>(arg_at(tf, 4));
    const auto max_size = static_cast<ULONG>(arg_at(tf, 5));
    const auto* sd = reinterpret_cast<const void*>(arg_at(tf, 6));
    if (!out || !writable_user_buffer(out, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
    if (lifetime < 1 || lifetime > 3 || scope > 5) return STATUS_INVALID_PARAMETER;
    if (persist && lifetime == 3) return STATUS_INVALID_PARAMETER;
    if (type_id && !readable_user_buffer(type_id, 16)) return STATUS_ACCESS_VIOLATION;
    if (!max_size || max_size > 4096) return STATUS_INVALID_PARAMETER;
    if (!sd) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(sd, 20)) return STATUS_ACCESS_VIOLATION;
    NameMetadata metadata{max_size, scope};
    if (type_id) {
        metadata.has_type = true;
        std::memcpy(metadata.type, type_id, sizeof(metadata.type));
    }

    constexpr uint64_t key = 0x41C64E6DA3BC0074ULL;
    uint64_t name = 0;
    {
        std::lock_guard lock(wnf_mutex);
        const uint64_t tag = next_temp_tag++;
        const uint64_t decoded = 1ULL | (uint64_t{lifetime} << 4) |
            (uint64_t{scope} << 6) | (uint64_t{persist ? 1u : 0u} << 10) | (tag << 11);
        name = decoded ^ key;
        created_names[name] = metadata;
    }
    std::memcpy(out, &name, sizeof(name));
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtDeleteWnfStateName(TrapFrame& tf) {
    uint64_t name;
    if (auto error = input_name(tf, name)) return error;
    std::lock_guard lock(wnf_mutex);
    auto it = created_names.find(name);
    if (it == created_names.end()) return STATUS_OBJECT_NAME_NOT_FOUND;
    created_names.erase(it);
    states.erase(name);
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtCreateWnfStateName, 0x00D4, sys_NtCreateWnfStateName);
REGISTER_NT_SYSCALL(NtDeleteWnfStateData, 0x00E0, sys_NtDeleteWnfStateData);
REGISTER_NT_SYSCALL(NtDeleteWnfStateName, 0x00E1, sys_NtDeleteWnfStateName);
REGISTER_NT_SYSCALL(NtGetCompleteWnfStateSubscription, 0x00FA, sys_NtGetCompleteWnfStateSubscription);
REGISTER_NT_SYSCALL(NtQueryWnfStateData, 0x0170, sys_NtQueryWnfStateData);
REGISTER_NT_SYSCALL(NtQueryWnfStateNameInformation, 0x0171, sys_NtQueryWnfStateNameInformation);
REGISTER_NT_SYSCALL(NtSetWnfProcessNotificationEvent, 0x01C5, sys_NtSetWnfProcessNotificationEvent);
REGISTER_NT_SYSCALL(NtSubscribeWnfStateChange, 0x01CD, sys_NtSubscribeWnfStateChange);
REGISTER_NT_SYSCALL(NtUnsubscribeWnfStateChange, 0x01E0, sys_NtUnsubscribeWnfStateChange);
REGISTER_NT_SYSCALL(NtUpdateWnfStateData, 0x01E1, sys_NtUpdateWnfStateData);
}

void link_syscalls_wnf() {}

uint64_t create_kernel_temp_wnf_state() {
    constexpr uint64_t key = 0x41C64E6DA3BC0074ULL;
    std::lock_guard lock(wnf_mutex);
    const uint64_t tag = next_temp_tag++;
    const uint64_t decoded = 1ULL | (3ULL << 4) | (tag << 11);
    const uint64_t name = decoded ^ key;
    created_names[name] = NameMetadata{4096};
    return name;
}
}
