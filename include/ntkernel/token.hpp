#pragma once

#include "ntkernel/object.hpp"

#include <memory>
#include <mutex>
#include <vector>

namespace ntkernel {
inline constexpr ULONG TOKEN_PRIMARY = 1;
inline constexpr ULONG TOKEN_IMPERSONATION = 2;
inline constexpr ULONG SECURITY_ANONYMOUS = 0;
inline constexpr ULONG SECURITY_IDENTIFICATION = 1;
inline constexpr ULONG SECURITY_IMPERSONATION = 2;
inline constexpr ULONG SECURITY_DELEGATION = 3;
inline constexpr uint64_t SYSTEM_TOKEN_MODIFIED_ID = 0x00000000000003E7ULL;

inline constexpr ULONG SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x00000001u;
inline constexpr ULONG SE_PRIVILEGE_ENABLED = 0x00000002u;
inline constexpr ULONG SE_PRIVILEGE_REMOVED = 0x00000004u;
inline constexpr ULONG SE_PRIVILEGE_USED_FOR_ACCESS = 0x80000000u;

inline constexpr NTSTATUS STATUS_NO_TOKEN = static_cast<NTSTATUS>(0xC000007Cu);
inline constexpr NTSTATUS STATUS_BAD_IMPERSONATION_LEVEL = static_cast<NTSTATUS>(0xC00000A5u);
inline constexpr NTSTATUS STATUS_CANT_OPEN_ANONYMOUS = static_cast<NTSTATUS>(0xC00000A6u);
inline constexpr NTSTATUS STATUS_BAD_TOKEN_TYPE = static_cast<NTSTATUS>(0xC00000A8u);
inline constexpr NTSTATUS STATUS_PRIVILEGE_NOT_HELD = static_cast<NTSTATUS>(0xC0000061u);

struct TokenPrivilege {
    ULONG low;
    LONG high;
    ULONG attr;
};
static_assert(sizeof(TokenPrivilege) == 12);

struct TokenGroup {
    std::vector<uint8_t> sid;
    ULONG attr = 0;
};

struct SessionTokenWire {
    uint32_t token_type;
    uint32_t level;
    uint32_t flags;
    uint32_t granted_access;
    uint64_t auth_id;
    uint32_t user_sid_len;
    uint32_t priv_count;
    uint32_t group_count;
    uint32_t session_id;
    uint32_t mandatory_policy;
    uint32_t pad;
    uint64_t origin_id;
};

struct TokenObject final : NtObject {
    // privilege set modeled; otherwise privilege calls are refused
    bool privileges = false;
    ULONG token_type = TOKEN_PRIMARY;
    ULONG level = SECURITY_ANONYMOUS;
    bool session_reference = false;
    ULONG session_id = 1;
    ULONG mandatory_policy = 0;
    uint64_t origin_id = 0;
    uint64_t auth_id = SYSTEM_TOKEN_MODIFIED_ID;
    std::vector<uint8_t> user_sid;
    std::vector<uint8_t> owner_sid;
    std::vector<uint8_t> primary_group_sid;
    std::vector<uint8_t> integrity_sid;
    ULONG integrity_attributes = 0x60;
    std::vector<uint8_t> default_dacl;
    std::vector<uint8_t> audit_policy;
    std::vector<TokenGroup> groups;
    std::vector<TokenGroup> restricted_sids;
    mutable std::mutex priv_mu;
    std::vector<TokenPrivilege> privs;
};

inline const TokenObject* as_token(const NtObject* obj) {
    return obj && obj->type == NtObjectType::Token ? dynamic_cast<const TokenObject*>(obj) : nullptr;
}

inline TokenObject* as_token(NtObject* obj) {
    return obj && obj->type == NtObjectType::Token ? dynamic_cast<TokenObject*>(obj) : nullptr;
}

NTSTATUS check_port_access(uint64_t descriptor);
bool caller_has_sid(const uint8_t* sid);
std::vector<uint8_t> serialize_caller_sids();

// local guest thread behind a handle, keyed by host tid
NTSTATUS guest_thread_tid(HANDLE thread, int& tid);
NTSTATUS set_thread_impersonation(int tid, HANDLE token);
NTSTATUS set_thread_impersonation_model(int tid, ULONG level, bool privileges);
NTSTATUS set_thread_impersonation_from_blob(int tid, ULONG level, const uint8_t* data, size_t len);
std::shared_ptr<NtObject> thread_impersonation(int tid);
std::vector<uint8_t> serialize_effective_token_blob(int tid);
struct ChildLaunchHeader {
    uint32_t magic;
    uint32_t token_len;
    uint32_t cwd_len;
    uint32_t env_len;
};
inline constexpr uint32_t kChildLaunchMagic = 0x57444348u;

void clear_thread_impersonation(int tid);
std::vector<uint8_t> serialize_token_blob(const TokenObject& tok, ULONG granted_access);
std::shared_ptr<TokenObject> deserialize_token_blob(const uint8_t* data, size_t len,
    ULONG* out_granted = nullptr);
void init_process_token_from_blob(const uint8_t* data, size_t len);
}
