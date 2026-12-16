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

struct TokenObject final : NtObject {
    // privilege set modeled; otherwise privilege calls are refused
    bool privileges = false;
    ULONG token_type = TOKEN_PRIMARY;
    ULONG level = SECURITY_ANONYMOUS;
    mutable std::mutex priv_mu;
    std::vector<TokenPrivilege> privs;
};

inline const TokenObject* as_token(const NtObject* obj) {
    return obj && obj->type == NtObjectType::Token ? dynamic_cast<const TokenObject*>(obj) : nullptr;
}

inline TokenObject* as_token(NtObject* obj) {
    return obj && obj->type == NtObjectType::Token ? dynamic_cast<TokenObject*>(obj) : nullptr;
}

// local guest thread behind a handle, keyed by host tid
NTSTATUS guest_thread_tid(HANDLE thread, int& tid);
NTSTATUS set_thread_impersonation(int tid, HANDLE token);
std::shared_ptr<NtObject> thread_impersonation(int tid);
void clear_thread_impersonation(int tid);
}
