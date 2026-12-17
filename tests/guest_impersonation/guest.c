#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef unsigned char B;

#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtOpenProcessToken, H, U, H*);
NT(NtDuplicateToken, H, U, const void*, U, U, H*);
NT(NtQueryInformationToken, H, U, void*, U, U*);
NT(NtSetInformationThread, H, U, const void*, U);
NT(NtOpenThreadToken, H, U, U, H*);
NT(NtOpenThreadTokenEx, H, U, U, U, H*);
NT(NtImpersonateAnonymousToken, H);
NT(NtAdjustPrivilegesToken, H, unsigned char, const void*, U, void*, U*);
NT(NtAccessCheck, const void*, H, U, const U*, void*, U*, U*, U*);
NT(NtAccessCheckByType, const void*, const void*, H, U, const void*, U, const U*, void*, U*, U*, U*);
NT(NtSetSecurityObject, H, U, const void*);
NT(NtPrivilegeCheck, H, void*, unsigned char*);
NT(NtClose, H);
NT(NtTerminateProcess, H, U);
NT(NtWriteFile, H, H, H, H, H*, const char*, U, H, H);
NT(CreateThread, H, H, U (*)(void*), void*, U, U*);
NT(WaitForSingleObject, H, U);
NT(GetExitCodeThread, H, U*);
NT(CloseHandle, H);
NT(TlsAlloc, void);
NT(TlsSetValue, U, void*);
NT(TlsFree, U);
NT(CheckTokenMembership, H, const void*, U*);
NT(ImpersonateSelf, U);
NT(RevertToSelf, void);
NT(OpenThreadToken, H, U, U, H*);
__declspec(dllimport) void* TlsGetValue(U);

static const H self = (H)-2;
static const U denied = 0xc0000022;
static const U invalid = 0xc000000d;
static const U bad_handle = 0xc0000008;
static const U wrong_type = 0xc0000024;
static const U no_token = 0xc000007c;
static const U bad_level = 0xc00000a5;
static const U anonymous = 0xc00000a6;
static const U bad_type = 0xc00000a8;
static const U bad_class = 0xc0000003;
static const U bad_length = 0xc0000004;
static const U unsupported = 0xc00000bb;

static void say(const char* text, U len) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, text, len, 0, 0);
}

#define SAY(s) say(s "\n", sizeof(s))
#define CHECK(x) do { if (!(x)) { SAY("[FAIL] " #x); NtTerminateProcess((H)-1, 1); } } while (0)

typedef struct {
    U length;
    U level;
    B tracking;
    B effective;
    B pad[2];
} Qos;

static U duplicate(H token, U access, int level, U type, H* out) {
    Qos qos = {12, (U)level, 0, 0, {0, 0}};
    H oa[6] = {48, 0, 0, 0, 0, (H)&qos};
    *out = 0;
    return NtDuplicateToken(token, access, level < 0 ? 0 : oa, 0, type, out);
}

static U info(H token, U cls) {
    U value = 0xdead, len = 0;
    U status = NtQueryInformationToken(token, cls, &value, sizeof(value), &len);
    return status ? status : value;
}

static U open_thread(H* out) {
    *out = 0;
    return NtOpenThreadToken(self, 8, 0, out);
}

static U set_thread(H token) {
    return NtSetInformationThread(self, 5, &token, sizeof(token));
}

static U worker(void* arg) {
    (void)arg;
    H token = 0;
    return NtOpenThreadToken(self, 8, 0, &token);
}

static void impersonation(void) {
    H process = 0, dup = 0, query_only = 0, thread = 0, other = 0;
    CHECK(open_thread(&thread) == no_token && !thread);
    CHECK(!NtOpenProcessToken((H)-1, 0x2a, &process) && process);
    CHECK(info(process, 8) == 1 && info(process, 9) == bad_class);

    CHECK(!duplicate(process, 0x2c, 2, 2, &dup) && dup);
    CHECK(info(dup, 8) == 2 && info(dup, 9) == 2);
    U stats[14] = {0};
    U len = 0;
    CHECK(!NtQueryInformationToken(dup, 10, stats, sizeof(stats), &len) && len == 56);
    CHECK(stats[6] == 2 && stats[7] == 2);
    const U removed[4] = {1, 2, 0, 4};
    CHECK(!NtAdjustPrivilegesToken(dup, 0, removed, 0, 0, 0));
    CHECK(NtAdjustPrivilegesToken(dup, 0, removed, 0, 0, 0) == 0x106);
    CHECK(duplicate(process, 0x2c, 2, 3, &other) == invalid && !other);
    CHECK(duplicate(process, 0x2c, 4, 2, &other) == bad_level && !other);
    CHECK(duplicate(process, 0x01000000, 2, 2, &other) == 0xc0000061 && !other);
    CHECK(duplicate((H)-4, 0x2c, 2, 2, &other) == denied && !other);
    CHECK(duplicate((H)-5, 0x2c, 2, 2, &other) == no_token && !other);
    SAY("[PASS] Impersonation duplicates take their own access and level");

    CHECK(NtSetInformationThread(self, 5, &dup, 4) == bad_length);
    CHECK(set_thread(process) == denied);
    CHECK(!duplicate(process, 0x2c, 2, 1, &other) && set_thread(other) == bad_type && !NtClose(other));
    CHECK(set_thread(8) == wrong_type);
    CHECK(set_thread(0x7ffc) == bad_handle);
    CHECK(!duplicate(process, 8, 2, 2, &query_only) && query_only);
    CHECK(set_thread(query_only) == denied);
    CHECK(open_thread(&thread) == no_token);
    CHECK(!set_thread(dup));
    CHECK(!open_thread(&thread) && thread && thread != dup);
    CHECK(info(thread, 8) == 2 && info((H)-5, 8) == 2 && info((H)-6, 8) == 2 && info((H)-4, 8) == 1);
    CHECK(!NtClose(thread));
    CHECK(!NtOpenThreadTokenEx(self, 8, 1, 0, &thread) && thread);
    CHECK(!NtClose(thread));
    CHECK(NtOpenThreadToken(self, 0x01000000, 0, &thread) == 0xc0000061);
    CHECK(NtOpenThreadToken(0x7ffc, 8, 0, &thread) == bad_handle);
    CHECK(NtOpenThreadToken(process, 8, 0, &thread) == wrong_type);
    U privilege_set[5] = {1, 1, 20, 0, 0};
    unsigned char held = 7;
    // SeDebugPrivilege (20) is enabled by default in SYSTEM tokens
    CHECK(!NtPrivilegeCheck(dup, privilege_set, &held) && held == 1 && privilege_set[4] == 0x80000000u);
    // SeSecurityPrivilege (8) is disabled by default until enabled on dup
    privilege_set[2] = 8;
    privilege_set[4] = 0;
    CHECK(!NtPrivilegeCheck(dup, privilege_set, &held) && !held && !privilege_set[4]);
    const U enable_sec[4] = {1, 8, 0, 2};
    CHECK(!NtAdjustPrivilegesToken(dup, 0, enable_sec, 0, 0, 0));
    CHECK(!NtPrivilegeCheck(dup, privilege_set, &held) && held == 1 && privilege_set[4] == 0x80000000u);
    // primary process token still has SeSecurityPrivilege disabled
    privilege_set[4] = 0;
    CHECK(!NtPrivilegeCheck((H)-4, privilege_set, &held) && !held && !privilege_set[4]);
    // EffectiveOnly duplicate strips disabled privileges (8 is disabled on process)
    H eff = 0;
    CHECK(!NtDuplicateToken(process, 0x28, 0, 1, 1, &eff) && eff);
    CHECK(NtAdjustPrivilegesToken(eff, 0, enable_sec, 0, 0, 0) == 0x106 && !NtClose(eff));
    privilege_set[0] = 0;
    CHECK(!NtPrivilegeCheck(dup, privilege_set, &held) && held == 1);
    privilege_set[0] = 1001;
    CHECK(NtPrivilegeCheck(dup, privilege_set, &held) == invalid);
    privilege_set[0] = 1;
    H anon_query = 0;
    CHECK(!duplicate(process, 8, 0, 2, &anon_query) && anon_query);
    CHECK(NtPrivilegeCheck(anon_query, privilege_set, &held) == bad_level && !NtClose(anon_query));

    H handle = CreateThread(0, 0, worker, 0, 0, 0);
    U code = 0;
    CHECK(handle && !WaitForSingleObject(handle, 0xffffffff));
    CHECK(GetExitCodeThread(handle, &code) && code == no_token && CloseHandle(handle));

    H level1 = 0, level2 = 0;
    CHECK(duplicate(dup, 0x2c, 1, 2, &other) == denied && !other);
    CHECK(!duplicate(process, 0x2e, 2, 2, &level2) && level2);
    CHECK(!duplicate(level2, 0x2e, 1, 2, &level1) && info(level1, 9) == 1);
    CHECK(duplicate(level1, 0x2c, 2, 2, &other) == bad_level && !other);
    CHECK(duplicate(level1, 0x2c, 1, 1, &other) == bad_level && !other);
    CHECK(!duplicate(level2, 0x2c, 1, 1, &other) && info(other, 8) == 1 && !NtClose(other));
    CHECK(!NtClose(level1) && !NtClose(level2));

    H none = 0;
    CHECK(!set_thread(none));
    CHECK(open_thread(&thread) == no_token && info((H)-6, 8) == 1 && info((H)-5, 8) == no_token);
    H anon = 0;
    CHECK(!duplicate(process, 0x2c, -1, 2, &anon) && info(anon, 9) == 0);
    CHECK(!set_thread(anon) && open_thread(&thread) == anonymous);
    CHECK(!set_thread(none) && !NtClose(anon));
    CHECK(!NtImpersonateAnonymousToken(self) && open_thread(&thread) == anonymous);
    CHECK(info((H)-5, 8) == 2 && info((H)-5, 9) == 0);
    CHECK(NtImpersonateAnonymousToken(0x7ffc) == bad_handle);
    CHECK(NtImpersonateAnonymousToken(process) == wrong_type);
    CHECK(!set_thread(none) && open_thread(&thread) == no_token);
    CHECK(!NtClose(query_only) && !NtClose(dup) && !NtClose(process));
    SAY("[PASS] Thread impersonation set, open, per-thread scope and revert");

    CHECK(ImpersonateSelf(2));
    CHECK(OpenThreadToken((H)-2, 8, 1, &thread) && thread);
    CHECK(info(thread, 9) == 2 && !NtClose(thread));
    CHECK(RevertToSelf());
    CHECK(!OpenThreadToken((H)-2, 8, 1, &thread));
    SAY("[PASS] Original ImpersonateSelf, OpenThreadToken and RevertToSelf");
}

static void tls(void) {
    U slots[80];
    U count = 0;
    U high = 0xffffffff;
    while (count < 80) {
        slots[count] = TlsAlloc();
        CHECK(slots[count] != 0xffffffff);
        if (slots[count++] >= 64) {
            high = slots[count - 1];
            break;
        }
    }
    const U low = slots[0];
    CHECK(low < 64 && high != 0xffffffff);
    CHECK(TlsSetValue(low, (void*)0x1234) && TlsSetValue(high, (void*)0x5678));
    CHECK(!NtSetInformationThread(self, 10, &low, sizeof(low)) && !TlsGetValue(low));
    CHECK(TlsGetValue(high) == (void*)0x5678);
    CHECK(!NtSetInformationThread(self, 10, &high, sizeof(high)) && !TlsGetValue(high));
    CHECK(NtSetInformationThread(self, 10, &low, 8) == bad_length);
    const U past = 64 + 1024;
    CHECK(NtSetInformationThread(self, 10, &past, sizeof(past)) == invalid);
    CHECK(NtSetInformationThread(0x7ffc, 10, &low, sizeof(low)) == bad_handle);
    CHECK(TlsSetValue(low, (void*)0x99) && TlsFree(low) && !TlsGetValue(low));
    for (U i = 1; i < count; ++i) CHECK(TlsFree(slots[i]));
    U value = 1;
    CHECK(NtSetInformationThread(self, 0x7f, &value, sizeof(value)) == bad_class);
    SAY("[PASS] ThreadZeroTlsCell clears static and expansion slots");
}

static const B sid_system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const B sid_everyone[] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
static const B sid_admins[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
static const B sid_users[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0};
static const B sid_self[] = {1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0};
static const B sid_high[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0};

typedef struct {
    B type;
    B flags;
    U mask;
    const B* sid;
} Ace;

static U sid_len(const B* sid) {
    return 8 + 4 * sid[1];
}

static void put16(B* out, U at, U v) {
    out[at] = (B)v;
    out[at + 1] = (B)(v >> 8);
}

static void put32(B* out, U at, U v) {
    for (U i = 0; i < 4; ++i) out[at + i] = (B)(v >> (8 * i));
}

static U put_sid(B* out, U at, const B* sid) {
    for (U i = 0; i < sid_len(sid); ++i) out[at + i] = sid[i];
    return at + sid_len(sid);
}

static U put_acl(B* out, U at, const Ace* aces, U n) {
    const U start = at;
    at += 8;
    for (U i = 0; i < n; ++i) {
        const U size = 8 + sid_len(aces[i].sid);
        out[at] = aces[i].type;
        out[at + 1] = aces[i].flags;
        put16(out, at + 2, size);
        put32(out, at + 4, aces[i].mask);
        put_sid(out, at + 8, aces[i].sid);
        at += size;
    }
    out[start] = 2;
    put16(out, start + 2, at - start);
    put16(out, start + 4, n);
    return at;
}

static B sd[512];

// dacl: 0 absent, 1 listed, 2 null
static const void* make_sd(const B* owner, U dacl, const Ace* aces, U n, const Ace* label) {
    for (U i = 0; i < sizeof(sd); ++i) sd[i] = 0;
    U control = 0x8000;
    U at = 20;
    if (owner) {
        put32(sd, 4, at);
        at = put_sid(sd, at, owner);
        put32(sd, 8, at);
        at = put_sid(sd, at, owner);
    }
    if (label) {
        control |= 0x10;
        put32(sd, 12, at);
        at = put_acl(sd, at, label, 1);
    }
    if (dacl) control |= 4;
    if (dacl == 1) {
        put32(sd, 16, at);
        put_acl(sd, at, aces, n);
    }
    sd[0] = 1;
    put16(sd, 2, control);
    return sd;
}

static const U mapping[4] = {1, 2, 4, 7};
static U granted;
static U result;

static U check(const void* desc, H token, U desired) {
    U privileges[5] = {9, 9, 9, 9, 9};
    U len = sizeof(privileges);
    granted = 0xdead;
    result = 0xdead;
    const U status = NtAccessCheck(desc, token, desired, mapping, privileges, &len, &granted, &result);
    if (!status) CHECK(!privileges[0] && !privileges[1] && privileges[2] == 9);
    return status;
}

#define GRANTED(x) (!check x && !result && granted)
#define DENIED(x) (!check x && result == denied && !granted)

static void access(void) {
    const H me = (H)-4;
    const Ace everyone[] = {{0, 0, 3, sid_everyone}};
    CHECK(GRANTED((make_sd(sid_system, 1, everyone, 1, 0), me, 1)) && granted == 1);
    const Ace deny_first[] = {{1, 0, 1, sid_system}, {0, 0, 3, sid_everyone}};
    CHECK(DENIED((make_sd(sid_system, 1, deny_first, 2, 0), me, 1)));
    CHECK(GRANTED((make_sd(sid_system, 1, deny_first, 2, 0), me, 2)) && granted == 2);
    const Ace allow_first[] = {{0, 0, 1, sid_everyone}, {1, 0, 1, sid_system}};
    CHECK(GRANTED((make_sd(sid_system, 1, allow_first, 2, 0), me, 1)));
    const Ace max_late[] = {{0, 0, 3, sid_everyone}, {1, 0, 2, sid_admins}};
    CHECK(GRANTED((make_sd(sid_users, 1, max_late, 2, 0), me, 0x02000000)) && granted == 3);
    const Ace max_early[] = {{1, 0, 2, sid_admins}, {0, 0, 3, sid_everyone}};
    CHECK(GRANTED((make_sd(sid_users, 1, max_early, 2, 0), me, 0x02000000)) && granted == 1);
    const Ace users[] = {{0, 0, 7, sid_users}};
    CHECK(DENIED((make_sd(sid_users, 1, users, 1, 0), me, 1)));
    const Ace inherit_only[] = {{0, 8, 7, sid_everyone}};
    CHECK(DENIED((make_sd(sid_users, 1, inherit_only, 1, 0), me, 1)));
    CHECK(GRANTED((make_sd(sid_system, 1, 0, 0, 0), me, 0x00020000)));
    CHECK(DENIED((make_sd(sid_system, 1, 0, 0, 0), me, 1)));
    CHECK(DENIED((make_sd(sid_users, 1, 0, 0, 0), me, 0x00020000)));
    CHECK(GRANTED((make_sd(sid_users, 2, 0, 0, 0), me, 5)) && granted == 5);
    CHECK(GRANTED((make_sd(sid_users, 0, 0, 0, 0), me, 0x02000000)) && granted == 7);
    const Ace generic[] = {{0, 0, 0x80000000u, sid_everyone}};
    CHECK(GRANTED((make_sd(sid_users, 1, generic, 1, 0), me, 1)));
    CHECK(check(make_sd(sid_users, 1, generic, 1, 0), me, 0x80000000u) == 0xc00000e6);
    CHECK(!check(make_sd(sid_users, 2, 0, 0, 0), me, 0x01000000) && result == 0xc0000061 && !granted);
    CHECK(DENIED((make_sd(sid_users, 2, 0, 0, 0), me, 0)));
    CHECK(check(make_sd(0, 2, 0, 0, 0), me, 1) == 0xc0000079);
    const Ace high[] = {{0x11, 0, 1, sid_high}};
    CHECK(DENIED((make_sd(sid_users, 2, 0, 0, high), me, 2)));
    CHECK(GRANTED((make_sd(sid_users, 2, 0, 0, high), me, 1)));
    SAY("[PASS] NtAccessCheck applies DACL order, owner, null DACL and label");

    U privileges[2], len = 7;
    CHECK(NtAccessCheck(make_sd(sid_users, 2, 0, 0, 0), me, 1, mapping, privileges, &len,
        &granted, &result) == 0xc0000023 && len == 8);
    H process = 0, plain = 0;
    CHECK(!NtOpenProcessToken((H)-1, 2, &process) && process);
    CHECK(check(make_sd(sid_users, 2, 0, 0, 0), process, 1) == denied);
    CHECK(!duplicate(process, 0x28, 2, 2, &plain) && GRANTED((make_sd(sid_users, 2, 0, 0, 0), plain, 1)));
    CHECK(!check(make_sd(sid_users, 2, 0, 0, 0), plain, 0x01000000) && result == 0xc0000061 && !granted);
    const U enable_sec[4] = {1, 8, 0, 2};
    CHECK(!NtAdjustPrivilegesToken(plain, 0, enable_sec, 0, 0, 0));
    CHECK(GRANTED((make_sd(sid_users, 2, 0, 0, 0), plain, 0x01000000)) && granted == 0x01000000);
    CHECK(check(make_sd(sid_users, 2, 0, 0, 0), 0x7ffc, 1) == bad_handle);
    CHECK(check(make_sd(sid_users, 2, 0, 0, 0), (H)-5, 1) == no_token);
    CHECK(NtSetSecurityObject(plain, 4, sd) == denied);
    H wd = 0;
    CHECK(!duplicate(process, 0x40000, 2, 2, &wd) && !NtSetSecurityObject(wd, 4, sd) && !NtClose(wd));
    CHECK(NtSetSecurityObject((H)-1, 4, sd) == unsupported);
    CHECK(NtSetSecurityObject(0x7ffc, 4, sd) == bad_handle);
    CHECK(!NtClose(plain) && !NtClose(process));

    const Ace principal[] = {{0, 0, 1, sid_self}};
    U by_type[5] = {9, 9, 9, 9, 9};
    len = sizeof(by_type);
    granted = result = 0xdead;
    CHECK(!NtAccessCheckByType(make_sd(sid_users, 1, principal, 1, 0), sid_system, me, 1, 0, 0,
        mapping, by_type, &len, &granted, &result) && !result && granted == 1);
    CHECK(!NtAccessCheckByType(sd, sid_users, me, 1, 0, 0, mapping, by_type, &len, &granted, &result) &&
        result == denied);
    const U types[6] = {0};
    CHECK(NtAccessCheckByType(sd, 0, me, 1, types, 1, mapping, by_type, &len, &granted, &result) ==
        0xc0000002);
    SAY("[PASS] Access check token, buffer and principal-self boundaries");

    U member = 7;
    CHECK(CheckTokenMembership(0, sid_admins, &member) && member == 1);
    CHECK(CheckTokenMembership(0, sid_system, &member) && member == 1);
    CHECK(CheckTokenMembership(0, sid_users, &member) && member == 0);
    SAY("[PASS] Original CheckTokenMembership follows the guest token groups");
}

void Entry(void) {
    impersonation();
    tls();
    access();
    NtTerminateProcess((H)-1, 0);
}
