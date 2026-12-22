#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef unsigned char B;

#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtOpenProcessToken, H, U, H*);
NT(NtDuplicateToken, H, U, const void*, U, U, H*);
NT(NtQueryInformationToken, H, U, void*, U, U*);
NT(NtSetInformationThread, H, U, const void*, U);
NT(NtQueryInformationThread, H, U, void*, U, U*);
NT(NtOpenThread, H*, U, void*, void*);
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
NT(GetThreadPriority, H);
NT(SetThreadPriority, H, int);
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
static const U bad_pointer = 0xc0000005;
static const U misaligned = 0x80000002u;
static const U buffer_too_small = 0xc0000023;
static const U not_implemented = 0xc0000002;
static const U unsupported = 0xc00000bb;
static const U terminating = 0xc000004bu;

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

static volatile U live_stop;

static U live_worker(void* arg) {
    (void)arg;
    while (!live_stop) {}
    return 0;
}

static uint8_t* current_teb(void) {
    uint8_t* teb;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    return teb;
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

static void thread_set_info(void) {
    typedef struct {
        U status;
        U pad;
        H teb;
        H pid;
        H tid;
        H affinity;
        int32_t priority;
        int32_t base_priority;
    } ThreadBasic;
    ThreadBasic basic = {0};
    U basic_len = 0;
    CHECK(sizeof(basic) == 48);
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic_len == sizeof(basic));
    CHECK(basic.status == 0x103u && basic.teb == (H)current_teb());
    CHECK(basic.teb != 0 && basic.affinity == 1);
    CHECK(basic.priority == 8 && basic.base_priority == 0);

    U basic_buf[12];
    for (U i = 0; i < 12; ++i) basic_buf[i] = 0xa5a5a5a5u;
    U query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(0, 0x7f, basic_buf, sizeof(basic_buf),
        &query_ret) == bad_class);
    CHECK(query_ret == 0xdeadbeefu);
    CHECK(NtQueryInformationThread(0, 0, 0, 0, 0) == bad_length);
    CHECK(NtQueryInformationThread(0, 0, basic_buf, sizeof(basic_buf),
        &query_ret) == bad_handle);
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 0, basic_buf, sizeof(basic_buf) - 1,
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu && basic_buf[0] == 0xa5a5a5a5u);
    U basic_over[13];
    for (U i = 0; i < 13; ++i) basic_over[i] = 0xa5a5a5a5u;
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 0, basic_over, sizeof(basic_over),
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu && basic_over[0] == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(self, 0, 0, sizeof(basic_buf),
        &query_ret) == bad_pointer);
    CHECK(query_ret == 0xdeadbeefu);
    CHECK(NtQueryInformationThread(self, 0, (void*)0x100, sizeof(basic_buf),
        &query_ret) == bad_pointer);
    CHECK(NtQueryInformationThread(self, 0, (void*)((uint8_t*)basic_buf + 1),
        sizeof(basic_buf), &query_ret) == misaligned);
    CHECK(query_ret == 0xdeadbeefu && basic_buf[0] == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(self, 0, (void*)((uint8_t*)basic_buf + 2),
        0, &query_ret) == bad_length);
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 0, basic_buf, sizeof(basic_buf),
        (U*)1) == bad_pointer);
    CHECK(NtQueryInformationThread(self, 0, basic_buf, sizeof(basic_buf),
        0) == 0);
    CHECK(((ThreadBasic*)basic_buf)->priority == 8);

    U times_buf[8];
    for (U i = 0; i < 8; ++i) times_buf[i] = 0xa5a5a5a5u;
    query_ret = 0;
    CHECK(!NtQueryInformationThread(self, 1, times_buf, sizeof(times_buf),
        &query_ret));
    CHECK(query_ret == sizeof(times_buf));
    for (U i = 0; i < 8; ++i) CHECK(times_buf[i] == 0);
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 1, times_buf, sizeof(times_buf) - 1,
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu);
    U times_over[9];
    for (U i = 0; i < 9; ++i) times_over[i] = 0xa5a5a5a5u;
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 1, times_over, sizeof(times_over),
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu && times_over[0] == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(self, 1, (void*)((uint8_t*)times_buf + 1),
        sizeof(times_buf), &query_ret) == misaligned);
    CHECK(NtQueryInformationThread(self, 1, 0, sizeof(times_buf),
        &query_ret) == bad_pointer);
    CHECK(NtQueryInformationThread(self, 1, times_buf, sizeof(times_buf),
        (U*)1) == bad_pointer);
    CHECK(query_ret == 0xdeadbeefu);
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(0, 1, times_buf, sizeof(times_buf),
        &query_ret) == bad_handle);
    CHECK(query_ret == 0xdeadbeefu);

    U start_buf[2] = {0xa5a5a5a5u, 0xa5a5a5a5u};
    query_ret = 0;
    CHECK(!NtQueryInformationThread(self, 9, start_buf, sizeof(start_buf),
        &query_ret));
    CHECK(query_ret == sizeof(start_buf));
    CHECK(start_buf[0] == 0 && start_buf[1] == 0);
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(0, 9, start_buf, sizeof(start_buf),
        &query_ret) == bad_handle);
    CHECK(query_ret == 0xdeadbeefu && start_buf[0] == 0 && start_buf[1] == 0);
    start_buf[0] = 0xa5a5a5a5u;
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 9, start_buf, sizeof(start_buf) - 1,
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu);
    U start_over[3] = {0xa5a5a5a5u, 0xa5a5a5a5u, 0xa5a5a5a5u};
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 9, start_over, sizeof(start_over),
        &query_ret) == bad_length);
    CHECK(query_ret == 0xdeadbeefu && start_over[0] == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(self, 9, (void*)((uint8_t*)start_buf + 1),
        sizeof(start_buf), &query_ret) == misaligned);
    CHECK(NtQueryInformationThread(self, 9, 0, sizeof(start_buf),
        &query_ret) == bad_pointer);
    CHECK(NtQueryInformationThread(self, 9, (void*)0x100, sizeof(start_buf),
        &query_ret) == bad_pointer);
    CHECK(NtQueryInformationThread(self, 9, start_buf, sizeof(start_buf),
        (U*)1) == bad_pointer);
    CHECK(query_ret == 0xdeadbeefu && start_buf[0] == 0xa5a5a5a5u);

    U last_buf = 0xa5a5a5a5u;
    query_ret = 0;
    CHECK(!NtQueryInformationThread(0x7ffc, 12, &last_buf, sizeof(last_buf),
        &query_ret));
    CHECK(last_buf == 1 && query_ret == sizeof(last_buf));
    last_buf = 0xccccccccu;
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(0, 12, &last_buf, sizeof(last_buf) - 1,
        &query_ret) == bad_length);
    CHECK(last_buf == 0xccccccccu && query_ret == 0xdeadbeefu);
    CHECK(NtQueryInformationThread(0, 12, &last_buf, sizeof(last_buf) + 1,
        &query_ret) == bad_length);
    CHECK(last_buf == 0xccccccccu && query_ret == 0xdeadbeefu);
    CHECK(NtQueryInformationThread(0, 12, &last_buf, 0,
        &query_ret) == bad_length);
    CHECK(NtQueryInformationThread(0, 12, 0, 0, &query_ret) == bad_length);
    CHECK(NtQueryInformationThread(0, 12, (void*)((uint8_t*)&last_buf + 1),
        sizeof(last_buf), &query_ret) == misaligned);
    CHECK(last_buf == 0xccccccccu && query_ret == 0xdeadbeefu);
    CHECK(NtQueryInformationThread(0, 12, 0, sizeof(last_buf),
        &query_ret) == bad_pointer);
    CHECK(NtQueryInformationThread(0, 12, &last_buf, sizeof(last_buf),
        (U*)1) == bad_pointer);
    CHECK(last_buf == 0xccccccccu);
    CHECK(!NtQueryInformationThread(0, 12, &last_buf, sizeof(last_buf), 0));
    CHECK(last_buf == 1);

    U priority = 0;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    priority = -2;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic_len == sizeof(basic));
    CHECK(basic.priority == 6 && basic.base_priority == -2);
    priority = -15;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 1 && basic.base_priority == -15);
    priority = -16;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 1 && basic.base_priority == -16);
    priority = 15;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 15 && basic.base_priority == 15);
    priority = 16;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 15 && basic.base_priority == 16);
    priority = 15;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 15 && basic.base_priority == 15);
    priority = -3;
    CHECK(NtSetInformationThread(self, 3, &priority, sizeof(priority)) == invalid);
    priority = 3;
    CHECK(NtSetInformationThread(self, 3, &priority, sizeof(priority)) == invalid);
    priority = 17;
    CHECK(NtSetInformationThread(self, 3, &priority, sizeof(priority)) == invalid);
    priority = 0x80000000u;
    CHECK(NtSetInformationThread(self, 3, &priority, sizeof(priority)) == invalid);
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic), &basic_len));
    CHECK(basic_len == sizeof(basic));
    CHECK(basic.priority == 15 && basic.base_priority == 15);
    priority = 0;
    CHECK(NtSetInformationThread(self, 3, &priority, 8) == bad_length);
    CHECK(NtSetInformationThread(self, 3, 0, sizeof(priority)) == bad_pointer);
    CHECK(NtSetInformationThread(0x7ffc, 3, &priority, sizeof(priority)) == bad_handle);

    B flag = 0;
    CHECK(!NtSetInformationThread(self, 17, 0, 0));
    CHECK(!NtSetInformationThread(self, 17, &flag, 0));
    CHECK(NtSetInformationThread(self, 17, &flag, 1) == bad_length);
    CHECK(NtSetInformationThread(0x7ffc, 17, 0, 0) == bad_handle);

    B hidden = 0xa5;
    U ret = 0x5a5a5a5au;
    CHECK(!NtQueryInformationThread(self, 17, &hidden, sizeof(hidden), &ret));
    CHECK(hidden == 1 && ret == sizeof(B));
    hidden = 0xa5;
    ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(self, 17, &hidden, 0, &ret) == bad_length);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    CHECK(NtQueryInformationThread(self, 17, &hidden, 4, &ret) ==
        bad_length);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    hidden = 0xa5;
    ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(0x7ffc, 17, &hidden, 4, &ret) ==
        bad_length);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    hidden = 0xa5;
    CHECK(NtQueryInformationThread(self, 17, &hidden, 0, (U*)1) ==
        bad_pointer);
    CHECK(hidden == 0xa5);
    CHECK(NtQueryInformationThread(self, 17, 0, sizeof(B), &ret) ==
        bad_length);
    CHECK(ret == 0x5a5a5a5au);
    CHECK(NtQueryInformationThread(self, 17, (void*)1, sizeof(B), &ret) ==
        bad_pointer);
    CHECK(ret == 0x5a5a5a5au);
    CHECK(NtQueryInformationThread(self, 17, &hidden, sizeof(B),
        (U*)1) == bad_pointer);
    hidden = 0xa5;
    ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(0x7ffc, 17, &hidden, sizeof(B), &ret) ==
        bad_handle);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    CHECK(NtQueryInformationThread(0, 17, &hidden, sizeof(B), &ret) ==
        bad_handle);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    H nonlocal = 0;
    struct {
        H pid;
        H tid;
    } system_thread = {1, 1};
    CHECK(!NtOpenThread(&nonlocal, 0x40, 0, &system_thread) && nonlocal);
    ThreadBasic nonlocal_basic = {0};
    basic_len = 0;
    CHECK(!NtQueryInformationThread(nonlocal, 0, &nonlocal_basic,
        sizeof(nonlocal_basic), &basic_len));
    CHECK(basic_len == sizeof(nonlocal_basic));
    CHECK(nonlocal_basic.status == 0x103u && nonlocal_basic.teb == 0);
    CHECK(nonlocal_basic.pid == 1 && nonlocal_basic.tid == 1);
    CHECK(nonlocal_basic.affinity == 1 && nonlocal_basic.priority == 8 &&
        nonlocal_basic.base_priority == 0);
    U remote_times[8];
    for (U i = 0; i < 8; ++i) remote_times[i] = 0xa5a5a5a5u;
    query_ret = 0;
    CHECK(!NtQueryInformationThread(nonlocal, 1, remote_times,
        sizeof(remote_times), &query_ret));
    CHECK(query_ret == sizeof(remote_times));
    for (U i = 0; i < 8; ++i) CHECK(remote_times[i] == 0);
    U remote_start[2] = {0xa5a5a5a5u, 0xa5a5a5a5u};
    query_ret = 0;
    CHECK(!NtQueryInformationThread(nonlocal, 9, remote_start,
        sizeof(remote_start), &query_ret));
    CHECK(query_ret == sizeof(remote_start));
    CHECK(remote_start[0] == 0 && remote_start[1] == 0);
    hidden = 0xa5;
    ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(nonlocal, 17, &hidden, sizeof(hidden),
        &ret) == unsupported);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    priority = 0;
    CHECK(NtSetInformationThread(nonlocal, 3, &priority, sizeof(priority)) ==
        unsupported);
    CHECK(NtSetInformationThread(nonlocal, 17, 0, 0) == unsupported);
    CHECK(!NtClose(nonlocal));
    hidden = 0;
    CHECK(!NtQueryInformationThread(self, 17, &hidden, sizeof(hidden), 0));
    CHECK(hidden == 1);

    H query_token = 0;
    CHECK(!NtOpenProcessToken((H)-1, 8, &query_token) && query_token);
    hidden = 0xa5;
    ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(query_token, 17, &hidden, sizeof(hidden),
        &ret) == wrong_type);
    CHECK(hidden == 0xa5 && ret == 0x5a5a5a5au);
    priority = 0;
    CHECK(NtSetInformationThread(query_token, 3, &priority, sizeof(priority)) ==
        wrong_type);
    CHECK(NtSetInformationThread(query_token, 17, 0, 0) == wrong_type);
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(NtQueryInformationThread(query_token, 0, &basic, sizeof(basic),
        &basic_len) == wrong_type);
    CHECK(basic.priority == 0 && basic.base_priority == 0);
    basic_len = 0;
    CHECK(NtQueryInformationThread(0, 0, &basic, sizeof(basic),
        &basic_len) == bad_handle);
    U times_type[8] = {0};
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(query_token, 1, times_type,
        sizeof(times_type), &query_ret) == wrong_type);
    U start_type[2] = {0, 0};
    query_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(query_token, 9, start_type,
        sizeof(start_type), &query_ret) == wrong_type);
    CHECK(query_ret == 0xdeadbeefu);
    last_buf = 0xccccccccu;
    query_ret = 0xdeadbeefu;
    CHECK(!NtQueryInformationThread(query_token, 12, &last_buf,
        sizeof(last_buf), &query_ret));
    CHECK(last_buf == 1 && query_ret == sizeof(last_buf));

    typedef struct {
        uint16_t length;
        uint16_t max;
        U pad;
        const void* buffer;
    } ThreadName;
    typedef struct {
        ThreadName hdr;
        uint16_t data[8];
    } NameQuery;
    static const uint16_t name[] = {0x45, 0x78, 0x70};
    ThreadName tn = {6, 6, 0, name};
    CHECK(sizeof(tn) == 16);
    CHECK(sizeof(NameQuery) == 32);
    CHECK(!NtSetInformationThread(self, 38, &tn, sizeof(tn)));
    U name_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 38, 0, 0, &name_ret) ==
        buffer_too_small);
    CHECK(name_ret == 22);
    uint8_t short_name[20];
    for (U i = 0; i < sizeof(short_name); ++i) short_name[i] = 0xab;
    name_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 38, short_name, sizeof(short_name),
        &name_ret) == buffer_too_small);
    CHECK(name_ret == 22);
    for (U i = 0; i < sizeof(short_name); ++i)
        CHECK(short_name[i] == 0xab);
    NameQuery qn;
    for (U i = 0; i < sizeof(qn); ++i) ((uint8_t*)&qn)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self, 38, &qn, 22, &name_ret));
    CHECK(name_ret == 22);
    CHECK(qn.hdr.length == 6 && qn.hdr.max == 6);
    CHECK(qn.hdr.buffer == (const void*)qn.data);
    for (U i = 0; i < 3; ++i) CHECK(qn.data[i] == name[i]);
    for (U i = 22; i < sizeof(qn); ++i)
        CHECK(((const uint8_t*)&qn)[i] == 0xab);
    for (U i = 0; i < sizeof(qn); ++i) ((uint8_t*)&qn)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self, 38, &qn, sizeof(qn), &name_ret));
    CHECK(name_ret == 22);
    CHECK(qn.hdr.length == 6 && qn.hdr.max == 6);
    CHECK(qn.hdr.buffer == (const void*)qn.data);
    for (U i = 0; i < 3; ++i) CHECK(qn.data[i] == name[i]);
    for (U i = 22; i < sizeof(qn); ++i)
        CHECK(((const uint8_t*)&qn)[i] == 0xab);
    CHECK(NtQueryInformationThread(0x7ffc, 38, &qn, sizeof(qn), &name_ret) ==
        bad_handle);
    CHECK(NtQueryInformationThread(0, 38, &qn, sizeof(qn), &name_ret) ==
        bad_handle);
    CHECK(NtQueryInformationThread(query_token, 38, &qn, sizeof(qn),
        &name_ret) == wrong_type);
    for (U i = 0; i < sizeof(qn); ++i) ((uint8_t*)&qn)[i] = 0xab;
    CHECK(NtQueryInformationThread(self, 38, &qn, sizeof(qn), (U*)1) ==
        bad_pointer);
    CHECK(((const uint8_t*)&qn)[0] == 0xab);
    H nonlocal_name = 0;
    CHECK(!NtOpenThread(&nonlocal_name, 0x40, 0, &system_thread) &&
        nonlocal_name);
    for (U i = 0; i < sizeof(qn); ++i) ((uint8_t*)&qn)[i] = 0xab;
    name_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(nonlocal_name, 38, &qn, sizeof(qn),
        &name_ret) == unsupported);
    CHECK(((const uint8_t*)&qn)[0] == 0xab && name_ret == 0xdeadbeefu);
    CHECK(NtSetInformationThread(query_token, 38, &tn, sizeof(tn)) ==
        wrong_type);
    CHECK(NtSetInformationThread(nonlocal_name, 38, &tn, sizeof(tn)) ==
        unsupported);
    CHECK(!NtClose(nonlocal_name));
    tn.length = 0;
    tn.max = 0;
    tn.buffer = 0;
    CHECK(!NtSetInformationThread(self, 38, &tn, sizeof(tn)));
    for (U i = 0; i < sizeof(qn); ++i) ((uint8_t*)&qn)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self, 38, &qn, 16, &name_ret));
    CHECK(name_ret == 16);
    CHECK(qn.hdr.length == 0 && qn.hdr.max == 0);
    CHECK(qn.hdr.buffer == (const void*)qn.data);
    for (U i = 16; i < sizeof(qn); ++i)
        CHECK(((const uint8_t*)&qn)[i] == 0xab);
    name_ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self, 38, 0, 0, &name_ret) ==
        buffer_too_small);
    CHECK(name_ret == 16);
    tn.length = 4;
    tn.max = 1;
    tn.buffer = name;
    CHECK(NtSetInformationThread(self, 38, &tn, sizeof(tn)) == invalid);
    tn.length = 1;
    tn.max = 2;
    CHECK(NtSetInformationThread(self, 38, &tn, sizeof(tn)) == invalid);
    tn.length = 4;
    tn.max = 4;
    tn.buffer = 0;
    CHECK(NtSetInformationThread(self, 38, &tn, sizeof(tn)) == bad_pointer);
    tn.buffer = (const void*)0x10;
    CHECK(NtSetInformationThread(self, 38, &tn, sizeof(tn)) == bad_pointer);
    tn.buffer = name;
    CHECK(NtSetInformationThread(self, 38, &tn, 8) == bad_length);
    CHECK(NtSetInformationThread(self, 38, &tn, 24) == bad_length);
    CHECK(!NtSetInformationThread(self, 38, &tn, sizeof(tn)));
    CHECK(NtSetInformationThread(0x7ffc, 38, &tn, sizeof(tn)) == bad_handle);

    U ticket[2] = {0x11223344u, 0x55667788u};
    typedef struct {
        U thread_id;
        U creation_time_low;
        U flags;
        U reserved2;
    } Ticket;
    typedef struct {
        Ticket value;
        U tail;
    } TicketQuery;
    CHECK(sizeof(Ticket) == 16 && sizeof(TicketQuery) == 20);
    CHECK(!NtSetInformationThread(self, 44, ticket, sizeof(ticket)));
    uint8_t* teb = current_teb();
    CHECK(teb != 0);
    for (U i = 0; i < 4; ++i) {
        CHECK(teb[0x2b8 + i] == (uint8_t)(ticket[0] >> (i * 8)));
        CHECK(teb[0x2bc + i] == (uint8_t)(ticket[1] >> (i * 8)));
    }
    TicketQuery tq;
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    U ticket_ret = 0;
    CHECK(!NtQueryInformationThread(self, 44, &tq, 16, &ticket_ret));
    CHECK(ticket_ret == 16);
    CHECK(tq.value.thread_id == ticket[0]);
    CHECK(tq.value.creation_time_low == ticket[1]);
    CHECK(tq.value.flags == 1 && tq.value.reserved2 == 0);
    CHECK(tq.tail == 0xa5a5a5a5u);
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    ticket_ret = 0;
    CHECK(!NtQueryInformationThread(self, 44, &tq, sizeof(tq), &ticket_ret));
    CHECK(ticket_ret == 16);
    CHECK(tq.value.thread_id == ticket[0]);
    CHECK(tq.value.creation_time_low == ticket[1]);
    CHECK(tq.value.flags == 1 && tq.value.reserved2 == 0);
    CHECK(tq.tail == 0xa5a5a5a5u);
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    ticket_ret = 0;
    CHECK(NtQueryInformationThread(self, 44, &tq, 8, &ticket_ret) ==
        bad_length);
    CHECK(((const uint8_t*)&tq)[0] == 0xa5 && tq.tail == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(self, 44, 0, 16, &ticket_ret) ==
        bad_pointer);
    CHECK(NtQueryInformationThread(self, 44, &tq, 16, (U*)1) ==
        bad_pointer);
    CHECK(((const uint8_t*)&tq)[0] == 0xa5 && tq.tail == 0xa5a5a5a5u);
    CHECK(NtQueryInformationThread(0x7ffc, 44, &tq, 16, &ticket_ret) ==
        bad_handle);
    CHECK(NtQueryInformationThread(0, 44, &tq, 16, &ticket_ret) ==
        bad_handle);
    CHECK(NtQueryInformationThread(query_token, 44, &tq, 16, &ticket_ret) ==
        wrong_type);
    CHECK(NtSetInformationThread(self, 44, ticket, 4) == bad_length);
    CHECK(NtSetInformationThread(self, 44, ticket, 16) == bad_length);
    CHECK(NtSetInformationThread(self, 44, 0, sizeof(ticket)) == bad_pointer);
    CHECK(NtSetInformationThread(0x7ffc, 44, ticket, sizeof(ticket)) == bad_handle);
    CHECK(NtSetInformationThread(0, 44, ticket, sizeof(ticket)) == bad_handle);
    U zero_ticket[2] = {0, 0};
    CHECK(!NtSetInformationThread(self, 44, zero_ticket, sizeof(zero_ticket)));
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    ticket_ret = 0;
    CHECK(!NtQueryInformationThread(self, 44, &tq, 16, &ticket_ret));
    CHECK(ticket_ret == 16);
    CHECK(tq.value.thread_id == 0 && tq.value.creation_time_low == 0);
    CHECK(tq.value.flags == 1 && tq.value.reserved2 == 0);
    CHECK(tq.tail == 0xa5a5a5a5u);
    for (U i = 0; i < 8; ++i) CHECK(teb[0x2b8 + i] == 0);
    H token = 0;
    CHECK(!NtOpenProcessToken((H)-1, 8, &token) && token);
    CHECK(NtSetInformationThread(token, 44, ticket, sizeof(ticket)) ==
        wrong_type);
    CHECK(!NtClose(token));
    H remote = 0;
    struct {
        H pid;
        H tid;
    } remote_thread = {1, 1};
    CHECK(!NtOpenThread(&remote, 0x40, 0, &remote_thread) && remote);
    CHECK(NtSetInformationThread(remote, 44, ticket, sizeof(ticket)) ==
        invalid);
    CHECK(NtQueryInformationThread(remote, 44, &tq, 16, &ticket_ret) ==
        invalid);
    CHECK(!NtClose(remote));
    U worker_tid = 0;
    H thread = CreateThread(0, 0, worker, 0, 0, &worker_tid);
    U code = 0;
    CHECK(thread && !WaitForSingleObject(thread, 0xffffffff));
    CHECK(GetExitCodeThread(thread, &code) && code == no_token);
    CHECK(worker_tid != 0);
    ThreadBasic dead = {0};
    basic_len = 0;
    CHECK(!NtQueryInformationThread(thread, 0, &dead, sizeof(dead), &basic_len));
    CHECK(basic_len == sizeof(dead) && dead.status == no_token);
    CHECK(dead.pid != 0 && dead.tid == worker_tid && dead.teb != 0);
    CHECK(dead.affinity == 1 && dead.priority == 8 && dead.base_priority == 0);
    U dead_times[8];
    for (U i = 0; i < 8; ++i) dead_times[i] = 0xa5a5a5a5u;
    query_ret = 0;
    CHECK(!NtQueryInformationThread(thread, 1, dead_times, sizeof(dead_times),
        &query_ret));
    CHECK(query_ret == sizeof(dead_times));
    for (U i = 0; i < 8; ++i) CHECK(dead_times[i] == 0);
    U dead_start[2] = {0xa5a5a5a5u, 0xa5a5a5a5u};
    query_ret = 0;
    CHECK(!NtQueryInformationThread(thread, 9, dead_start,
        sizeof(dead_start), &query_ret));
    CHECK(query_ret == sizeof(dead_start));
    CHECK(dead_start[0] != 0 || dead_start[1] != 0);
    B dead_hidden = 0xa5;
    U dead_ret = 0x5a5a5a5au;
    CHECK(NtQueryInformationThread(thread, 17, &dead_hidden,
        sizeof(dead_hidden), &dead_ret) == terminating);
    CHECK(dead_hidden == 0xa5 && dead_ret == 0x5a5a5a5au);
    priority = 1;
    CHECK(NtSetInformationThread(thread, 3, &priority, sizeof(priority)) ==
        terminating);
    CHECK(NtSetInformationThread(thread, 17, 0, 0) == terminating);
    ThreadName dead_tn = {4, 4, 0, name};
    CHECK(NtSetInformationThread(thread, 38, &dead_tn, sizeof(dead_tn)) ==
        terminating);
    NameQuery dead_q;
    for (U i = 0; i < sizeof(dead_q); ++i) ((uint8_t*)&dead_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(thread, 38, &dead_q, sizeof(dead_q),
        &name_ret));
    CHECK(name_ret == 16 && dead_q.hdr.length == 0 && dead_q.hdr.max == 0);
    CHECK(((const uint8_t*)&dead_q)[16] == 0xab);
    CHECK(NtSetInformationThread(thread, 44, ticket, sizeof(ticket)) ==
        invalid);
    CHECK(NtQueryInformationThread(thread, 44, &tq, 16, &ticket_ret) ==
        invalid);
    CHECK(CloseHandle(thread));
    live_stop = 0;
    H live = CreateThread(0, 0, live_worker, 0, 0, 0);
    CHECK(live);
    H live_other = CreateThread(0, 0, live_worker, 0, 0, 0);
    CHECK(live_other && live_other != live);
    last_buf = 0xa5a5a5a5u;
    query_ret = 0;
    CHECK(!NtQueryInformationThread(live, 12, &last_buf, sizeof(last_buf),
        &query_ret));
    CHECK(last_buf == 0 && query_ret == sizeof(last_buf));
    CHECK(NtSetInformationThread(live, 44, ticket, sizeof(ticket)) ==
        invalid);
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    CHECK(NtQueryInformationThread(live, 44, &tq, 16, &ticket_ret) ==
        invalid);
    CHECK(((const uint8_t*)&tq)[0] == 0xa5 && tq.tail == 0xa5a5a5a5u);
    priority = 1;
    CHECK(!NtSetInformationThread(live, 3, &priority, sizeof(priority)));
    ThreadBasic live_basic = {0}, other_basic = {0};
    basic_len = 0;
    CHECK(!NtQueryInformationThread(live, 0, &live_basic, sizeof(live_basic),
        &basic_len));
    CHECK(live_basic.status == 0x103u && live_basic.tid != 0 &&
        live_basic.teb != 0 && live_basic.affinity == 1);
    CHECK(live_basic.priority == 9 && live_basic.base_priority == 1);
    basic_len = 0;
    CHECK(!NtQueryInformationThread(live_other, 0, &other_basic,
        sizeof(other_basic), &basic_len));
    CHECK(other_basic.status == 0x103u && other_basic.tid != 0 &&
        other_basic.tid != live_basic.tid && other_basic.teb != 0 &&
        other_basic.affinity == 1);
    CHECK(other_basic.priority == 8 && other_basic.base_priority == 0);
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 15 && basic.base_priority == 15);
    CHECK(!NtSetInformationThread(live, 17, 0, 0));
    B live_hidden = 0, other_hidden = 0xa5;
    ret = 0;
    CHECK(!NtQueryInformationThread(live, 17, &live_hidden, sizeof(live_hidden),
        &ret));
    CHECK(live_hidden == 1 && ret == sizeof(B));
    ret = 0;
    CHECK(!NtQueryInformationThread(live_other, 17, &other_hidden,
        sizeof(other_hidden), &ret));
    CHECK(other_hidden == 0 && ret == sizeof(B));
    static const uint16_t live_name[] = {0x53, 0x69, 0x62};
    ThreadName live_tn = {6, 6, 0, live_name};
    CHECK(!NtSetInformationThread(live, 38, &live_tn, sizeof(live_tn)));
    NameQuery live_q, other_q, self_q;
    for (U i = 0; i < sizeof(live_q); ++i) ((uint8_t*)&live_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(live, 38, &live_q, 22, &name_ret));
    CHECK(name_ret == 22);
    CHECK(live_q.hdr.length == 6 && live_q.hdr.max == 6);
    CHECK(live_q.hdr.buffer == (const void*)live_q.data);
    for (U i = 0; i < 3; ++i) CHECK(live_q.data[i] == live_name[i]);
    for (U i = 0; i < sizeof(other_q); ++i) ((uint8_t*)&other_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(live_other, 38, &other_q, 16, &name_ret));
    CHECK(name_ret == 16);
    CHECK(other_q.hdr.length == 0 && other_q.hdr.max == 0);
    CHECK(other_q.hdr.buffer == (const void*)other_q.data);
    for (U i = 0; i < sizeof(self_q); ++i) ((uint8_t*)&self_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self, 38, &self_q, 20, &name_ret));
    CHECK(name_ret == 20);
    CHECK(self_q.hdr.length == 4 && self_q.hdr.max == 4);
    CHECK(self_q.hdr.buffer == (const void*)self_q.data);
    CHECK(self_q.data[0] == name[0] && self_q.data[1] == name[1]);
    live_stop = 1;
    CHECK(!WaitForSingleObject(live, 0xffffffff));
    CHECK(!WaitForSingleObject(live_other, 0xffffffff));
    for (U i = 0; i < sizeof(live_q); ++i) ((uint8_t*)&live_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(live, 38, &live_q, 22, &name_ret));
    CHECK(name_ret == 22 && live_q.hdr.length == 6 && live_q.hdr.max == 6);
    for (U i = 0; i < 3; ++i) CHECK(live_q.data[i] == live_name[i]);
    CHECK(CloseHandle(live) && CloseHandle(live_other));
    CHECK(!NtClose(query_token));

    U slot[6] = {0};
    CHECK(NtSetInformationThread(self, 57, slot, sizeof(slot)) == not_implemented);

    priority = 0;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 8 && basic.base_priority == 0);
    CHECK(GetThreadPriority((H)-2) == 0);
    CHECK(SetThreadPriority((H)-2, 2));
    CHECK(GetThreadPriority((H)-2) == 2);
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 10 && basic.base_priority == 2);
    CHECK(!SetThreadPriority((H)-2, 3));
    CHECK(GetThreadPriority((H)-2) == 2);
    CHECK(SetThreadPriority((H)-2, 15));
    CHECK(GetThreadPriority((H)-2) == 15);
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 15 && basic.base_priority == 16);
    CHECK(SetThreadPriority((H)-2, -15));
    CHECK((int)GetThreadPriority((H)-2) == -15);
    basic.priority = 0;
    basic.base_priority = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.priority == 1 && basic.base_priority == -16);
    CHECK(SetThreadPriority((H)-2, -2));
    CHECK((int)GetThreadPriority((H)-2) == -2);
    CHECK(SetThreadPriority((H)-2, 0));
    CHECK(GetThreadPriority((H)-2) == 0);

    ThreadBasic self_basic = {0};
    U self_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &self_basic, sizeof(self_basic),
        &self_len));
    CHECK(self_len == sizeof(self_basic) && self_basic.pid != 0 &&
        self_basic.tid != 0);
    CHECK(self_basic.status == 0x103u && self_basic.teb != 0 &&
        self_basic.affinity == 1);
    struct {
        H pid;
        H tid;
    } self_cid = {self_basic.pid, self_basic.tid};
    H self_open = 0;
    CHECK(!NtOpenThread(&self_open, 0x40, 0, &self_cid) && self_open);
    priority = 1;
    CHECK(!NtSetInformationThread(self_open, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self, 0, &basic, sizeof(basic), &basic_len));
    CHECK(basic.priority == 9 && basic.base_priority == 1);
    priority = -1;
    CHECK(!NtSetInformationThread(self, 3, &priority, sizeof(priority)));
    basic.priority = 0;
    basic.base_priority = 0;
    basic_len = 0;
    CHECK(!NtQueryInformationThread(self_open, 0, &basic, sizeof(basic),
        &basic_len));
    CHECK(basic.status == 0x103u && basic.affinity == 1 &&
        basic.teb == self_basic.teb && basic.pid == self_basic.pid &&
        basic.tid == self_basic.tid);
    CHECK(basic.priority == 7 && basic.base_priority == -1);
    static const uint16_t self_name[] = {0x41, 0x42};
    ThreadName self_tn = {4, 4, 0, self_name};
    CHECK(!NtSetInformationThread(self_open, 38, &self_tn, sizeof(self_tn)));
    for (U i = 0; i < sizeof(self_q); ++i) ((uint8_t*)&self_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self, 38, &self_q, 20, &name_ret));
    CHECK(name_ret == 20 && self_q.hdr.length == 4 && self_q.hdr.max == 4);
    CHECK(self_q.hdr.buffer == (const void*)self_q.data);
    CHECK(self_q.data[0] == self_name[0] && self_q.data[1] == self_name[1]);
    static const uint16_t self_name2[] = {0x43, 0x44};
    ThreadName self_tn2 = {4, 4, 0, self_name2};
    CHECK(!NtSetInformationThread(self, 38, &self_tn2, sizeof(self_tn2)));
    for (U i = 0; i < sizeof(self_q); ++i) ((uint8_t*)&self_q)[i] = 0xab;
    name_ret = 0;
    CHECK(!NtQueryInformationThread(self_open, 38, &self_q, 20, &name_ret));
    CHECK(name_ret == 20 && self_q.hdr.length == 4 && self_q.hdr.max == 4);
    CHECK(self_q.hdr.buffer == (const void*)self_q.data);
    CHECK(self_q.data[0] == self_name2[0] && self_q.data[1] == self_name2[1]);
    U open_ticket[2] = {0x10203040u, 0x50607080u};
    CHECK(!NtSetInformationThread(self_open, 44, open_ticket,
        sizeof(open_ticket)));
    for (U i = 0; i < 4; ++i) {
        CHECK(teb[0x2b8 + i] == (uint8_t)(open_ticket[0] >> (i * 8)));
        CHECK(teb[0x2bc + i] == (uint8_t)(open_ticket[1] >> (i * 8)));
    }
    for (U i = 0; i < sizeof(tq); ++i) ((uint8_t*)&tq)[i] = 0xa5;
    ticket_ret = 0;
    CHECK(!NtQueryInformationThread(self_open, 44, &tq, 16, &ticket_ret));
    CHECK(ticket_ret == 16);
    CHECK(tq.value.thread_id == open_ticket[0]);
    CHECK(tq.value.creation_time_low == open_ticket[1]);
    CHECK(tq.value.flags == 1 && tq.value.reserved2 == 0);
    CHECK(tq.tail == 0xa5a5a5a5u);
    CHECK(!NtSetInformationThread(self_open, 44, zero_ticket,
        sizeof(zero_ticket)));
    for (U i = 0; i < 8; ++i) CHECK(teb[0x2b8 + i] == 0);
    priority = 0;
    CHECK(!NtSetInformationThread(self_open, 3, &priority, sizeof(priority)));
    CHECK(GetThreadPriority((H)-2) == 0);
    CHECK(!NtClose(self_open));
    SAY("[PASS] Thread base priority, hide, name, ticket and shared slot validation");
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
    thread_set_info();
    access();
    NtTerminateProcess((H)-1, 0);
}
