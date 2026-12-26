#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef uint16_t W;
typedef struct {
    U low;
    int32_t high;
    U attr;
} EntryState;
typedef struct {
    U count;
    EntryState entries[3];
} Adjustment;

#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtAdjustPrivilegesToken, H, unsigned char, const void*, U, void*, U*);
NT(NtQueryInformationToken, H, U, void*, U, U*);
NT(NtQueryObject, H, U, void*, U, U*);
NT(NtSetInformationObject, H, U, const void*, U);
NT(NtCreatePrivateNamespace, H*, U, const void*, const void*);
NT(NtOpenPrivateNamespace, H*, U, const void*, const void*);
NT(NtDeletePrivateNamespace, H);
NT(NtFilterToken, H, U, const void*, const void*, const void*, H*);
NT(NtQuerySystemInformation, U, void*, U, U*);
NT(NtQuerySystemInformationEx, U, const void*, U, void*, U, U*);
NT(NtOpenProcessToken, H, U, H*);
NT(NtOpenProcessTokenEx, H, U, U, H*);
NT(NtDuplicateObject, H, H, H, H*, U, U, U);
NT(NtDuplicateToken, H, U, H, U, U, H*);
NT(NtCreateUserProcess, H*, H*, U, U, H, H, U, U, H, H*, const void*);
NT(NtSetInformationProcess, H, U, const void*, U);
NT(NtAllocateVirtualMemory, H, H*, H, H*, U, U);
NT(NtProtectVirtualMemory, H, H*, H*, U, U*);
NT(NtFreeVirtualMemory, H, H*, H*, U);
NT(NtTerminateProcess, H, U);
NT(NtWriteFile, H, H, H, H, H*, const char*, U, H, H);
NT(NtClose, H);

NT(OpenProcessToken, H, U, H*);
NT(AdjustTokenPrivileges, H, U, const void*, U, void*, U*);
NT(GetTokenInformation, H, U, void*, U, U*);
NT(GetLastError, void);
__declspec(dllimport) void SetLastError(U);

static const H current = (H)-1;
static const U denied = 0xc0000022;
static const U invalid = 0xc000000d;
static const U wrong_type = 0xc0000024;
static const U bad_pointer = 0xc0000005;
static const U unsupported = 0xc00000bb;
static const U not_assigned = 0x106;

static void say(const char* text, U len) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, text, len, 0, 0);
}

#define SAY(s) say(s "\n", sizeof(s))
#define CHECK(x) do { if (!(x)) { SAY("[FAIL] " #x); NtTerminateProcess(current, 1); } } while (0)

static U adjust(H token, const void* list) {
    return NtAdjustPrivilegesToken(token, 0, list, 0, 0, 0);
}

static void query(H token, U expected_count) {
    U data[128] = {1, 2, 3, 4, 5};
    U len = 99;
    const U needed = 4 + 12 * expected_count;
    CHECK(NtQueryInformationToken(token, 3, 0, 0, &len) == 0xc0000023 && len == needed);
    CHECK(NtQueryInformationToken(token, 3, data, needed - 1, &len) == 0xc0000023 && len == needed);
    CHECK(data[0] == 1 && data[1] == 2 && data[2] == 3 && data[3] == 4 && data[4] == 5);
    CHECK(GetTokenInformation(token, 3, data, sizeof(data), &len));
    CHECK(len == needed && data[0] == expected_count);
}

static void foreign(H token, const Adjustment* removed) {
    static const W image[] = L"\\??\\C:\\privileges.exe";
    const H attr[] = {40, 0x20005, sizeof(image)-2, (H)image, 0};
    H info[11] = {sizeof(info)};
    H proc = 0, thread = 0, out = 0;
    CHECK(!NtCreateUserProcess(&proc, &thread, 0x1fffff, 0x1fffff, 0, 0,
        0, 1, 0, info, attr) && proc && thread);
    CHECK(NtOpenProcessToken(proc, 0x2a, &out) == unsupported && !out);
    CHECK(NtOpenProcessTokenEx(proc, 0x2a, 0, &out) == unsupported && !out);
    CHECK(!NtOpenProcessToken(proc, 8, &out) && out);
    U count[4] = {1, 2, 3, 4}, len = 99;
    CHECK(NtQueryInformationToken(out, 3, count, sizeof(count), &len) == unsupported && count[0] == 1);
    CHECK(adjust(out, removed) == denied && !NtClose(out));
    out = 0;
    CHECK(NtDuplicateObject(proc, token, current, &out, 0, 0, 2) == unsupported && !out);
    CHECK(NtDuplicateObject(current, token, proc, &out, 0, 0, 2) == unsupported && !out);
    H assign[2] = {token, 0};
    CHECK(NtSetInformationProcess(proc, 9, assign, sizeof(assign)) == denied);
    CHECK(!NtTerminateProcess(proc, 0) && !NtClose(thread) && !NtClose(proc));
}

static void boundaries(H token) {
    H area = 0, size = 131072;
    CHECK(!NtAllocateVirtualMemory(current, &area, 0, &size, 0x3000, 4));
    H boundary = area + 65536, span = 65536;
    U old = 0;
    CHECK(!NtProtectVirtualMemory(current, &boundary, &span, 1, &old));
    U* edge = (U*)(boundary - 4);
    *edge = 1;
    CHECK(adjust(token, edge) == bad_pointer);
    CHECK(*edge == 1);
    U len = 99;
    CHECK(NtQueryInformationToken(token, 3, edge, 16, &len) == bad_pointer && len == 99);
    CHECK(*edge == 1);
    size = 0;
    CHECK(!NtFreeVirtualMemory(current, &area, &size, 0x8000));
}

void Entry(void) {
    H token = 0;
    CHECK(OpenProcessToken(current, 0x2a, &token) && token);
    query(token, 31);
    const Adjustment removed = {3, {{2, 0, 4}, {31, 0, 4}, {32, 0, 4}}};
    SetLastError(73);
    CHECK(AdjustTokenPrivileges(token, 0, &removed, 0, 0, 0));
    CHECK(GetLastError() == 0);
    // removing again fails because those privileges were permanently removed
    SetLastError(73);
    CHECK(AdjustTokenPrivileges(token, 0, &removed, 0, 0, 0));
    CHECK(GetLastError() == 1300);
    CHECK(adjust(token, &removed) == not_assigned);
    query(token, 28);
    query((H)-4, 28);
    query((H)-6, 28);
    CHECK(adjust((H)-4, &removed) == denied && adjust((H)-6, &removed) == denied);
    CHECK(adjust((H)-5, &removed) == 0xc000007c);
    CHECK(adjust(8, &removed) == wrong_type);
    CHECK(adjust(0, &removed) == 0xc0000008);
    CHECK(NtQueryInformationToken((H)-5, 3, 0, 0, 0) == 0xc000007c);
    CHECK(NtQueryInformationToken(token, 3, 0, 0, 0) == bad_pointer);
    H object = 0, restricted = 0, copied = 0, adjust_only = 0;
    CHECK(NtOpenProcessToken(0, 0x2a, &object) == 0xc0000008 && !object);
    CHECK(NtOpenProcessToken(8, 0x2a, &object) == wrong_type && !object);
    CHECK(NtOpenProcessToken(current, 0x80000020, &object) == unsupported && !object);
    CHECK(NtOpenProcessTokenEx(current, 0x2a, 2, &object) == unsupported && !object);
    CHECK(!NtOpenProcessTokenEx(current, 0x28, 0x200, &object) && object);
    CHECK(adjust(object, &removed) == not_assigned && !NtClose(object));
    object = 0;
    CHECK(NtOpenProcessToken(current, 0x2a, (H*)1) == bad_pointer);
    CHECK(!NtOpenProcessTokenEx(current, 0x20, 0, &adjust_only) && adjust_only);
    CHECK(adjust(adjust_only, &removed) == not_assigned);
    U canary[14] = {9, 8, 7, 6}, len = 5;
    CHECK(NtQueryInformationToken(adjust_only, 3, canary, sizeof(canary), &len) == denied && len == 5);
    CHECK(NtAdjustPrivilegesToken(adjust_only, 0, &removed, 16, canary, &len) == denied && len == 5);
    CHECK(!NtDuplicateObject(current, token, current, &restricted, 8, 0, 0) && restricted);
    CHECK(adjust(restricted, &removed) == denied);
    query(restricted, 28);
    CHECK(!NtQueryObject(restricted, 0, canary, sizeof(canary), &len) && canary[1] == 8);
    CHECK(NtDuplicateToken(restricted, 0x20, 0, 0, 1, &object) == denied && !object);
    CHECK(NtDuplicateObject(current, token, current, &object, 0, 0, 1) == unsupported && !object);
    CHECK(!NtDuplicateObject(current, token, current, &copied, 0, 0, 2) && copied);
    CHECK(adjust(copied, &removed) == not_assigned);
    CHECK(!NtDuplicateToken(token, 0x28, 0, 0, 1, &object) && object);
    CHECK(adjust(object, &removed) == not_assigned && !NtClose(object));
    foreign(token, &removed);

    U bad = 0xffffffff;
    CHECK(adjust(token, &bad) == invalid);
    bad = 67;
    CHECK(adjust(token, &bad) == invalid);
    CHECK(adjust(token, 0) == invalid);
    CHECK(adjust(token, (void*)4) == bad_pointer);
    CHECK(adjust(token, (const char*)&removed+1) == 0x80000002);
    canary[0] = 9;
    len = 5;
    CHECK(NtAdjustPrivilegesToken(token, 0, &removed, 3, canary, &len) == 0xc0000023);
    CHECK(canary[0] == 9 && len == 4);
    len = 5;
    CHECK(NtAdjustPrivilegesToken(token, 0, &removed, 16, canary, &len) == not_assigned);
    CHECK(!canary[0] && canary[1] == 8 && len == 4);
    len = 5;
    CHECK(NtAdjustPrivilegesToken(token, 0, &removed, 0, 0, &len) == not_assigned && len == 5);
    // enable SeSecurityPrivilege (8) on a duplicate, verify PreviousState and atomic rollback
    H dup = 0;
    CHECK(!NtDuplicateToken(token, 0x28, 0, 0, 1, &dup) && dup);
    const Adjustment sec = {1, {{8, 0, 2}, {0, 0, 0}, {0, 0, 0}}};
    canary[0] = 9;
    len = 5;
    CHECK(NtAdjustPrivilegesToken(dup, 0, &sec, 12, canary, &len) == 0xc0000023);
    CHECK(canary[0] == 9 && len == 16);
    CHECK(!NtAdjustPrivilegesToken(dup, 0, &sec, sizeof(canary), canary, &len));
    CHECK(len == 16 && canary[0] == 1 && canary[1] == 8 && canary[2] == 0 && canary[3] == 0);
    // DisableAllPrivileges disables all enabled privileges on dup without touching primary
    U prev_all[128] = {0};
    len = 0;
    CHECK(!NtAdjustPrivilegesToken(dup, 1, 0, sizeof(prev_all), prev_all, &len));
    CHECK(prev_all[0] > 0 && len == 4 + 12 * prev_all[0]);
    CHECK(!NtAdjustPrivilegesToken(dup, 1, 0, sizeof(prev_all), prev_all, &len) && prev_all[0] == 0 && len == 4);
    CHECK(!NtClose(dup));
    // removed privileges cannot be re-enabled
    Adjustment enabled = removed;
    enabled.entries[0].attr = 2;
    CHECK(adjust(token, &enabled) == not_assigned);
    SetLastError(73);
    CHECK(AdjustTokenPrivileges(token, 0, &enabled, 0, 0, 0) && GetLastError() == 1300);
    enabled.entries[0].attr = 6;
    CHECK(adjust(token, &enabled) == not_assigned);
    // removing a present privilege (13) together with missing {31, 32} removes 13 and reports not_assigned
    enabled.entries[0].attr = 4;
    enabled.entries[0].low = 13;
    CHECK(adjust(token, &enabled) == not_assigned);
    query(token, 27);
    const U empty = 0;
    CHECK(!adjust(token, &empty));
    boundaries(token);
    query(token, 27);

    unsigned char hflags[2] = {1, 1};
    unsigned char hq[2] = {0, 0};
    U hlen = 0;
    CHECK(!NtSetInformationObject(token, 4, hflags, 2));
    CHECK(!NtQueryObject(token, 4, hq, 2, &hlen) && hlen == 2 && hq[0] == 1 && hq[1] == 1);
    CHECK(NtClose(token) != 0);
    CHECK(!NtQueryObject(token, 4, hq, 2, &hlen) && hq[0] == 1 && hq[1] == 1);
    hflags[0] = 0;
    hflags[1] = 0;
    CHECK(!NtSetInformationObject(token, 4, hflags, 2));
    CHECK(!NtQueryObject(token, 4, hq, 2, &hlen) && hq[0] == 0 && hq[1] == 0);

    unsigned char dbg[2] = {9, 9};
    U dlen = 0;
    CHECK(!NtQuerySystemInformation(0x23, dbg, 2, &dlen) && dlen == 2 && dbg[0] == 0 && dbg[1] == 1);
    H zero_proc = 0;
    U ex_out[2] = {9, 9};
    U ex_len = 0;
    CHECK(!NtQuerySystemInformationEx(0xe6, &zero_proc, 8, ex_out, 8, &ex_len) && ex_len == 8);

    struct {
        U version;
        U items;
        U total_size;
        U flags;
        U entry_type;
        U entry_size;
        W name[4];
    } bd = {1, 1, 32, 0, 1, 16, {L'W', L'D', L'N', L'S'}};
    H ns1 = 0, ns2 = 0;
    CHECK(NtOpenPrivateNamespace(&ns1, 0x2000000, 0, &bd) == 0xc0000034 && !ns1);
    CHECK(!NtCreatePrivateNamespace(&ns1, 0x2000000, 0, &bd) && ns1);
    CHECK(NtCreatePrivateNamespace(&ns2, 0x2000000, 0, &bd) == 0xc0000035 && !ns2);
    CHECK(!NtOpenPrivateNamespace(&ns2, 0x2000000, 0, &bd) && ns2);
    CHECK(!NtDeletePrivateNamespace(ns1));
    CHECK(!NtClose(ns2) && !NtClose(ns1));
    ns1 = 0;
    CHECK(NtOpenPrivateNamespace(&ns1, 0x2000000, 0, &bd) == 0xc0000034 && !ns1);

    unsigned char world_sid[12] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
    struct {
        U count;
        U pad0;
        H sid;
        U attr;
        U pad1;
    } rs = {1, 0, (H)world_sid, 0, 0};
    H filtered = 0;
    CHECK(!NtFilterToken(token, 1 | 8, 0, 0, &rs, &filtered) && filtered);
    query(filtered, 1);
    U rbuf[32] = {0};
    U rlen = 0;
    CHECK(!NtQueryInformationToken(filtered, 11, rbuf, sizeof(rbuf), &rlen) && rbuf[0] == 1);
    CHECK(!NtClose(filtered));

    CHECK(!NtClose(token) && adjust(token, &removed) == 0xc0000008);
    CHECK(!NtClose(adjust_only) && !NtClose(restricted) && !NtClose(copied));
    SAY("[PASS] Original AdjustTokenPrivileges tracks SYSTEM privilege removal and state");
    NtTerminateProcess(current, 0);
}
