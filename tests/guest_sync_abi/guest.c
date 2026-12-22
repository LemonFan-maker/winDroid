#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef int32_t ST;
typedef uint8_t B;
typedef void* P;

typedef struct {
    ST status;
    uint32_t padding;
    uint64_t information;
} IO_STATUS_BLOCK;

typedef struct {
    uint64_t key;
    uint64_t apc;
    IO_STATUS_BLOCK result;
} IoEntry;

typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t padding;
    uint16_t* Buffer;
} UNICODE_STRING;

typedef struct {
    uint32_t Length;
    uint32_t padding0;
    H RootDirectory;
    UNICODE_STRING* ObjectName;
    uint32_t Attributes;
    uint32_t padding1;
    P SecurityDescriptor;
    P SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    uint32_t Version;
    uint32_t Reserved;
    int64_t NoWakeTolerance;
} T2_PARAMS;

typedef struct {
    int64_t DueTime;
    uint64_t TimerApcRoutine;
    uint64_t TimerContext;
    uint64_t WakeContext;
    uint32_t Period;
    uint32_t TolerableDelay;
    uint64_t PreviousState;
} TIMER_EX_INFO;

__declspec(dllimport) H CreateThread(P, uint64_t, U (*)(P), P, U, U*);
__declspec(dllimport) H GetCurrentProcess(void);
__declspec(dllimport) U GetCurrentThreadId(void);
__declspec(dllimport) U GetCurrentProcessId(void);
__declspec(dllimport) int DuplicateHandle(H, H, H, H*, U, int, U);
__declspec(dllimport) H GetStdHandle(U);
__declspec(dllimport) int WriteFile(H, const void*, U, U*, P);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);

__declspec(dllimport) ST NtCreateEvent(H*, U, P, U, B);
__declspec(dllimport) ST NtOpenEvent(H*, U, P);
__declspec(dllimport) ST NtSetEvent(H, int32_t*);
__declspec(dllimport) ST NtResetEvent(H, int32_t*);
__declspec(dllimport) ST NtClearEvent(H);
__declspec(dllimport) ST NtPulseEvent(H, int32_t*);
__declspec(dllimport) ST NtQueryEvent(H, U, P, U, U*);
__declspec(dllimport) ST NtCreateMutant(H*, U, P, B);
__declspec(dllimport) ST NtReleaseMutant(H, int32_t*);
__declspec(dllimport) ST NtQueryMutant(H, U, P, U, U*);
__declspec(dllimport) ST NtCreateSemaphore(H*, U, P, int32_t, int32_t);
__declspec(dllimport) ST NtReleaseSemaphore(H, int32_t, int32_t*);
__declspec(dllimport) ST NtQuerySemaphore(H, U, P, U, U*);
__declspec(dllimport) ST NtCreateTimer(H*, U, P, U);
__declspec(dllimport) ST NtCreateTimer2(H*, void*, void*, U, U);
__declspec(dllimport) ST NtSetTimer(H, const int64_t*, void*, void*, B, int32_t, B*);
__declspec(dllimport) ST NtSetTimer2(H, const int64_t*, const int64_t*, const void*);
__declspec(dllimport) ST NtSetTimerEx(H, U, void*, U);
__declspec(dllimport) ST NtCancelTimer(H, B*);
__declspec(dllimport) ST NtCancelTimer2(H, const void*);
__declspec(dllimport) ST NtQueryTimer(H, U, P, U, U*);
__declspec(dllimport) ST NtQueryTimerResolution(U*, U*, U*);
__declspec(dllimport) ST NtSetTimerResolution(U, B, U*);
__declspec(dllimport) ST NtWaitForSingleObject(H, B, const int64_t*);
__declspec(dllimport) ST NtWaitForMultipleObjects(U, const H*, U, B, const int64_t*);
__declspec(dllimport) ST NtDelayExecution(B, const int64_t*);
__declspec(dllimport) ST NtAlertThread(H);
__declspec(dllimport) ST NtAlertThreadByThreadId(U);
__declspec(dllimport) ST NtWaitForAlertByThreadId(P, const int64_t*);
__declspec(dllimport) ST NtCreateIoCompletion(H*, U, P, U);
__declspec(dllimport) ST NtSetIoCompletion(H, uint64_t, uint64_t, ST, uint64_t);
__declspec(dllimport) ST NtRemoveIoCompletion(H, uint64_t*, uint64_t*, IO_STATUS_BLOCK*, const int64_t*);
__declspec(dllimport) ST NtRemoveIoCompletionEx(H, IoEntry*, U, U*, const int64_t*, B);
__declspec(dllimport) ST NtQueryIoCompletion(H, U, P, U, U*);
__declspec(dllimport) ST NtCreateWorkerFactory(H*, U, P, H, H, void*, void*, U, uint64_t, uint64_t);
__declspec(dllimport) ST NtQueryInformationWorkerFactory(H, U, P, U, U*);
__declspec(dllimport) ST NtSetInformationWorkerFactory(H, U, const void*, U);
__declspec(dllimport) ST NtReleaseWorkerFactoryWorker(H);
__declspec(dllimport) ST NtWorkerFactoryWorkerReady(H);
__declspec(dllimport) ST NtShutdownWorkerFactory(H, int32_t*);
__declspec(dllimport) ST NtWaitForWorkViaWorkerFactory(H, P, U, U*, P);
__declspec(dllimport) ST NtAllocateReserveObject(H*, P, U);
__declspec(dllimport) ST NtClose(H);

#define CHECK(x, code) do { if (!(x)) { report_fail(code); ExitProcess(code); } } while (0)
#define WAIT_TIMEOUT 0x102u
#define STATUS_ALERTED 0x101u
#define STATUS_ABANDONED 0x80u
#define ACCESS_VIOLATION 0xC0000005u
#define ACCESS_DENIED 0xC0000022u
#define INVALID_HANDLE 0xC0000008u
#define INVALID_CID 0xC000000Bu
#define INVALID_PARAMETER 0xC000000Du
#define INVALID_PARAMETER_1 0xC00000EFu
#define INVALID_PARAMETER_2 0xC00000F0u
#define INVALID_PARAMETER_3 0xC00000F1u
#define INVALID_PARAMETER_4 0xC00000F2u
#define INVALID_PARAMETER_6 0xC00000F4u
#define INVALID_PARAMETER_MIX 0xC0000030u
#define INVALID_INFO_CLASS 0xC0000003u
#define INFO_LENGTH_MISMATCH 0xC0000004u
#define DATATYPE_MISALIGNMENT 0x80000002u
#define MUTANT_NOT_OWNED 0xC0000046u
#define SEMAPHORE_LIMIT_EXCEEDED 0xC0000047u
#define NOT_IMPLEMENTED 0xC0000002u
#define TIMER_RESOLUTION_NOT_SET 0xC0000245u
#define TIMER_RESUME_IGNORED 0x40000025u
#define ALL_ACCESS 0x001F0003u

static uint32_t load_u32(const void* p) {
    uint32_t v = 0;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static int32_t load_i32(const void* p) {
    int32_t v = 0;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static int64_t load_i64(const void* p) {
    int64_t v = 0;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static void say(const char* text) {
    U len = 0;
    U written = 0;
    while (text[len]) ++len;
    WriteFile(GetStdHandle((U)-11), text, len, &written, 0);
}

static void report_fail(U code) {
    char buf[48];
    static const char prefix[] = "[FAIL] guest_sync_abi exit code ";
    U n = 0;
    while (prefix[n]) { buf[n] = prefix[n]; ++n; }
    char digits[12];
    U d = 0;
    U value = code;
    if (!value) {
        digits[d++] = '0';
    } else {
        while (value && d < sizeof(digits)) {
            digits[d++] = (char)('0' + (value % 10));
            value /= 10;
        }
    }
    while (d) buf[n++] = digits[--d];
    buf[n++] = '\n';
    U written = 0;
    WriteFile(GetStdHandle((U)-11), buf, n, &written, 0);
}

static H make_event(U type, int initial) {
    H h = 0;
    ST st = NtCreateEvent(&h, ALL_ACCESS, 0, type, (B)(initial != 0));
    CHECK(st == 0 && h != 0, 100);
    return h;
}

static int wait_zero(H h) {
    const int64_t zero = 0;
    ST st = NtWaitForSingleObject(h, 0, &zero);
    if (st == 0) return 0;
    if ((U)st == WAIT_TIMEOUT) return (int)WAIT_TIMEOUT;
    return -1;
}

static int wait_ms(H h, int64_t ms) {
    int64_t timeout = -ms * 10000;
    ST st = NtWaitForSingleObject(h, 0, &timeout);
    return st == 0;
}

static void sleep_ms(int64_t ms) {
    int64_t interval = -ms * 10000;
    CHECK(NtDelayExecution(0, &interval) == 0, 101);
}

static H g_ready, g_go, g_done, g_target, g_target2, g_mutant;
static volatile U g_worker_result;

static U worker_pulse_single(P arg) {
    (void)arg;
    NtSetEvent(g_ready, 0);
    int64_t go_timeout = -5000000;
    if (NtWaitForSingleObject(g_go, 0, &go_timeout) != 0) {
        g_worker_result = 0xE001u;
        NtSetEvent(g_done, 0);
        return 0;
    }
    int64_t timeout = -5000000;
    g_worker_result = (U)NtWaitForSingleObject(g_target, 0, &timeout);
    NtSetEvent(g_done, 0);
    return 0;
}

static U worker_wait_any_pulse(P arg) {
    (void)arg;
    NtSetEvent(g_ready, 0);
    int64_t go_timeout = -5000000;
    if (NtWaitForSingleObject(g_go, 0, &go_timeout) != 0) {
        g_worker_result = 0xE002u;
        NtSetEvent(g_done, 0);
        return 0;
    }
    H handles[2] = {g_target, g_target2};
    int64_t timeout = -5000000;
    g_worker_result = (U)NtWaitForMultipleObjects(2, handles, 1, 0, &timeout);
    NtSetEvent(g_done, 0);
    return 0;
}

static U worker_abandon_mutant(P arg) {
    (void)arg;
    int64_t zero = 0;
    ST st = NtWaitForSingleObject(g_mutant, 0, &zero);
    if (st != 0) {
        g_worker_result = (U)st;
        return 0;
    }
    g_worker_result = 0;
    NtSetEvent(g_ready, 0);
    sleep_ms(10);
    return 0;
}

static U worker_blocking_alert(P arg) {
    (void)arg;
    NtSetEvent(g_ready, 0);
    int64_t timeout = -5000000;
    g_worker_result = (U)NtWaitForSingleObject(g_target, 1, &timeout);
    NtSetEvent(g_done, 0);
    return 0;
}

static U worker_blocking_delay(P arg) {
    (void)arg;
    NtSetEvent(g_ready, 0);
    int64_t interval = -5000000;
    g_worker_result = (U)NtDelayExecution(1, &interval);
    NtSetEvent(g_done, 0);
    return 0;
}

static void test_events(void) {
    H manual = make_event(0, 0);
    H automatic = make_event(1, 0);
    H invalid = 0;
    CHECK((U)NtCreateEvent(&invalid, ALL_ACCESS, 0, 2, 0) == INVALID_PARAMETER, 109);
    U info[2] = {0xAAAAAAAAu, 0xBBBBBBBBu};
    U ret = 0xCCCCCCCCu;
    CHECK((U)NtQueryEvent(manual, 0, info, 8, &ret) == 0 && ret == 8, 110);
    CHECK(info[0] == 0 && info[1] == 0, 111);
    info[0] = info[1] = 0xDEADBEEFu;
    ret = 0xCCCCCCCCu;
    CHECK((U)NtQueryEvent(automatic, 0, info, 8, &ret) == 0 && ret == 8 &&
        info[0] == 1 && info[1] == 0, 112);
    ret = 0xCCCCCCCCu;
    CHECK((U)NtQueryEvent(manual, 0, info, 12, &ret) == INFO_LENGTH_MISMATCH &&
        ret == 0xCCCCCCCCu, 113);
    CHECK((U)NtQueryEvent(manual, 1, info, 8, &ret) == INVALID_INFO_CLASS, 114);

    int32_t prev = 0x1234;
    CHECK(NtSetEvent(automatic, &prev) == 0 && prev == 0, 115);
    CHECK(wait_zero(automatic) == 0, 116);
    CHECK(wait_zero(automatic) == WAIT_TIMEOUT, 117);
    CHECK(NtSetEvent(automatic, &prev) == 0 && prev == 0, 118);
    CHECK(NtSetEvent(automatic, &prev) == 0 && prev == 1, 119);

    CHECK(NtResetEvent(manual, &prev) == 0 && prev == 0, 120);
    CHECK(NtSetEvent(manual, &prev) == 0 && prev == 0, 121);
    CHECK(wait_zero(manual) == 0 && wait_zero(manual) == 0, 122);
    CHECK(NtSetEvent(manual, &prev) == 0 && prev == 1, 123);
    CHECK(NtResetEvent(manual, &prev) == 0 && prev == 1, 124);
    CHECK(NtSetEvent(manual, &prev) == 0 && prev == 0 && NtClearEvent(manual) == 0, 125);
    CHECK(wait_zero(manual) == WAIT_TIMEOUT, 126);

    CHECK(NtPulseEvent(manual, &prev) == 0 && prev == 0, 127);
    CHECK(wait_zero(manual) == WAIT_TIMEOUT, 128);
    CHECK(NtSetEvent(manual, &prev) == 0 && prev == 0, 129);
    CHECK(NtPulseEvent(manual, &prev) == 0 && prev == 1, 130);
    CHECK(wait_zero(manual) == WAIT_TIMEOUT, 131);

    static uint16_t named[] = {
        '\\','B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s','\\','w','d','-','e','v','\0'
    };
    UNICODE_STRING us = {(uint16_t)(sizeof(named) - 2), (uint16_t)sizeof(named), 0, named};
    OBJECT_ATTRIBUTES oa = {sizeof(OBJECT_ATTRIBUTES), 0, 0, &us, 0x40, 0, 0, 0};
    H named_event = 0, opened = 0;
    CHECK(NtCreateEvent(&named_event, ALL_ACCESS, &oa, 0, 1) == 0 && named_event, 132);
    CHECK((U)NtOpenEvent(&opened, 0x00100000u, &oa) == 0 && opened, 133);
    CHECK(wait_zero(opened) == 0 && wait_zero(named_event) == 0, 134);
    CHECK(NtClose(opened) == 0 && NtClose(named_event) == 0, 135);

    H ready = make_event(1, 0);
    H go = make_event(1, 0);
    H done = make_event(1, 0);
    H target = make_event(1, 0);
    g_ready = ready;
    g_go = go;
    g_done = done;
    g_target = target;
    g_worker_result = 0xEEEEEEEEu;
    U tid = 0;
    H thread = CreateThread(0, 0, worker_pulse_single, 0, 0, &tid);
    CHECK(thread != 0 && wait_ms(ready, 2000), 136);
    CHECK(NtSetEvent(go, 0) == 0, 137);
    sleep_ms(100);
    prev = 0x1234;
    CHECK(NtPulseEvent(target, &prev) == 0 && prev == 0, 138);
    CHECK(wait_ms(done, 2000), 139);
    CHECK(g_worker_result == 0, 140);
    CHECK(wait_zero(target) == WAIT_TIMEOUT, 141);
    CHECK(wait_ms(thread, 2000), 142);
    CHECK(NtClose(thread) == 0 && NtClose(ready) == 0 && NtClose(go) == 0 &&
        NtClose(done) == 0 && NtClose(target) == 0, 143);

    H second = make_event(1, 0);
    ready = make_event(1, 0);
    go = make_event(1, 0);
    done = make_event(1, 0);
    target = make_event(1, 0);
    g_ready = ready;
    g_go = go;
    g_done = done;
    g_target = target;
    g_target2 = second;
    g_worker_result = 0xEEEEEEEEu;
    tid = 0;
    thread = CreateThread(0, 0, worker_wait_any_pulse, 0, 0, &tid);
    CHECK(thread != 0 && wait_ms(ready, 2000), 144);
    CHECK(NtSetEvent(go, 0) == 0, 145);
    sleep_ms(100);
    CHECK(NtPulseEvent(second, &prev) == 0 && prev == 0, 146);
    CHECK(wait_ms(done, 2000), 147);
    CHECK(g_worker_result == 1, 148);
    CHECK(wait_zero(target) == WAIT_TIMEOUT && wait_zero(second) == WAIT_TIMEOUT, 149);
    CHECK(wait_ms(thread, 2000), 150);
    CHECK(NtClose(thread) == 0 && NtClose(ready) == 0 && NtClose(go) == 0 &&
        NtClose(done) == 0 && NtClose(target) == 0 && NtClose(second) == 0, 151);
    CHECK(NtClose(manual) == 0 && NtClose(automatic) == 0, 152);
}

static void test_mutants(void) {
    H m = 0;
    CHECK(NtCreateMutant(&m, ALL_ACCESS, 0, 0) == 0 && m, 200);
    uint8_t basic[8];
    for (U i = 0; i < 8; ++i) basic[i] = 0xA5;
    U ret = 0xCCCCCCCCu;
    CHECK(NtQueryMutant(m, 0, basic, 8, &ret) == 0 && ret == 8, 201);
    CHECK(load_u32(basic) == 1 && basic[4] == 0 && basic[5] == 0 &&
        basic[6] == 0xA5 && basic[7] == 0xA5, 202);
    uint8_t owner[16];
    for (U i = 0; i < 16; ++i) owner[i] = 0x5A;
    CHECK(NtQueryMutant(m, 1, owner, 16, &ret) == 0 && ret == 16, 203);
    int all_zero = 1;
    for (U i = 0; i < 16; ++i) if (owner[i]) all_zero = 0;
    CHECK(all_zero, 204);
    ret = 0xCCCCCCCCu;
    CHECK((U)NtQueryMutant(m, 0, basic, 4, &ret) == INFO_LENGTH_MISMATCH &&
        ret == 0xCCCCCCCCu, 205);
    CHECK((U)NtQueryMutant(m, 2, basic, 8, &ret) == INVALID_INFO_CLASS, 206);

    int32_t prev = 0x1234;
    CHECK((U)NtReleaseMutant(m, &prev) == MUTANT_NOT_OWNED && prev == 0x1234, 207);
    CHECK(wait_zero(m) == 0, 208);
    CHECK(NtQueryMutant(m, 0, basic, 8, &ret) == 0 &&
        load_u32(basic) == 0 && basic[4] == 1 && basic[5] == 0, 209);
    CHECK(NtQueryMutant(m, 1, owner, 16, &ret) == 0 && ret == 16, 210);
    CHECK(load_u32(&owner[0]) == GetCurrentProcessId() && load_u32(&owner[4]) == 0 &&
        load_u32(&owner[8]) == GetCurrentThreadId() && load_u32(&owner[12]) == 0, 211);
    CHECK(NtReleaseMutant(m, &prev) == 0 && prev == 0, 212);
    CHECK(wait_zero(m) == 0, 213);
    CHECK(NtReleaseMutant(m, &prev) == 0 && prev == 0, 214);
    CHECK((U)NtReleaseMutant(m, &prev) == MUTANT_NOT_OWNED, 215);
    CHECK(NtClose(m) == 0, 216);

    H recursed = 0;
    CHECK(NtCreateMutant(&recursed, ALL_ACCESS, 0, 0) == 0 && recursed, 217);
    CHECK(wait_zero(recursed) == 0 && wait_zero(recursed) == 0, 218);
    CHECK(NtQueryMutant(recursed, 0, basic, 8, &ret) == 0 &&
        load_i32(basic) == -1 && basic[4] == 1 && basic[5] == 0, 219);
    CHECK(NtReleaseMutant(recursed, &prev) == 0 && prev == -1, 220);
    CHECK(NtReleaseMutant(recursed, &prev) == 0 && prev == 0, 221);
    CHECK(NtClose(recursed) == 0, 222);

    H owner_m = 0;
    CHECK(NtCreateMutant(&owner_m, ALL_ACCESS, 0, 1) == 0 && owner_m, 223);
    const int64_t zero = 0;
    CHECK(NtWaitForSingleObject(owner_m, 0, &zero) == 0, 224);
    CHECK(NtQueryMutant(owner_m, 0, basic, 8, &ret) == 0 &&
        load_i32(basic) == -1 && basic[4] == 1 && basic[5] == 0, 225);
    CHECK(NtReleaseMutant(owner_m, &prev) == 0 && prev == -1, 226);
    CHECK(NtReleaseMutant(owner_m, &prev) == 0 && prev == 0, 227);

    H ev = make_event(0, 1);
    H pair[2] = {owner_m, ev};
    CHECK(NtWaitForSingleObject(owner_m, 0, &zero) == 0, 228);
    CHECK(NtWaitForMultipleObjects(2, pair, 0, 0, &zero) == 0, 229);
    CHECK(NtReleaseMutant(owner_m, &prev) == 0 && prev == -1, 230);
    CHECK(NtReleaseMutant(owner_m, &prev) == 0 && prev == 0, 231);
    H dup_pair[2] = {owner_m, owner_m};
    CHECK((U)NtWaitForMultipleObjects(2, dup_pair, 0, 0, &zero) == INVALID_PARAMETER_MIX, 232);
    H dup = 0;
    CHECK(DuplicateHandle(GetCurrentProcess(), owner_m, GetCurrentProcess(), &dup,
        0x1F0001u, 0, 2), 233);
    H dup_pair2[2] = {owner_m, dup};
    CHECK((U)NtWaitForMultipleObjects(2, dup_pair2, 0, 0, &zero) == INVALID_PARAMETER_MIX, 234);
    CHECK(NtClose(dup) == 0 && NtClose(ev) == 0 && NtClose(owner_m) == 0, 235);

    H ab = 0;
    CHECK(NtCreateMutant(&ab, ALL_ACCESS, 0, 0) == 0 && ab, 236);
    H ready = make_event(1, 0);
    g_mutant = ab;
    g_ready = ready;
    g_worker_result = 0xEEEEEEEEu;
    U tid = 0;
    H thread = CreateThread(0, 0, worker_abandon_mutant, 0, 0, &tid);
    CHECK(thread != 0 && wait_ms(ready, 2000), 237);
    CHECK(g_worker_result == 0, 238);
    CHECK(wait_ms(thread, 2000), 239);
    sleep_ms(20);
    prev = 0x1234;
    CHECK((U)NtReleaseMutant(ab, &prev) == STATUS_ABANDONED && prev == 0x1234, 240);
    CHECK((U)NtWaitForSingleObject(ab, 0, &zero) == STATUS_ABANDONED, 241);
    CHECK(NtQueryMutant(ab, 0, basic, 8, &ret) == 0 &&
        load_u32(basic) == 0 && basic[4] == 1 && basic[5] == 0, 242);
    CHECK(NtReleaseMutant(ab, &prev) == 0 && prev == 0, 243);
    CHECK(NtClose(thread) == 0 && NtClose(ab) == 0 && NtClose(ready) == 0, 244);
}

static void test_semaphores(void) {
    H s = 0;
    CHECK((U)NtCreateSemaphore(&s, ALL_ACCESS, 0, -1, 2) == INVALID_PARAMETER, 300);
    CHECK((U)NtCreateSemaphore(&s, ALL_ACCESS, 0, 3, 2) == INVALID_PARAMETER, 301);
    CHECK((U)NtCreateSemaphore(&s, ALL_ACCESS, 0, 0, 0) == INVALID_PARAMETER, 302);
    CHECK((U)NtCreateSemaphore(&s, ALL_ACCESS, 0, 2, 3) == 0 && s, 303);
    int32_t prev = 0x1234;
    CHECK(NtReleaseSemaphore(s, 1, &prev) == 0 && prev == 2, 304);
    CHECK((U)NtReleaseSemaphore(s, 1, &prev) == SEMAPHORE_LIMIT_EXCEEDED && prev == 2, 305);
    CHECK((U)NtReleaseSemaphore(s, -1, &prev) == INVALID_PARAMETER, 306);

    uint64_t qbuf[2] = {0, 0};
    U ret = 0xCCCCCCCCu;
    CHECK(NtQuerySemaphore(s, 0, qbuf, 8, &ret) == 0 && ret == 8, 307);
    CHECK((uint32_t)qbuf[0] == 3 && (uint32_t)(qbuf[0] >> 32) == 3, 308);

    CHECK(wait_zero(s) == 0 && wait_zero(s) == 0 && wait_zero(s) == 0, 309);
    CHECK(wait_zero(s) == WAIT_TIMEOUT, 310);
    CHECK(NtReleaseSemaphore(s, 2, &prev) == 0 && prev == 0, 311);
    CHECK(wait_zero(s) == 0 && NtQuerySemaphore(s, 0, qbuf, 8, &ret) == 0 &&
        (uint32_t)qbuf[0] == 1, 312);

    ret = 0xCCCCCCCCu;
    CHECK((U)NtQuerySemaphore(s, 1, qbuf, 8, &ret) == INVALID_INFO_CLASS &&
        ret == 0xCCCCCCCCu, 313);
    CHECK((U)NtQuerySemaphore(s, 0, qbuf, 4, &ret) == INFO_LENGTH_MISMATCH &&
        ret == 0xCCCCCCCCu, 314);
    CHECK((U)NtQuerySemaphore(s, 0, 0, 0, 0) == ACCESS_VIOLATION, 315);
    uint8_t unaligned[16];
    uint8_t* up = unaligned + 1;
    CHECK((U)NtQuerySemaphore(s, 0, up, 8, &ret) == DATATYPE_MISALIGNMENT, 316);
    CHECK((U)NtQuerySemaphore(s, 0, qbuf, 8, (U*)up) == DATATYPE_MISALIGNMENT, 317);
    CHECK(NtClose(s) == 0, 318);
}

static void test_timers(void) {
    H bad = 0;
    CHECK((U)NtCreateTimer(&bad, ALL_ACCESS, 0, 2) == INVALID_PARAMETER_4, 400);
    H manual = 0, sync = 0;
    CHECK(NtCreateTimer(&manual, ALL_ACCESS, 0, 0) == 0 && manual, 401);
    CHECK(NtCreateTimer(&sync, ALL_ACCESS, 0, 1) == 0 && sync, 402);

    uint64_t tbuf[2];
    uint8_t* tb = (uint8_t*)tbuf;
    for (U i = 0; i < 16; ++i) tb[i] = 0xA5;
    U ret = 0xCCCCCCCCu;
    CHECK(NtQueryTimer(sync, 0, tb, 16, &ret) == 0 && ret == 16, 403);
    CHECK(tb[8] == 0, 404);
    int padding_ok = 1;
    for (U i = 9; i < 16; ++i) if (tb[i] != 0xA5) padding_ok = 0;
    CHECK(padding_ok, 405);
    ret = 0xCCCCCCCCu;
    CHECK((U)NtQueryTimer(sync, 0, tb, 15, &ret) == INFO_LENGTH_MISMATCH &&
        ret == 0xCCCCCCCCu, 406);
    CHECK((U)NtQueryTimer(sync, 1, tb, 16, &ret) == INVALID_INFO_CLASS &&
        ret == 0xCCCCCCCCu, 407);
    uint8_t unaligned[32];
    uint8_t* up = unaligned + 1;
    CHECK((U)NtQueryTimer(sync, 0, up, 16, &ret) == DATATYPE_MISALIGNMENT, 408);

    const int64_t rel10ms = -100000;
    const int64_t rel5s = -50000000;
    const int64_t neg1 = -1;
    B prev = 2;
    CHECK((U)NtSetTimer(sync, 0, 0, 0, 0, 0, &prev) == INVALID_PARAMETER_2, 409);
    CHECK((U)NtSetTimer(sync, &rel10ms, 0, 0, 0, -1, &prev) == INVALID_PARAMETER_6, 410);
    CHECK((U)NtSetTimer(sync, &rel10ms, (void*)0x1234, 0, 0, 0, &prev) == NOT_IMPLEMENTED &&
        prev == 2, 411);
    CHECK(NtSetTimer(sync, &rel10ms, 0, (void*)0x1234, 0, 0, &prev) == 0 && prev == 0, 412);
    CHECK(wait_ms(sync, 500) == 1, 413);
    CHECK(wait_zero(sync) == WAIT_TIMEOUT, 414);
    CHECK(NtQueryTimer(sync, 0, tb, 16, &ret) == 0 && ret == 16 && tb[8] == 0, 415);
    CHECK(NtSetTimer(sync, &rel10ms, 0, 0, 1, 0, &prev) == (ST)TIMER_RESUME_IGNORED &&
        prev == 0, 416);
    CHECK(wait_ms(sync, 500) == 1 && wait_zero(sync) == WAIT_TIMEOUT, 417);

    CHECK(NtSetTimer(manual, &rel10ms, 0, 0, 0, 0, &prev) == 0 && prev == 0, 418);
    CHECK(wait_ms(manual, 500) == 1 && wait_zero(manual) == 0, 419);
    sleep_ms(5);
    CHECK(NtQueryTimer(manual, 0, tb, 16, &ret) == 0 && tb[8] == 1 &&
        load_i64(tb) < 0, 420);
    CHECK(NtCancelTimer(manual, &prev) == 0 && prev == 1, 421);
    CHECK(wait_zero(manual) == 0 && NtQueryTimer(manual, 0, tb, 16, &ret) == 0 &&
        tb[8] == 1, 422);

    CHECK(NtSetTimer(sync, &rel5s, 0, 0, 0, 0, &prev) == 0 && prev == 0, 423);
    CHECK(wait_zero(sync) == WAIT_TIMEOUT, 424);
    CHECK(NtCancelTimer(sync, &prev) == 0 && prev == 0, 425);
    CHECK(NtQueryTimer(sync, 0, tb, 16, &ret) == 0 && load_i64(tb) > 0 && tb[8] == 0, 426);
    CHECK(NtCancelTimer(sync, &prev) == 0 && prev == 0, 427);
    CHECK(NtClose(manual) == 0 && NtClose(sync) == 0, 428);

    H t2 = 0;
    U timer_ids[4] = {0u, 1u, 20u, (1u << 16) | 1u};
    uint8_t* id_bytes = (uint8_t*)timer_ids;
    CHECK((U)NtCreateTimer2(&t2, 0, (void*)0x1000, 0, ALL_ACCESS) == INVALID_PARAMETER_3, 430);
    CHECK((U)NtCreateTimer2(&t2, 0, 0, 1, ALL_ACCESS) == INVALID_PARAMETER_4, 431);
    CHECK((U)NtCreateTimer2(&t2, 0, 0, 10, ALL_ACCESS) == INVALID_PARAMETER_4, 432);
    CHECK((U)NtCreateTimer2(&t2, 0, 0, 0x10, ALL_ACCESS) == INVALID_PARAMETER_4, 433);
    CHECK((U)NtCreateTimer2(&t2, &timer_ids[1], 0, 0, ALL_ACCESS) == INVALID_PARAMETER_2, 434);
    CHECK((U)NtCreateTimer2(&t2, 0, 0, 2, ALL_ACCESS) == INVALID_PARAMETER_2, 435);
    CHECK((U)NtCreateTimer2(&t2, &timer_ids[0], 0, 2, ALL_ACCESS) == INVALID_PARAMETER_2, 436);
    CHECK((U)NtCreateTimer2(&t2, &timer_ids[2], 0, 2, ALL_ACCESS) == INVALID_PARAMETER_2, 437);
    CHECK((U)NtCreateTimer2(&t2, &timer_ids[3], 0, 2, ALL_ACCESS) == INVALID_PARAMETER_2, 438);
    CHECK((U)NtCreateTimer2(&t2, (void*)(id_bytes + 1), 0, 2, ALL_ACCESS) ==
        DATATYPE_MISALIGNMENT, 439);
    H ir_timer = 0;
    CHECK((U)NtCreateTimer2(&ir_timer, &timer_ids[1], 0, 2, ALL_ACCESS) ==
        NOT_IMPLEMENTED, 440);
    U good_attrs[] = {0, 4, 8, 0x80000000u, 0x80000004u, 0x80000008u};
    for (U i = 0; i < sizeof(good_attrs) / sizeof(good_attrs[0]); ++i) {
        H h = 0;
        CHECK(NtCreateTimer2(&h, 0, 0, good_attrs[i], ALL_ACCESS) == 0 && h, 441);
        CHECK(NtClose(h) == 0, 442);
    }
    CHECK(NtCreateTimer2(&t2, 0, 0, 8, ALL_ACCESS) == 0 && t2, 443);
    T2_PARAMS params = {0, 0, 0};
    const int64_t one_ms = -10000;
    CHECK((U)NtSetTimer2(t2, 0, 0, &params) == INVALID_PARAMETER_2, 444);
    T2_PARAMS bad_ver = {1, 0, 0};
    T2_PARAMS bad_tol = {0, 0, -2};
    CHECK((U)NtSetTimer2(t2, &one_ms, 0, &bad_ver) == INVALID_PARAMETER_3, 445);
    CHECK((U)NtSetTimer2(t2, &one_ms, 0, &bad_tol) == INVALID_PARAMETER_3, 446);
    CHECK((U)NtSetTimer2(t2, &one_ms, &neg1, &params) == INVALID_PARAMETER_3, 447);
    CHECK(NtSetTimer2(t2, &one_ms, 0, &params) == 0, 448);
    CHECK(wait_ms(t2, 500) == 1 && wait_zero(t2) == WAIT_TIMEOUT, 449);
    CHECK(NtCancelTimer2(t2, (const void*)1) == 0, 450);
    B cprev = 9;
    CHECK((U)NtCancelTimer(t2, &cprev) == INVALID_PARAMETER_2 && cprev == 9, 451);
    CHECK(NtClose(t2) == 0, 452);

    H t2m = 0;
    CHECK(NtCreateTimer2(&t2m, 0, 0, 0x80000008u, ALL_ACCESS) == 0 && t2m, 453);
    CHECK(NtSetTimer2(t2m, &one_ms, 0, 0) == 0, 454);
    CHECK(wait_ms(t2m, 500) == 1 && wait_zero(t2m) == 0, 455);
    CHECK(NtCancelTimer2(t2m, 0) == 0 && NtClose(t2m) == 0, 456);

    H ex = 0;
    CHECK(NtCreateTimer(&ex, ALL_ACCESS, 0, 1) == 0 && ex, 460);
    TIMER_EX_INFO info;
    for (U i = 0; i < sizeof(info); ++i) ((uint8_t*)&info)[i] = 0;
    info.DueTime = rel10ms;
    TIMER_EX_INFO saved = info;
    B ex_prev = 9;
    info.PreviousState = (uint64_t)&ex_prev;
    saved.PreviousState = info.PreviousState;
    CHECK((U)NtSetTimerEx(ex, 1, &info, 48) == INVALID_INFO_CLASS, 461);
    CHECK((U)NtSetTimerEx(ex, 0, &info, 47) == INFO_LENGTH_MISMATCH, 462);
    CHECK((U)NtSetTimerEx(ex, 0, &info, 49) == INFO_LENGTH_MISMATCH, 463);
    uint8_t exbuf[64];
    for (U i = 0; i < sizeof(exbuf); ++i) exbuf[i] = 0;
    CHECK((U)NtSetTimerEx(ex, 0, exbuf + 1, 48) == DATATYPE_MISALIGNMENT, 464);
    info.Period = 0x80000000u;
    CHECK((U)NtSetTimerEx(ex, 0, &info, 48) == INVALID_PARAMETER_3 && ex_prev == 9, 465);
    info.Period = 0;
    info.TimerApcRoutine = 0x1234;
    CHECK((U)NtSetTimerEx(ex, 0, &info, 48) == NOT_IMPLEMENTED && ex_prev == 9, 466);
    info.TimerApcRoutine = 0;
    info.WakeContext = 0x1234;
    CHECK((U)NtSetTimerEx(ex, 0, &info, 48) == NOT_IMPLEMENTED && ex_prev == 9, 467);
    info.WakeContext = 0;
    CHECK(NtSetTimerEx(ex, 0, &info, 48) == 0 && ex_prev == 0, 468);
    int unchanged = 1;
    for (U i = 0; i < sizeof(info); ++i) {
        if (((uint8_t*)&info)[i] != ((uint8_t*)&saved)[i]) unchanged = 0;
    }
    CHECK(unchanged, 469);
    CHECK(wait_ms(ex, 500) == 1 && wait_zero(ex) == WAIT_TIMEOUT, 470);

    CHECK(NtSetTimerEx(ex, 0, &info, 48) == 0 && ex_prev == 0, 471);
    info.Period = 10;
    CHECK(NtSetTimerEx(ex, 0, &info, 48) == 0 && ex_prev == 0, 472);
    CHECK(wait_ms(ex, 500) == 1 && wait_ms(ex, 500) == 1, 473);
    CHECK(NtCancelTimer(ex, &prev) == 0, 474);
    CHECK(NtClose(ex) == 0, 475);

    U minimum = 0, maximum = 0, current = 0;
    CHECK(NtQueryTimerResolution(&minimum, &maximum, &current) == 0 &&
        minimum >= maximum && current == minimum, 480);
    CHECK((U)NtSetTimerResolution(10000, 0, &current) == TIMER_RESOLUTION_NOT_SET &&
        current == minimum, 481);
    CHECK(NtSetTimerResolution(10000, 1, &current) == 0 && current == 10000, 482);
    CHECK(NtSetTimerResolution(10000, 0, &current) == 0 && current == minimum, 483);
}

static void test_waits_and_alerts(void) {
    H a = make_event(1, 1);
    H b = make_event(1, 1);
    const int64_t zero = 0;
    H handles[2] = {a, b};
    CHECK((U)NtWaitForMultipleObjects(0, handles, 0, 0, &zero) == INVALID_PARAMETER_1, 500);
    CHECK((U)NtWaitForMultipleObjects(65, handles, 0, 0, &zero) == INVALID_PARAMETER_1, 501);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 2, 0, &zero) == INVALID_PARAMETER_3, 502);
    CHECK((U)NtWaitForMultipleObjects(2, 0, 1, 0, &zero) == ACCESS_VIOLATION, 503);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 1, 0, &zero) == 0, 504);
    CHECK(wait_zero(a) == WAIT_TIMEOUT, 505);
    CHECK(wait_zero(b) == 0, 506);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 1, 0, &zero) == WAIT_TIMEOUT, 507);

    CHECK(NtSetEvent(a, 0) == 0 && NtSetEvent(b, 0) == 0, 508);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 0, 0, &zero) == 0, 509);
    CHECK(wait_zero(a) == WAIT_TIMEOUT && wait_zero(b) == WAIT_TIMEOUT, 510);
    CHECK(NtSetEvent(a, 0) == 0, 511);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 0, 0, &zero) == WAIT_TIMEOUT, 512);
    CHECK(wait_zero(a) == 0 && wait_zero(b) == WAIT_TIMEOUT, 513);
    CHECK(NtSetEvent(b, 0) == 0, 514);
    CHECK((U)NtWaitForMultipleObjects(2, handles, 1, 0, &zero) == 1, 515);
    CHECK(wait_zero(b) == WAIT_TIMEOUT, 516);

    H bad_handle[2] = {a, 0};
    CHECK((U)NtWaitForMultipleObjects(2, bad_handle, 0, 0, &zero) == INVALID_HANDLE, 517);
    H completion = 0;
    CHECK(NtCreateIoCompletion(&completion, ALL_ACCESS, 0, 1) == 0 && completion, 518);
    H cport[1] = {completion};
    CHECK((U)NtWaitForMultipleObjects(1, cport, 0, 0, &zero) == INVALID_HANDLE, 519);
    CHECK(NtSetEvent(b, 0) == 0, 520);
    H dup = 0;
    CHECK(DuplicateHandle(GetCurrentProcess(), b, GetCurrentProcess(), &dup,
        0x1F0003u, 0, 2), 521);
    H dups[2] = {b, dup};
    CHECK((U)NtWaitForMultipleObjects(2, dups, 0, 0, &zero) == INVALID_PARAMETER_MIX, 522);
    CHECK(NtClose(dup) == 0 && NtClose(completion) == 0 && NtClose(a) == 0 &&
        NtClose(b) == 0, 523);

    H no_sync = 0;
    CHECK(NtCreateEvent(&no_sync, 0x00000002u, 0, 1, 0) == 0 && no_sync, 524);
    H deny[1] = {no_sync};
    CHECK((U)NtWaitForSingleObject(no_sync, 0, &zero) == ACCESS_DENIED, 525);
    CHECK((U)NtWaitForMultipleObjects(1, deny, 1, 0, &zero) == ACCESS_DENIED, 526);
    CHECK((U)NtSetEvent(no_sync, 0) == 0, 527);
    CHECK(NtClose(no_sync) == 0, 528);
    H only_sync = 0;
    CHECK(NtCreateEvent(&only_sync, 0x00100000u, 0, 1, 1) == 0 && only_sync, 529);
    CHECK(wait_zero(only_sync) == 0, 530);
    CHECK((U)NtSetEvent(only_sync, 0) == ACCESS_DENIED, 531);
    CHECK(NtClose(only_sync) == 0, 532);

    CHECK((U)NtDelayExecution(0, 0) == ACCESS_VIOLATION, 533);
    uint8_t delay_buf[16];
    const int64_t* unaligned_delay = (const int64_t*)((uintptr_t)delay_buf + 1);
    CHECK((U)NtDelayExecution(0, unaligned_delay) == DATATYPE_MISALIGNMENT, 534);
    int64_t tiny = -10000;
    CHECK(NtDelayExecution(0, &tiny) == 0, 535);

    H gate = make_event(1, 0);
    const int64_t tiny_zero = 0;
    CHECK(NtAlertThread((H)(int64_t)-2) == 0, 536);
    CHECK((U)NtWaitForSingleObject(gate, 1, &tiny_zero) == STATUS_ALERTED, 537);
    CHECK((U)NtWaitForSingleObject(gate, 1, &tiny_zero) == WAIT_TIMEOUT, 538);
    CHECK((U)NtAlertThreadByThreadId(0) == INVALID_CID, 539);
    CHECK((U)NtAlertThreadByThreadId(0x7FFFFFFFu) == INVALID_CID, 540);
    CHECK(NtAlertThreadByThreadId(GetCurrentThreadId()) == 0, 541);
    CHECK((U)NtWaitForSingleObject(gate, 1, &tiny_zero) == WAIT_TIMEOUT, 542);
    int64_t alert_timeout = 0;
    CHECK((U)NtWaitForAlertByThreadId(&gate, &alert_timeout) == STATUS_ALERTED, 543);
    CHECK((U)NtWaitForAlertByThreadId(&gate, &alert_timeout) == WAIT_TIMEOUT, 544);
    CHECK(NtAlertThreadByThreadId(GetCurrentThreadId()) == 0, 545);
    int64_t delay20ms = -200000;
    CHECK(NtDelayExecution(1, &delay20ms) == 0, 546);
    CHECK((U)NtWaitForAlertByThreadId(&gate, &alert_timeout) == STATUS_ALERTED, 547);
    CHECK(NtAlertThread((H)(int64_t)-2) == 0, 548);
    int64_t delay_long = -1000000;
    CHECK((U)NtDelayExecution(1, &delay_long) == STATUS_ALERTED, 549);
    CHECK(NtClose(gate) == 0, 550);

    H ready = make_event(1, 0);
    H done = make_event(1, 0);
    H target = make_event(1, 0);
    g_ready = ready;
    g_done = done;
    g_target = target;
    g_worker_result = 0xEEEEEEEEu;
    U tid = 0;
    H thread = CreateThread(0, 0, worker_blocking_alert, 0, 0, &tid);
    CHECK(thread != 0 && wait_ms(ready, 2000), 551);
    sleep_ms(100);
    CHECK(NtAlertThread(thread) == 0, 552);
    CHECK(wait_ms(done, 2000), 553);
    CHECK(g_worker_result == STATUS_ALERTED, 554);
    CHECK(wait_ms(thread, 2000), 555);
    CHECK(NtClose(thread) == 0 && NtClose(ready) == 0 && NtClose(done) == 0 &&
        NtClose(target) == 0, 556);

    ready = make_event(1, 0);
    done = make_event(1, 0);
    g_ready = ready;
    g_done = done;
    g_worker_result = 0xEEEEEEEEu;
    tid = 0;
    thread = CreateThread(0, 0, worker_blocking_delay, 0, 0, &tid);
    CHECK(thread != 0 && wait_ms(ready, 2000), 557);
    sleep_ms(100);
    CHECK(NtAlertThread(thread) == 0, 558);
    CHECK(wait_ms(done, 2000), 559);
    CHECK(g_worker_result == STATUS_ALERTED, 560);
    CHECK(wait_ms(thread, 2000), 561);
    CHECK(NtClose(thread) == 0 && NtClose(ready) == 0 && NtClose(done) == 0, 562);
}

static void test_iocp_and_workers(void) {
    H q = 0;
    CHECK(NtCreateIoCompletion(&q, ALL_ACCESS, 0, 1) == 0 && q, 600);
    uint32_t depth = 0x12345678u;
    U ret = 0xCCCCCCCCu;
    CHECK(NtQueryIoCompletion(q, 0, &depth, 4, &ret) == 0 && depth == 0 && ret == 4, 601);
    CHECK((U)NtQueryIoCompletion(q, 1, &depth, 4, &ret) == INVALID_INFO_CLASS, 602);
    CHECK((U)NtQueryIoCompletion(q, 0, &depth, 3, &ret) == INFO_LENGTH_MISMATCH, 603);
    CHECK(NtSetIoCompletion(q, 0x1111u, 0x2222u, 0, 0x3333u) == 0, 604);
    CHECK(NtQueryIoCompletion(q, 0, &depth, 4, &ret) == 0 && depth == 1 && ret == 4, 605);
    CHECK(wait_zero(q) == 0, 606);
    uint64_t key = 0, apc = 0;
    IO_STATUS_BLOCK ios = {0, 0, 0};
    const int64_t zero = 0;
    CHECK(NtRemoveIoCompletion(q, &key, &apc, &ios, &zero) == 0 &&
        key == 0x1111u && apc == 0x2222u && ios.status == 0 && ios.information == 0x3333u, 607);
    CHECK(wait_zero(q) == WAIT_TIMEOUT, 608);
    CHECK(NtSetIoCompletion(q, 0x11u, 0x21u, 0, 0x31u) == 0 &&
        NtSetIoCompletion(q, 0x12u, 0x22u, 0, 0x32u) == 0, 609);
    IoEntry entries[2];
    U removed = 0x12345678u;
    CHECK(NtRemoveIoCompletionEx(q, entries, 2, &removed, &zero, 0) == 0 &&
        removed == 2 && entries[0].key == 0x11u && entries[1].key == 0x12u &&
        entries[1].apc == 0x22u && entries[1].result.information == 0x32u, 610);
    CHECK(NtAlertThread((H)(int64_t)-2) == 0, 611);
    removed = 0x12345678u;
    CHECK((U)NtRemoveIoCompletionEx(q, entries, 1, &removed, &zero, 1) == STATUS_ALERTED &&
        removed == 0x12345678u, 612);
    CHECK((U)NtRemoveIoCompletionEx(q, entries, 0, &removed, &zero, 0) == INVALID_PARAMETER, 613);
    CHECK(NtSetIoCompletion(q, 0x13u, 0x23u, 0, 0x33u) == 0, 614);
    CHECK(NtRemoveIoCompletionEx(q, entries, 1, &removed, &zero, 0) == 0 && removed == 1, 615);
    CHECK(NtClose(q) == 0, 616);

    H resv = 0;
    CHECK((U)NtAllocateReserveObject(&resv, 0, 2) == INVALID_PARAMETER, 617);
    CHECK(NtAllocateReserveObject(&resv, 0, 0) == 0 && resv, 618);
    CHECK(NtClose(resv) == 0, 619);

    H iocp = 0;
    CHECK(NtCreateIoCompletion(&iocp, ALL_ACCESS, 0, 1) == 0 && iocp, 620);
    H wf = 0;
    H proc = (H)(int64_t)-1;
    CHECK(NtCreateWorkerFactory(&wf, 0x1u, 0, iocp, proc, 0, 0, 1, 0, 0) == 0 && wf, 621);
    uint8_t wf_buf[0x80];
    for (U i = 0; i < sizeof(wf_buf); ++i) wf_buf[i] = 0;
    U wf_len = 0x12345678u;
    CHECK((U)NtQueryInformationWorkerFactory(wf, 7, 0, 0, 0) == ACCESS_DENIED, 622);
    CHECK((U)NtQueryInformationWorkerFactory(wf, 7, wf_buf, 0x78, &wf_len) == ACCESS_DENIED, 623);
    uint32_t wf_val = 0;
    CHECK((U)NtSetInformationWorkerFactory(wf, 4, &wf_val, 4) == ACCESS_DENIED, 624);
    CHECK((U)NtWorkerFactoryWorkerReady(wf) == ACCESS_DENIED, 625);
    int32_t pending = 0;
    CHECK((U)NtShutdownWorkerFactory(wf, &pending) == ACCESS_DENIED, 626);
    U returned = 0;
    IoEntry packet;
    CHECK((U)NtWaitForWorkViaWorkerFactory(wf, &packet, 1, &returned, 0) == ACCESS_DENIED, 627);
    CHECK(NtReleaseWorkerFactoryWorker(wf) == 0, 628);
    CHECK(NtClose(wf) == 0, 629);

    H full = 0;
    CHECK(NtCreateWorkerFactory(&full, 0x001F00FFu, 0, iocp, proc, 0, 0, 1, 0, 0) == 0 && full, 630);
    wf_len = 0x12345678u;
    CHECK(NtQueryInformationWorkerFactory(full, 7, wf_buf, 0x78, &wf_len) == 0 &&
        wf_len == 0x78 && wf_buf[0x10] == 0, 631);
    wf_len = 0x12345678u;
    CHECK((U)NtQueryInformationWorkerFactory(full, 7, wf_buf, 0x70, &wf_len) ==
        INFO_LENGTH_MISMATCH, 632);
    CHECK((U)NtQueryInformationWorkerFactory(full, 7, 0, 0, 0) == ACCESS_VIOLATION, 633);
    wf_val = 2;
    CHECK(NtSetInformationWorkerFactory(full, 4, &wf_val, 4) == 0, 634);
    CHECK(NtQueryInformationWorkerFactory(full, 7, wf_buf, 0x78, &wf_len) == 0 &&
        *(uint32_t*)&wf_buf[0x20] == 2, 635);
    CHECK(NtClose(full) == 0 && NtClose(iocp) == 0, 636);
}

void Start(void) {
    test_events();
    say("[PASS] sync_abi events\n");
    test_mutants();
    say("[PASS] sync_abi mutants\n");
    test_semaphores();
    say("[PASS] sync_abi semaphores\n");
    test_timers();
    say("[PASS] sync_abi timers\n");
    test_waits_and_alerts();
    say("[PASS] sync_abi waits and alerts\n");
    test_iocp_and_workers();
    say("[PASS] sync_abi iocp and workers\n");
    ExitProcess(0);
}
