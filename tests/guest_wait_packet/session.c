#include <stdint.h>

typedef uint64_t H;
typedef int32_t ST;
typedef void* P;
typedef struct { ST status; uint32_t padding; uint64_t info; } IO;
typedef struct { H key, apc; IO result; } Entry;

__declspec(dllimport) H CreateEventW(P, int, int, const void*);
__declspec(dllimport) H OpenEventW(uint32_t, int, const void*);
__declspec(dllimport) int SetEvent(H);
__declspec(dllimport) int ResetEvent(H);
__declspec(dllimport) uint32_t WaitForSingleObject(H, uint32_t);
__declspec(dllimport) P CreateThreadpoolWait(void (*)(P, P, P, uint32_t), P, P);
__declspec(dllimport) void SetThreadpoolWait(P, H, const void*);
__declspec(dllimport) void CloseThreadpoolWait(P);
__declspec(dllimport) void WaitForThreadpoolWaitCallbacks(P, int);
__declspec(dllimport) uint32_t GetCurrentThreadId(void);
__declspec(dllimport) ST NtCreateIoCompletion(H*, uint32_t, P, uint32_t);
__declspec(dllimport) ST NtCreateWorkerFactory(H*, uint32_t, P, H, H,
    void (*)(P), P, uint32_t, H, H);
__declspec(dllimport) ST NtCreateWaitCompletionPacket(H*, uint32_t, P);
__declspec(dllimport) ST NtAssociateWaitCompletionPacket(H, H, H, H, H, ST, H, uint8_t*);
__declspec(dllimport) ST NtCancelWaitCompletionPacket(H, uint8_t);
__declspec(dllimport) ST NtRemoveIoCompletionEx(H, Entry*, uint32_t, uint32_t*, const int64_t*, uint8_t);
__declspec(dllimport) ST NtClose(H);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(uint32_t);

#define CHECK(x, code) do { if (!(x)) ExitProcess(code); } while (0)
#define KEY UINT64_C(0x1234567811111111)
#define APC UINT64_C(0x8765432100000123)
#define INFO UINT64_C(0xabcdef0123456789)
#define RESULT ((ST)0xc0000022u)
#define CANCELLED ((ST)0xc0000120u)
#define RACES 32
#define PENDING 0x103
#define TIMEOUT 0x102

#ifndef SENDER
static uint32_t owner, count, error;
static H fired;

static void unexpected_worker(P context) {
    (void)context;
    ExitProcess(64);
}

static void callback(P instance, P context, P wait, uint32_t result) {
    if (!instance || !context || !wait || result || GetCurrentThreadId() == owner)
        __atomic_store_n(&error, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&count, 1, __ATOMIC_RELEASE);
    SetEvent(fired);
}

static int arm(H packet, H queue, H event, H key, int expected) {
    uint8_t ready = 2;
    return !NtAssociateWaitCompletionPacket(packet, queue, event, key, APC, RESULT, INFO, &ready)
        && ready == expected;
}

static int take(H queue, H key) {
    const int64_t timeout = key ? -50000000 : 0;
    Entry item;
    uint32_t n = 0;
    ST result = NtRemoveIoCompletionEx(queue, &item, 1, &n, &timeout, 0);
    if (!key) return result == TIMEOUT && !n;
    return !result && n == 1 && item.key == key && item.apc == APC
        && item.result.status == RESULT && item.result.info == INFO;
}
#endif

void Start(void) {
    H next = CreateEventW(0, 0, 0, L"wd-packet-next");
    H ack = CreateEventW(0, 0, 0, L"wd-packet-ack");
    H manual = CreateEventW(0, 1, 0, L"wd-packet-manual");
    H automatic = CreateEventW(0, 0, 0, L"wd-packet-auto");
    CHECK(next && ack && manual && automatic, 10);
#ifdef SENDER
    CHECK(SetEvent(ack), 11);
    CHECK(!WaitForSingleObject(next, 8000), 12);
    CHECK(SetEvent(manual) && ResetEvent(manual) && SetEvent(ack), 13);
    for (unsigned i = 0; i < 8 + RACES; ++i) {
        CHECK(!WaitForSingleObject(next, 8000), 14);
        CHECK(SetEvent(automatic) && SetEvent(ack), 15);
    }
#else
    H queue, a, b;
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1), 20);
    CHECK(!NtCreateWaitCompletionPacket(&a, 1, 0) && !NtCreateWaitCompletionPacket(&b, 1, 0), 21);
    CHECK(!WaitForSingleObject(ack, 8000), 22);
    CHECK(arm(a, queue, manual, KEY, 0) && take(queue, 0), 23);
    CHECK(!NtCancelWaitCompletionPacket(a, 0) && NtCancelWaitCompletionPacket(a, 1) == CANCELLED, 24);
    CHECK(arm(a, queue, manual, KEY + 1, 0) && arm(b, queue, manual, KEY + 2, 0), 25);
    CHECK(!NtClose(manual) && SetEvent(next), 26);
    CHECK(take(queue, KEY + 1) && take(queue, KEY + 2) && take(queue, 0), 27);
    CHECK(!WaitForSingleObject(ack, 8000), 28);
    manual = OpenEventW(0x100000, 0, L"wd-packet-manual");
    CHECK(manual && WaitForSingleObject(manual, 0) == TIMEOUT, 29);
    CHECK(arm(a, queue, automatic, KEY + 3, 0) && arm(b, queue, automatic, KEY + 4, 0), 30);
    CHECK(SetEvent(next) && take(queue, KEY + 3) && !WaitForSingleObject(ack, 8000), 31);
    CHECK(take(queue, 0) && WaitForSingleObject(automatic, 0) == TIMEOUT, 32);
    CHECK(SetEvent(next) && take(queue, KEY + 4) && !WaitForSingleObject(ack, 8000), 33);
    CHECK(take(queue, 0) && WaitForSingleObject(automatic, 0) == TIMEOUT, 34);
    CHECK(SetEvent(automatic) && arm(a, queue, automatic, KEY + 5, 1), 35);
    CHECK(NtCancelWaitCompletionPacket(a, 0) == PENDING && !NtCancelWaitCompletionPacket(a, 1), 36);
    CHECK(WaitForSingleObject(automatic, 0) == TIMEOUT && take(queue, 0), 37);
    CHECK(arm(a, queue, automatic, KEY + 6, 0) && !NtClose(a), 38);
    CHECK(SetEvent(next) && !WaitForSingleObject(ack, 8000), 39);
    CHECK(!WaitForSingleObject(automatic, 0) && take(queue, 0), 40);
    CHECK(arm(b, queue, automatic, KEY + 7, 0) && !NtClose(queue), 41);
    CHECK(SetEvent(next) && !WaitForSingleObject(ack, 8000) && !WaitForSingleObject(automatic, 0), 42);
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1) && arm(b, queue, automatic, KEY + 8, 0), 43);
    CHECK(SetEvent(automatic) && NtCancelWaitCompletionPacket(b, 0) == PENDING, 44);
    CHECK(take(queue, KEY + 8) && take(queue, 0), 45);
    H setter = OpenEventW(2, 0, L"wd-packet-manual");
    CHECK(setter && NtAssociateWaitCompletionPacket(b, queue, setter, KEY, APC, 0, INFO, 0) == RESULT, 52);
    CHECK(SetEvent(setter) && arm(b, queue, manual, KEY, 1) && take(queue, KEY), 53);
    CHECK(arm(b, queue, manual, KEY + 1, 1) && take(queue, KEY + 1), 54);
    CHECK(ResetEvent(setter) && !NtClose(setter), 55);
    H single = CreateEventW(0, 0, 0, L"wd-packet-reuse");
    CHECK(single && arm(b, queue, single, KEY, 0) && !NtClose(single), 56);
    single = CreateEventW(0, 0, 1, L"wd-packet-reuse");
    CHECK(single && !WaitForSingleObject(single, 0) && take(queue, 0), 57);
    CHECK(!NtCancelWaitCompletionPacket(b, 0) && !NtClose(single), 58);
    for (unsigned i = 0; i < RACES; ++i) {
        CHECK(arm(b, queue, automatic, KEY + i, 0) && SetEvent(next), 59);
        CHECK(!NtCancelWaitCompletionPacket(b, 1) && arm(b, queue, manual, KEY, 0), 60);
        CHECK(!WaitForSingleObject(ack, 8000) && ResetEvent(automatic), 61);
        CHECK(!NtCancelWaitCompletionPacket(b, 0) && take(queue, 0), 62);
    }
    CHECK(!NtClose(queue), 63);
    for (unsigned port_first = 0; port_first < 2; ++port_first) {
        H factory;
        CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1), 65);
        CHECK(!NtCreateWorkerFactory(&factory, 0x1f00ff, 0, queue, (H)-1,
            unexpected_worker, 0, 1, 0, 0), 66);
        CHECK(arm(b, queue, automatic, KEY, 0), 67);
        CHECK(!NtClose(port_first ? queue : factory), 68);
        CHECK(!NtClose(port_first ? factory : queue), 69);
        CHECK(SetEvent(next) && !WaitForSingleObject(ack, 8000), 70);
        CHECK(!WaitForSingleObject(automatic, 0), 71);
    }
    CHECK(!NtClose(b), 72);
    owner = GetCurrentThreadId();
    fired = CreateEventW(0, 0, 0, 0);
    P wait = CreateThreadpoolWait(callback, &count, 0);
    CHECK(fired && wait, 46);
    for (unsigned i = 1; i <= 2; ++i) {
        SetThreadpoolWait(wait, automatic, 0);
        CHECK(SetEvent(next) && !WaitForSingleObject(fired, 5000), 47);
        WaitForThreadpoolWaitCallbacks(wait, 0);
        CHECK(!WaitForSingleObject(ack, 8000), 48);
        CHECK(__atomic_load_n(&count, __ATOMIC_ACQUIRE) == i && !__atomic_load_n(&error, __ATOMIC_RELAXED), 49);
    }
    SetThreadpoolWait(wait, 0, 0);
    CloseThreadpoolWait(wait);
    CHECK(!NtClose(fired), 50);
#endif
    CHECK(!NtClose(next) && !NtClose(ack) && !NtClose(manual) && !NtClose(automatic), 51);
    ExitProcess(0);
}
