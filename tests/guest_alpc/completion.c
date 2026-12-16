#include <stddef.h>
#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef struct { uint16_t size, cap; const uint16_t *buf; } Name;
typedef struct { H size, root; const Name *name; H flags, sd, qos; } Attr;
typedef struct {
    uint16_t length, total, type, offset;
    H pid, tid;
    U id, reserved;
    H tail;
    U value, guard;
} Msg;
_Static_assert(offsetof(Msg, value) == 40 && sizeof(Msg) == 48, "ARM64 message");
#define NAME(s) {sizeof(s) - 2, sizeof(s), s}
#define NT(name, ...) __declspec(dllimport) U name(__VA_ARGS__)
NT(NtWaitForSingleObject, H, U, const int64_t *);
NT(NtWriteFile, H, H, H, H, H *, const char *, U, H, H);
NT(NtReleaseSemaphore, H, U, int32_t *);
NT(NtClose, H);
NT(NtTerminateProcess, H, U);
NT(NtDelayExecution, U, const int64_t *);
NT(NtDuplicateObject, H, H, H, H *, U, U, U);
NT(NtAlpcAcceptConnectPort, H *, H, U, H, H, H, Msg *, H, U);
NT(NtAlpcCreatePort, H *, const Attr *, H);
NT(NtAlpcConnectPortEx, H *, const Attr *, H, H, U, H, H, H, H, H, H);
NT(NtAlpcConnectPort, H *, const Name *, H, H, U, H, Msg *, H *, H, H, const int64_t *);
NT(NtAlpcSendWaitReceivePort, H, U, Msg *, H, Msg *, H *, H, const int64_t *);
NT(NtAlpcSetInformation, H, U, const void *, U);
NT(NtCreateSemaphore, H *, U, const Attr *, U, U);
NT(NtOpenSemaphore, H *, U, const Attr *);
NT(NtCreateIoCompletion, H *, U, H, U);
NT(NtRemoveIoCompletion, H, H *, H *, H *, const int64_t *);
NT(NtRemoveIoCompletionEx, H, H *, U, U *, const int64_t *, U);
NT(TpAllocAlpcCompletion, void **, H, void (*)(void *, void *, void *), void *, void *);
NT(TpAllocAlpcCompletionEx, void **, H, void (*)(void *, void *, void *, void *), void *, void *);
__declspec(dllimport) void TpWaitForAlpcCompletion(void *, U);
__declspec(dllimport) void TpReleaseAlpcCompletion(void *);

static const Name endpoint = NAME(L"\\RPC Control\\WindroidCompletionFixture");
static const Name ready = NAME(L"\\BaseNamedObjects\\WindroidCompletionAccepted");
static const int64_t limit = -35000000;

static void say(const char *s, U n) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, s, n, 0, 0);
}
#define SAY(s) say(s "\n", sizeof(s))
#define CHECK(expr, n) do { if (!(expr)) { SAY("FAIL " #n ": " #expr); NtTerminateProcess(~(H)0, n); } } while (0)

static H semaphore(const Name *name) {
    H h = 0;
    Attr attr = {sizeof(attr), 0, name, 0x40, 0, 0};
#ifdef SERVER
    CHECK(!NtCreateSemaphore(&h, 0x1f0003, &attr, 0, 1) && h, 11);
#else
    CHECK(!NtOpenSemaphore(&h, 0x1f0003, &attr) && h, 12);
#endif
    return h;
}

static H queue(void) {
    H h = 0;
    CHECK(!NtCreateIoCompletion(&h, 0x1f0003, 0, 1) && h, 37);
    return h;
}

#ifdef SERVER
static const Name done = NAME(L"\\BaseNamedObjects\\WindroidCompletionDone");
static const int64_t now = 0;
static H listener, peer, accepted, finished;
static U calls;

static void check_receive(H port, U expected) {
    H buffer[32], attrs[] = {0, 1, 2, 3};
    H size = sizeof(buffer);
    for (U i = 0; i < 32; ++i) buffer[i] = 0x12340000 + i;
    CHECK(NtAlpcSendWaitReceivePort(port, 0, 0, 0, (Msg *)buffer, &size, (H)attrs, 0) == expected, 58);
    CHECK(size == sizeof(buffer), 59);
    for (U i = 0; i < 32; ++i) CHECK(buffer[i] == 0x12340000 + i, 60);
    for (U i = 0; i < 4; ++i) CHECK(attrs[i] == i, 61);
}

static void check_unbacked(void) {
    H h = 0;
    CHECK(!NtAlpcCreatePort(&h, 0, 0) && h, 62);
    check_receive(h, 0xc0000037);
    CHECK(!NtClose(h), 63);
    check_receive(h, 0xc0000008);
    static const Name name = NAME(L"\\BaseNamedObjects\\CoreMessagingRegistrar");
    Attr attr = {sizeof(attr), 0, &name, 0x40, 0, 0};
    h = 0;
    CHECK(!NtAlpcConnectPortEx(&h, &attr, 0, 0, 0, 0, 0, 0, 0, 0, 0) && h, 64);
    check_receive(h, 0xc0000037);
    CHECK(!NtClose(h), 65);
}

static void consume(void) {
    U index = __atomic_add_fetch(&calls, 1, __ATOMIC_SEQ_CST);
    CHECK(index == 1 || index == 2, 14);
    Msg m = {.guard = 0xaabbccdd};
    H size = 44;
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &m, &size, 0, &now), 15);
    CHECK(m.guard == 0xaabbccdd && size == 44 && m.total == 44 && m.length == 4 && m.id, 16);
    if (index == 1) {
        CHECK((m.type & 255) == 10 && m.value == 0x11002200, 17);
        m.value = 0x11112222;
        H h = 0;
        CHECK(!NtAlpcAcceptConnectPort(&h, listener, 0, 0, 0, 0, &m, 0, 1) && h, 18);
        __atomic_store_n(&peer, h, __ATOMIC_RELEASE);
        CHECK(!NtReleaseSemaphore(accepted, 1, 0), 19);
    } else {
        CHECK((m.type & 255) == 1 && m.value == 0x33445566, 20);
        m.value ^= 0x08070605;
        H h = __atomic_load_n(&peer, __ATOMIC_ACQUIRE);
        CHECK(!NtAlpcSendWaitReceivePort(h, 1, &m, 0, 0, 0, 0, 0), 21);
        CHECK(!NtReleaseSemaphore(finished, 1, 0), 22);
    }
}

#ifndef MANUAL
static void *observed;
#ifdef EXTENDED
static void callback(void *instance, void *context, void *alpc, void *apc) {
    CHECK(!apc, 30);
#else
static void callback(void *instance, void *context, void *alpc) {
#endif
    CHECK(instance && context == &listener && alpc, 13);
    __atomic_store_n(&observed, alpc, __ATOMIC_RELEASE);
    consume();
}
#endif

void Entry(void) {
    Attr attr = {sizeof(attr), 0, &endpoint, 0x40, 0, 0};
    check_unbacked();
    accepted = semaphore(&ready);
    finished = semaphore(&done);
    CHECK(!NtAlpcCreatePort(&listener, &attr, 0) && listener, 23);
    H info[] = {0x0123456789abcdef, queue()};
    CHECK(NtAlpcSetInformation(listener, 2, info, 8) == 0xc0000004, 38);
    CHECK(NtAlpcSetInformation(listener, 2, 0, 16) == 0xc0000005, 39);
    H bad[] = {0, listener};
    CHECK(NtAlpcSetInformation(listener, 2, bad, 16) == 0xc0000008, 40);
    CHECK(NtAlpcSetInformation(listener, 0, info, 16) == 0xc0000002, 41);
#ifdef LATE
    SAY("READY");
    Msg small = {.guard = 123};
    H cap = 40;
    CHECK(NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &small, &cap, 0, &limit) == 0xc0000023, 42);
    CHECK(cap == 44 && small.guard == 123, 43);
#endif
#ifdef MANUAL
    H copy = 0;
    CHECK(!NtDuplicateObject(~(H)0, info[1], ~(H)0, &copy, 0, 0, 2) && copy, 44);
    CHECK(!NtAlpcSetInformation(listener, 2, info, 16), 45);
    CHECK(NtRemoveIoCompletion(copy, 0, 0, 0, &now) == 0x102, 46);
#else
    void *pool = 0;
#ifdef EXTENDED
    CHECK(!TpAllocAlpcCompletionEx(&pool, listener, callback, &listener, 0) && pool, 24);
#else
    CHECK(!TpAllocAlpcCompletion(&pool, listener, callback, &listener, 0) && pool, 24);
#endif
#endif
    CHECK(NtAlpcSetInformation(listener, 2, info, 16) == 0xc000000d, 47);
    CHECK(!NtClose(info[1]), 48);
#ifndef LATE
    int64_t quiet = -400000;
    CHECK(!NtDelayExecution(0, &quiet) && !__atomic_load_n(&calls, __ATOMIC_ACQUIRE), 25);
    SAY("READY");
#endif
#ifdef MANUAL
    H key = 0, apc = 1, io[2] = {1, 1};
    CHECK(!NtRemoveIoCompletion(copy, &key, &apc, io, &limit), 49);
    CHECK(key == info[0] && !apc && !io[0] && !io[1], 50);
    consume();
    H packet[4] = {0, 1, 1, 1};
    U count = 0;
    CHECK(!NtRemoveIoCompletionEx(copy, packet, 1, &count, &limit, 0), 51);
    CHECK(count == 1 && packet[0] == info[0] && !packet[1] && !packet[2] && !packet[3], 52);
    consume();
#else
    CHECK(!NtWaitForSingleObject(finished, 0, &limit), 26);
    TpWaitForAlpcCompletion(pool, 0);
    CHECK(__atomic_load_n(&observed, __ATOMIC_ACQUIRE) == pool, 29);
#endif
    CHECK(__atomic_load_n(&calls, __ATOMIC_ACQUIRE) == 2, 27);
    CHECK(!NtClose(__atomic_load_n(&peer, __ATOMIC_ACQUIRE)) && !NtClose(listener), 28);
#ifdef MANUAL
    CHECK(NtRemoveIoCompletion(copy, 0, 0, 0, &now) == 0x102, 53);
    CHECK(!NtAlpcCreatePort(&listener, &attr, 0), 54);
    H again[] = {0, copy};
    CHECK(!NtAlpcSetInformation(listener, 2, again, 16) && !NtClose(listener), 55);
    CHECK(NtRemoveIoCompletion(copy, 0, 0, 0, &now) == 0x102 && !NtClose(copy), 56);
    SAY("PASS two IOCP packets, duplicate, idle, close and reuse");
#else
    TpReleaseAlpcCompletion(pool);
    SAY("PASS two original ntdll threadpool callbacks");
#endif
    NtTerminateProcess(~(H)0, 0);
}
#else
void Entry(void) {
    H h = 0;
    H size = 44;
    H accepted = semaphore(&ready);
    Msg m = {.length = 4, .total = 44, .value = 0x11002200, .guard = 0x12345678};
    CHECK(!NtAlpcConnectPort(&h, &endpoint, 0, 0, 0, 0, &m, &size, 0, 0, &limit) && h, 31);
    CHECK(m.value == 0x11112222 && m.guard == 0x12345678, 32);
    CHECK(!NtWaitForSingleObject(accepted, 0, &limit), 33);
    H info[] = {1, queue()};
    CHECK(NtAlpcSetInformation(h, 2, info, 16) == 0xc000000d && !NtClose(info[1]), 57);
    m.value = 0x33445566;
    CHECK(!NtAlpcSendWaitReceivePort(h, 0x20000, &m, 0, &m, &size, 0, &limit), 34);
    CHECK(m.value == (0x33445566 ^ 0x08070605) && m.guard == 0x12345678, 35);
    CHECK(!NtClose(h), 36);
    SAY("PASS client received genuine ALPC accept and changed reply");
    NtTerminateProcess(~(H)0, 0);
}
#endif
