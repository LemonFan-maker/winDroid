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
typedef struct { U status, pad; H info; } Io;
typedef struct { H key, apc; Io result; } IoEntry;
_Static_assert(sizeof(IoEntry) == 32, "ARM64 completion entry");
#define NAME(s) {sizeof(s) - 2, sizeof(s), s}
#define NT(name, ...) __declspec(dllimport) U name(__VA_ARGS__)

NT(NtWaitForSingleObject, H, U, const int64_t *);
NT(NtWriteFile, H, H, H, H, H *, const char *, U, H, H);
NT(NtReleaseSemaphore, H, U, int32_t *);
NT(NtClose, H);
NT(NtTerminateProcess, H, U);
NT(NtCreateSemaphore, H *, U, const Attr *, U, U);
NT(NtOpenSemaphore, H *, U, const Attr *);
NT(NtAlpcCreatePort, H *, const Attr *, H);
NT(NtAlpcAcceptConnectPort, H *, H, U, H, H, H, Msg *, H, U);
NT(NtAlpcConnectPort, H *, const Name *, H, H, U, H, Msg *, H *, H, H, const int64_t *);
NT(NtAlpcSendWaitReceivePort, H, U, Msg *, H, Msg *, H *, H, const int64_t *);
NT(NtCreateIoCompletion, H *, U, H, U);
NT(NtCreateWaitCompletionPacket, H *, U, void *);
NT(NtAssociateWaitCompletionPacket, H, H, H, H, H, U, H, uint8_t *);
NT(NtCancelWaitCompletionPacket, H, U);
NT(NtRemoveIoCompletionEx, H, IoEntry *, U, U *, const int64_t *, U);
NT(NtAlpcSetInformation, H, U, const void *, U);
NT(NtAlpcDisconnectPort, H, U);

static const Name endpoint = NAME(L"\\RPC Control\\WindroidWaitFixture");
static const Name done_name = NAME(L"\\BaseNamedObjects\\WindroidWaitDone");
static const int64_t limit = -5000000000;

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

#ifdef SERVER
static const int64_t short_limit = -1000000;
static const Name closing_endpoint = NAME(L"\\RPC Control\\WindroidWaitCloseFixture");

static void expect_completion(H queue, H key, H apc, U status, H info, U code) {
    IoEntry e = {};
    U count = 0;
    CHECK(!NtRemoveIoCompletionEx(queue, &e, 1, &count, &limit, 0), code);
    CHECK(count == 1 && e.key == key && e.apc == apc, code + 1);
    CHECK(e.result.status == status && e.result.pad == 0 && e.result.info == info, code + 2);
}

static void expect_timeout(H queue, U code) {
    IoEntry e = {};
    U count = 1;
    CHECK(NtRemoveIoCompletionEx(queue, &e, 1, &count, &short_limit, 0) == 0x102u &&
        count == 0, code);
}

static H make_queue(U code) {
    H queue = 0;
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1) && queue, code);
    return queue;
}

static H make_wait(U code) {
    H wait = 0;
    CHECK(!NtCreateWaitCompletionPacket(&wait, 1, 0) && wait, code);
    return wait;
}

static void arm_wait(H wait, H queue, H port, H key, H apc, U status, H info, U code) {
    uint8_t ready = 2;
    CHECK(!NtAssociateWaitCompletionPacket(wait, queue, port, key, apc, status, info, &ready) &&
        ready == 0, code);
}

static H post_self(H port, U value, U guard, U code) {
    Msg msg = {.length = 4, .total = 44, .value = value, .guard = guard};
    CHECK(!NtAlpcSendWaitReceivePort(port, 0x10000, &msg, 0, 0, 0, 0, 0) && msg.id, code);
    return msg.id;
}

static void expect_message(H port, H id, U value, U guard, U code) {
    Msg got = {.guard = guard};
    H size = 44;
    CHECK(!NtAlpcSendWaitReceivePort(port, 0, 0, 0, &got, &size, 0, &limit), code);
    CHECK(size == 44 && got.total == 44 && got.length == 4 && got.id == id &&
        got.value == value && got.guard == guard, code + 1);
}

void Entry(void) {
    Attr attr = {sizeof(attr), 0, &endpoint, 0x40, 0, 0};
    H finished = semaphore(&done_name);
    H listener = 0, peer = 0, queue = 0, wait = 0;
    CHECK(!NtAlpcCreatePort(&listener, &attr, 0) && listener, 20);
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1) && queue, 25);
    CHECK(!NtCreateWaitCompletionPacket(&wait, 1, 0) && wait, 26);
    uint8_t ready = 2;
    CHECK(!NtAssociateWaitCompletionPacket(wait, queue, listener, 0x1111111111111111ULL,
        0x2222222222222222ULL, 0xc0000022u, 0x3333333333333333ULL, &ready) && !ready, 27);
    SAY("READY");
    expect_completion(queue, 0x1111111111111111ULL, 0x2222222222222222ULL,
        0xc0000022u, 0x3333333333333333ULL, 30);

    ready = 2;
    CHECK(!NtAssociateWaitCompletionPacket(wait, queue, listener, 0x4444444444444444ULL,
        0x5555555555555555ULL, 0x80000005u, 0x6666666666666666ULL, &ready) && !ready, 33);
    expect_completion(queue, 0x4444444444444444ULL, 0x5555555555555555ULL,
        0x80000005u, 0x6666666666666666ULL, 34);

    Msg connect = {.guard = 0xaaaabbbb};
    H csize = 44;
    CHECK(!NtAlpcSendWaitReceivePort(listener, 0, 0, 0, &connect, &csize, 0, 0), 37);
    CHECK(csize == 44 && connect.total == 44 && connect.length == 4 && connect.id, 38);
    CHECK((connect.type & 255) == 10 && connect.value == 0x11002200, 39);
    connect.value = 0x11112222;
    CHECK(!NtAlpcAcceptConnectPort(&peer, listener, 0, 0, 0, 0, &connect, 0, 1) && peer, 40);
    CHECK(!NtWaitForSingleObject(finished, 0, &limit), 41);

    // A stale wait packet must not cancel a newer binding on the same endpoint.
    H q_old = make_queue(60), q_new = make_queue(61);
    H w_old = make_wait(62), w_new = make_wait(63);
    arm_wait(w_old, q_old, listener, 0x1010101010101010ULL, 0x2020202020202020ULL, 0, 0, 64);
    arm_wait(w_new, q_new, listener, 0x3030303030303030ULL, 0x4040404040404040ULL, 0, 0, 65);
    CHECK(!NtCancelWaitCompletionPacket(w_old, 1), 66);
    H s1 = post_self(listener, 0x11112222, 0x55667788, 67);
    expect_completion(q_new, 0x3030303030303030ULL, 0x4040404040404040ULL, 0u, 0, 68);
    expect_timeout(q_old, 71);
    expect_message(listener, s1, 0x11112222, 0x55667788, 72);
    CHECK(!NtClose(w_old) && !NtClose(w_new) && !NtClose(q_old) && !NtClose(q_new), 74);

    // Multiple wait packets armed on one endpoint observe the same readiness event.
    H q_multi_a = make_queue(140), q_multi_b = make_queue(141);
    H w_multi_a = make_wait(142), w_multi_b = make_wait(143);
    arm_wait(w_multi_a, q_multi_a, listener, 0x1919191919191919ULL, 0x2929292929292929ULL, 0, 0, 144);
    arm_wait(w_multi_b, q_multi_b, listener, 0x3939393939393939ULL, 0x4949494949494949ULL, 0, 0, 145);
    H s_multi = post_self(listener, 0x12344321, 0x55667788, 146);
    expect_completion(q_multi_a, 0x1919191919191919ULL, 0x2929292929292929ULL, 0u, 0, 147);
    expect_completion(q_multi_b, 0x3939393939393939ULL, 0x4949494949494949ULL, 0u, 0, 150);
    expect_message(listener, s_multi, 0x12344321, 0x55667788, 153);
    CHECK(NtCancelWaitCompletionPacket(w_multi_a, 1) == 0xc0000120u, 154);
    CHECK(NtCancelWaitCompletionPacket(w_multi_b, 1) == 0xc0000120u, 155);
    CHECK(!NtClose(w_multi_a) && !NtClose(w_multi_b) && !NtClose(q_multi_a) && !NtClose(q_multi_b), 156);

    // Closing or disconnecting a port must detach armed wait packets.
    Attr closing_attr = {sizeof(closing_attr), 0, &closing_endpoint, 0x40, 0, 0};
    H closing_port = 0;
    CHECK(!NtAlpcCreatePort(&closing_port, &closing_attr, 0) && closing_port, 160);
    H q_close = make_queue(161), w_close = make_wait(162);
    arm_wait(w_close, q_close, closing_port, 0x5151515151515151ULL, 0x6161616161616161ULL, 0, 0, 163);
    CHECK(!NtClose(closing_port), 164);
    CHECK(NtCancelWaitCompletionPacket(w_close, 1) == 0xc0000120u, 165);
    arm_wait(w_close, q_close, listener, 0x7171717171717171ULL, 0x8181818181818181ULL, 0, 0, 166);
    CHECK(!NtCancelWaitCompletionPacket(w_close, 1), 167);
    CHECK(!NtClose(w_close) && !NtClose(q_close), 168);

    H disconnecting_port = 0;
    CHECK(!NtAlpcCreatePort(&disconnecting_port, &closing_attr, 0) && disconnecting_port, 169);
    H q_disc = make_queue(170), w_disc = make_wait(171);
    arm_wait(w_disc, q_disc, disconnecting_port, 0x9191919191919191ULL, 0xa1a1a1a1a1a1a1a1ULL, 0, 0, 172);
    CHECK(!NtAlpcDisconnectPort(disconnecting_port, 0), 173);
    CHECK(NtCancelWaitCompletionPacket(w_disc, 1) == 0xc0000120u, 174);
    CHECK(!NtClose(w_disc) && !NtClose(q_disc) && !NtClose(disconnecting_port), 175);

    H qc_old = make_queue(75), qc_new = make_queue(76);
    H wc_old = make_wait(77), wc_new = make_wait(78);
    arm_wait(wc_old, qc_old, listener, 0x5050505050505050ULL, 0x6060606060606060ULL, 0, 0, 79);
    arm_wait(wc_new, qc_new, listener, 0x7070707070707070ULL, 0x8080808080808080ULL, 0, 0, 80);
    CHECK(!NtClose(wc_old), 81);
    H s2 = post_self(listener, 0x33334444, 0x99aabbcc, 82);
    expect_completion(qc_new, 0x7070707070707070ULL, 0x8080808080808080ULL, 0u, 0, 83);
    expect_timeout(qc_old, 86);
    expect_message(listener, s2, 0x33334444, 0x99aabbcc, 87);
    CHECK(!NtClose(wc_new) && !NtClose(qc_old) && !NtClose(qc_new), 89);

    // Closing an armed wait handle must drop its ALPC binding.
    H q_drop = make_queue(90), w_drop = make_wait(91);
    arm_wait(w_drop, q_drop, listener, 0x1212121212121212ULL, 0x3434343434343434ULL, 0, 0, 92);
    CHECK(!NtClose(w_drop), 93);
    H s3 = post_self(listener, 0x55556666, 0x01020304, 94);
    expect_timeout(q_drop, 95);
    expect_message(listener, s3, 0x55556666, 0x01020304, 96);
    CHECK(!NtClose(q_drop), 98);

    // Closing the completion queue must unlink the wait and drop the binding.
    H q_dead = make_queue(99), w_dead = make_wait(100);
    arm_wait(w_dead, q_dead, listener, 0x1414141414141414ULL, 0x5858585858585858ULL, 0, 0, 101);
    CHECK(!NtClose(q_dead), 102);
    CHECK(NtCancelWaitCompletionPacket(w_dead, 1) == 0xc0000120u, 103);
    CHECK(!NtClose(w_dead), 104);

    H q_queued = make_queue(105), w_queued = make_wait(106);
    arm_wait(w_queued, q_queued, listener, 0x1616161616161616ULL, 0x5a5a5a5a5a5a5a5aULL, 0, 0, 107);
    H s4 = post_self(listener, 0x77778888, 0xddeeff00, 108);
    CHECK(!NtClose(q_queued), 109);
    CHECK(NtCancelWaitCompletionPacket(w_queued, 1) == 0xc0000120u, 110);
    CHECK(!NtClose(w_queued), 111);
    expect_message(listener, s4, 0x77778888, 0xddeeff00, 112);

    // Normal association must observe a notification already emitted for a
    // pending message whose id was recorded by the previous one-shot arm.
    H q_norm = make_queue(114), w_norm = make_wait(115);
    arm_wait(w_norm, q_norm, listener, 0x1818181818181818ULL, 0x5c5c5c5c5c5c5c5cULL, 0, 0, 116);
    H sn = post_self(listener, 0x9999aaaa, 0x13579bdf, 117);
    expect_completion(q_norm, 0x1818181818181818ULL, 0x5c5c5c5c5c5c5c5cULL, 0u, 0, 118);
    H q_assoc = make_queue(121);
    H assoc[2] = {0xbbbbbbbbbbbbbbbbULL, q_assoc};
    CHECK(!NtAlpcSetInformation(listener, 2, assoc, 16), 122);
    expect_completion(q_assoc, 0xbbbbbbbbbbbbbbbbULL, 0, 0u, 0, 123);
    expect_message(listener, sn, 0x9999aaaa, 0x13579bdf, 126);

    // Closing the associated queue must drop the normal binding.
    CHECK(!NtClose(q_assoc), 128);
    H q_after = make_queue(129);
    H assoc2[2] = {0xccccccccccccccccULL, q_after};
    CHECK(!NtAlpcSetInformation(listener, 2, assoc2, 16), 130);
    CHECK(!NtClose(q_after), 131);
    CHECK(!NtClose(w_norm) && !NtClose(q_norm), 132);

    CHECK(!NtClose(wait) && !NtClose(queue) && !NtClose(peer) && !NtClose(listener), 42);
    CHECK(!NtClose(finished), 43);
    SAY("PASS server observed ALPC wait completion and re-association replay");
    NtTerminateProcess(~(H)0, 0);
}
#else
void Entry(void) {
    H finished = semaphore(&done_name);
    H client = 0;
    H size = 44;
    Msg msg = {.length = 4, .total = 44, .value = 0x11002200, .guard = 0x12345678};
    CHECK(!NtAlpcConnectPort(&client, &endpoint, 0, 0, 0, 0, &msg, &size, 0, 0, &limit) && client, 50);
    CHECK(msg.value == 0x11112222 && msg.guard == 0x12345678, 51);
    CHECK(!NtReleaseSemaphore(finished, 1, 0), 55);
    CHECK(!NtClose(client) && !NtClose(finished), 56);
    SAY("PASS client connected after ALPC wait re-association");
    NtTerminateProcess(~(H)0, 0);
}
#endif
