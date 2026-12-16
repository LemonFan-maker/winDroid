#include <stdint.h>

typedef uint64_t H;
typedef int32_t ST;
typedef struct { ST status; uint32_t padding; uint64_t information; } IO;
typedef struct { uint64_t key, apc; IO result; } Entry;

__declspec(dllimport) ST NtCreateEvent(H*, uint32_t, void*, int, uint8_t);
__declspec(dllimport) ST NtSetEvent(H, int*);
__declspec(dllimport) ST NtClearEvent(H);
__declspec(dllimport) ST NtCreateIoCompletion(H*, uint32_t, void*, uint32_t);
__declspec(dllimport) ST NtCreateWaitCompletionPacket(H*, uint32_t, void*);
__declspec(dllimport) ST NtAssociateWaitCompletionPacket(H,H,H,uint64_t,uint64_t,ST,uint64_t,uint8_t*);
__declspec(dllimport) ST NtCancelWaitCompletionPacket(H, uint8_t);
__declspec(dllimport) ST NtRemoveIoCompletion(H, uint64_t*, uint64_t*, IO*, const int64_t*);
__declspec(dllimport) ST NtRemoveIoCompletionEx(H, Entry*, uint32_t, uint32_t*, const int64_t*, uint8_t);
__declspec(dllimport) ST NtWaitForSingleObject(H, uint8_t, const int64_t*);
__declspec(dllimport) ST NtClose(H);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(uint32_t);

#define CHECK(x, code) do { if (!(x)) ExitProcess(code); } while (0)
#define TIMEOUT 0x102
#define CANCELLED ((ST)0xC0000120u)
#define PENDING 0x103
#define KEY UINT64_C(0x1234567800000abc)
#define APC UINT64_C(0x8765432100000def)
#define INFO UINT64_C(0x9876543212345678)

static int receive(H q, uint64_t expect_key, ST expect_status, uint64_t expect_info) {
    const int64_t zero = 0;
    uint64_t key = 0, apc = 0;
    IO io;
    if (NtRemoveIoCompletion(q, &key, &apc, &io, &zero)) return 0;
    return key == expect_key && apc == APC && io.status == expect_status && io.information == expect_info;
}

static ST empty(H q) {
    const int64_t zero = 0;
    uint64_t key, apc;
    IO io;
    return NtRemoveIoCompletion(q, &key, &apc, &io, &zero);
}

void Start(void) {
    const int64_t zero = 0;
    H q, automatic, manual, a, b;
    uint8_t already = 2;
    CHECK(!NtCreateIoCompletion(&q, 0x1f0003, 0, 1), 31);
    CHECK(!NtCreateEvent(&automatic, 0x1f0003, 0, 1, 0), 32);
    CHECK(!NtCreateEvent(&manual, 0x1f0003, 0, 0, 0), 33);
    CHECK(!NtCreateWaitCompletionPacket(&a, 1, 0) && !NtCreateWaitCompletionPacket(&b, 1, 0), 34);
    CHECK(!NtAssociateWaitCompletionPacket(a,q,automatic,KEY,APC,(ST)0xC0000022u,INFO,&already)
        && already == 0 && empty(q) == TIMEOUT, 35);
    CHECK(!NtSetEvent(automatic, 0)
        && receive(q, KEY, (ST)0xC0000022u, INFO), 40);
    CHECK(NtWaitForSingleObject(automatic, 0, &zero) == TIMEOUT, 41);
    CHECK(!NtSetEvent(automatic, 0)
        && !NtAssociateWaitCompletionPacket(a,q,automatic,KEY,APC,0,INFO,&already)
        && already == 1 && NtCancelWaitCompletionPacket(a,0) == PENDING
        && !NtCancelWaitCompletionPacket(a,1) && empty(q) == TIMEOUT, 42);
    CHECK(!NtAssociateWaitCompletionPacket(a,q,automatic,KEY,APC,0,INFO,&already)
        && already == 0 && NtAssociateWaitCompletionPacket(a,q,automatic,0,0,0,0,0) < 0, 43);
    CHECK(!NtAssociateWaitCompletionPacket(b,q,automatic,KEY+1,APC,0,INFO,&already)
        && !NtSetEvent(automatic,0) && receive(q,KEY,0,INFO) && empty(q) == TIMEOUT
        && !NtSetEvent(automatic,0) && receive(q,KEY+1,0,INFO), 44);
    CHECK(!NtAssociateWaitCompletionPacket(a,q,manual,KEY,APC,0,INFO,&already)
        && !NtAssociateWaitCompletionPacket(b,q,manual,KEY+1,APC,0,INFO,&already)
        && !NtSetEvent(manual,0), 45);
    Entry e[2];
    uint32_t n = 0;
    CHECK(!NtRemoveIoCompletionEx(q,e,2,&n,&zero,0) && n == 2
        && e[0].key == KEY && e[1].key == KEY+1 && e[1].apc == APC
        && e[0].result.information == INFO
        && NtWaitForSingleObject(manual,0,&zero) == 0, 46);
    CHECK(!NtClearEvent(manual)
        && !NtAssociateWaitCompletionPacket(a,q,manual,KEY,APC,0,INFO,0)
        && !NtCancelWaitCompletionPacket(a,0) && NtCancelWaitCompletionPacket(a,1) == CANCELLED
        && !NtSetEvent(manual,0) && empty(q) == TIMEOUT, 47);
    CHECK(!NtClearEvent(manual) && !NtAssociateWaitCompletionPacket(a,q,manual,KEY,APC,0,INFO,0)
        && !NtClose(a) && !NtSetEvent(manual,0) && empty(q) == TIMEOUT, 48);
    CHECK(!NtAssociateWaitCompletionPacket(b,q,manual,KEY,APC,0,INFO,0) && !NtClose(q), 49);
    CHECK(!NtCreateIoCompletion(&q,0x1f0003,0,1)
        && !NtAssociateWaitCompletionPacket(b,q,manual,KEY,APC,0,INFO,0)
        && receive(q,KEY,0,INFO) && empty(q) == TIMEOUT, 50);
    CHECK(!NtClose(b) && !NtClose(q) && !NtClose(manual) && !NtClose(automatic), 51);
    ExitProcess(0);
}
