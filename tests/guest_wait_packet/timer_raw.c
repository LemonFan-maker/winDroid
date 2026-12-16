#include <stdint.h>

typedef uint64_t H;
typedef int32_t ST;
typedef struct { ST status; uint32_t padding; uint64_t information; } IO;
__declspec(dllimport) ST NtCreateTimer2(H*, void*, void*, uint32_t, uint32_t);
__declspec(dllimport) ST NtSetTimer2(H, const int64_t*, const int64_t*, const void*);
__declspec(dllimport) ST NtCancelTimer2(H, const void*);
__declspec(dllimport) ST NtCreateTimer(H*, uint32_t, void*, uint32_t);
__declspec(dllimport) ST NtSetTimer(H, const int64_t*, void*, void*, uint8_t, int32_t, uint8_t*);
__declspec(dllimport) ST NtCancelTimer(H, uint8_t*);
__declspec(dllimport) ST NtCreateIoCompletion(H*, uint32_t, void*, uint32_t);
__declspec(dllimport) ST NtCreateWaitCompletionPacket(H*, uint32_t, void*);
__declspec(dllimport) ST NtAssociateWaitCompletionPacket(H,H,H,uint64_t,uint64_t,ST,uint64_t,uint8_t*);
__declspec(dllimport) ST NtCancelWaitCompletionPacket(H, uint8_t);
__declspec(dllimport) ST NtRemoveIoCompletion(H, uint64_t*, uint64_t*, IO*, const int64_t*);
__declspec(dllimport) ST NtWaitForSingleObject(H, uint8_t, const int64_t*);
__declspec(dllimport) ST NtClose(H);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(uint32_t);

#define CHECK(x, code) do { if (!(x)) ExitProcess(code); } while (0)
#define TIMEOUT 0x102
#define KEY UINT64_C(0x1234567800000abc)
#define APC UINT64_C(0x8765432100000def)
#define INFO UINT64_C(0x9876543212345678)

static int associate(H packet, H queue, H timer, uint8_t ready) {
    uint8_t already = 2;
    return !NtAssociateWaitCompletionPacket(packet, queue, timer, KEY, APC, 0, INFO, &already)
        && already == ready;
}

static ST receive(H queue, int64_t interval) {
    uint64_t key = 0, apc = 0;
    IO io;
    ST status = NtRemoveIoCompletion(queue, &key, &apc, &io, &interval);
    if (status) return status;
    return key == KEY && apc == APC && io.status == 0 && io.information == INFO ? 0 : -1;
}

void Start(void) {
    const int64_t zero = 0, short_due = -500000, long_due = -1800000;
    const int64_t guard = -1000000, budget = -20000000, period = 600000;
    const int64_t params[2] = {0, 0};
    H queue, packet, second, timer, manual;
    uint8_t previous = 2;
    CHECK(!NtCreateIoCompletion(&queue, 0x1f0003, 0, 1), 31);
    CHECK(!NtCreateWaitCompletionPacket(&packet, 1, 0)
        && !NtCreateWaitCompletionPacket(&second, 1, 0), 32);
    CHECK(!NtCreateTimer2(&timer, 0, 0, 8, 0x100002), 33);
    CHECK(associate(packet, queue, timer, 0)
        && !NtSetTimer2(timer, &short_due, 0, params)
        && !NtCancelTimer2(timer, 0) && receive(queue, guard) == TIMEOUT, 34);
    CHECK(!NtSetTimer2(timer, &short_due, 0, params)
        && !NtSetTimer2(timer, &long_due, 0, params)
        && receive(queue, guard) == TIMEOUT && !receive(queue, budget)
        && receive(queue, 0) == TIMEOUT && NtWaitForSingleObject(timer, 0, &zero) == TIMEOUT, 35);
    CHECK(!NtSetTimer2(timer, &short_due, 0, params) && associate(packet, queue, timer, 0)
        && !NtCancelWaitCompletionPacket(packet, 0) && !NtWaitForSingleObject(timer, 0, &budget)
        && receive(queue, 0) == TIMEOUT, 36);
    CHECK(!NtSetTimer2(timer, &zero, 0, params) && associate(packet, queue, timer, 1)
        && !receive(queue, 0) && NtWaitForSingleObject(timer, 0, &zero) == TIMEOUT, 37);
    CHECK(associate(packet, queue, timer, 0) && associate(second, queue, timer, 0)
        && !NtSetTimer2(timer, &zero, &period, params) && !receive(queue, 0)
        && !receive(queue, budget) && !NtCancelTimer2(timer, 0) && receive(queue, 0) == TIMEOUT, 38);
    for (unsigned i = 0; i < 24; ++i) {
        const int64_t near_due = -1;
        CHECK(!NtSetTimer2(timer, &long_due, 0, params)
            && associate(packet, queue, timer, 0)
            && !NtSetTimer2(timer, &near_due, 0, params), 42);
        ST result = NtCancelWaitCompletionPacket(packet, 0);
        CHECK(result == 0 || (result == 0x103 && !receive(queue, 0)), 43);
        CHECK(!NtCancelTimer2(timer, 0) && receive(queue, 0) == TIMEOUT, 44);
    }
    CHECK(!NtCreateTimer(&manual, 0x1f0003, 0, 0)
        && associate(packet, queue, manual, 0) && associate(second, queue, manual, 0)
        && !NtSetTimer(manual, &short_due, 0, 0, 0, 0, &previous) && !previous
        && !receive(queue, budget) && !receive(queue, 0)
        && !NtCancelTimer(manual, &previous) && previous == 1
        && !NtWaitForSingleObject(manual, 0, &zero), 39);
    CHECK(associate(packet, queue, manual, 1) && !receive(queue, 0)
        && !NtSetTimer(manual, &long_due, 0, 0, 0, 0, &previous) && previous == 1
        && associate(packet, queue, manual, 0) && !NtClose(packet)
        && !NtWaitForSingleObject(manual, 0, &budget) && receive(queue, 0) == TIMEOUT, 40);
    CHECK(!NtClose(timer) && !NtClose(manual) && !NtClose(second) && !NtClose(queue), 41);
    ExitProcess(0);
}
