#include <stdint.h>

#define NT_CALL(name, ssn) \
    extern uint64_t name(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, \
        uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t); \
    __asm__(".section .text.syscalls,\"xr\"\n.align 2\n.global " #name "\n" \
        #name ":\nsvc #" #ssn "\nret\n");

NT_CALL(NtUserSetTimer, 0x1016)
NT_CALL(NtUserKillTimer, 0x1019)
NT_CALL(NtUserPostMessage, 0x100d)
NT_CALL(NtUserWaitMessage, 0x1116)
NT_CALL(NtUserPeekMessage, 0x1114)
NT_CALL(NtTerminateProcess, 0x002c)
NT_CALL(NtTerminateThread, 0x0053)
NT_CALL(NtCreateThreadEx, 0x00c9)
NT_CALL(NtCreateEvent, 0x0048)
NT_CALL(NtSetEvent, 0x000e)
NT_CALL(NtWaitForSingleObject, 0x0004)
NT_CALL(NtDelayExecution, 0x0034)

static uint64_t set_timer(void) {
    return NtUserSetTimer(0, 0, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static uint64_t kill_timer(uint64_t id) {
    return NtUserKillTimer(0, id, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static uint64_t wait_message(void) {
    return NtUserWaitMessage(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static int peek(uint64_t message, uint64_t param, uint64_t remove) {
    uint64_t msg[6];
    return NtUserPeekMessage((uint64_t)msg, 0, 0, 0, remove, 0, 0, 0, 0, 0, 0, 0)
        && msg[0] == 0 && msg[1] == message && msg[2] == param;
}

static uint64_t check(void) {
    uint64_t timer = set_timer();
    if (!timer || wait_message() != 1 || !peek(0x113, timer, 1) || !kill_timer(timer))
        return 10;

    if (!NtUserPostMessage(0, 0x8001, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        !peek(0x8001, 11, 0)) return 11;
    timer = set_timer();
    if (!timer || wait_message() != 1 || !peek(0x8001, 11, 1) ||
        !peek(0x113, timer, 1) || !kill_timer(timer)) return 12;

    if (!NtUserPostMessage(0, 0x8002, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        wait_message() != 1) return 13;
    timer = set_timer();
    if (!timer || wait_message() != 1 || !peek(0x8002, 22, 1) ||
        !peek(0x113, timer, 1) || !kill_timer(timer)) return 14;
    return 0;
}

void Entry(void) {
    NtTerminateProcess((uint64_t)-1, check(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static void idle_worker(uint64_t ready) {
    NtSetEvent(ready, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    wait_message();
    NtTerminateThread((uint64_t)-2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

uint64_t ReturnFromMain(void) {
    int64_t bounded = -10000000;
    int64_t pause = -2000000;
    uint64_t ready;
    uint64_t worker;
    if (NtCreateEvent((uint64_t)&ready, 0x1f0003, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        NtCreateThreadEx((uint64_t)&worker, 0x1fffff, 0, (uint64_t)-1,
            (uint64_t)idle_worker, ready, 0, 0, 0, 0, 0, 0) ||
        NtWaitForSingleObject(ready, 0, (uint64_t)&bounded, 0, 0, 0, 0, 0, 0, 0, 0, 0) ||
        NtDelayExecution(0, (uint64_t)&pause, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) return 16;
    return 17;
}
