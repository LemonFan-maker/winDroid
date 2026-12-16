#include <stdint.h>
typedef void* P;
typedef uint64_t H;

__declspec(dllimport) P CreateThreadpoolWait(void (*)(P,P,P,uint32_t), P, P);
__declspec(dllimport) void SetThreadpoolWait(P,H,const void*);
__declspec(dllimport) void CloseThreadpoolWait(P);
__declspec(dllimport) void WaitForThreadpoolWaitCallbacks(P,int);
__declspec(dllimport) H CreateEventW(void*,int,int,const void*);
__declspec(dllimport) int SetEvent(H);
__declspec(dllimport) int ResetEvent(H);
__declspec(dllimport) uint32_t WaitForSingleObject(H,uint32_t);
__declspec(dllimport) uint32_t GetCurrentThreadId(void);
__declspec(dllimport) int CloseHandle(H);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(uint32_t);

struct State { H done; uint32_t count, owner, error; };

static void callback(P instance, P context, P wait, uint32_t result) {
    struct State* state = context;
    if (!instance || !wait || result != 0 || GetCurrentThreadId() == state->owner)
        __atomic_store_n(&state->error, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&state->count, 1, __ATOMIC_RELEASE);
    SetEvent(state->done);
}

void Start(void) {
    struct State state = {CreateEventW(0,1,0,0), 0, GetCurrentThreadId(), 0};
    H target = CreateEventW(0,0,0,0);
    if (!target || !state.done) ExitProcess(31);
    P wait = CreateThreadpoolWait(callback, &state, 0);
    if (!wait) ExitProcess(32);
    for (uint32_t i = 1; i <= 3; ++i) {
        ResetEvent(state.done);
        SetThreadpoolWait(wait, target, 0);
        if (!SetEvent(target) || WaitForSingleObject(state.done, 2000) != 0) ExitProcess(40 + i);
        WaitForThreadpoolWaitCallbacks(wait, 0);
        if (__atomic_load_n(&state.count, __ATOMIC_ACQUIRE) != i
            || __atomic_load_n(&state.error, __ATOMIC_RELAXED)) ExitProcess(50 + i);
    }
    SetThreadpoolWait(wait, 0, 0);
    CloseThreadpoolWait(wait);
    CloseHandle(target);
    CloseHandle(state.done);
    ExitProcess(0);
}
