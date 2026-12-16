#include <stdint.h>

typedef void* P;
typedef uint64_t H;
__declspec(dllimport) P CreateThreadpoolTimer(void (*)(P,P,P), P, P);
__declspec(dllimport) void SetThreadpoolTimer(P, const int64_t*, uint32_t, uint32_t);
__declspec(dllimport) void CloseThreadpoolTimer(P);
__declspec(dllimport) void WaitForThreadpoolTimerCallbacks(P, int);
__declspec(dllimport) H CreateEventW(void*, int, int, const void*);
__declspec(dllimport) int SetEvent(H);
__declspec(dllimport) int ResetEvent(H);
__declspec(dllimport) uint32_t WaitForSingleObject(H, uint32_t);
__declspec(dllimport) uint32_t GetCurrentThreadId(void);
__declspec(dllimport) int CloseHandle(H);
__declspec(dllimport) int NtQueryPerformanceCounter(int64_t*, int64_t*);
__declspec(dllimport) int NtQuerySystemTime(int64_t*);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(uint32_t);

struct State { H done; uint32_t owner, count, error; };

static void callback(P instance, P context, P timer) {
    struct State* state = context;
    if (!instance || !timer || GetCurrentThreadId() == state->owner)
        __atomic_store_n(&state->error, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&state->count, 1, __ATOMIC_RELEASE);
    SetEvent(state->done);
}

void Start(void) {
    struct State state = {CreateEventW(0, 1, 0, 0), GetCurrentThreadId(), 0, 0};
    if (!state.done) ExitProcess(31);
    P timer = CreateThreadpoolTimer(callback, &state, 0);
    if (!timer) ExitProcess(32);
    for (uint32_t i = 1; i <= 3; ++i) {
        int64_t due = -1000000;
        int64_t start, end, frequency;
        if (NtQueryPerformanceCounter(&start, &frequency)) ExitProcess(33);
        if (i == 3) {
            if (NtQuerySystemTime(&due)) ExitProcess(34);
            due += 1000000;
        }
        SetThreadpoolTimer(timer, &due, 0, 0);
        if (WaitForSingleObject(state.done, 2000) != 0) ExitProcess(40 + i);
        WaitForThreadpoolTimerCallbacks(timer, 0);
        if (NtQueryPerformanceCounter(&end, 0) || end - start < frequency / 12)
            ExitProcess(50 + i);
        if (__atomic_load_n(&state.count, __ATOMIC_ACQUIRE) != i
            || __atomic_load_n(&state.error, __ATOMIC_RELAXED)) ExitProcess(60 + i);
        ResetEvent(state.done);
        due = -1000000;
        SetThreadpoolTimer(timer, &due, 0, 0);
        SetThreadpoolTimer(timer, 0, 0, 0);
        WaitForThreadpoolTimerCallbacks(timer, 1);
        if (WaitForSingleObject(state.done, 160) != 0x102
            || __atomic_load_n(&state.count, __ATOMIC_ACQUIRE) != i) ExitProcess(70 + i);
    }
    CloseThreadpoolTimer(timer);
    CloseHandle(state.done);
    ExitProcess(0);
}
