#include <stdint.h>

typedef void *P;
typedef uint32_t U;
typedef uint64_t H;
#define API __declspec(dllimport)
API H CreateThread(P, H, U (*)(P), P, U, U *);
API H GetCurrentProcess(void);
API H GetCurrentThread(void);
API U GetCurrentThreadId(void);
API U GetThreadId(H);
API int GetExitCodeThread(H, U *);
API int DuplicateHandle(H, H, H, H *, U, int, U);
API P CreateThreadpoolWait(void (*)(P, P, P, U), P, P);
API void SetThreadpoolWait(P, H, const void *);
API void WaitForThreadpoolWaitCallbacks(P, int);
API void CloseThreadpoolWait(P);
API H CreateEventW(P, int, int, P);
API int SetEvent(H);
API U WaitForSingleObject(H, U);
API int CloseHandle(H);
API H GetStdHandle(U);
API int WriteFile(H, const void *, U, U *, P);
API __declspec(noreturn) void ExitProcess(U);

static H gate, armed, done, copy;
static P wait;
static U owner, worker, callbacks;

static void report(const char *text, U size) {
    U bytes;
    WriteFile(GetStdHandle((U)-11), text, size, &bytes, 0);
}

#define SAY(s) report(s "\n", sizeof(s))
#define CHECK(expr) do { if (!(expr)) { SAY("[FAIL] " #expr); ExitProcess(1); } } while (0)

static void completed(P instance, P context, P target, U status) {
    CHECK(instance && context == &callbacks && target == wait && status == 0);
    CHECK(GetCurrentThreadId() != owner && GetCurrentThreadId() != worker);
    CHECK(WaitForSingleObject(copy, 0) == 0);
    __atomic_add_fetch(&callbacks, 1, __ATOMIC_SEQ_CST);
    CHECK(SetEvent(done));
}

static U run(P arg) {
    CHECK(arg == &worker);
    worker = GetCurrentThreadId();
    H process = GetCurrentProcess();
    CHECK(DuplicateHandle(process, GetCurrentThread(), process, &copy, 0, 0, 2));
    wait = CreateThreadpoolWait(completed, &callbacks, 0);
    CHECK(wait && copy);
    SetThreadpoolWait(wait, copy, 0);
    CHECK(SetEvent(armed));
    CHECK(WaitForSingleObject(gate, 10000) == 0);
    return 73;
}

void Entry(void) {
    owner = GetCurrentThreadId();
    gate = CreateEventW(0, 0, 0, 0);
    armed = CreateEventW(0, 0, 0, 0);
    done = CreateEventW(0, 0, 0, 0);
    CHECK(gate && armed && done);
    U tid = 0, code = 0;
    H thread = CreateThread(0, 0, run, &worker, 0, &tid);
    CHECK(thread && WaitForSingleObject(armed, 7000) == 0);
    CHECK(tid == worker && owner != worker && GetThreadId(copy) == worker);
    CHECK(WaitForSingleObject(copy, 0) == 0x102);
    CHECK(WaitForSingleObject(done, 0) == 0x102);
    CHECK(GetExitCodeThread(copy, &code) && code == 0x103);
    CHECK(CloseHandle(thread));
    CHECK(SetEvent(gate));
    CHECK(WaitForSingleObject(done, 7000) == 0);
    WaitForThreadpoolWaitCallbacks(wait, 0);
    CHECK(__atomic_load_n(&callbacks, __ATOMIC_SEQ_CST) == 1);
    CHECK(GetExitCodeThread(copy, &code) && code == 73);
    SetThreadpoolWait(wait, copy, 0);
    CHECK(WaitForSingleObject(done, 7000) == 0);
    WaitForThreadpoolWaitCallbacks(wait, 0);
    CHECK(__atomic_load_n(&callbacks, __ATOMIC_SEQ_CST) == 2);
    SetThreadpoolWait(wait, 0, 0);
    CloseThreadpoolWait(wait);
    CHECK(CloseHandle(copy) && CloseHandle(done) && CloseHandle(armed) && CloseHandle(gate));
    SAY("[PASS] KernelBase wait on a duplicated current thread, exit and rearm");
    ExitProcess(0);
}
