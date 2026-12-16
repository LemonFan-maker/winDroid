#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef void* P;

__declspec(dllimport) H CreateMutexW(P, int, const void*);
__declspec(dllimport) H OpenMutexW(U, int, const void*);
__declspec(dllimport) H CreateEventW(P, int, int, const void*);
__declspec(dllimport) int SetEvent(H);
__declspec(dllimport) U WaitForSingleObject(H, U);
__declspec(dllimport) U GetLastError(void);
__declspec(dllimport) H GetCurrentProcess(void);
__declspec(dllimport) int DuplicateHandle(H, H, H, H*, U, int, U);
__declspec(dllimport) int CloseHandle(H);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);

#define CHECK(x, code) do { if (!(x)) ExitProcess(code); } while (0)

static const uint16_t name[] = L"wd-mutex-lifetime";

void Start(void) {
#if defined(PEER) || defined(SHARED)
    H next = CreateEventW(0, 0, 0, L"wd-mutex-next");
    H ack = CreateEventW(0, 0, 0, L"wd-mutex-ack");
    CHECK(next && ack, 10);
#endif
#ifdef PEER
    CHECK(!WaitForSingleObject(next, 8000), 11);
    H handle = OpenMutexW(0x100000, 0, name);
    CHECK(handle && SetEvent(ack), 12);
    CHECK(!WaitForSingleObject(next, 8000), 13);
    CHECK(CloseHandle(handle) && SetEvent(ack), 14);
#else
    H handle = CreateMutexW(0, 0, name);
    CHECK(handle && GetLastError() == 0, 20);
#if defined(DUP) || defined(SHARED)
    H process = GetCurrentProcess();
    H copy;
    CHECK(DuplicateHandle(process, handle, process, &copy, 0, 0, 2), 21);
    CHECK(CloseHandle(handle), 22);
    handle = CreateMutexW(0, 0, name);
    CHECK(handle && GetLastError() == 183 && CloseHandle(handle), 23);
#ifdef SHARED
    CHECK(SetEvent(next) && !WaitForSingleObject(ack, 8000), 24);
    CHECK(CloseHandle(copy), 25);
    handle = CreateMutexW(0, 0, name);
    CHECK(handle && GetLastError() == 183 && CloseHandle(handle), 26);
    CHECK(SetEvent(next) && !WaitForSingleObject(ack, 8000), 27);
#else
    CHECK(CloseHandle(copy), 28);
#endif
#else
    CHECK(CloseHandle(handle), 29);
#endif
    handle = CreateMutexW(0, 0, name);
    CHECK(handle && GetLastError() == 0, 30);
    CHECK(CloseHandle(handle), 31);
    CHECK(!OpenMutexW(0x100000, 0, name) && GetLastError() == 2, 32);
#endif
#if defined(PEER) || defined(SHARED)
    CHECK(CloseHandle(next) && CloseHandle(ack), 33);
#endif
    ExitProcess(0);
}
