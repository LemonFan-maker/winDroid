#include <stddef.h>
#include <stdint.h>

typedef uint64_t HANDLE;
typedef struct {
    uint32_t status;
    uint32_t padding;
    uint64_t information;
} IOSB;

__declspec(dllimport) HANDLE CreateFileW(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, HANDLE);
__declspec(dllimport) int WriteFile(HANDLE, const void*, uint32_t, uint32_t*, void*);
__declspec(dllimport) int FlushFileBuffers(HANDLE);
__declspec(dllimport) uint32_t GetLastError(void);
__declspec(dllimport) HANDLE GetStdHandle(uint32_t);
__declspec(dllimport) int CloseHandle(HANDLE);
__declspec(dllimport) void ExitProcess(uint32_t);
__declspec(dllimport) uint32_t NtFlushBuffersFile(HANDLE, IOSB*);
__declspec(dllimport) uint32_t NtDuplicateObject(HANDLE, HANDLE, HANDLE, HANDLE*, uint32_t, uint32_t, uint32_t);
__declspec(dllimport) uint32_t NtCreateEvent(HANDLE*, uint32_t, void*, uint32_t, uint32_t);

static void check_flush(HANDLE h, uint32_t code) {
    IOSB iosb = {UINT32_MAX, 0, UINT64_MAX};
    if (NtFlushBuffersFile(h, &iosb) || iosb.status || iosb.information) ExitProcess(code);
}

void Entry(void) {
    static const wchar_t path[] = L"C:\\flush.bin";
    HANDLE h = CreateFileW(path, 0xc0000000, 7, 0, 2, 0, 0);
    if (!h || h == UINT64_MAX) ExitProcess(41);
    uint32_t n = 0;
    if (!WriteFile(h, "flush", 5, &n, 0) || n != 5) ExitProcess(42);
    if (!FlushFileBuffers(h)) ExitProcess(43);
    check_flush(h, 44);
    if (NtFlushBuffersFile(h, 0) != 0xc0000005 ||
        NtFlushBuffersFile(h, (IOSB*)1) != 0xc0000005) ExitProcess(45);

    IOSB iosb = {UINT32_MAX, 0, UINT64_MAX};
    HANDLE dup = 0;
    static const uint32_t masks[] = {0, 1, 2, 4, 0x80000000, 0x40000000};
    for (unsigned i = 0; i < sizeof(masks) / sizeof(masks[0]); ++i) {
        uint32_t mask = masks[i];
        if (NtDuplicateObject(UINT64_MAX, h, UINT64_MAX, &dup, mask, 0, 0)) ExitProcess(46);
        if (!(mask & 0x40000006)) {
            if (NtFlushBuffersFile(dup, &iosb) != 0xc0000022) ExitProcess(47);
        } else {
            check_flush(dup, 48);
        }
        CloseHandle(dup);
    }
    CloseHandle(h);
    if (NtFlushBuffersFile(h, &iosb) != 0xc0000008) ExitProcess(53);
    if (FlushFileBuffers(h) || GetLastError() != 6) ExitProcess(54);
    h = CreateFileW(path, 0x80000000, 7, 0, 3, 0, 0);
    if (!h || h == UINT64_MAX) ExitProcess(55);
    if (NtFlushBuffersFile(h, &iosb) != 0xc0000022) ExitProcess(56);
    if (FlushFileBuffers(h) || GetLastError() != 5) ExitProcess(57);
    if (NtDuplicateObject(UINT64_MAX, h, UINT64_MAX, &dup, 0x40000000, 0, 0)) ExitProcess(62);
    if (NtFlushBuffersFile(dup, &iosb) != 0xc0000022) ExitProcess(63);
    CloseHandle(dup);
    CloseHandle(h);
    if (FlushFileBuffers(GetStdHandle(-11)) || GetLastError() != 6) ExitProcess(58);
    if (NtCreateEvent(&h, 0x1f0003, 0, 0, 0)) ExitProcess(59);
    if (NtFlushBuffersFile(h, &iosb) != 0xc0000024) ExitProcess(60);
    CloseHandle(h);
    if (iosb.status != UINT32_MAX || iosb.information != UINT64_MAX) ExitProcess(61);
    ExitProcess(0);
}
