#include <stddef.h>
#include <stdint.h>
typedef uint64_t HANDLE;
__declspec(dllimport) HANDLE CreateFileW(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, HANDLE);
__declspec(dllimport) int ReadFile(HANDLE, void*, uint32_t, uint32_t*, void*);
__declspec(dllimport) int CloseHandle(HANDLE);
__declspec(dllimport) void ExitProcess(uint32_t);
__declspec(dllimport) int NtQueryInformationFile(HANDLE, void*, void*, uint32_t, uint32_t);
__declspec(dllimport) int NtQueryObject(HANDLE, uint32_t, void*, uint32_t, uint32_t*);

void Entry(void) {
    static const wchar_t path[] = L"C:\\Desktop\\a-note-é桌面-🌍";
    static const wchar_t expected[] = L"\\Desktop\\a-note-é桌面-🌍";
    HANDLE h = CreateFileW(path, 0x80000000, 7, 0, 3, 0, 0);
    if (!h || h == UINT64_MAX) ExitProcess(41);
    _Alignas(8) uint8_t b[100 + sizeof(expected)];
    uint32_t n = 0;
    if (!ReadFile(h, b, 5, &n, 0) || n != 5 || b[0] != 't' || b[4] != '\n') ExitProcess(42);
    struct { uint64_t status, info; } iosb;
    for (uint32_t cls = 9; cls <= 18; cls += 9) {
        uint32_t off = cls == 9 ? 0 : 96;
        uint32_t len = sizeof(expected) - sizeof(wchar_t);
        uint32_t total = off + 4 + len;
        if (NtQueryInformationFile(h, &iosb, b, total, cls) || iosb.info != total
            || *(uint32_t*)(b + off) != len) ExitProcess(43);
        for (uint32_t i = 0; i < len / 2; ++i) {
            if (((wchar_t*)(b + off + 4))[i] != expected[i]) ExitProcess(44);
        }
    }
    static const wchar_t full[] = L"\\??\\C:\\Desktop\\a-note-é桌面-🌍";
    struct Name {
        uint16_t length;
        uint16_t capacity;
        wchar_t* text;
    };
    const uint32_t needed = sizeof(struct Name) + sizeof(full);
    for (uint32_t i = 0; i <= needed; ++i) b[i] = 0x5a;
    if ((uint32_t)NtQueryObject(h, 1, b, needed - 1, &n) != 0xc0000004u ||
        n != needed) ExitProcess(45);
    for (uint32_t i = 0; i <= needed; ++i) {
        if (b[i] != 0x5a) ExitProcess(46);
    }
    if (NtQueryObject(h, 1, b, needed, &n) || n != needed || b[needed] != 0x5a)
        ExitProcess(47);
    const struct Name* name = (const struct Name*)b;
    if (name->length != sizeof(full) - sizeof(wchar_t) || name->capacity != sizeof(full) ||
        name->text != (wchar_t*)(b + sizeof(*name))) ExitProcess(48);
    for (uint32_t i = 0; i < sizeof(full) / sizeof(wchar_t); ++i) {
        if (name->text[i] != full[i]) ExitProcess(49);
    }
    CloseHandle(h);
    ExitProcess(0);
}
