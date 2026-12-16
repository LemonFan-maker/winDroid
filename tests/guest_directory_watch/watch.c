#include <stddef.h>
#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef struct { H status, count, offset, event; } Over;
typedef struct { U next, action, bytes; wchar_t name[]; } Record;
typedef struct { U status, reserved; H count; } Io;

__declspec(dllimport) H CreateFileW(const wchar_t*, U, U, void*, U, U, H);
__declspec(dllimport) H CreateEventW(void*, int, int, const void*);
__declspec(dllimport) int ReadDirectoryChangesW(H, void*, U, int, U, U*, Over*, void*);
__declspec(dllimport) int CancelIoEx(H, Over*);
__declspec(dllimport) int CloseHandle(H);
__declspec(dllimport) int GetOverlappedResult(H, Over*, U*, int);
__declspec(dllimport) U WaitForSingleObject(H, U);
__declspec(dllimport) H CreateIoCompletionPort(H, H, H, U);
__declspec(dllimport) U NtCreateWaitCompletionPacket(H*, U, void*);
__declspec(dllimport) U NtAssociateWaitCompletionPacket(H, H, H, H, H, U, H, uint8_t*);
__declspec(dllimport) U NtRemoveIoCompletion(H, H*, H*, Io*, const int64_t*);
__declspec(dllimport) U NtDuplicateObject(H, H, H, H*, U, U, U);
__declspec(dllimport) U NtNotifyChangeDirectoryFileEx(H, H, H, H, Over*, void*, U, U, U, U);
__declspec(dllimport) U NtAllocateVirtualMemory(H, void**, H, H*, U, U);
__declspec(dllimport) U NtProtectVirtualMemory(H, void**, H*, U, U*);
__declspec(dllimport) U NtFreeVirtualMemory(H, void**, H*, U);
__declspec(dllimport) __declspec(noreturn) void ExitProcess(U);

#define CHECK(x, code) do { if (!(x)) ExitProcess(code); } while (0)
#define CANCELLED 0xc0000120u
#define PENDING 0x103
#define TIMEOUT 0x102
#define KEY 0x12345678000000abull

static U buffer[512], folders[512];
static Over ov, dir;
static const wchar_t path[] = L"C:\\Users\\Administrator\\Desktop";

static H open_dir(const wchar_t* name) {
    H h = CreateFileW(name, 1, 7, 0, 3, 0x42000000, 0);
    CHECK(h && h != UINT64_MAX, 11);
    return h;
}

static void gate(wchar_t id) {
    wchar_t request[] = L"C:\\gate-a";
    request[8] = id;
    H file = CreateFileW(request, 0x40000000, 7, 0, 1, 0, 0);
    CHECK(file && file != UINT64_MAX && CloseHandle(file), 12);
}

static void arm(H file, Over* o, U* data, U filter, int tree) {
    CHECK(ReadDirectoryChangesW(file, data, 2048, tree, filter, 0, o, 0), 13);
    CHECK((U)o->status == PENDING && WaitForSingleObject(o->event & ~1ull, 0) == TIMEOUT, 14);
}

static U receive(H file, Over* o) {
    U bytes = 0;
    CHECK(!WaitForSingleObject(o->event & ~1ull, 4000), 15);
    CHECK(GetOverlappedResult(file, o, &bytes, 0) && !o->status && bytes == o->count, 16);
    CHECK(bytes >= 14 && bytes <= 2048, 17);
    return bytes;
}

static int record(U* data, U size, U action, const wchar_t* name, const wchar_t* next) {
    if (size < 12) return 0;
    const Record* r = (Record*)data;
    if (r->action != action || r->bytes > size - 12 || (r->bytes & 1)) return 0;
    for (U i = 0; i < r->bytes / 2; i++)
        if (!name[i] || r->name[i] != name[i]) return 0;
    if (name[r->bytes / 2]) return 0;
    if (next) {
        if (r->next < 12 + r->bytes || (r->next & 3) || r->next > size) return 0;
        return record(data + r->next / 4, size - r->next, 5, next, 0);
    }
    return !r->next && size == 12 + r->bytes;
}

static void packet(H port, U status, H count) {
    Io io;
    H key, context;
    int64_t timeout = -20000000;
    CHECK(!NtRemoveIoCompletion(port, &key, &context, &io, &timeout), 18);
    CHECK(key == KEY && context == (H)&ov && io.status == status && io.count == count, 19);
    timeout = 0;
    CHECK(NtRemoveIoCompletion(port, &key, &context, &io, &timeout) == TIMEOUT, 20);
}

void Start(void) {
    H file = open_dir(path);
    H folder = open_dir(path);
    ov.event = CreateEventW(0, 1, 1, 0);
    dir.event = CreateEventW(0, 1, 1, 0);
    CHECK(ov.event && dir.event, 21);
    H limited, copy;
    CHECK(!NtDuplicateObject(~0ull, file, ~0ull, &limited, 0x80, 0, 0), 22);
    CHECK(NtNotifyChangeDirectoryFileEx(limited, ov.event, 0, 0, &ov, buffer, 2048, 1, 0, 1)
        == 0xc0000022u && CloseHandle(limited), 23);
    CHECK(NtNotifyChangeDirectoryFileEx(file, ov.event, 0, 0, &ov, (void*)4, 2048, 1, 0, 1)
        == 0xc0000005u && !WaitForSingleObject(ov.event, 0), 24);
    CHECK(NtNotifyChangeDirectoryFileEx(file, ov.event, 0, 0, &ov, buffer, 2048, 1, 0, 99)
        == 0xc0000003u, 25);
    CHECK(NtNotifyChangeDirectoryFileEx(file, ov.event, 1, 0, &ov, buffer, 2048, 1, 0, 1)
        == 0xc00000bbu, 26);

    arm(file, &ov, buffer, 0x15, 1);
    arm(folder, &dir, folders, 2, 1);
    CHECK(!CancelIoEx(file, &dir) && WaitForSingleObject(ov.event, 0) == TIMEOUT, 27);
    gate('a');
    CHECK(record(buffer, receive(file, &ov), 1, L"sub\\桌面🌍", 0), 28);
    CHECK(WaitForSingleObject(dir.event, 0) == TIMEOUT, 29);
    arm(file, &ov, buffer, 0x15, 1);
    gate('b');
    CHECK(record(buffer, receive(file, &ov), 4, L"sub\\桌面🌍", L"sub\\renamed.txt"), 30);
    arm(file, &ov, buffer, 0x15, 1);
    gate('c');
    CHECK(record(buffer, receive(file, &ov), 3, L"sub\\renamed.txt", 0), 31);
    arm(file, &ov, buffer, 0x15, 1);
    gate('d');
    CHECK(record(folders, receive(folder, &dir), 1, L"fresh", 0), 32);
    CHECK(WaitForSingleObject(ov.event, 0) == TIMEOUT, 33);
    CHECK(CancelIoEx(file, &ov) && !WaitForSingleObject(ov.event, 1000)
        && (U)ov.status == CANCELLED && !ov.count && !CancelIoEx(file, &ov), 34);
    CHECK(CloseHandle(folder), 35);

    H port = CreateIoCompletionPort(file, 0, KEY, 1);
    CHECK(port, 36);
    arm(file, &ov, buffer, 0x15, 1);
    gate('e');
    CHECK(record(buffer, receive(file, &ov), 2, L"sub\\renamed.txt", 0), 37);
    packet(port, 0, ov.count);

    void* page = 0;
    H len = 4096;
    U old;
    CHECK(!NtAllocateVirtualMemory(~0ull, &page, 0, &len, 0x3000, 4), 38);
    *(U*)page = 0xabcdef;
    arm(file, &ov, page, 0x15, 1);
    CHECK(!NtProtectVirtualMemory(~0ull, &page, &len, 2, &old)
        && !NtProtectVirtualMemory(~0ull, &page, &len, 4, &old), 39);
    gate('f');
    CHECK(!WaitForSingleObject(ov.event, 4000) && (U)ov.status == 0xc0000005u
        && !ov.count && *(U*)page == 0xabcdef, 40);
    packet(port, 0xc0000005u, 0);
    len = 0;
    CHECK(!NtFreeVirtualMemory(~0ull, &page, &len, 0x8000), 41);
    ov.event |= 1;
    arm(file, &ov, buffer, 0x15, 1);
    CHECK(CancelIoEx(file, &ov) && (U)ov.status == CANCELLED, 42);
    ov.event &= ~1ull;
    Io io;
    H key, context;
    int64_t zero = 0;
    CHECK(NtRemoveIoCompletion(port, &key, &context, &io, &zero) == TIMEOUT, 43);
    CHECK(!NtDuplicateObject(~0ull, file, ~0ull, &copy, 0, 0, 2), 44);
    arm(file, &ov, buffer, 0x15, 1);
    CHECK(CloseHandle(file) && WaitForSingleObject(ov.event, 0) == TIMEOUT, 45);
    CHECK(CloseHandle(copy) && !WaitForSingleObject(ov.event, 1000)
        && (U)ov.status == CANCELLED && !ov.count, 46);
    packet(port, CANCELLED, 0);

    file = open_dir(L"C:\\Users\\Public\\Desktop");
    folder = open_dir(L"C:\\Users\\Public\\Desktop");
    arm(folder, &dir, folders, 2, 0);
    H wait;
    uint8_t fired = 1;
    CHECK(!NtCreateWaitCompletionPacket(&wait, 1, 0) &&
        !NtAssociateWaitCompletionPacket(wait, port, dir.event, KEY + 1, (H)&dir, 0, 12, &fired)
        && !fired, 50);
    arm(file, &ov, buffer, 0x15, 0);
    gate('g');
    CHECK(record(buffer, receive(file, &ov), 1, L"direct", 0), 48);
    CHECK(WaitForSingleObject(dir.event, 0) == TIMEOUT, 51);
    gate('h');
    CHECK(record(folders, receive(folder, &dir), 1, L"one-dir", 0), 52);
    int64_t timeout = -20000000;
    CHECK(!NtRemoveIoCompletion(port, &key, &context, &io, &timeout)
        && key == KEY + 1 && context == (H)&dir && !io.status && io.count == 12, 53);
    CHECK(CloseHandle(wait) && CloseHandle(port) && CloseHandle(folder), 54);
    buffer[0] = 0x1234;
    CHECK(ReadDirectoryChangesW(file, buffer, 16, 0, 0x15, 0, &ov, 0), 55);
    gate('i');
    CHECK(!WaitForSingleObject(ov.event, 4000) && ov.status == 0x10c && !ov.count
        && buffer[0] == 0x1234, 56);
    CHECK(CloseHandle(file) && CloseHandle(ov.event) && CloseHandle(dir.event), 49);
    ExitProcess(0);
}
