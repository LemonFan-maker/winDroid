#include <stddef.h>
#include <stdint.h>

typedef uint64_t Handle;

typedef struct {
    uint16_t length;
    uint16_t max;
    const wchar_t* buffer;
} UnicodeString;

typedef struct {
    uint32_t length;
    Handle root;
    const UnicodeString* name;
    uint32_t attributes;
    void* security;
    void* qos;
} ObjectAttributes;

typedef struct {
    uint64_t status;
    uint64_t information;
} IoStatus;

__declspec(dllimport) uint32_t NtWriteFile(Handle file, uint64_t event, uint64_t apc,
    uint64_t context, IoStatus* io, const char* buffer, uint32_t length,
    uint64_t offset, uint64_t key);
__declspec(dllimport) uint32_t NtClose(Handle handle);
__declspec(dllimport) uint32_t NtOpenKey(Handle* key, uint32_t access,
    const ObjectAttributes* attrs);
__declspec(dllimport) uint32_t NtQueryValueKey(Handle key, const UnicodeString* name,
    uint32_t info, void* buffer, uint32_t length, uint32_t* result);
__declspec(dllimport) uint32_t NtLoadKeyEx(const ObjectAttributes* target,
    const ObjectAttributes* source, uint32_t flags, Handle trust_class,
    Handle event, uint32_t access, Handle* root_handle, IoStatus* io_status);
__declspec(dllimport) uint32_t NtTerminateProcess(Handle process, uint32_t status);

static Handle stdout_handle;

static void print(const char* text) {
    uint32_t len = 0;
    while (text[len]) ++len;
    IoStatus io;
    NtWriteFile(stdout_handle, 0, 0, 0, &io, text, len, 0, 0);
}

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            print("[FAIL] " #cond "\n"); \
            NtTerminateProcess((Handle)-1, 1); \
            return 1; \
        } \
    } while (0)

static UnicodeString unicode(const wchar_t* s) {
    uint16_t len = 0;
    while (s[len / 2]) len += 2;
    return (UnicodeString){len, len + 2, s};
}

static int check_dword(Handle key, const wchar_t* name, uint32_t expected) {
    UnicodeString u = unicode(name);
    uint32_t buf[4], result = 0;
    return NtQueryValueKey(key, &u, 2, buf, sizeof(buf), &result) == 0 &&
        result == sizeof(buf) && buf[1] == 4 && buf[2] == 4 && buf[3] == expected;
}

uint64_t ProbeEntry(void* peb_arg) {
    const uint8_t* peb = peb_arg;
    const uint8_t* params = *(const uint8_t* const*)(peb + 0x20);
    stdout_handle = *(const Handle*)(params + 0x28);

    UnicodeString target_name = unicode(L"\\Registry\\A\\{00000000-0000-0000-0000-000000000001}");
    UnicodeString missing_name = unicode(L"\\??\\C:\\missing.hive");
    UnicodeString corrupt_name = unicode(L"\\??\\C:\\corrupt.hive");
    UnicodeString app_name = unicode(L"\\??\\C:\\app.hive");
    UnicodeString other_name = unicode(L"\\??\\C:\\other.hive");
    ObjectAttributes target = {sizeof(target), 0, &target_name, 0x40, 0, 0};
    ObjectAttributes missing = {sizeof(missing), 0, &missing_name, 0x40, 0, 0};
    ObjectAttributes corrupt = {sizeof(corrupt), 0, &corrupt_name, 0x40, 0, 0};
    ObjectAttributes app = {sizeof(app), 0, &app_name, 0x40, 0, 0};
    ObjectAttributes other = {sizeof(other), 0, &other_name, 0x40, 0, 0};

    Handle root = 0, reopened = 0, reused = 0;
    IoStatus io = {0xdeadbeefu, 0xbeefdeadu};

    CHECK(NtLoadKeyEx(&target, &missing, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0xc0000034u);
    CHECK(NtLoadKeyEx(&target, &app, 0x2u, 0, 0, 0x20019u, &root, &io) == 0xc00000bbu);
    CHECK(NtLoadKeyEx(&target, &corrupt, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0xc000014cu);
    CHECK(NtLoadKeyEx(&target, &app, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0);
    CHECK(root != 0 && io.status == 0 && io.information == 0);
    CHECK(check_dword(root, L"rootmarker", 0x22u));
    CHECK(NtOpenKey(&reopened, 0x20019u, &target) == 0);
    CHECK(check_dword(reopened, L"rootmarker", 0x22u));
    CHECK(NtLoadKeyEx(&target, &app, 0x2010u, 0, 0, 0x20019u, &reused, &io) == 0);
    CHECK(reused != 0 && check_dword(reused, L"rootmarker", 0x22u));
    CHECK(NtLoadKeyEx(&target, &app, 0u, 0, 0, 0x20019u, 0, 0) == 0xc0000035u);
    CHECK(NtLoadKeyEx(&target, &other, 0x2010u, 0, 0, 0x20019u, 0, 0) == 0xc0000035u);
    NtClose(reused);
    NtClose(reopened);
    NtClose(root);
    print("[PASS] NtLoadKeyEx app hive load, reuse, and error checks\n");
    NtTerminateProcess((Handle)-1, 0);
    return 0;
}
