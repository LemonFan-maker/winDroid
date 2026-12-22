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
__declspec(dllimport) uint32_t NtCreateKey(Handle* key, uint32_t access,
    const ObjectAttributes* attrs, uint32_t title, const UnicodeString* cls,
    uint32_t options, uint32_t* disposition);
__declspec(dllimport) uint32_t NtQueryKey(Handle key, uint32_t info, void* buffer,
    uint32_t length, uint32_t* result);
__declspec(dllimport) uint32_t NtEnumerateKey(Handle key, uint32_t index, uint32_t info,
    void* buffer, uint32_t length, uint32_t* result);
__declspec(dllimport) uint32_t NtQueryValueKey(Handle key, const UnicodeString* name,
    uint32_t info, void* buffer, uint32_t length, uint32_t* result);
__declspec(dllimport) uint32_t NtSetValueKey(Handle key, const UnicodeString* name,
    uint32_t title, uint32_t type, const void* data, uint32_t length);
__declspec(dllimport) uint32_t NtLoadKeyEx(const ObjectAttributes* target,
    const ObjectAttributes* source, uint32_t flags, Handle trust_class,
    Handle event, uint32_t access, Handle* root_handle, IoStatus* io_status);
__declspec(dllimport) uint32_t NtRenameKey(Handle key, const UnicodeString* name);
__declspec(dllimport) uint32_t NtTerminateProcess(Handle process, uint32_t status);

static const uint32_t access_denied = 0xc0000022u;
static const uint32_t access_violation = 0xc0000005u;
static const uint32_t invalid_handle = 0xc0000008u;
static const uint32_t invalid_parameter = 0xc000000du;
static const uint32_t not_supported = 0xc00000bbu;
static const uint32_t not_found = 0xc0000034u;
static const uint32_t cannot_delete = 0xc0000121u;
static const uint32_t misalignment = 0x80000002u;
static const uint32_t no_more_entries = 0x8000001au;
static const uint32_t key_all = 0x000f003fu;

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

static int same_name(const void* value, uint32_t bytes, const wchar_t* want) {
    const wchar_t* name = value;
    for (uint32_t i = 0; i < bytes / 2; ++i) {
        if (!want[i] || name[i] != want[i]) return 0;
    }
    return bytes % 2 == 0 && want[bytes / 2] == 0;
}

static uint32_t create_key(Handle* key, Handle root, const wchar_t* path,
    uint32_t access, const wchar_t* cls, uint32_t* disposition) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    UnicodeString cls_name = unicode(cls ? cls : L"");
    return NtCreateKey(key, access, &attrs, 0, cls ? &cls_name : 0, 0, disposition);
}

static uint32_t open_key(Handle* key, Handle root, const wchar_t* path, uint32_t access) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtOpenKey(key, access, &attrs);
}

static uint32_t set_dword(Handle key, const wchar_t* name, uint32_t data) {
    UnicodeString u = unicode(name);
    return NtSetValueKey(key, &u, 0, 4, &data, sizeof(data));
}

static int check_dword(Handle key, const wchar_t* name, uint32_t expected) {
    UnicodeString u = unicode(name);
    uint32_t buf[4], result = 0;
    return NtQueryValueKey(key, &u, 2, buf, sizeof(buf), &result) == 0 &&
        result == sizeof(buf) && buf[1] == 4 && buf[2] == 4 && buf[3] == expected;
}

static int check_path(Handle key, const wchar_t* path) {
    uint32_t buf[160], result = 0;
    return NtQueryKey(key, 3, buf, sizeof(buf), &result) == 0 &&
        result == 4 + buf[0] && result <= sizeof(buf) &&
        same_name(buf + 1, buf[0], path);
}

static int check_key_name(Handle key, const wchar_t* name) {
    uint32_t buf[160], result = 0;
    return NtQueryKey(key, 0, buf, sizeof(buf), &result) == 0 &&
        buf[0] == 0 && result == 16 + buf[3] && result <= sizeof(buf) &&
        same_name(buf + 4, buf[3], name);
}

static int check_child(Handle key, uint32_t index, const wchar_t* expected) {
    uint32_t buf[32], result = 0;
    uint32_t status = NtEnumerateKey(key, index, 0, buf, sizeof(buf), &result);
    if (!expected) return status == no_more_entries;
    return status == 0 && result == 16 + buf[3] && result <= sizeof(buf) &&
        same_name(buf + 4, buf[3], expected);
}

static int test_rename_abi(void) {
    Handle parent = 0, target = 0, taken = 0, child_one = 0, child_two = 0;
    Handle grand = 0, opened = 0, read_delete = 0;
    uint32_t disposition = 0;
    CHECK(create_key(&parent, 0, L"\\Registry\\Machine\\AbiRename", key_all, 0,
        &disposition) == 0 && disposition == 1);
    CHECK(create_key(&target, parent, L"Target", key_all, L"TargetCls",
        &disposition) == 0 && disposition == 1);
    CHECK(create_key(&taken, parent, L"Taken", key_all, 0, &disposition) == 0);
    CHECK(set_dword(target, L"Marker", 0x12345678u) == 0);
    CHECK(create_key(&child_one, target, L"ChildOne", key_all, L"ChildCls",
        &disposition) == 0);
    CHECK(set_dword(child_one, L"ChildValue", 0xaabbccddu) == 0);
    CHECK(create_key(&child_two, target, L"ChildTwo", key_all, 0, &disposition) == 0);
    CHECK(create_key(&grand, child_two, L"Grand", key_all, 0, &disposition) == 0);
    CHECK(set_dword(grand, L"GrandValue", 0x01020304u) == 0);

    UnicodeString target_name = unicode(L"Target");
    UnicodeString taken_name = unicode(L"Taken");
    UnicodeString renamed = unicode(L"Renamed");
    UnicodeString empty = unicode(L"");
    wchar_t odd_text[3] = L"ab";
    UnicodeString odd = {3, 4, odd_text};
    UnicodeString slash = unicode(L"Bad\\Name");
    wchar_t nul_text[2] = {L'A', 0};
    UnicodeString embedded = {4, 4, nul_text};
    wchar_t mis_text[4] = L"Mis";
    UnicodeString misaligned = {6, 8, (const wchar_t*)((const uint8_t*)mis_text + 1)};
    UnicodeString null_buffer = {2, 2, 0};
    wchar_t long_text[258];
    for (uint32_t i = 0; i < 256; ++i)
        long_text[i] = (wchar_t)(L'a' + (wchar_t)(i % 26));
    long_text[256] = 0;
    long_text[257] = 0;
    UnicodeString long_name = {512, 516, long_text};
    UnicodeString too_long = {514, 516, long_text};

    CHECK(NtRenameKey(0, 0) == access_violation);
    CHECK(NtRenameKey(target, 0) == access_violation);
    CHECK(NtRenameKey(target, &empty) == invalid_parameter);
    CHECK(NtRenameKey(target, &odd) == invalid_parameter);
    CHECK(NtRenameKey(target, &slash) == invalid_parameter);
    CHECK(NtRenameKey(target, &embedded) == invalid_parameter);
    CHECK(NtRenameKey(target, &misaligned) == misalignment);
    CHECK(NtRenameKey(target, &null_buffer) == access_violation);
    CHECK(NtRenameKey(target, &too_long) == invalid_parameter);
    CHECK(NtRenameKey(0, &target_name) == invalid_handle);
    CHECK(NtRenameKey(target, &target_name) == cannot_delete);
    CHECK(NtRenameKey(target, &taken_name) == cannot_delete);
    CHECK(check_key_name(target, L"Target"));
    CHECK(check_path(target, L"\\registry\\machine\\abirename\\target"));
    CHECK(open_key(&read_delete, parent, L"Target", 0x00030019u) == 0);
    CHECK(NtRenameKey(read_delete, &renamed) == access_denied);
    NtClose(read_delete);

    CHECK(NtRenameKey(target, &renamed) == 0);
    CHECK(check_key_name(target, L"Renamed"));
    CHECK(check_path(target, L"\\registry\\machine\\abirename\\renamed"));
    CHECK(check_path(child_one, L"\\registry\\machine\\abirename\\renamed\\childone"));
    CHECK(check_path(child_two, L"\\registry\\machine\\abirename\\renamed\\childtwo"));
    CHECK(check_path(grand, L"\\registry\\machine\\abirename\\renamed\\childtwo\\grand"));
    CHECK(check_dword(target, L"Marker", 0x12345678u));
    CHECK(check_dword(child_one, L"ChildValue", 0xaabbccddu));
    CHECK(check_dword(grand, L"GrandValue", 0x01020304u));
    CHECK(check_child(parent, 0, L"Renamed"));
    CHECK(check_child(parent, 1, L"Taken"));
    CHECK(check_child(parent, 2, 0));
    CHECK(open_key(&opened, parent, L"Target", 0x00020019u) == not_found);
    CHECK(open_key(&opened, parent, L"Renamed\\ChildOne", 0x00020019u) == 0);
    CHECK(check_dword(opened, L"ChildValue", 0xaabbccddu));
    NtClose(opened);
    CHECK(open_key(&opened, parent, L"Renamed\\ChildTwo\\Grand", 0x00020019u) == 0);
    CHECK(check_dword(opened, L"GrandValue", 0x01020304u));
    NtClose(opened);

    UnicodeString child_renamed = unicode(L"ChildMoved");
    CHECK(NtRenameKey(child_two, &child_renamed) == 0);
    CHECK(check_key_name(child_two, L"ChildMoved"));
    CHECK(check_path(child_two, L"\\registry\\machine\\abirename\\renamed\\childmoved"));
    CHECK(check_path(grand, L"\\registry\\machine\\abirename\\renamed\\childmoved\\grand"));
    CHECK(check_child(target, 0, L"ChildOne"));
    CHECK(check_child(target, 1, L"ChildMoved"));
    CHECK(check_child(target, 2, 0));
    CHECK(open_key(&opened, target, L"ChildTwo", 0x00020019u) == not_found);
    CHECK(open_key(&opened, child_two, L"Grand", 0x00020019u) == 0);
    CHECK(check_dword(opened, L"GrandValue", 0x01020304u));
    NtClose(opened);

    CHECK(NtRenameKey(target, &long_name) == 0);
    CHECK(check_key_name(target, long_text));
    CHECK(NtRenameKey(target, &target_name) == 0);
    CHECK(check_key_name(target, L"Target"));
    CHECK(check_path(target, L"\\registry\\machine\\abirename\\target"));
    CHECK(check_path(child_one, L"\\registry\\machine\\abirename\\target\\childone"));
    CHECK(check_path(grand, L"\\registry\\machine\\abirename\\target\\childmoved\\grand"));
    CHECK(check_child(parent, 0, L"Target"));
    CHECK(check_child(parent, 1, L"Taken"));
    CHECK(open_key(&opened, parent, L"Renamed", 0x00020019u) == not_found);

    NtClose(grand);
    NtClose(child_two);
    NtClose(child_one);
    NtClose(taken);
    NtClose(target);
    NtClose(parent);
    return 0;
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

    Handle root = 0, reopened = 0, reused = 0, hive_key = 0;
    Handle denied_root = 0x1234;
    IoStatus io = {0xdeadbeefu, 0xbeefdeadu};

    if (test_rename_abi()) return 1;
    print("[PASS] NtRenameKey validation, access, and subtree checks\n");
    CHECK(NtLoadKeyEx(&target, &app, 0x2000u, 0, 0, 0x20019u, &denied_root, &io) ==
        0xc00000f5u);
    CHECK(denied_root == 0x1234);
    CHECK(NtLoadKeyEx(&target, &missing, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0xc0000034u);
    CHECK(NtLoadKeyEx(&target, &app, 0x2u, 0, 0, 0x20019u, &root, &io) == 0xc00000bbu);
    CHECK(NtLoadKeyEx(&target, &corrupt, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0xc000014cu);
    CHECK(NtLoadKeyEx(&target, &app, 0x2010u, 0, 0, 0x20019u, &root, &io) == 0);
    CHECK(root != 0 && io.status == 0 && io.information == 0);
    CHECK(check_dword(root, L"rootmarker", 0x22u));
    CHECK(NtOpenKey(&reopened, 0x20019u, &target) == 0);
    CHECK(check_dword(reopened, L"rootmarker", 0x22u));
    CHECK(NtOpenKey(&hive_key, 0x00030006u, &target) == 0);
    UnicodeString hive_renamed = unicode(L"HiveRenamed");
    CHECK(NtRenameKey(hive_key, &hive_renamed) == not_supported);
    NtClose(hive_key);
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
