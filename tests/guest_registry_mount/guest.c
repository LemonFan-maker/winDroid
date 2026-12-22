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

#define SYSCALL(name, number, ...) \
    __attribute__((naked)) static uint32_t name(__VA_ARGS__) { \
        __asm__ volatile("svc #" #number "\nret"); \
    }

SYSCALL(NtWriteFile, 0x0008, Handle file, uint64_t event, uint64_t apc,
    uint64_t context, IoStatus* io, const char* buffer, uint32_t length,
    uint64_t offset, uint64_t key)
SYSCALL(NtClose, 0x000f, Handle key)
SYSCALL(NtOpenKey, 0x0012, Handle* key, uint32_t access, const ObjectAttributes* attributes)
SYSCALL(NtEnumerateValueKey, 0x0013, Handle key, uint32_t index, uint32_t info,
    void* buffer, uint32_t length, uint32_t* result)
SYSCALL(NtQueryKey, 0x0016, Handle key, uint32_t info, void* buffer, uint32_t length, uint32_t* result)
SYSCALL(NtQueryValueKey, 0x0017, Handle key, const UnicodeString* name, uint32_t info,
    void* buffer, uint32_t length, uint32_t* result)
SYSCALL(NtCreateKey, 0x001d, Handle* key, uint32_t access, const ObjectAttributes* attributes,
    uint32_t reserved, const UnicodeString* cls, uint32_t options, uint32_t* disposition)
SYSCALL(NtEnumerateKey, 0x0032, Handle key, uint32_t index, uint32_t info,
    void* buffer, uint32_t length, uint32_t* result)
SYSCALL(NtSetValueKey, 0x0060, Handle key, const UnicodeString* name, uint32_t reserved,
    uint32_t type, const void* data, uint32_t length)
SYSCALL(NtDeleteKey, 0x00dc, Handle key)
SYSCALL(NtDeleteValueKey, 0x00df, Handle key, const UnicodeString* name)

static const uint32_t not_found = 0xc0000034u;
static const uint32_t no_more_entries = 0x8000001au;
static Handle stdout_handle;

static void print(const char* text) {
    uint32_t length = 0;
    while (text[length]) ++length;
    IoStatus io;
    NtWriteFile(stdout_handle, 0, 0, 0, &io, text, length, 0, 0);
}

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            print("[FAIL] " #condition "\n"); \
            return 1; \
        } \
    } while (0)

static UnicodeString unicode(const wchar_t* str) {
    uint16_t length = 0;
    while (str[length / 2]) length += 2;
    return (UnicodeString){length, length + 2, str};
}

static int same_name(const void* value, uint32_t bytes, const wchar_t* want) {
    const wchar_t* name = value;
    for (uint32_t i = 0; i < bytes / 2; ++i) {
        if (!want[i] || name[i] != want[i]) return 0;
    }
    return bytes % 2 == 0 && want[bytes / 2] == 0;
}

static uint32_t open(Handle* key, Handle root, const wchar_t* path) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtOpenKey(key, 0xf003f, &attrs);
}

static uint32_t create(Handle* key, Handle root, const wchar_t* path, uint32_t* disposition) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtCreateKey(key, 0xf003f, &attrs, 0, 0, 0, disposition);
}

static int check_path(Handle key, const wchar_t* path) {
    uint32_t buf[48], result;
    return NtQueryKey(key, 3, buf, sizeof(buf), &result) == 0 &&
        result == 4 + buf[0] && result <= sizeof(buf) && same_name(buf + 1, buf[0], path);
}

static int check_dword(Handle key, const wchar_t* name, uint32_t expected) {
    UnicodeString u = unicode(name);
    uint32_t buf[4], result;
    return NtQueryValueKey(key, &u, 2, buf, sizeof(buf), &result) == 0 &&
        result == sizeof(buf) && buf[1] == 4 && buf[2] == 4 && buf[3] == expected;
}

static int missing_value(Handle key, const wchar_t* name) {
    UnicodeString u = unicode(name);
    uint32_t buf[4], result;
    return NtQueryValueKey(key, &u, 2, buf, sizeof(buf), &result) == not_found;
}

static uint32_t set_dword(Handle key, const wchar_t* name, uint32_t value) {
    UnicodeString u = unicode(name);
    return NtSetValueKey(key, &u, 0, 4, &value, sizeof(value));
}

static int check_child(Handle key, uint32_t index, const wchar_t* expected) {
    uint32_t buf[32], result;
    uint32_t status = NtEnumerateKey(key, index, 0, buf, sizeof(buf), &result);
    if (!expected) return status == no_more_entries;
    return status == 0 && result == 16 + buf[3] && result <= sizeof(buf) &&
        same_name(buf + 4, buf[3], expected);
}

static int check_value(Handle key, uint32_t index, const wchar_t* expected, uint32_t value) {
    uint32_t buf[32], result;
    uint32_t status = NtEnumerateValueKey(key, index, 1, buf, sizeof(buf), &result);
    if (!expected) return status == no_more_entries;
    return status == 0 && result <= sizeof(buf) && result >= 24 && buf[1] == 4 &&
        buf[2] >= 20 && buf[2] % 4 == 0 && buf[2] == result - 4 &&
        buf[3] == 4 && buf[4] <= buf[2] - 20 && buf[buf[2] / 4] == value &&
        same_name(buf + 5, buf[4], expected);
}

uint64_t ProbeEntry(void* peb_arg) {
    const uint8_t* peb = peb_arg;
    const uint8_t* params = *(const uint8_t* const*)(peb + 0x20);
    stdout_handle = *(const Handle*)(params + 0x28);

    Handle parent, mounted, relative, leaf, sibling, erase, opened;
    CHECK(open(&parent, 0, L"\\Registry\\Machine\\WinDroidMountProbe") == 0);
    CHECK(check_dword(parent, L"rootmarker", 0x22));
    CHECK(open(&mounted, 0, L"\\registry\\machine\\WINDROIDMOUNTPROBE\\ControlSet001") == 0);
    CHECK(open(&relative, parent, L"COnTrOlSeT001") == 0);
    const wchar_t canonical[] = L"\\registry\\machine\\windroidmountprobe\\controlset001";
    CHECK(check_path(mounted, canonical) && check_path(relative, canonical));
    CHECK(check_dword(mounted, L"Marker", 0x44) && check_dword(relative, L"Marker", 0x44));
    CHECK(check_child(mounted, 0, L"Leaf") && check_child(relative, 1, L"EraseMe"));
    CHECK(check_child(mounted, 2, 0));
    CHECK(check_value(relative, 0, L"Marker", 0x44));
    CHECK(check_value(relative, 1, L"Tombstone", 0x55));
    CHECK(check_value(relative, 2, 0, 0));

    CHECK(open(&opened, mounted, L"LegacyOnly") == not_found);
    CHECK(open(&opened, parent, L"ControlSet001\\LegacyOnly") == not_found);
    CHECK(open(&opened, 0,
        L"\\Registry\\Machine\\WinDroidMountProbe\\ControlSet001\\LegacyOnly") == not_found);
    CHECK(open(&leaf, parent, L"controlset001\\lEAF") == 0);
    CHECK(check_dword(leaf, L"LeafValue", 0x33));
    CHECK(open(&sibling, parent, L"cONTROLsET001X") == 0);
    CHECK(check_dword(sibling, L"Marker", 0x77));
    uint32_t disposition;
    CHECK(create(&opened, parent, L"ControlSet001\\Leaf", &disposition) == 0 && disposition == 2);
    CHECK(check_dword(opened, L"LeafValue", 0x33));
    NtClose(opened);
    CHECK(create(&opened, parent, L"ControlSet001\\LegacyOnly", &disposition) == 0 && disposition == 1);
    NtClose(opened);

    CHECK(set_dword(mounted, L"mARker", 0x88) == 0);
    CHECK(set_dword(relative, L"OverlayOnly", 0x99) == 0);
    CHECK(check_dword(relative, L"marker", 0x88));
    CHECK(check_dword(mounted, L"overlayonly", 0x99));
    CHECK(check_value(relative, 0, L"mARker", 0x88));
    CHECK(check_value(relative, 1, L"Tombstone", 0x55));
    CHECK(check_value(relative, 2, L"OverlayOnly", 0x99));
    CHECK(check_value(relative, 3, 0, 0));
    UnicodeString deleted = unicode(L"TOMBSTONE");
    CHECK(NtDeleteValueKey(relative, &deleted) == 0);
    CHECK(NtDeleteValueKey(relative, &deleted) == not_found);
    CHECK(missing_value(mounted, L"Tombstone"));
    CHECK(check_value(mounted, 1, L"OverlayOnly", 0x99));
    CHECK(check_value(mounted, 2, 0, 0));
    CHECK(open(&erase, relative, L"EraseMe") == 0);
    CHECK(NtDeleteKey(erase) == 0);
    CHECK(open(&opened, mounted, L"EraseMe") == not_found);
    CHECK(check_child(mounted, 0, L"Leaf"));
    CHECK(check_child(mounted, 1, L"LegacyOnly"));
    CHECK(check_child(mounted, 2, 0));
    CHECK(check_dword(sibling, L"Marker", 0x77));
    NtClose(erase);
    NtClose(sibling);
    NtClose(leaf);
    NtClose(relative);
    NtClose(mounted);
    NtClose(parent);
    Handle sec_sam, sam_sam;
    CHECK(create(&sam_sam, 0, L"\\Registry\\Machine\\SAM\\SAM\\AliasProbe", &disposition) == 0);
    CHECK(set_dword(sam_sam, L"Marker", 0x5A) == 0);
    CHECK(open(&sec_sam, 0, L"\\Registry\\Machine\\Security\\SAM\\AliasProbe") == 0);
    CHECK(check_path(sec_sam, L"\\registry\\machine\\sam\\sam\\aliasprobe"));
    CHECK(check_dword(sec_sam, L"Marker", 0x5A));
    CHECK(NtDeleteKey(sec_sam) == 0);
    CHECK(open(&opened, 0, L"\\Registry\\Machine\\SAM\\SAM\\AliasProbe") == not_found);
    NtClose(sec_sam);
    NtClose(sam_sam);
    print("[PASS] Nested hive resolution, normalized handles and registry overlay\n");
    return 0;
}
