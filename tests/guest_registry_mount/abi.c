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

typedef struct {
    const UnicodeString* name;
    uint32_t data_length;
    uint32_t data_offset;
    uint32_t type;
    uint32_t padding;
} ValueEntry;

_Static_assert(sizeof(ValueEntry) == 24, "native KEY_VALUE_ENTRY size");

#define SYSCALL(name, number, ...) \
    __attribute__((naked)) static uint32_t name(__VA_ARGS__) { \
        __asm__ volatile("svc #" #number "\nret"); \
    }

SYSCALL(NtWaitForSingleObject, 0x0004, Handle handle, uint32_t alertable, const int64_t* timeout)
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
SYSCALL(NtCreateEvent, 0x0048, Handle* event, uint32_t access,
    const ObjectAttributes* attributes, uint32_t type, uint32_t state)
SYSCALL(NtSetValueKey, 0x0060, Handle key, const UnicodeString* name, uint32_t reserved,
    uint32_t type, const void* data, uint32_t length)
SYSCALL(NtCreateKeyTransacted, 0x00b6, Handle* key, uint32_t access,
    const ObjectAttributes* attributes, uint32_t reserved, const UnicodeString* cls,
    uint32_t options, Handle transaction, uint32_t* disposition)
SYSCALL(NtDeleteKey, 0x00dc, Handle key)
SYSCALL(NtDeleteValueKey, 0x00df, Handle key, const UnicodeString* name)
SYSCALL(NtFlushKey, 0x00f2, Handle key)
SYSCALL(NtOpenKeyEx, 0x011a, Handle* key, uint32_t access,
    const ObjectAttributes* attributes, uint32_t options)
SYSCALL(NtNotifyChangeKey, 0x0123, Handle key, Handle event, uint64_t apc, uint64_t apc_context,
    IoStatus* io, uint32_t filter, uint32_t watch_tree, void* buffer, uint32_t length,
    uint32_t asynchronous)
SYSCALL(NtOpenKeyTransacted, 0x012c, Handle* key, uint32_t access,
    const ObjectAttributes* attributes, Handle transaction)
SYSCALL(NtOpenKeyTransactedEx, 0x012d, Handle* key, uint32_t access,
    const ObjectAttributes* attributes, uint32_t options, Handle transaction)
SYSCALL(NtQueryMultipleValueKey, 0x0161, Handle key, ValueEntry* entries, uint32_t count,
    void* value_buffer, uint32_t* buffer_length, uint32_t* required_length)
SYSCALL(NtSetInformationKey, 0x01aa, Handle key, uint32_t info, const void* input, uint32_t length)

static const uint32_t key_query_value = 0x0001u;
static const uint32_t key_set_value = 0x0002u;
static const uint32_t key_enumerate_sub_keys = 0x0008u;
static const uint32_t key_notify = 0x0010u;
static const uint32_t key_read = 0x00020019u;
static const uint32_t key_all = 0x000f003fu;

static const uint32_t access_denied = 0xc0000022u;
static const uint32_t access_violation = 0xc0000005u;
static const uint32_t invalid_handle = 0xc0000008u;
static const uint32_t invalid_parameter = 0xc000000du;
static const uint32_t invalid_parameter_4 = 0xc00000f2u;
static const uint32_t invalid_info_class = 0xc0000003u;
static const uint32_t info_length_mismatch = 0xc0000004u;
static const uint32_t object_type_mismatch = 0xc0000024u;
static const uint32_t privilege_not_held = 0xc0000061u;
static const uint32_t not_implemented = 0xc0000002u;
static const uint32_t not_supported = 0xc00000bbu;
static const uint32_t not_found = 0xc0000034u;
static const uint32_t path_not_found = 0xc000003au;
static const uint32_t name_invalid = 0xc0000033u;
static const uint32_t key_deleted = 0xc000017cu;
static const uint32_t cannot_delete = 0xc0000121u;
static const uint32_t insufficient_resources = 0xc000009au;
static const uint32_t no_more_entries = 0x8000001au;
static const uint32_t buffer_overflow = 0x80000005u;
static const uint32_t buffer_too_small = 0xc0000023u;
static const uint32_t misalignment = 0x80000002u;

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

static void fill_words(uint32_t* words, uint32_t count, uint32_t value) {
    for (uint32_t i = 0; i < count; ++i) words[i] = value;
}

static uint32_t open_key_ex(Handle* key, Handle root, const wchar_t* path,
    uint32_t access, uint32_t options) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtOpenKeyEx(key, access, &attrs, options);
}

static uint32_t open_key(Handle* key, Handle root, const wchar_t* path, uint32_t access) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtOpenKey(key, access, &attrs);
}

static uint32_t create_key_ext(Handle* key, Handle root, const wchar_t* path,
    uint32_t access, const UnicodeString* cls, uint32_t options, uint32_t title,
    uint32_t* disposition) {
    UnicodeString name = unicode(path);
    ObjectAttributes attrs = {sizeof(attrs), root, &name, 0x40, 0, 0};
    return NtCreateKey(key, access, &attrs, title, cls, options, disposition);
}

static uint32_t set_value_ex(Handle key, const wchar_t* name, uint32_t title,
    uint32_t type, const void* data, uint32_t length) {
    UnicodeString u = unicode(name);
    return NtSetValueKey(key, &u, title, type, data, length);
}

static uint32_t write_value_record(Handle key, const UnicodeString* name, uint32_t info,
    void* buf, uint32_t capacity, uint32_t* result) {
    return NtQueryValueKey(key, name, info, buf, capacity, result);
}

static int test_open_create(void) {
    UnicodeString machine_name = unicode(L"\\Registry\\Machine");
    ObjectAttributes oa_machine = {sizeof(oa_machine), 0, &machine_name, 0x40, 0, 0};
    UnicodeString class_probe = unicode(L"ProbeClass");
    UnicodeString class_other = unicode(L"OtherClass");
    Handle key = (Handle)0x1234;
    Handle tx = 0;

    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", key_read, 0x2u) == invalid_parameter_4);
    CHECK(key == (Handle)0x1234);
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", key_read, 0x20u) == invalid_parameter_4);
    CHECK(key == (Handle)0x1234);
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", key_read, 0x8u) == 0 && key);
    NtClose(key);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", key_read, 0x10u) == 0 && key);
    NtClose(key);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", key_read, 0x4u) == privilege_not_held);
    CHECK(key == 0);
    key = (Handle)0x1234;
    CHECK(open_key(&key, 0, L"\\Registry\\Machine", 0) == access_denied && key == 0);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine", 0, 0) == access_denied && key == 0);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine\\AbiMissing", key_read, 0) == not_found);
    CHECK(key == 0);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\Registry\\Machine\\NoAbiParent\\Leaf", key_read, 0) == not_found);
    CHECK(key == 0);
    key = (Handle)0x1234;
    CHECK(open_key_ex(&key, 0, L"\\NoSuchRoot\\Leaf", key_read, 0) == path_not_found);
    CHECK(key == 0);

    ObjectAttributes bad_oa = oa_machine;
    bad_oa.length = (uint32_t)sizeof(bad_oa) + 4;
    key = (Handle)0x1234;
    CHECK(NtOpenKeyEx(&key, key_read, &bad_oa, 0) == invalid_parameter);
    CHECK(key == (Handle)0x1234);
    uint64_t oa_storage[8];
    for (uint32_t i = 0; i < (uint32_t)sizeof(bad_oa); ++i)
        ((uint8_t*)oa_storage + 1)[i] = ((const uint8_t*)&oa_machine)[i];
    key = (Handle)0x1234;
    CHECK(NtOpenKeyEx(&key, key_read, (const ObjectAttributes*)((uint8_t*)oa_storage + 1), 0) ==
        misalignment);
    CHECK(key == (Handle)0x1234);
    ObjectAttributes no_name = {sizeof(no_name), 0, 0, 0x40, 0, 0};
    key = (Handle)0x1234;
    CHECK(NtOpenKey(&key, key_read, &no_name) == 0xc000003bu && key == 0);
    wchar_t aligned_name[32] = L"\\Registry\\Machine";
    UnicodeString shifted_name = {machine_name.length, machine_name.max,
        (const wchar_t*)((const uint8_t*)aligned_name + 1)};
    ObjectAttributes shifted_oa = {sizeof(shifted_oa), 0, &shifted_name, 0x40, 0, 0};
    key = (Handle)0x1234;
    CHECK(NtOpenKeyEx(&key, key_read, &shifted_oa, 0) == misalignment);
    CHECK(key == (Handle)0x1234);

    key = (Handle)0x1234;
    CHECK(NtOpenKeyTransacted(&key, key_read, &oa_machine, 0) == invalid_handle);
    CHECK(key == (Handle)0x1234);
    key = (Handle)0x1234;
    CHECK(NtOpenKeyTransactedEx(&key, key_read, &oa_machine, 0x2u, 0) == invalid_handle);
    CHECK(key == (Handle)0x1234);
    CHECK(open_key(&tx, 0, L"\\Registry\\Machine", key_read) == 0);
    key = (Handle)0x1234;
    CHECK(NtOpenKeyTransacted(&key, key_read, &oa_machine, tx) == not_implemented);
    CHECK(key == (Handle)0x1234);
    NtClose(tx);

    uint32_t disposition = 0;
    Handle created = (Handle)0x1234;
    CHECK(create_key_ext(&created, 0, L"\\Registry\\Machine\\AbiBad", key_all, 0, 0x20u, 0,
        &disposition) == invalid_parameter);
    CHECK(created == (Handle)0x1234 && disposition == 0);
    wchar_t odd_data[2] = {'A', 0};
    UnicodeString odd_class = {1, 2, odd_data};
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, 0, L"\\Registry\\Machine\\AbiBad", key_all, &odd_class, 0, 0,
        &disposition) == invalid_parameter);
    CHECK(created == (Handle)0x1234 && disposition == 0x99u);
    wchar_t shifted_class_data[4] = {'A', 'B', 0, 0};
    UnicodeString shifted_class = {4, 6, (const wchar_t*)((const uint8_t*)shifted_class_data + 1)};
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, 0, L"\\Registry\\Machine\\AbiBad", key_all, &shifted_class, 0, 0,
        &disposition) == misalignment);
    CHECK(created == (Handle)0x1234 && disposition == 0x99u);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, 0, L"\\Registry\\Machine\\AbiBad", key_all, 0, 0x4u, 0,
        &disposition) == privilege_not_held);
    CHECK(created == (Handle)0x1234 && disposition == 0x99u);

    Handle root = 0;
    disposition = 0;
    CHECK(create_key_ext(&root, 0, L"\\Registry\\Machine\\AbiProbe", key_all, &class_probe, 0,
        0xcafebabeu, &disposition) == 0 && root && disposition == 1);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, root, L"ZeroAccess", 0, 0, 0, 0, &disposition) ==
        access_denied);
    CHECK(created == 0 && disposition == 0x99u);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, root, L"LinkProbe", key_all, 0, 0x2u, 0, &disposition) ==
        not_supported);
    CHECK(created == 0 && disposition == 0x99u);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, 0, L"\\Registry\\Machine\\NoAbiParent\\Leaf", key_all, 0, 0, 0,
        &disposition) == not_found);
    CHECK(created == 0 && disposition == 0x99u);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, 0, L"\\NoSuchRoot\\Leaf", key_all, 0, 0, 0,
        &disposition) == path_not_found);
    CHECK(created == 0 && disposition == 0x99u);
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(create_key_ext(&created, root, L"NoAbiParent\\Leaf", key_all, 0, 0, 0, &disposition) ==
        not_found);
    CHECK(created == 0 && disposition == 0x99u);

    UnicodeString rel_name = unicode(L"TransactedBad");
    ObjectAttributes oa_rel = {sizeof(oa_rel), root, &rel_name, 0x40, 0, 0};
    created = (Handle)0x1234;
    disposition = 0x99u;
    CHECK(NtCreateKeyTransacted(&created, key_all, &oa_rel, 0, 0, 0, 0, &disposition) ==
        invalid_handle);
    CHECK(created == (Handle)0x1234 && disposition == 0x99u);

    Handle again = 0;
    disposition = 0;
    CHECK(create_key_ext(&again, 0, L"\\Registry\\Machine\\AbiProbe", key_all, &class_other, 1,
        0, &disposition) == 0 && again && disposition == 2);
    uint32_t rec[24], result = 0;
    fill_words(rec, 24, 0xaau);
    CHECK(NtQueryKey(again, 1, rec, sizeof(rec), &result) == 0 && result == 60);
    CHECK(rec[2] == 0 && rec[3] == 40 && rec[4] == 20 && rec[5] == 16);
    CHECK(same_name((const uint8_t*)rec + 24, 16, L"AbiProbe"));
    CHECK(same_name((const uint8_t*)rec + 40, 20, L"ProbeClass"));
    CHECK(NtQueryKey(again, 5, rec, sizeof(rec), &result) == 0 && result == 12 && rec[1] == 0);
    NtClose(again);
    NtClose(root);
    return 0;
}

static int test_key_metadata(void) {
    UnicodeString root_class = unicode(L"ProbeClass");
    Handle root = 0, alpha = 0, beta = 0, vkid = 0, gone = 0, restricted = 0;
    uint32_t disposition = 0;
    CHECK(create_key_ext(&root, 0, L"\\Registry\\Machine\\AbiKeys", key_all, &root_class, 0, 0,
        &disposition) == 0 && disposition == 1);
    UnicodeString alpha_class = unicode(L"AlphaCls");
    CHECK(create_key_ext(&alpha, root, L"Alpha", key_all, &alpha_class, 0, 0, &disposition) == 0);
    CHECK(create_key_ext(&beta, root, L"Beta", key_all, 0, 0, 0, &disposition) == 0);
    CHECK(create_key_ext(&vkid, root, L"VolatileKid", key_all, 0, 1, 0, &disposition) == 0);
    CHECK(create_key_ext(&gone, root, L"Gone", key_all, 0, 0, 0, &disposition) == 0);
    CHECK(NtDeleteKey(gone) == 0);
    uint32_t rec[32], result = 0;
    result = 0x5555u;
    CHECK(NtQueryKey(gone, 3, rec, sizeof(rec), &result) == key_deleted && result == 0x5555u);
    CHECK(NtFlushKey(gone) == key_deleted);
    CHECK(NtEnumerateKey(gone, 0, 0, rec, sizeof(rec), &result) == key_deleted);
    NtClose(gone);
    CHECK(NtDeleteKey(root) == cannot_delete);
    CHECK(NtDeleteKey((Handle)0xdead) == invalid_handle);
    CHECK(open_key(&restricted, root, L"Alpha", key_read) == 0);
    CHECK(NtDeleteKey(restricted) == access_denied);
    CHECK(NtFlushKey(restricted) == 0);

    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 0, 0, 0, &result) == buffer_too_small && result == 30);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 0, (uint8_t*)rec + 1, 0, &result) == buffer_too_small && result == 30);
    result = 0;
    CHECK(NtQueryKey(root, 0, rec, 15, &result) == buffer_too_small && result == 30);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 0, rec, 16, &result) == buffer_overflow && result == 30);
    CHECK(rec[2] == 0 && rec[3] == 14);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 0, rec, sizeof(rec), &result) == 0 && result == 30);
    CHECK(rec[2] == 0 && rec[3] == 14 && same_name((const uint8_t*)rec + 16, 14, L"AbiKeys"));

    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 1, rec, sizeof(rec), &result) == 0 && result == 60);
    CHECK(rec[2] == 0 && rec[3] == 40 && rec[4] == 20 && rec[5] == 14);
    CHECK(same_name((const uint8_t*)rec + 24, 14, L"AbiKeys"));
    CHECK(same_name((const uint8_t*)rec + 40, 20, L"ProbeClass"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(beta, 1, rec, sizeof(rec), &result) == 0 && result == 32);
    CHECK(rec[2] == 0 && rec[3] == 0xffffffffu && rec[4] == 0 && rec[5] == 8);
    CHECK(same_name((const uint8_t*)rec + 24, 8, L"Beta"));

    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 2, rec, sizeof(rec), &result) == 0 && result == 64);
    CHECK(rec[2] == 0 && rec[3] == 44 && rec[4] == 20 && rec[5] == 3);
    CHECK(rec[6] == 22 && rec[7] == 16 && rec[8] == 0 && rec[9] == 0 && rec[10] == 0);
    CHECK(same_name((const uint8_t*)rec + 44, 20, L"ProbeClass"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(beta, 2, rec, sizeof(rec), &result) == 0 && result == 44);
    CHECK(rec[2] == 0 && rec[3] == 0xffffffffu && rec[4] == 0 && rec[5] == 0);

    uint32_t path_buf[32];
    result = 0;
    CHECK(NtQueryKey(root, 3, path_buf, sizeof(path_buf), &result) == 0 && result == 54);
    CHECK(path_buf[0] == 50 && same_name((const uint8_t*)path_buf + 4, 50,
        L"\\registry\\machine\\abikeys"));

    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 4, rec, 39, &result) == buffer_too_small && result == 40);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 4, rec, 40, &result) == 0 && result == 40);
    CHECK(rec[2] == 0 && rec[3] == 3 && rec[4] == 22 && rec[5] == 0);
    CHECK(rec[8] == 14 && rec[9] == 0);
    result = 0;
    CHECK(NtQueryKey(root, 4, (uint8_t*)rec + 1, 40, &result) == misalignment && result == 0);
    result = 0;
    CHECK(NtQueryKey(root, 4, (uint8_t*)rec + 1, 0, &result) == buffer_too_small && result == 40);

    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 5, rec, sizeof(rec), &result) == 0 && result == 12);
    CHECK(rec[0] == 0 && rec[1] == 0 && rec[2] == 0);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(vkid, 5, rec, sizeof(rec), &result) == 0 && result == 12);
    CHECK(rec[0] == 0 && rec[1] == 1 && rec[2] == 0);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 6, rec, sizeof(rec), &result) == 0 && result == 4);
    CHECK(rec[0] == 0);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 7, rec, sizeof(rec), &result) == 0 && result == 4);
    CHECK(rec[0] == 0);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtQueryKey(root, 8, rec, sizeof(rec), &result) == 0 && result == 4);
    CHECK((rec[0] & 1u) == 1u);
    result = 0x5555u;
    CHECK(NtQueryKey(root, 9, rec, sizeof(rec), &result) == invalid_parameter && result == 0x5555u);

    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiKeys", key_notify) == 0);
    result = 0;
    CHECK(NtQueryKey(restricted, 3, path_buf, sizeof(path_buf), &result) == 0 && result == 54);
    result = 0;
    CHECK(NtQueryKey(restricted, 7, rec, sizeof(rec), &result) == 0 && result == 4);
    result = 0x5555u;
    CHECK(NtQueryKey(restricted, 0, rec, sizeof(rec), &result) == access_denied &&
        result == 0x5555u);
    NtClose(restricted);

    CHECK(NtEnumerateKey(root, 0, 0, 0, 0, &result) == buffer_too_small && result == 26);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 0, 0, rec, 16, &result) == buffer_overflow && result == 26);
    CHECK(rec[2] == 0 && rec[3] == 10);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 0, 0, rec, 26, &result) == 0 && result == 26);
    CHECK(rec[2] == 0 && rec[3] == 10 && same_name((const uint8_t*)rec + 16, 10, L"Alpha"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 0, 1, rec, sizeof(rec), &result) == 0 && result == 52);
    CHECK(rec[2] == 0 && rec[3] == 36 && rec[4] == 16 && rec[5] == 10);
    CHECK(same_name((const uint8_t*)rec + 24, 10, L"Alpha"));
    CHECK(same_name((const uint8_t*)rec + 36, 16, L"AlphaCls"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 0, 2, rec, sizeof(rec), &result) == 0 && result == 60);
    CHECK(rec[2] == 0 && rec[3] == 44 && rec[4] == 16 && rec[5] == 0);
    CHECK(same_name((const uint8_t*)rec + 44, 16, L"AlphaCls"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 1, 1, rec, sizeof(rec), &result) == 0 && result == 32);
    CHECK(rec[2] == 0 && rec[3] == 0xffffffffu && rec[4] == 0 && rec[5] == 8);
    CHECK(same_name((const uint8_t*)rec + 24, 8, L"Beta"));
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(root, 2, 0, rec, sizeof(rec), &result) == 0 && result == 38);
    CHECK(rec[2] == 0 && rec[3] == 22 && same_name((const uint8_t*)rec + 16, 22, L"VolatileKid"));
    result = 0x5555u;
    CHECK(NtEnumerateKey(root, 3, 0, rec, sizeof(rec), &result) == no_more_entries &&
        result == 0x5555u);
    result = 0x5555u;
    CHECK(NtEnumerateKey(root, 0, 3, rec, sizeof(rec), &result) == invalid_parameter &&
        result == 0x5555u);
    result = 0x5555u;
    CHECK(NtEnumerateKey(root, 0, 0, (uint8_t*)rec + 1, 16, &result) == misalignment &&
        result == 0x5555u);

    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiKeys", key_query_value) == 0);
    result = 0x5555u;
    CHECK(NtEnumerateKey(restricted, 0, 0, rec, sizeof(rec), &result) == access_denied &&
        result == 0x5555u);
    NtClose(restricted);
    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiKeys", key_enumerate_sub_keys) == 0);
    fill_words(rec, 32, 0xaau);
    result = 0;
    CHECK(NtEnumerateKey(restricted, 0, 0, rec, 26, &result) == 0 && result == 26);
    result = 0x5555u;
    CHECK(NtQueryKey(restricted, 0, rec, sizeof(rec), &result) == access_denied &&
        result == 0x5555u);
    CHECK(NtQueryKey(restricted, 3, path_buf, sizeof(path_buf), &result) == 0 && result == 54);
    NtClose(restricted);
    NtClose(vkid);
    NtClose(beta);
    NtClose(alpha);
    NtClose(root);
    return 0;
}

static int test_value_abi(void) {
    Handle root = 0, restricted = 0;
    uint32_t disposition = 0;
    CHECK(create_key_ext(&root, 0, L"\\Registry\\Machine\\AbiValues", key_all, 0, 0, 0,
        &disposition) == 0);
    uint32_t dword = 0x11223344u;
    uint32_t default_word = 0x55667788u;
    uint8_t odd_data[3] = {0x11, 0x22, 0x33};
    CHECK(set_value_ex(root, L"DwordVal", 0xdeadbeefu, 4, &dword, 4) == 0);
    CHECK(set_value_ex(root, L"OddVal", 0, 3, odd_data, 3) == 0);
    CHECK(set_value_ex(root, L"EmptyVal", 0, 0xabcu, 0, 0) == 0);
    UnicodeString default_name = {0, 0, 0};
    CHECK(NtSetValueKey(root, &default_name, 0, 4, &default_word, 4) == 0);
    CHECK(set_value_ex(root, L"NullEmpty", 0, 4, 0, 0) == 0);
    wchar_t trim_data[8] = {'T', 'r', 'i', 'm', 'V', 'a', 'l', 0};
    UnicodeString trim_name = {16, 18, trim_data};
    CHECK(NtSetValueKey(root, &trim_name, 0, 4, &dword, 4) == 0);
    UnicodeString dword_name = unicode(L"DwordVal");
    uint32_t rec[48], result = 0;
    wchar_t odd_buf[2] = {'X', 0};
    UnicodeString odd_name = {1, 2, odd_buf};
    CHECK(NtSetValueKey(root, &odd_name, 0, 4, &dword, 4) == invalid_parameter);
    result = 0x5555u;
    CHECK(NtQueryValueKey(root, &odd_name, 0, rec, sizeof(rec), &result) == name_invalid &&
        result == 0x5555u);
    CHECK(NtDeleteValueKey(root, &odd_name) == name_invalid);
    UnicodeString huge_name = {0x8000, 0x8000, (const wchar_t*)&dword};
    CHECK(NtSetValueKey(root, &huge_name, 0, 4, &dword, 4) == invalid_parameter);
    CHECK(NtQueryValueKey(root, &huge_name, 0, rec, sizeof(rec), &result) == not_found);
    CHECK(NtDeleteValueKey(root, &huge_name) == not_found);
    UnicodeString bad_max = {4, 2, (const wchar_t*)&dword};
    CHECK(NtSetValueKey(root, &bad_max, 0, 4, &dword, 4) == invalid_parameter);
    CHECK(NtSetValueKey(root, &dword_name, 0, 4, &dword, 0x7ffff001u) == invalid_parameter);
    CHECK(NtSetValueKey(root, &dword_name, 0, 4, 0, 4) == access_violation);

    CHECK(write_value_record(root, &dword_name, 0, rec, 0, &result) == buffer_too_small &&
        result == 28);
    CHECK(write_value_record(root, &dword_name, 0, rec, 11, &result) == buffer_too_small &&
        result == 28);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 0, rec, 12, &result) == buffer_overflow &&
        result == 28);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 16);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 0, rec, 28, &result) == 0 && result == 28);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 16);
    CHECK(same_name((const uint8_t*)rec + 12, 16, L"DwordVal"));

    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 2, rec, sizeof(rec), &result) == 0 &&
        result == 16);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 4 && rec[3] == dword);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 2, rec, 12, &result) == buffer_overflow &&
        result == 16);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 4);
    CHECK(write_value_record(root, &dword_name, 2, rec, 11, &result) == buffer_too_small &&
        result == 16);

    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 1, rec, sizeof(rec), &result) == 0 &&
        result == 44);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 40 && rec[3] == 4 && rec[4] == 16);
    CHECK(same_name((const uint8_t*)rec + 20, 16, L"DwordVal"));
    CHECK(rec[10] == dword);
    CHECK(write_value_record(root, &dword_name, 1, rec, 19, &result) == buffer_too_small &&
        result == 44);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 1, rec, 40, &result) == buffer_overflow &&
        result == 44);
    CHECK(rec[2] == 40 && rec[3] == 4 && rec[4] == 16);
    CHECK(same_name((const uint8_t*)rec + 20, 16, L"DwordVal"));
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 3, rec, sizeof(rec), &result) == 0 &&
        result == 44);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 40 && rec[3] == 4 && rec[4] == 16);
    CHECK(rec[10] == dword);
    UnicodeString empty_name = unicode(L"EmptyVal");
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &empty_name, 1, rec, sizeof(rec), &result) == 0 &&
        result == 36);
    CHECK(rec[0] == 0 && rec[1] == 0xabcu && rec[2] == 0xffffffffu && rec[3] == 0 && rec[4] == 16);
    CHECK(same_name((const uint8_t*)rec + 20, 16, L"EmptyVal"));

    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 4, rec, sizeof(rec), &result) == 0 &&
        result == 12);
    CHECK(rec[0] == 4 && rec[1] == 4 && rec[2] == dword);
    CHECK(write_value_record(root, &dword_name, 4, rec, 8, &result) == buffer_overflow &&
        result == 12);
    CHECK(write_value_record(root, &dword_name, 4, rec, 7, &result) == buffer_too_small &&
        result == 12);
    result = 0x5555u;
    CHECK(write_value_record(root, &dword_name, 2, (uint8_t*)rec + 1, 12, &result) ==
        misalignment && result == 0x5555u);
    result = 0;
    CHECK(write_value_record(root, &dword_name, 2, (uint8_t*)rec + 1, 0, &result) ==
        buffer_too_small && result == 16);

    result = 0x5555u;
    CHECK(write_value_record(root, &dword_name, 5, rec, sizeof(rec), &result) ==
        invalid_parameter && result == 0x5555u);
    result = 0x5555u;
    CHECK(write_value_record(root, &dword_name, 6, rec, sizeof(rec), &result) ==
        invalid_parameter && result == 0x5555u);
    UnicodeString missing_name = unicode(L"NoSuchValue");
    result = 0x5555u;
    CHECK(write_value_record(root, &missing_name, 0, rec, sizeof(rec), &result) == not_found &&
        result == 0x5555u);

    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(write_value_record(root, &default_name, 2, rec, sizeof(rec), &result) == 0 &&
        result == 16);
    CHECK(rec[1] == 4 && rec[2] == 4 && rec[3] == default_word);

    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 0, 0, rec, sizeof(rec), &result) == 0 && result == 28);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 16);
    CHECK(same_name((const uint8_t*)rec + 12, 16, L"DwordVal"));
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 1, 1, rec, sizeof(rec), &result) == 0 && result == 35);
    CHECK(rec[0] == 0 && rec[1] == 3 && rec[2] == 32 && rec[3] == 3 && rec[4] == 12);
    CHECK(same_name((const uint8_t*)rec + 20, 12, L"OddVal"));
    CHECK(((const uint8_t*)rec)[32] == 0x11 && ((const uint8_t*)rec)[33] == 0x22 &&
        ((const uint8_t*)rec)[34] == 0x33);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 2, 2, rec, sizeof(rec), &result) == 0 && result == 12);
    CHECK(rec[0] == 0 && rec[1] == 0xabcu && rec[2] == 0);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 3, 0, rec, sizeof(rec), &result) == 0 && result == 12);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 0);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 4, 0, rec, sizeof(rec), &result) == 0 && result == 30);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 18);
    CHECK(same_name((const uint8_t*)rec + 12, 18, L"NullEmpty"));
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 5, 0, rec, sizeof(rec), &result) == 0 && result == 26);
    CHECK(rec[0] == 0 && rec[1] == 4 && rec[2] == 14);
    CHECK(same_name((const uint8_t*)rec + 12, 14, L"TrimVal"));
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(root, 6, 0, rec, sizeof(rec), &result) == no_more_entries &&
        result == 0x5555u);
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(root, 0, 3, rec, sizeof(rec), &result) == invalid_parameter &&
        result == 0x5555u);
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(root, 0, 0, (uint8_t*)rec + 1, 12, &result) == misalignment &&
        result == 0x5555u);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 0, 0, rec, 12, &result) == buffer_overflow && result == 28);
    CHECK(NtEnumerateValueKey(root, 0, 0, rec, 11, &result) == buffer_too_small && result == 28);

    UnicodeString trim_lookup = unicode(L"TRIMVAL");
    result = 0;
    CHECK(write_value_record(root, &trim_lookup, 0, rec, sizeof(rec), &result) == 0 &&
        result == 26 && rec[2] == 14);
    CHECK(same_name((const uint8_t*)rec + 12, 14, L"TrimVal"));
    CHECK(NtDeleteValueKey(root, &trim_lookup) == 0);
    CHECK(write_value_record(root, &trim_lookup, 0, rec, sizeof(rec), &result) == not_found);
    CHECK(NtDeleteValueKey(root, &trim_lookup) == not_found);
    UnicodeString null_empty = unicode(L"NullEmpty");
    CHECK(NtDeleteValueKey(root, &null_empty) == 0);
    CHECK(NtDeleteValueKey(root, &null_empty) == not_found);
    CHECK(NtDeleteValueKey(root, &empty_name) == 0);
    CHECK(write_value_record(root, &empty_name, 0, rec, sizeof(rec), &result) == not_found);
    CHECK(NtDeleteValueKey(root, &empty_name) == not_found);
    fill_words(rec, 48, 0xaau);
    result = 0;
    CHECK(NtEnumerateValueKey(root, 2, 0, rec, sizeof(rec), &result) == 0 && result == 12);
    CHECK(rec[1] == 4 && rec[2] == 0);
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(root, 3, 0, rec, sizeof(rec), &result) == no_more_entries &&
        result == 0x5555u);
    CHECK(NtDeleteValueKey(root, &default_name) == 0);
    CHECK(NtDeleteValueKey(root, &default_name) == not_found);
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(root, 2, 0, rec, sizeof(rec), &result) == no_more_entries &&
        result == 0x5555u);

    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiValues", key_set_value) == 0);
    result = 0x5555u;
    CHECK(write_value_record(restricted, &dword_name, 0, rec, sizeof(rec), &result) ==
        access_denied && result == 0x5555u);
    result = 0x5555u;
    CHECK(NtEnumerateValueKey(restricted, 0, 0, rec, sizeof(rec), &result) == access_denied &&
        result == 0x5555u);
    NtClose(restricted);
    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiValues", key_query_value) == 0);
    CHECK(NtSetValueKey(restricted, &dword_name, 0, 4, &dword, 4) == access_denied);
    CHECK(NtDeleteValueKey(restricted, &dword_name) == access_denied);
    NtClose(restricted);
    NtClose(root);
    return 0;
}

static int test_multiple_values(void) {
    Handle root = 0, restricted = 0;
    uint32_t disposition = 0;
    CHECK(create_key_ext(&root, 0, L"\\Registry\\Machine\\AbiMulti", key_all, 0, 0, 0,
        &disposition) == 0);
    uint32_t dword = 0x12345678u;
    uint32_t default_word = 0x89abcdefu;
    uint8_t odd_data[3] = {0xaa, 0xbb, 0xcc};
    uint8_t big_data[5] = {'h', 'e', 'l', 'l', 'o'};
    CHECK(set_value_ex(root, L"DwordVal", 0, 4, &dword, 4) == 0);
    CHECK(set_value_ex(root, L"OddVal", 0, 3, odd_data, 3) == 0);
    CHECK(set_value_ex(root, L"EmptyVal", 0, 0xabcu, 0, 0) == 0);
    UnicodeString default_name = {0, 0, 0};
    CHECK(NtSetValueKey(root, &default_name, 0, 4, &default_word, 4) == 0);
    CHECK(set_value_ex(root, L"BigVal", 0, 3, big_data, 5) == 0);

    UnicodeString names[6];
    names[0] = unicode(L"DwordVal");
    names[1] = unicode(L"OddVal");
    names[2] = unicode(L"EmptyVal");
    names[3] = unicode(L"");
    names[4] = unicode(L"BigVal");
    names[5] = unicode(L"Missing");
    ValueEntry entries[5];
    entries[0] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[1] = (ValueEntry){&names[1], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[2] = (ValueEntry){&names[2], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[3] = (ValueEntry){&names[3], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[4] = (ValueEntry){&names[4], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    uint32_t out[32];
    fill_words(out, 32, 0xaau);
    uint32_t capacity = sizeof(out);
    uint32_t required = 0;
    CHECK(NtQueryMultipleValueKey(root, entries, 5, out, &capacity, &required) == 0);
    CHECK(capacity == 17 && required == 17);
    CHECK(entries[0].name == &names[0] && entries[1].name == &names[1] &&
        entries[2].name == &names[2] && entries[3].name == &names[3] &&
        entries[4].name == &names[4]);
    CHECK(entries[0].data_length == 4 && entries[0].data_offset == 0 && entries[0].type == 4);
    CHECK(entries[1].data_length == 3 && entries[1].data_offset == 4 && entries[1].type == 3);
    CHECK(entries[2].data_length == 0 && entries[2].data_offset == 8 && entries[2].type == 0xabcu);
    CHECK(entries[3].data_length == 4 && entries[3].data_offset == 8 && entries[3].type == 4);
    CHECK(entries[4].data_length == 5 && entries[4].data_offset == 12 && entries[4].type == 3);
    uint8_t* bytes = (uint8_t*)out;
    CHECK(out[0] == dword && bytes[4] == 0xaa && bytes[5] == 0xbb && bytes[6] == 0xcc);
    CHECK(out[2] == default_word);
    CHECK(bytes[12] == 'h' && bytes[13] == 'e' && bytes[14] == 'l' && bytes[15] == 'l' &&
        bytes[16] == 'o');

    entries[0] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[1] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    capacity = sizeof(out);
    required = 0;
    CHECK(NtQueryMultipleValueKey(root, entries, 2, out, &capacity, &required) == 0);
    CHECK(capacity == 8 && required == 8);
    CHECK(entries[0].data_length == 4 && entries[0].data_offset == 0 && entries[0].type == 4);
    CHECK(entries[1].data_length == 4 && entries[1].data_offset == 4 && entries[1].type == 4);
    CHECK(out[0] == dword && out[1] == dword);

    entries[0] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[1] = (ValueEntry){&names[1], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    capacity = 0;
    required = 0x5555u;
    fill_words(out, 32, 0xaau);
    CHECK(NtQueryMultipleValueKey(root, entries, 2, 0, &capacity, &required) == buffer_overflow);
    CHECK(capacity == 0 && required == 7);
    CHECK(entries[0].data_length == 0 && entries[0].data_offset == 0 && entries[0].type == 0);
    CHECK(entries[1].data_length == 0 && entries[1].data_offset == 0 && entries[1].type == 0);
    CHECK(entries[0].name == &names[0] && entries[1].name == &names[1]);

    entries[0] = (ValueEntry){&names[1], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[1] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    capacity = 4;
    required = 0x5555u;
    fill_words(out, 32, 0xaau);
    bytes = (uint8_t*)out;
    CHECK(NtQueryMultipleValueKey(root, entries, 2, out, &capacity, &required) == buffer_overflow);
    CHECK(capacity == 4 && required == 8);
    CHECK(entries[0].data_length == 3 && entries[0].data_offset == 0 && entries[0].type == 3);
    CHECK(entries[1].data_length == 0 && entries[1].data_offset == 0 && entries[1].type == 0);
    CHECK(bytes[0] == 0xaa && bytes[1] == 0xbb && bytes[2] == 0xcc);

    entries[0] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    entries[1] = (ValueEntry){&names[5], 0x44444444u, 0x55555555u, 0x66666666u, 0};
    capacity = 0;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(root, entries, 2, 0, &capacity, &required) == not_found);
    CHECK(capacity == 0 && required == 0x5555u);
    CHECK(entries[0].data_length == 0x11111111u && entries[1].data_length == 0x44444444u &&
        entries[1].type == 0x66666666u);

    capacity = 0;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(root, 0, 0, 0, &capacity, &required) == 0);
    CHECK(capacity == 0 && required == 0);
    uint32_t dummy[2] = {0, 0};
    capacity = 4;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(root, 0, 0, dummy, &capacity, &required) == 0);
    CHECK(capacity == 4 && required == 0);
    capacity = 0;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(root, 0, 65537, 0, &capacity, &required) ==
        insufficient_resources);
    CHECK(capacity == 0 && required == 0x5555u);
    uint64_t entry_storage[8];
    capacity = 0;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(root, (ValueEntry*)((uint8_t*)entry_storage + 1), 1, 0,
        &capacity, &required) == misalignment && required == 0x5555u);

    entries[0] = (ValueEntry){&names[0], 0x11111111u, 0x22222222u, 0x33333333u, 0};
    capacity = sizeof(out);
    CHECK(NtQueryMultipleValueKey(root, entries, 1, out, &capacity, 0) == 0 && capacity == 4);
    CHECK(entries[0].data_length == 4 && entries[0].data_offset == 0 && out[0] == dword);

    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiMulti", key_set_value) == 0);
    capacity = 0;
    required = 0x5555u;
    CHECK(NtQueryMultipleValueKey(restricted, 0, 0, 0, &capacity, &required) == access_denied);
    CHECK(required == 0x5555u);
    NtClose(restricted);
    NtClose(root);
    return 0;
}

static int test_misc_abi(void) {
    Handle root = 0, restricted = 0;
    uint32_t disposition = 0;
    CHECK(create_key_ext(&root, 0, L"\\Registry\\Machine\\AbiMisc", key_all, 0, 0, 0,
        &disposition) == 0);
    uint64_t write_time = 0;
    uint32_t flags = 0;
    uint32_t bad_flags = 0x10u;
    CHECK(NtSetInformationKey(root, 0, &write_time, 8) == not_implemented);
    CHECK(NtSetInformationKey(root, 1, &flags, 4) == not_implemented);
    CHECK(NtSetInformationKey(root, 2, &flags, 4) == not_implemented);
    CHECK(NtSetInformationKey(root, 3, &flags, 4) == not_implemented);
    CHECK(NtSetInformationKey(root, 4, &flags, 4) == not_implemented);
    uint32_t tags = 0x101u;
    uint32_t queried_tags = 0;
    uint32_t tags_len = 0;
    CHECK(NtSetInformationKey(root, 5, &tags, 4) == 0);
    CHECK(NtQueryKey(root, 7, &queried_tags, sizeof(queried_tags), &tags_len) == 0);
    CHECK(tags_len == 4 && queried_tags == 0x101u);
    CHECK(NtSetInformationKey(root, 1, &bad_flags, 4) == invalid_parameter);
    CHECK(NtSetInformationKey(root, 0, &write_time, 4) == info_length_mismatch);
    CHECK(NtSetInformationKey(root, 0, &write_time, 16) == info_length_mismatch);
    CHECK(NtSetInformationKey(root, 1, &flags, 8) == info_length_mismatch);
    CHECK(NtSetInformationKey(root, 0, 0, 8) == access_violation);
    CHECK(NtSetInformationKey(root, 6, &flags, 4) == invalid_info_class);
    CHECK(NtSetInformationKey(root, 0x7ffe, &write_time, 8) == invalid_info_class);
    CHECK(NtSetInformationKey((Handle)-1, 0, &write_time, 8) == invalid_handle);
    uint8_t input_storage[16];
    for (uint32_t i = 0; i < 16; ++i) input_storage[i] = 0;
    CHECK(NtSetInformationKey(root, 1, input_storage + 1, 4) == not_implemented);

    uint64_t iosb[2] = {0xdeadbeefu, 0xbeefdeadu};
    uint32_t dummy = 0;
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) == not_implemented);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0xfu, 0, 0, 0, 0) == not_implemented);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0x10u, 0, 0, 0, 0) ==
        invalid_parameter);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0x10000000u, 0, 0, 0, 1) ==
        invalid_parameter);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0, 0, &dummy, 0, 0) ==
        not_implemented);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0, 0, 0, 4, 0) ==
        access_violation);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, (IoStatus*)iosb, 0, 0, (void*)1, 4, 0) ==
        access_violation);
    CHECK(NtNotifyChangeKey(root, 0, 0, 0, 0, 0, 0, 0, 0, 0) == access_violation);
    CHECK(NtNotifyChangeKey(root, (Handle)0xdead, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) ==
        invalid_handle);
    CHECK(NtNotifyChangeKey(root, root, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) ==
        object_type_mismatch);
    Handle event = 0;
    CHECK(NtCreateEvent(&event, 0x1f0003u, 0, 0, 0) == 0 && event);
    const int64_t zero_timeout = 0;
    CHECK(NtNotifyChangeKey(root, event, 0, 0, (IoStatus*)iosb, 0x1000000fu, 0, 0, 0, 1) ==
        0x00000103u);
    CHECK((uint32_t)iosb[0] == 0x00000103u);
    CHECK(NtWaitForSingleObject(event, 0, &zero_timeout) == 0x00000102u);
    UnicodeString nval = unicode(L"NotifyVal");
    uint32_t ndata = 42;
    CHECK(NtSetValueKey(root, &nval, 0, 4, &ndata, 4) == 0);
    CHECK(NtWaitForSingleObject(event, 0, &zero_timeout) == 0);
    CHECK((uint32_t)iosb[0] == 0);
    CHECK(NtDeleteValueKey(root, &nval) == 0);
    CHECK(NtNotifyChangeKey(root, event, 0, 0, (IoStatus*)iosb, 0x1000000fu, 0, 0, 0, 0) ==
        invalid_parameter);
    CHECK(NtNotifyChangeKey(root, event, (uint64_t)&dummy, 0, (IoStatus*)iosb,
        0x1000000fu, 0, 0, 0, 1) == invalid_parameter);
    CHECK(NtNotifyChangeKey(root, event, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) ==
        not_implemented);
    NtClose(event);
    CHECK(NtNotifyChangeKey((Handle)0xdead, 0, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) ==
        invalid_handle);
    CHECK(open_key(&restricted, 0, L"\\Registry\\Machine\\AbiMisc", key_query_value) == 0);
    CHECK(NtNotifyChangeKey(restricted, 0, 0, 0, (IoStatus*)iosb, 0, 0, 0, 0, 0) ==
        access_denied);
    NtClose(restricted);
    NtClose(root);
    return 0;
}

uint64_t ProbeEntry(void* peb_arg) {
    const uint8_t* peb = peb_arg;
    const uint8_t* params = *(const uint8_t* const*)(peb + 0x20);
    stdout_handle = *(const Handle*)(params + 0x28);
    if (test_open_create()) return 1;
    if (test_key_metadata()) return 1;
    if (test_value_abi()) return 1;
    if (test_multiple_values()) return 1;
    if (test_misc_abi()) return 1;
    print("[PASS] NT registry ABI contracts\n");
    return 0;
}
