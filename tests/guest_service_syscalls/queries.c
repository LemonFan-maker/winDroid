#include "guest.h"

NT(NtCreateEvent, 0x0048, H *, U, void *, U, U)
NT(NtSetEvent, 0x000e, H, U *)
NT(NtWaitForSingleObject, 0x0004, H, U, const int64_t *)
NT(NtDelayExecution, 0x0034, U, const int64_t *)
NT(NtCreateThreadEx, 0x00c9, H *, U, H, H, H, H, U, U, U, U, H)
NT(NtTerminateThread, 0x0053, H, U)
NT(NtQueryObject, 0x0010, H, U, void *, U, U *)
NT(NtSetInformationObject, 0x005c, H, U, void *, U)

struct UnicodeString {
    uint16_t length;
    uint16_t capacity;
    U padding;
    H buffer;
};

struct ObjectTypeInformation {
    struct UnicodeString type_name;
    U counters[12];
    U invalid_attributes;
    U generic_mapping[4];
    uint8_t security_required;
    uint8_t maintain_handle_count;
    uint8_t type_index;
    int8_t reserved;
    U pool_type;
    U default_paged_pool_charge;
    U default_nonpaged_pool_charge;
};

struct PolicyInformation {
    H input_data;
    H output_data;
    U input_size;
    U output_size;
    U version;
    U padding;
};

_Static_assert(sizeof(struct UnicodeString) == 16, "UNICODE_STRING layout");
_Static_assert(sizeof(struct ObjectTypeInformation) == 0x68, "OBJECT_TYPE_INFORMATION layout");
_Static_assert(sizeof(struct PolicyInformation) == 0x20, "SYSTEM_POLICY_INFORMATION layout");

static H ready_event;
static H release_event;

static void worker(H ignored) {
    (void)ignored;
    CHECK(!NtSetEvent(ready_event, 0));
    CHECK(!NtWaitForSingleObject(release_event, 0, 0));
    NtTerminateThread((H)-2, 0);
    for (;;) {}
}

static void query_object_type(void) {
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));

    U needed = 0;
    CHECK(NtQueryObject(event, 2, 0, 0, &needed) == 0xc0000004u);
    CHECK(needed == sizeof(struct ObjectTypeInformation) + 12);

    uint8_t bytes[sizeof(struct ObjectTypeInformation) + 12];
    for (U i = 0; i < sizeof(bytes); ++i) bytes[i] = 0xa5;
    U returned = 0;
    CHECK(NtQueryObject(event, 2, bytes, sizeof(bytes) - 1, &returned) == 0xc0000004u);
    CHECK(returned == needed);
    CHECK(!NtQueryObject(event, 2, bytes, sizeof(bytes), &returned));
    CHECK(returned == needed);

    const struct ObjectTypeInformation *info = (const void *)bytes;
    CHECK(info->type_name.length == 10 && info->type_name.capacity == 12);
    CHECK(info->type_name.buffer >= (H)(bytes + sizeof(*info)) &&
          info->type_name.buffer + info->type_name.capacity <= (H)(bytes + sizeof(bytes)));
    const uint16_t *name = (const void *)info->type_name.buffer;
    CHECK(name[0] == 'E' && name[1] == 'v' && name[2] == 'e' && name[3] == 'n' &&
          name[4] == 't' && name[5] == 0);
    uint8_t flags[2] = {0, 1};
    CHECK(!NtSetInformationObject(event, 4, flags, sizeof(flags)));
    CHECK(NtClose(event) == 0xc0000235u);
    flags[1] = 0;
    CHECK(!NtSetInformationObject(event, 4, flags, sizeof(flags)));
    CHECK(!NtClose(event));
}

static void query_thread_last(void) {
    U last = 0, returned = 0;
    CHECK(!NtQueryInformationThread((H)-2, 12, &last, sizeof(last), &returned));
    CHECK(last == 1 && returned == sizeof(last));
    CHECK(NtQueryInformationThread((H)-2, 12, &last, sizeof(last) - 1, &returned) == 0xc0000004u);
    CHECK(returned == sizeof(last));

    CHECK(!NtCreateEvent(&ready_event, 0x1f0003, 0, 0, 0));
    CHECK(!NtCreateEvent(&release_event, 0x1f0003, 0, 0, 0));
    H worker_handle = 0;
    CHECK(!NtCreateThreadEx(&worker_handle, 0x1fffff, 0, (H)-1,
        (H)worker, 0, 0, 0, 0, 0, 0));
    const int64_t ready_timeout = -50000000;
    CHECK(!NtWaitForSingleObject(ready_event, 0, &ready_timeout));
    CHECK(!NtQueryInformationThread((H)-2, 12, &last, sizeof(last), &returned));
    CHECK(last == 0 && returned == sizeof(last));
    CHECK(!NtSetEvent(release_event, 0));
    CHECK(!NtWaitForSingleObject(worker_handle, 0, 0));
    for (U tries = 0; tries < 100; ++tries) {
        CHECK(!NtQueryInformationThread((H)-2, 12, &last, sizeof(last), &returned));
        if (last == 1) break;
        const int64_t pause = -100000;
        CHECK(!NtDelayExecution(0, &pause));
    }
    CHECK(last == 1 && returned == sizeof(last));
    CHECK(!NtClose(worker_handle));
    CHECK(!NtClose(release_event));
    CHECK(!NtClose(ready_event));
    ready_event = 0;
    release_event = 0;
}

static void query_system_policy(void) {
    struct PolicyInformation policy = {0};
    U needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &policy, sizeof(policy) - 1, &needed) == 0xc0000004u);
    CHECK(needed == sizeof(policy));

    U output = 0xffffffffu;
    policy.output_data = (H)&output;
    policy.output_size = sizeof(output);
    policy.version = 0;
    needed = 0;
    CHECK(!NtQuerySystemInformation(0x86, &policy, sizeof(policy), &needed));
    CHECK(needed == sizeof(policy));
    CHECK(policy.output_size >= sizeof(output) && output == 0);
}

static void unaligned_ldapr(void) {
    uint8_t buf[16];
    for (U i = 0; i < 16; ++i) buf[i] = (uint8_t)(0x10u + i);
    uint64_t val64 = (uint64_t)(buf + 4);
    __asm__ volatile(
        "mov x8, %0\n"
        ".inst 0xf8bfc108\n"
        "mov %0, x8\n"
        : "+r"(val64) : : "x8", "memory");
    CHECK(val64 == 0x1b1a191817161514ULL);
    uint64_t val32 = (uint64_t)(buf + 2);
    __asm__ volatile(
        "mov x8, %0\n"
        ".inst 0xb8bfc108\n"
        "mov %0, x8\n"
        : "+r"(val32) : : "x8", "memory");
    CHECK(val32 == 0x15141312ULL);
}

void Entry(void) {
    query_object_type();
    query_thread_last();
    query_system_policy();
    unaligned_ldapr();
    PASS("NtQueryObject NtQueryInformationThread NtQuerySystemInformation");
}
