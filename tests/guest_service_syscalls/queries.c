#include "guest.h"

NT(NtCreateEvent, 0x0048, H *, U, void *, U, U)
NT(NtSetEvent, 0x000e, H, U *)
NT(NtWaitForSingleObject, 0x0004, H, U, const int64_t *)
NT(NtDelayExecution, 0x0034, U, const int64_t *)
NT(NtCreateThreadEx, 0x00c9, H *, U, H, H, H, H, U, U, U, U, H)
NT(NtTerminateThread, 0x0053, H, U)
NT(NtQueryObject, 0x0010, H, U, void *, U, U *)
NT(NtSetInformationObject, 0x005c, H, U, void *, U)
NT(NtCreateMutant, 0x00B3, H *, U, void *, U)
NT(NtWaitForMultipleObjects, 0x005B, U, const H *, U, U, const int64_t *)
NT(NtAllocateVirtualMemory, 0x0018, H, void **, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, void **, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001e, H, void **, H *, U)
NT(NtAddAtom, 0x0047, const void *, U, uint16_t *)
NT(NtDeleteAtom, 0x00d8, uint16_t)
NT(NtFindAtom, 0x00e6, const void *, U, uint16_t *)
NT(NtTraceControl, 0x01d6, U, const void *, U, void *, U, U *)
NT(NtTraceEvent, 0x005e, H, U, U, const void *)
NT(NtQueryDebugFilterState, 0x014c, U, U)
NT(NtApphelpCacheControl, 0x004c, U, void *)
NT(NtIsUILanguageComitted, 0x010c, void)
NT(NtTestAlert, 0x01d3, void)
NT(NtQuerySecurityObject, 0x0168, H, U, void *, U, U *)
NT(NtSetSecurityObject, 0x01B9, H, U, const void *)
NT(NtCloseObjectAuditAlarm, 0x003B, const void *, H, U)
NT(NtAdjustPrivilegesToken, 0x0041, H, uint8_t, const void *, U, void *, U *)
NT(NtSetInformationVirtualMemory, 0x01B0, H, U, H, const void *, void *, U)
NT(NtSetSystemInformation, 0x01BC, U, void *, U)
NT(NtOpenProcessTokenEx, 0x0030, H, U, U, H *)
NT(NtSetInformationToken, 0x01AD, H, U, const void *, U)
NT(NtQueryInformationToken, 0x0021, H, U, void *, U, U *)
NT(NtDuplicateToken, 0x0042, H, U, const void *, U, U, H *)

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
    U valid_access_mask;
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

struct MemoryRangeEntry {
    H address;
    H bytes;
};

struct MandatoryLabel {
    H sid;
    U attributes;
    U padding;
};

_Static_assert(sizeof(struct UnicodeString) == 16, "UNICODE_STRING layout");
_Static_assert(sizeof(struct ObjectTypeInformation) == 0x68, "OBJECT_TYPE_INFORMATION layout");
_Static_assert(sizeof(struct PolicyInformation) == 0x20, "SYSTEM_POLICY_INFORMATION layout");
_Static_assert(sizeof(struct MemoryRangeEntry) == 16, "MEMORY_RANGE_ENTRY layout");
_Static_assert(sizeof(struct MandatoryLabel) == 16, "TOKEN_MANDATORY_LABEL layout");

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
    CHECK(info->counters[0] == 1 && info->counters[1] >= 1);
    CHECK(info->valid_access_mask == 0x001f0003u);

    uint8_t extra[sizeof(struct ObjectTypeInformation) + 12 + 8];
    for (U i = 0; i < sizeof(extra); ++i) extra[i] = 0xa5;
    returned = 0;
    CHECK(!NtQueryObject(event, 2, extra, sizeof(extra), &returned));
    CHECK(returned == needed);
    CHECK(extra[needed] == 0xa5 && extra[sizeof(extra) - 1] == 0xa5);

    uint8_t exact[sizeof(bytes)];
    for (U i = 0; i < sizeof(exact); ++i) exact[i] = 0xa5;
    CHECK(!NtQueryObject(event, 2, exact, sizeof(exact), 0));
    info = (const void *)exact;
    CHECK(info->type_name.length == 10 && info->valid_access_mask == 0x001f0003u);

    needed = 0;
    CHECK(NtQueryObject(event, 2, 0, sizeof(bytes), &needed) == 0xc0000004u);
    CHECK(needed == sizeof(bytes));
    returned = 0;
    CHECK(NtQueryObject(event, 2, bytes, 0, &returned) == 0xc0000004u);
    CHECK(returned == sizeof(bytes));

    U saved_ret = 0x12345678u;
    for (U i = 0; i < sizeof(bytes); ++i) bytes[i] = 0xa5;
    CHECK(NtQueryObject(0, 2, bytes, sizeof(bytes), &saved_ret) == 0xc0000008u);
    CHECK(saved_ret == 0x12345678u && bytes[0] == 0xa5 && bytes[sizeof(bytes) - 1] == 0xa5);
    CHECK(NtQueryObject((H)0x7fffffff, 2, bytes, sizeof(bytes), &saved_ret) == 0xc0000008u);
    CHECK(saved_ret == 0x12345678u && bytes[0] == 0xa5);

    saved_ret = 0xdeadbeefu;
    for (U i = 0; i < sizeof(bytes); ++i) bytes[i] = 0xa5;
    CHECK(NtQueryObject(event, 3, bytes, sizeof(bytes), &saved_ret) == 0xc0000003u);
    CHECK(saved_ret == 0xdeadbeefu && bytes[0] == 0xa5 && bytes[sizeof(bytes) - 1] == 0xa5);

    uint8_t pbuf[sizeof(struct ObjectTypeInformation) + 14 + 2];
    for (U i = 0; i < sizeof(pbuf); ++i) pbuf[i] = 0xa5;
    U pneed = 0;
    CHECK(NtQueryObject((H)-1, 2, 0, 0, &pneed) == 0xc0000004u);
    CHECK(pneed == sizeof(pbuf));
    returned = 0;
    CHECK(!NtQueryObject((H)-1, 2, pbuf, sizeof(pbuf), &returned));
    CHECK(returned == sizeof(pbuf));
    const struct ObjectTypeInformation *pinfo = (const void *)pbuf;
    CHECK(pinfo->type_name.length == 14 && pinfo->type_name.capacity == 16);
    CHECK(pinfo->type_name.buffer == (H)(pbuf + sizeof(*pinfo)));
    const uint16_t *pname = (const void *)pinfo->type_name.buffer;
    CHECK(pname[0] == 'P' && pname[1] == 'r' && pname[2] == 'o' && pname[3] == 'c' &&
        pname[4] == 'e' && pname[5] == 's' && pname[6] == 's' && pname[7] == 0);
    CHECK(pinfo->counters[0] == 1 && pinfo->counters[1] == 1);
    CHECK(pinfo->valid_access_mask == 0x001f0003u);

    uint8_t tbuf[sizeof(struct ObjectTypeInformation) + 12 + 2];
    for (U i = 0; i < sizeof(tbuf); ++i) tbuf[i] = 0xa5;
    U tneed = 0;
    CHECK(NtQueryObject((H)-2, 2, 0, 0, &tneed) == 0xc0000004u);
    CHECK(tneed == sizeof(tbuf));
    returned = 0;
    CHECK(!NtQueryObject((H)-2, 2, tbuf, sizeof(tbuf), &returned));
    CHECK(returned == sizeof(tbuf));
    const struct ObjectTypeInformation *tinfo = (const void *)tbuf;
    CHECK(tinfo->type_name.length == 12 && tinfo->type_name.capacity == 14);
    CHECK(tinfo->type_name.buffer == (H)(tbuf + sizeof(*tinfo)));
    const uint16_t *tname = (const void *)tinfo->type_name.buffer;
    CHECK(tname[0] == 'T' && tname[1] == 'h' && tname[2] == 'r' && tname[3] == 'e' &&
        tname[4] == 'a' && tname[5] == 'd' && tname[6] == 0);
    CHECK(tinfo->counters[0] == 1 && tinfo->counters[1] == 1);
    CHECK(tinfo->valid_access_mask == 0x001f0003u);

    uint8_t flags[2] = {0, 1};
    CHECK(!NtSetInformationObject(event, 4, flags, sizeof(flags)));
    CHECK(NtClose(event) == 0xc0000235u);
    flags[1] = 0;
    CHECK(!NtSetInformationObject(event, 4, flags, sizeof(flags)));
    CHECK(NtSetInformationObject(event, 0x7ffe, flags, sizeof(flags)) == 0xc0000003u);
    CHECK(NtSetInformationObject(event, 4, flags, 1) == 0xc0000004u);
    CHECK(NtSetInformationObject(event, 4, 0, sizeof(flags)) == 0xc0000005u);
    CHECK(!NtClose(event));
}

static void query_thread_last(void) {
    U last = 0, returned = 0;
    CHECK(!NtQueryInformationThread((H)-2, 12, &last, sizeof(last), &returned));
    CHECK(last == 1 && returned == sizeof(last));
    last = 0xccccccccu;
    returned = 0xdeadbeefu;
    CHECK(NtQueryInformationThread((H)-2, 12, &last, sizeof(last) - 1, &returned) == 0xc0000004u);
    CHECK(last == 0xccccccccu && returned == 0xdeadbeefu);

    // class 8 is ThreadEventPair_Reusable; last-thread is class 12.
    U unsupported = 0x11111111u, unsupported_ret = 0x22222222u;
    CHECK(NtQueryInformationThread((H)-2, 8, &unsupported, sizeof(unsupported), &unsupported_ret) ==
        0xc0000003u);
    CHECK(unsupported == 0x11111111u && unsupported_ret == 0x22222222u);

    CHECK(!NtCreateEvent(&ready_event, 0x1f0003, 0, 0, 0));
    CHECK(!NtCreateEvent(&release_event, 0x1f0003, 0, 0, 0));
    H worker_handle = 0;
    CHECK(!NtCreateThreadEx(&worker_handle, 0x1fffff, 0, (H)-1,
        (H)worker, 0, 0, 0, 0, 0, 0));
    const int64_t ready_timeout = -50000000;
    CHECK(!NtWaitForSingleObject(ready_event, 0, &ready_timeout));
    CHECK(!NtQueryInformationThread((H)-2, 12, &last, sizeof(last), &returned));
    CHECK(last == 0 && returned == sizeof(last));

    H start = 0;
    U start_len = 0;
    CHECK(!NtQueryInformationThread(worker_handle, 9, &start, sizeof(start), &start_len));
    CHECK(start == (H)worker && start_len == sizeof(start));
    start = 0x1234;
    start_len = 0;
    CHECK(!NtQueryInformationThread((H)-2, 9, &start, sizeof(start), &start_len));
    CHECK(start == 0 && start_len == sizeof(start));
    start = 0xface;
    start_len = 0;
    CHECK(NtQueryInformationThread(ready_event, 9, &start, sizeof(start), &start_len) ==
        0xc0000024u);
    CHECK(start == 0xface && start_len == 0);
    CHECK(NtQueryInformationThread(0, 9, &start, sizeof(start), &start_len) ==
        0xc0000008u);
    CHECK(start == 0xface && start_len == 0);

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

    struct PolicyInformation short_policy = {0};
    U short_out = 0x12345678u;
    short_policy.output_data = (H)&short_out;
    short_policy.output_size = 1;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &short_policy, sizeof(short_policy), &needed) ==
        0xc0000023u);
    CHECK(needed == sizeof(short_policy));
    CHECK(short_policy.output_size == 4 && short_out == 0x12345678u);
    short_policy.output_size = 4;
    needed = 0;
    CHECK(!NtQuerySystemInformation(0x86, &short_policy, sizeof(short_policy), &needed));
    CHECK(needed == sizeof(short_policy) && short_out == 0);

    struct PolicyInformation null_out = {0};
    null_out.output_size = 4;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &null_out, sizeof(null_out), &needed) == 0xc0000005u);
    CHECK(needed == sizeof(null_out));
    null_out.output_data = (H)1;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &null_out, sizeof(null_out), &needed) == 0xc0000005u);
    CHECK(needed == sizeof(null_out));

    struct PolicyInformation bad_in = {0};
    U in_out = 0x2468ace0u;
    bad_in.output_data = (H)&in_out;
    bad_in.output_size = sizeof(in_out);
    bad_in.input_size = sizeof(U);
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &bad_in, sizeof(bad_in), &needed) == 0xc0000005u);
    CHECK(needed == sizeof(bad_in) && in_out == 0x2468ace0u);
    bad_in.input_data = (H)1;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, &bad_in, sizeof(bad_in), &needed) == 0xc0000005u);
    CHECK(needed == sizeof(bad_in) && in_out == 0x2468ace0u);

    struct PolicyInformation in_policy = {0};
    U input = 0x11223344u;
    U out3 = 0xffffffffu;
    in_policy.input_data = (H)&input;
    in_policy.input_size = sizeof(input);
    in_policy.output_data = (H)&out3;
    in_policy.output_size = sizeof(out3);
    needed = 0;
    CHECK(!NtQuerySystemInformation(0x86, &in_policy, sizeof(in_policy), &needed));
    CHECK(needed == sizeof(in_policy) && input == 0x11223344u && out3 == 0);

    struct PolicyInformation no_ret = {0};
    U out4 = 0x99aabbccu;
    no_ret.output_data = (H)&out4;
    no_ret.output_size = sizeof(out4);
    CHECK(!NtQuerySystemInformation(0x86, &no_ret, sizeof(no_ret), 0));
    CHECK(out4 == 0);

    U big_buf[8];
    for (U i = 0; i < 8; ++i) big_buf[i] = 0xa5a5a5a5u;
    U big_needed = 0xabcdef01u;
    CHECK(NtQuerySystemInformation(0xC5, big_buf, sizeof(big_buf), &big_needed) == 0xc0000002u);
    CHECK(big_needed == 0xabcdef01u && big_buf[0] == 0xa5a5a5a5u);
    big_needed = 0xabcdef01u;
    CHECK(NtQuerySystemInformation(0x7fffffff, big_buf, sizeof(big_buf), &big_needed) ==
        0xc0000003u);
    CHECK(big_needed == 0xabcdef01u && big_buf[0] == 0xa5a5a5a5u);
}

static uint8_t *guard_pages(void) {
    void *base = 0;
    H bytes = 0x2000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &bytes, 0x3000, 4));
    CHECK(base && bytes >= 0x2000);
    void *guard = (uint8_t *)base + 0x1000;
    H guard_bytes = 0x1000;
    U old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard, &guard_bytes, 1, &old));
    return (uint8_t *)base;
}

static void free_pages(void *base) {
    void *p = base;
    H bytes = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &p, &bytes, 0x8000));
}

static void guard_system_policy(void) {
    void *base = 0;
    H bytes = 0x3000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &bytes, 0x3000, 4));
    CHECK(base && bytes >= 0x3000);
    uint8_t *page = (uint8_t *)base;
    uint8_t *out_page = page + 0x1000;
    uint8_t *guard = page + 0x2000;
    void *guard_va = guard;
    H guard_size = 0x1000;
    U old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard_va, &guard_size, 1, &old));

    struct PolicyInformation *policy = (struct PolicyInformation *)page;
    policy->input_data = 0;
    policy->output_data = (H)out_page;
    policy->input_size = 0;
    policy->output_size = sizeof(U);
    policy->version = 0;
    policy->padding = 0;
    *(volatile U *)out_page = 0x11223344u;
    void *ro_va = page;
    H ro_size = 0x1000;
    U old_ro = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &ro_va, &ro_size, 2, &old_ro));
    U needed = 0x55555555u;
    CHECK(NtQuerySystemInformation(0x86, policy, sizeof(*policy), &needed) ==
        0xc0000005u);
    CHECK(needed == sizeof(*policy));
    CHECK(*(volatile U *)out_page == 0x11223344u);

    uint8_t *tail = out_page + 0x1000 - sizeof(struct PolicyInformation);
    for (U i = 0; i < sizeof(struct PolicyInformation); ++i) tail[i] = 0xa5;
    struct PolicyInformation *cross = (struct PolicyInformation *)tail;
    cross->input_data = 0;
    cross->output_data = (H)(guard - 2);
    cross->input_size = 0;
    cross->output_size = sizeof(U);
    cross->version = 0;
    cross->padding = 0xa5a5a5a5u;
    *(volatile U *)out_page = 0x55667788u;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, cross, sizeof(*cross), &needed) ==
        0xc0000005u);
    CHECK(needed == sizeof(*cross));
    CHECK(tail[sizeof(*cross) - 2] == 0xa5 && tail[sizeof(*cross) - 1] == 0xa5);
    CHECK(*(volatile U *)out_page == 0x55667788u);

    struct PolicyInformation *cross_in = (struct PolicyInformation *)out_page;
    cross_in->input_data = (H)(guard - 2);
    cross_in->output_data = (H)(out_page + 0x100);
    cross_in->input_size = sizeof(U);
    cross_in->output_size = sizeof(U);
    cross_in->version = 0;
    cross_in->padding = 0;
    *(volatile U *)(out_page + 0x100) = 0x66778899u;
    needed = 0;
    CHECK(NtQuerySystemInformation(0x86, cross_in, sizeof(*cross_in), &needed) ==
        0xc0000005u);
    CHECK(needed == sizeof(*cross_in));
    CHECK(*(volatile U *)(out_page + 0x100) == 0x66778899u);

    struct PolicyInformation stack_policy = {0};
    U stack_out = 0x99aabbccu;
    stack_policy.output_data = (H)&stack_out;
    stack_policy.output_size = sizeof(U);
    U *bad_len = (U *)(guard - 2);
    CHECK(NtQuerySystemInformation(0x86, &stack_policy, sizeof(stack_policy),
        bad_len) == 0xc0000005u);
    CHECK(stack_out == 0x99aabbccu);
}

static void guard_atoms(void) {
    static const uint16_t atom_name[] = {
        'W', 'i', 'n', 'd', 'r', 'o', 'i', 'd', 'A', 't', 'o', 'm', 0};
    const U name_bytes = sizeof(atom_name) - 2;
    uint16_t atom = 0x1234;
    CHECK(NtAddAtom(0, 0, &atom) == 0xc000000du);
    CHECK(atom == 0x1234);
    CHECK(NtFindAtom(0, 0, &atom) == 0xc0000034u);
    CHECK(atom == 0x1234);
    CHECK(NtAddAtom((const void *)(H)1, 0, &atom) == 0xc0000005u);
    CHECK(atom == 0x1234);
    CHECK(NtAddAtom(0, 2, &atom) == 0xc0000005u);
    CHECK(atom == 0x1234);
    CHECK(!NtAddAtom(atom_name, name_bytes, &atom));
    CHECK(atom != 0 && atom != 0x1234);
    CHECK(!NtFindAtom(atom_name, name_bytes, 0));
    uint16_t found = 0x5678;
    CHECK(!NtFindAtom(atom_name, name_bytes, &found) && found == atom);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    *(guard - 1) = 0x5a;
    uint16_t *bad_out = (uint16_t *)(guard - 1);
    CHECK(NtFindAtom(atom_name, name_bytes, bad_out) == 0xc0000005u);
    CHECK(*(guard - 1) == 0x5a);
    uint16_t *cut = (uint16_t *)(guard - 2);
    *cut = 'X';
    atom = 0x2222;
    CHECK(NtAddAtom(cut, 0, &atom) == 0xc0000005u);
    CHECK(atom == 0x2222);
    CHECK(NtAddAtom(cut, 4, &atom) == 0xc0000005u);
    CHECK(atom == 0x2222);
    free_pages(base);
}

static void delete_atoms(void) {
    static const uint16_t atom_name[] = {
        'W', 'i', 'n', 'd', 'r', 'o', 'i', 'd', 'D', 'e', 'l', 'e', 't', 'e', 0};
    static const uint16_t atom_lower[] = {
        'w', 'i', 'n', 'd', 'r', 'o', 'i', 'd', 'd', 'e', 'l', 'e', 't', 'e', 0};
    const U name_bytes = sizeof(atom_name) - 2;
    uint16_t atom = 0, dup = 0, found = 0x1234;
    CHECK(NtDeleteAtom(0) == 0xc0000008u);
    CHECK(!NtDeleteAtom(1));
    CHECK(!NtDeleteAtom(0xbfffu));
    CHECK(NtDeleteAtom(0xc000u) == 0xc0000008u);
    CHECK(NtDeleteAtom(0xffffu) == 0xc0000008u);
    CHECK(!NtAddAtom(atom_name, name_bytes, &atom));
    CHECK(atom >= 0xc000u && atom < 0xffffu);
    CHECK(!NtAddAtom(atom_lower, name_bytes, &dup) && dup == atom);
    CHECK(!NtFindAtom(atom_name, name_bytes, &found) && found == atom);
    CHECK(!NtDeleteAtom(atom));
    found = 0x1234;
    CHECK(!NtFindAtom(atom_lower, name_bytes, &found) && found == atom);
    CHECK(!NtDeleteAtom(dup));
    CHECK(NtFindAtom(atom_name, name_bytes, &found) == 0xc0000034u);
    CHECK(NtFindAtom(atom_lower, name_bytes, &found) == 0xc0000034u);
    CHECK(found == atom);
    CHECK(NtDeleteAtom(atom) == 0xc0000008u);
    CHECK(!NtAddAtom(atom_lower, name_bytes, &atom));
    CHECK(!NtDeleteAtom(atom));
    CHECK(NtFindAtom(atom_name, name_bytes, &found) == 0xc0000034u);
}

static void trace_control(void) {
    uint8_t in[16], out[16];
    for (U i = 0; i < sizeof(in); ++i) in[i] = (uint8_t)i;
    for (U i = 0; i < sizeof(out); ++i) out[i] = 0xa5;
    U ret = 0x11223344u;
    CHECK(NtTraceControl(0x18, 0, 0, 0, 0, 0) == 0xc000000du);
    CHECK(!NtTraceControl(0x18, 0, 0, 0, 0, &ret) && ret == 0);
    ret = 0x11223344u;
    CHECK(!NtTraceControl(0x18, 0, sizeof(in), 0, sizeof(out), &ret) && ret == 0);
    ret = 0x11223344u;
    CHECK(NtTraceControl(0x1d, (const void *)(H)1, 4, 0, 0, &ret) == 0xc0000005u);
    CHECK(ret == 0x11223344u);
    CHECK(NtTraceControl(0x18, (const void *)(H)1, 4, 0, 0, &ret) == 0xc0000005u);
    CHECK(NtTraceControl(0x18, 0, 0, (void *)(H)1, 4, &ret) == 0xc0000005u);
    CHECK(NtTraceControl(0x1d, 0, 0, 0, 0, &ret) == 0xc0000010u);
    CHECK(NtTraceControl(0x06, 0, 0, 0, 0, &ret) == 0xc0000010u);
    CHECK(NtTraceControl(0x2b, 0, 0, 0, 0, &ret) == 0xc0000010u);
    CHECK(NtTraceControl(0xffffffffu, 0, 0, 0, 0, &ret) == 0xc0000010u);
    CHECK(NtTraceControl(0x04, 0, 0, 0, 0, &ret) == 0xc0000002u);
    CHECK(ret == 0x11223344u);
    CHECK(!NtTraceControl(0x1e, in, sizeof(in), out, sizeof(out), &ret));
    CHECK(ret == 0);
    for (U i = 0; i < sizeof(out); ++i) CHECK(out[i] == 0xa5);
    CHECK(!NtTraceControl(0x01, in, sizeof(in), in, sizeof(in), &ret));
    CHECK(ret == 0);
    CHECK(!NtTraceControl(0x0f, in, sizeof(in), in, sizeof(in), &ret));
    CHECK(!NtTraceControl(0x2a, in, sizeof(in), in, sizeof(in), &ret));

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    *(guard - 1) = 0x5a;
    *(guard - 5) = 0x5a;
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtTraceControl(0x18, 0, 0, 0, 0, bad_ret) == 0xc0000005u);
    CHECK(*(guard - 1) == 0x5a);
    U *fits_ret = (U *)(guard - 4);
    CHECK(!NtTraceControl(0x18, 0, 0, 0, 0, fits_ret));
    CHECK(*fits_ret == 0 && *(guard - 5) == 0x5a);
    ret = 0x11223344u;
    CHECK(NtTraceControl(0x1e, guard - 2, 4, 0, 0, &ret) == 0xc0000005u);
    CHECK(ret == 0x11223344u);
    CHECK(NtTraceControl(0x1e, 0, 0, guard - 2, 4, &ret) == 0xc0000005u);
    CHECK(ret == 0x11223344u);
    free_pages(base);
}

static void trace_event(void) {
    uint8_t fields[16];
    for (U i = 0; i < sizeof(fields); ++i) fields[i] = 0xa5;
    CHECK(!NtTraceEvent(0, 0x500, sizeof(fields), fields));
    CHECK(!NtTraceEvent((H)0x1234, 0x700, sizeof(fields), fields));
    CHECK(!NtTraceEvent(0, 0x100, 0, 0));
    CHECK(NtTraceEvent(0, 0, sizeof(fields), fields) == 0xc000000du);
    CHECK(NtTraceEvent(0, 0x0a00, sizeof(fields), fields) == 0xc000000du);
    CHECK(NtTraceEvent(0, 0x0500, sizeof(fields), 0) == 0xc0000005u);
    CHECK(NtTraceEvent(0, 0x0500, sizeof(fields), (const void *)(H)1) == 0xc0000005u);
    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    CHECK(NtTraceEvent(0, 0x0500, 4, guard - 2) == 0xc0000005u);
    free_pages(base);
    for (U i = 0; i < sizeof(fields); ++i) CHECK(fields[i] == 0xa5);
}

static void stub_contracts(void) {
    CHECK(!NtTestAlert());
    CHECK(!NtIsUILanguageComitted());
    CHECK(NtQueryDebugFilterState(0, 0) == 0);
    CHECK(NtQueryDebugFilterState(0x33, 2) == 0);
    CHECK(NtQueryDebugFilterState(0xffffffffu, 0xffffffffu) == 0);
    CHECK(NtApphelpCacheControl(6, 0) == 0xc0000225u);
    CHECK(NtApphelpCacheControl(11, 0) == 0xc0000225u);
    CHECK(NtApphelpCacheControl(12, 0) == 0xc0000003u);
    CHECK(NtApphelpCacheControl(0xffffffffu, 0) == 0xc0000003u);
}

static void guard_object_queries(void) {
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    const U needed = sizeof(struct ObjectTypeInformation) + 12;
    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    uint8_t *fits = guard - needed;
    for (U i = 0; i < needed; ++i) fits[i] = 0xa5;
    U returned = 0;
    CHECK(!NtQueryObject(event, 2, fits, needed, &returned));
    CHECK(returned == needed);
    uint8_t *cross = guard - (needed - 2);
    for (U i = 0; i < 16; ++i) cross[i] = 0xa5;
    returned = 0xdeadbeefu;
    CHECK(NtQueryObject(event, 2, cross, needed, &returned) == 0xc0000005u);
    CHECK(returned == needed);
    for (U i = 0; i < 16; ++i) CHECK(cross[i] == 0xa5);

    uint8_t bytes[sizeof(struct ObjectTypeInformation) + 12];
    for (U i = 0; i < sizeof(bytes); ++i) bytes[i] = 0xa5;
    U *bad_len = (U *)(guard - 2);
    CHECK(NtQueryObject(event, 2, bytes, sizeof(bytes), bad_len) == 0xc0000005u);
    for (U i = 0; i < sizeof(bytes); ++i) CHECK(bytes[i] == 0xa5);

    H *handles = (H *)(guard - 8);
    handles[0] = event;
    CHECK(NtWaitForMultipleObjects(2, handles, 0, 0, 0) == 0xc0000005u);
    free_pages(base);
    CHECK(!NtClose(event));
}

static void guard_security_descriptor(void) {
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    void *base = 0;
    H bytes = 0x3000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &bytes, 0x3000, 4));
    CHECK(base && bytes >= 0x3000);
    uint8_t *page = (uint8_t *)base;
    void *guard_va = page + 0x1000;
    H guard_size = 0x1000;
    U old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard_va, &guard_size, 1, &old));

    uint8_t *sd = page;
    for (U i = 0; i < 0x20; ++i) sd[i] = 0;
    sd[0] = 1;
    sd[2] = 0x00;
    sd[3] = 0x80;
    sd[4] = 0x00;
    sd[5] = 0x20;
    uint8_t *owner = page + 0x2000;
    for (U i = 0; i < 8; ++i) owner[i] = 0;
    owner[0] = 1;
    CHECK(NtSetSecurityObject(event, 4, sd) == 0xc0000005u);

    uint8_t *tail = page + 0x1000 - 28;
    for (U i = 0; i < 28; ++i) tail[i] = 0;
    tail[0] = 1;
    tail[2] = 0x00;
    tail[3] = 0x80;
    tail[4] = 20;
    tail[20] = 1;
    CHECK(!NtSetSecurityObject(event, 4, tail));
    free_pages(base);
    CHECK(!NtClose(event));
}

static void set_virtual_memory_information(void) {
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    U flags = 0;
    struct MemoryRangeEntry range;
    range.address = (H)&flags;
    range.bytes = sizeof(flags);

    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, sizeof(flags)));
    CHECK(NtSetInformationVirtualMemory(0, 0, 1, &range, &flags, sizeof(flags)) ==
        0xc0000008u);
    CHECK(NtSetInformationVirtualMemory((H)0x7fffffff, 0, 1, &range, &flags,
        sizeof(flags)) == 0xc0000008u);
    CHECK(NtSetInformationVirtualMemory(event, 0, 1, &range, &flags, sizeof(flags)) ==
        0xc0000024u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 8, 1, &range, &flags, sizeof(flags)) ==
        0xc0000003u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0x7fffffff, 1, &range, &flags,
        sizeof(flags)) == 0xc0000003u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 8, 0, 0, 0, 0) == 0xc0000003u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 0, &range, &flags, sizeof(flags)) ==
        0xc000000du);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 0x1000000000000000ULL, 0,
        &flags, sizeof(flags)) == 0xc000000du);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, 0, &flags, sizeof(flags)) ==
        0xc0000005u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, (const void *)1, &flags,
        sizeof(flags)) == 0xc0000005u);

    range.bytes = 0;
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, sizeof(flags)) ==
        0xc000000du);
    range.address = 1;
    range.bytes = 1;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, sizeof(flags)));
    CHECK(NtSetInformationVirtualMemory((H)-1, 1, 1, &range, &flags, sizeof(flags)) ==
        0xc000000du);
    range.address = 0x00007ffffffefff8ULL;
    range.bytes = 16;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, sizeof(flags)));
    range.address = 0xffffffffffff0000ULL;
    range.bytes = 1;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, sizeof(flags)));
    range.address = (H)&flags;
    range.bytes = sizeof(flags);

    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &flags, 3) ==
        0xc0000004u);
    U extra[2] = {0, 0};
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, extra,
        sizeof(extra)) == 0xc0000004u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, 0, 4) ==
        0xc0000005u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, (void *)1, 4) ==
        0xc0000005u);
    U nz = 1;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, &nz, sizeof(nz)));

    U info[10] = {0};
    for (U cls = 1; cls < 8; ++cls) {
        U len = cls == 2 ? 40u : 4u;
        CHECK(NtSetInformationVirtualMemory((H)-1, cls, 1, &range, info, len) ==
            0xc0000002u);
    }
    CHECK(NtSetInformationVirtualMemory((H)-1, 1, 1, &range, info, 3) ==
        0xc0000004u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 2, 1, &range, info, 39) ==
        0xc0000004u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 1, 1, &range, 0, 4) ==
        0xc0000005u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 2, 1, &range, 0, 40) ==
        0xc0000005u);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, guard - 8, &flags,
        sizeof(flags)) == 0xc0000005u);
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 2, guard - 24, &flags,
        sizeof(flags)) == 0xc0000005u);
    struct MemoryRangeEntry *fit_entries =
        (struct MemoryRangeEntry *)(guard - sizeof(struct MemoryRangeEntry));
    fit_entries[0] = range;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, fit_entries, &flags,
        sizeof(flags)));
    CHECK(NtSetInformationVirtualMemory((H)-1, 0, 1, &range, guard - 2,
        sizeof(flags)) == 0xc0000005u);
    U *fit_flags = (U *)(guard - sizeof(U));
    *fit_flags = 0;
    CHECK(!NtSetInformationVirtualMemory((H)-1, 0, 1, &range, fit_flags,
        sizeof(flags)));
    CHECK(NtSetInformationVirtualMemory((H)-1, 1, 1, &range, fit_flags,
        sizeof(flags)) == 0xc0000002u);
    free_pages(base);

    CHECK(!NtClose(event));
}

static void set_system_information(void) {
    U value = 0;
    CHECK(NtSetSystemInformation(0x100, &value, sizeof(value)) == 0xc0000003u);
    CHECK(NtSetSystemInformation(0x100, 0, 0) == 0xc0000003u);
    CHECK(NtSetSystemInformation(0x7fffffff, (void *)1, 0xffffffffu) ==
        0xc0000003u);
    CHECK(NtSetSystemInformation(0, &value, sizeof(value)) == 0xc0000002u);
    CHECK(NtSetSystemInformation(9, &value, sizeof(value)) == 0xc0000002u);
    CHECK(NtSetSystemInformation(9, &value, 0) == 0xc0000004u);
    CHECK(NtSetSystemInformation(9, 0, 0) == 0xc0000004u);
    CHECK(NtSetSystemInformation(9, 0, sizeof(value)) == 0xc0000005u);
    CHECK(NtSetSystemInformation(9, (void *)1, sizeof(value)) == 0xc0000005u);
    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    U *fits = (U *)(guard - sizeof(U));
    *fits = 0;
    CHECK(NtSetSystemInformation(9, fits, sizeof(U)) == 0xc0000002u);
    CHECK(NtSetSystemInformation(9, guard - 2, sizeof(U)) == 0xc0000005u);
    CHECK(NtSetSystemInformation(9, base, 0xffffffffu) == 0xc0000005u);
    CHECK(NtSetSystemInformation(9, guard - 2, 0xffffffffu) == 0xc0000005u);
    free_pages(base);
}

static const uint8_t tok_sid_system[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const uint8_t tok_sid_everyone[] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
static const uint8_t tok_sid_authenticated[] = {1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0};
static const uint8_t tok_sid_admins[] = {
    1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
static const uint8_t tok_sid_stranger[] = {
    1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0};
static const uint8_t tok_sid_medium[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0};
static const uint8_t tok_sid_high[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0};
static const uint8_t tok_sid_bad_rev[] = {2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const uint8_t tok_sid_bad_count[] = {1, 16, 0, 0, 0, 0, 0, 5};

static void check_token_sid(H token, U cls, U header, const uint8_t *expected,
    U expected_len, U expected_attr, U has_attr) {
    U needed = 0;
    CHECK(NtQueryInformationToken(token, cls, 0, 0, &needed) == 0xc0000023u);
    CHECK(needed == header + expected_len);
    H out[16];
    for (U i = 0; i < 16; ++i) out[i] = 0xa5a5a5a5a5a5a5a5ULL;
    U returned = 0;
    CHECK(!NtQueryInformationToken(token, cls, out, needed, &returned));
    CHECK(returned == needed);
    CHECK(out[0] == (H)((uint8_t *)out + header));
    if (has_attr) CHECK(out[1] == (H)expected_attr);
    const uint8_t *sid = (const uint8_t *)out + header;
    for (U i = 0; i < expected_len; ++i) CHECK(sid[i] == expected[i]);
    for (U i = needed; i < sizeof(out); ++i)
        CHECK(((const uint8_t *)out)[i] == 0xa5);
}

static void set_token_information(void) {
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    H token = 0, read_token = 0, dup = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 0x02000000, 0, &token) && token);
    CHECK(!NtOpenProcessTokenEx((H)-1, 8, 0, &read_token) && read_token);

    check_token_sid(token, 4, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);
    check_token_sid(token, 5, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);
    check_token_sid(token, 25, 16, tok_sid_medium, (U)sizeof(tok_sid_medium),
        0x60, 1);

    H sid_ptr = (H)tok_sid_system;
    U dummy = 0;
    CHECK(NtSetInformationToken(0, 4, &sid_ptr, sizeof(sid_ptr)) == 0xc0000008u);
    CHECK(NtSetInformationToken((H)0x7fffffff, 4, &sid_ptr, sizeof(sid_ptr)) ==
        0xc0000008u);
    CHECK(NtSetInformationToken(event, 4, &sid_ptr, sizeof(sid_ptr)) ==
        0xc0000024u);
    CHECK(NtSetInformationToken(token, 0, &dummy, sizeof(dummy)) == 0xc0000003u);
    CHECK(NtSetInformationToken(token, 0x100, &dummy, sizeof(dummy)) ==
        0xc0000003u);

    CHECK(NtSetInformationToken(token, 4, &sid_ptr, sizeof(sid_ptr) - 1) ==
        0xc0000004u);
    CHECK(NtSetInformationToken(token, 4, 0, sizeof(sid_ptr)) == 0xc0000005u);
    CHECK(NtSetInformationToken(token, 4, (const void *)1, sizeof(sid_ptr)) ==
        0xc0000005u);
    CHECK(NtSetInformationToken(read_token, 4, &sid_ptr, sizeof(sid_ptr)) ==
        0xc0000022u);
    H bad_ptr = 0;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000078u);
    bad_ptr = 1;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000005u);
    bad_ptr = (H)tok_sid_bad_rev;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000078u);
    bad_ptr = (H)tok_sid_bad_count;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000078u);
    bad_ptr = (H)tok_sid_stranger;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc000005au);
    bad_ptr = (H)tok_sid_everyone;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc000005au);
    bad_ptr = (H)tok_sid_authenticated;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc000005au);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    CHECK(NtSetInformationToken(token, 4, (const void *)(guard - 4),
        sizeof(sid_ptr)) == 0xc0000005u);
    uint8_t *trunc_sid = guard - 8;
    trunc_sid[0] = 1;
    trunc_sid[1] = 2;
    for (U i = 2; i < 8; ++i) trunc_sid[i] = 0;
    trunc_sid[7] = 5;
    bad_ptr = (H)trunc_sid;
    CHECK(NtSetInformationToken(token, 4, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000005u);

    H admin_ptr = (H)tok_sid_admins;
    CHECK(!NtSetInformationToken(token, 4, &admin_ptr, sizeof(admin_ptr)));
    check_token_sid(token, 4, 8, tok_sid_admins, (U)sizeof(tok_sid_admins), 0, 0);
    CHECK(!NtSetInformationToken(token, 4, &sid_ptr, sizeof(sid_ptr)));
    check_token_sid(token, 4, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);

    CHECK(NtSetInformationToken(token, 5, &sid_ptr, sizeof(sid_ptr) - 1) ==
        0xc0000004u);
    CHECK(NtSetInformationToken(token, 5, 0, sizeof(sid_ptr)) == 0xc0000005u);
    CHECK(NtSetInformationToken(read_token, 5, &sid_ptr, sizeof(sid_ptr)) ==
        0xc0000022u);
    bad_ptr = (H)tok_sid_stranger;
    CHECK(NtSetInformationToken(token, 5, &bad_ptr, sizeof(bad_ptr)) ==
        0xc000005bu);
    bad_ptr = 0;
    CHECK(NtSetInformationToken(token, 5, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000078u);
    bad_ptr = (H)trunc_sid;
    CHECK(NtSetInformationToken(token, 5, &bad_ptr, sizeof(bad_ptr)) ==
        0xc0000005u);
    CHECK(!NtSetInformationToken(token, 5, &admin_ptr, sizeof(admin_ptr)));
    check_token_sid(token, 5, 8, tok_sid_admins, (U)sizeof(tok_sid_admins), 0, 0);
    CHECK(!NtSetInformationToken(token, 5, &sid_ptr, sizeof(sid_ptr)));
    check_token_sid(token, 5, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);

    uint8_t policy[30];
    uint8_t got_policy[30];
    U plen = 0;
    for (U i = 0; i < sizeof(policy); ++i) policy[i] = (uint8_t)(i + 1);
    CHECK(!NtSetInformationToken(token, 16, 0, 0));
    CHECK(NtSetInformationToken(token, 16, 0, sizeof(policy)) == 0xc0000005u);
    CHECK(NtSetInformationToken(token, 16, (const void *)1, sizeof(policy)) ==
        0xc0000005u);
    CHECK(NtSetInformationToken(token, 16, (const void *)(guard - 4),
        sizeof(policy)) == 0xc0000005u);
    CHECK(NtSetInformationToken(read_token, 16, policy, sizeof(policy)) ==
        0xc0000022u);
    CHECK(!NtSetInformationToken(token, 16, policy, sizeof(policy)));
    CHECK(!NtQueryInformationToken(token, 16, got_policy, sizeof(got_policy), &plen) &&
        plen == sizeof(policy) && got_policy[0] == 1 && got_policy[29] == 30);
    CHECK(!NtSetInformationToken(token, 16, 0, 0));

    struct MandatoryLabel label;
    label.sid = (H)tok_sid_high;
    label.attributes = 0x20;
    label.padding = 0;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label) - 1) ==
        0xc0000004u);
    CHECK(NtSetInformationToken(token, 25, 0, sizeof(label)) == 0xc0000005u);
    CHECK(NtSetInformationToken(token, 25, (const void *)1, sizeof(label)) ==
        0xc0000005u);
    CHECK(NtSetInformationToken(read_token, 25, &label, sizeof(label)) ==
        0xc0000022u);
    label.sid = 0;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000078u);
    label.sid = 1;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000005u);
    label.sid = (H)tok_sid_bad_rev;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000078u);
    label.sid = (H)tok_sid_bad_count;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000078u);
    label.sid = (H)tok_sid_system;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000078u);
    label.sid = (H)tok_sid_admins;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000078u);
    label.sid = (H)trunc_sid;
    label.attributes = 0x60;
    CHECK(NtSetInformationToken(token, 25, &label, sizeof(label)) == 0xc0000005u);

    label.sid = (H)tok_sid_high;
    label.attributes = 0x20;
    label.padding = 0;
    CHECK(!NtSetInformationToken(token, 25, &label, sizeof(label)));
    check_token_sid(token, 25, 16, tok_sid_high, (U)sizeof(tok_sid_high), 0x20, 1);

    struct MandatoryLabel *fit_label =
        (struct MandatoryLabel *)(guard - sizeof(struct MandatoryLabel));
    fit_label->sid = (H)tok_sid_high;
    fit_label->attributes = 0x60;
    fit_label->padding = 0;
    CHECK(!NtSetInformationToken(token, 25, fit_label, sizeof(*fit_label)));
    label.sid = (H)tok_sid_medium;
    label.attributes = 0x60;
    CHECK(!NtSetInformationToken(token, 25, &label, sizeof(label)));
    check_token_sid(token, 25, 16, tok_sid_medium, (U)sizeof(tok_sid_medium),
        0x60, 1);

    label.sid = (H)tok_sid_high;
    label.attributes = 0x20;
    CHECK(!NtSetInformationToken(token, 4, &admin_ptr, sizeof(admin_ptr)));
    CHECK(!NtSetInformationToken(token, 5, &admin_ptr, sizeof(admin_ptr)));
    CHECK(!NtSetInformationToken(token, 25, &label, sizeof(label)));
    CHECK(!NtDuplicateToken(token, 0, 0, 0, 1, &dup) && dup);
    check_token_sid(dup, 4, 8, tok_sid_admins, (U)sizeof(tok_sid_admins), 0, 0);
    check_token_sid(dup, 5, 8, tok_sid_admins, (U)sizeof(tok_sid_admins), 0, 0);
    check_token_sid(dup, 25, 16, tok_sid_high, (U)sizeof(tok_sid_high), 0x20, 1);

    label.sid = (H)tok_sid_medium;
    label.attributes = 0x60;
    CHECK(!NtSetInformationToken(token, 4, &sid_ptr, sizeof(sid_ptr)));
    CHECK(!NtSetInformationToken(token, 5, &sid_ptr, sizeof(sid_ptr)));
    CHECK(!NtSetInformationToken(token, 25, &label, sizeof(label)));
    check_token_sid(token, 4, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);
    check_token_sid(token, 5, 8, tok_sid_system, (U)sizeof(tok_sid_system), 0, 0);
    check_token_sid(token, 25, 16, tok_sid_medium, (U)sizeof(tok_sid_medium),
        0x60, 1);
    check_token_sid(dup, 4, 8, tok_sid_admins, (U)sizeof(tok_sid_admins), 0, 0);

    free_pages(base);
    CHECK(!NtClose(dup));
    CHECK(!NtClose(read_token));
    CHECK(!NtClose(token));
    CHECK(NtSetInformationToken(token, 4, &sid_ptr, sizeof(sid_ptr)) ==
        0xc0000008u);
    CHECK(!NtClose(event));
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

static void wait_multiple_zero(void) {
    H held = 0, held2 = 0, ready = 0;
    CHECK(!NtCreateEvent(&held, 0x1f0003, 0, 1, 0));
    CHECK(!NtCreateEvent(&held2, 0x1f0003, 0, 1, 0));
    CHECK(!NtCreateEvent(&ready, 0x1f0003, 0, 1, 1));
    const int64_t zero = 0;
    H blocked[2] = {held, held2};
    CHECK(NtWaitForMultipleObjects(2, blocked, 0, 0, &zero) == 0x102u);
    CHECK(NtWaitForMultipleObjects(2, blocked, 1, 0, &zero) == 0x102u);
    H pair[2] = {held, ready};
    CHECK(NtWaitForMultipleObjects(2, pair, 1, 0, &zero) == 1u);
    CHECK(NtWaitForMultipleObjects(2, pair, 1, 0, &zero) == 0x102u);
    CHECK(NtWaitForMultipleObjects(2, pair, 0, 0, &zero) == 0x102u);
    CHECK(!NtClose(held) && !NtClose(held2) && !NtClose(ready));
}


static void put_u16(uint8_t *p, U v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_u32(uint8_t *p, U v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static U get_u16(const uint8_t *p) {
    return (U)p[0] | ((U)p[1] << 8);
}

static U get_u32(const uint8_t *p) {
    return (U)p[0] | ((U)p[1] << 8) | ((U)p[2] << 16) | ((U)p[3] << 24);
}

static void copy_bytes(uint8_t *dst, const uint8_t *src, U n) {
    for (U i = 0; i < n; ++i) dst[i] = src[i];
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, U n) {
    for (U i = 0; i < n; ++i)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void fill_bytes(uint8_t *p, U n, uint8_t value) {
    for (U i = 0; i < n; ++i) p[i] = value;
}

static U put_ace(uint8_t *p, uint8_t type, uint8_t flags, U mask,
    const uint8_t *sid, U sid_len) {
    const U size = 8 + sid_len;
    p[0] = type;
    p[1] = flags;
    put_u16(p + 2, size);
    put_u32(p + 4, mask);
    copy_bytes(p + 8, sid, sid_len);
    return size;
}

static uint8_t *make_acl_one_ace(uint8_t *p, U mask, const uint8_t *sid, U sid_len) {
    const U size = 8 + 8 + sid_len;
    fill_bytes(p, size, 0);
    p[0] = 2;
    put_u16(p + 2, size);
    put_u16(p + 4, 1);
    put_ace(p + 8, 0, 0, mask, sid, sid_len);
    return p + size;
}

static void security_object_contracts(void) {
    uint8_t stored[128];
    fill_bytes(stored, (U)sizeof(stored), 0);
    stored[0] = 1;
    put_u16(stored + 2, 0x8014u);
    put_u32(stored + 4, 20);
    put_u32(stored + 8, 36);
    put_u32(stored + 12, 48);
    put_u32(stored + 16, 96);
    copy_bytes(stored + 20, tok_sid_admins, (U)sizeof(tok_sid_admins));
    copy_bytes(stored + 36, tok_sid_authenticated, (U)sizeof(tok_sid_authenticated));
    stored[48] = 2;
    put_u16(stored + 50, 48);
    put_u16(stored + 52, 2);
    put_ace(stored + 56, 0x11, 0, 1, tok_sid_medium, (U)sizeof(tok_sid_medium));
    put_ace(stored + 76, 0x12, 0, 0x10000000u, tok_sid_system, (U)sizeof(tok_sid_system));
    stored[96] = 2;
    put_u16(stored + 98, 28);
    put_u16(stored + 100, 1);
    put_ace(stored + 104, 0, 0, 0x10000000u, tok_sid_system, (U)sizeof(tok_sid_system));

    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    CHECK(!NtSetSecurityObject(event, 0x0fu, stored));

    uint8_t out[256];
    U needed = 0;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 1, out, (U)sizeof(out), &needed));
    CHECK(needed == 36 && out[0] == 1 && get_u16(out + 2) == 0x8000u);
    CHECK(get_u32(out + 4) == 20 && get_u32(out + 8) == 0 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 0);
    CHECK(bytes_equal(out + 20, tok_sid_admins, (U)sizeof(tok_sid_admins)));
    CHECK(out[36] == 0xa5);

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 2, out, (U)sizeof(out), &needed));
    CHECK(needed == 32 && out[0] == 1 && get_u16(out + 2) == 0x8000u);
    CHECK(get_u32(out + 4) == 0 && get_u32(out + 8) == 20 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 0);
    CHECK(bytes_equal(out + 20, tok_sid_authenticated,
        (U)sizeof(tok_sid_authenticated)));
    CHECK(out[32] == 0xa5);

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 4, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && out[0] == 1 && get_u16(out + 2) == 0x8004u);
    CHECK(get_u32(out + 4) == 0 && get_u32(out + 8) == 0 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 20);
    CHECK(bytes_equal(out + 20, stored + 96, 28));
    CHECK(out[48] == 0xa5);

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 0x10u, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && out[0] == 1 && get_u16(out + 2) == 0x8010u);
    CHECK(get_u32(out + 4) == 0 && get_u32(out + 8) == 0 &&
        get_u32(out + 12) == 20 && get_u32(out + 16) == 0);
    CHECK(out[20] == 2 && get_u16(out + 22) == 28 && get_u16(out + 24) == 1);
    CHECK(out[28] == 0x11 && out[29] == 0 && get_u16(out + 30) == 20 &&
        get_u32(out + 32) == 1);
    CHECK(bytes_equal(out + 36, tok_sid_medium, (U)sizeof(tok_sid_medium)));

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 0x20u, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && out[0] == 1 && get_u16(out + 2) == 0x8010u &&
        get_u32(out + 12) == 20);
    CHECK(out[20] == 2 && get_u16(out + 22) == 28 && get_u16(out + 24) == 1);
    CHECK(out[28] == 0x12 && get_u16(out + 30) == 20 &&
        get_u32(out + 32) == 0x10000000u);
    CHECK(bytes_equal(out + 36, tok_sid_system, (U)sizeof(tok_sid_system)));

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event, 7, out, (U)sizeof(out), &needed));
    CHECK(needed == 76 && out[0] == 1 && get_u16(out + 2) == 0x8004u);
    CHECK(get_u32(out + 4) == 20 && get_u32(out + 8) == 36 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 48);
    CHECK(bytes_equal(out + 20, tok_sid_admins, (U)sizeof(tok_sid_admins)));
    CHECK(bytes_equal(out + 36, tok_sid_authenticated,
        (U)sizeof(tok_sid_authenticated)));
    CHECK(bytes_equal(out + 48, stored + 96, 28));
    CHECK(out[76] == 0xa5);

    U saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(event, 8, out, (U)sizeof(out), &saved_needed) ==
        0xc0000022u);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);

    H event_sec = 0;
    CHECK(!NtCreateEvent(&event_sec, 0x011f0003u, 0, 1, 0));
    CHECK(!NtSetSecurityObject(event_sec, 0x0fu, stored));
    saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(event_sec, 8, out, (U)sizeof(out), &saved_needed) ==
        0xc0000061u);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);

    H privilege_token = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 0x02000000, 0, &privilege_token));
    U enable_sec[4] = {1, 8, 0, 2};
    U disable_sec[4] = {1, 8, 0, 0};
    CHECK(!NtAdjustPrivilegesToken(privilege_token, 0, enable_sec, 0, 0, 0));

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event_sec, 8, out, (U)sizeof(out), &needed));
    CHECK(needed == 68 && get_u16(out + 2) == 0x8010u && get_u32(out + 12) == 20);
    CHECK(bytes_equal(out + 20, stored + 48, 48));

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event_sec, 0x10000u, out, (U)sizeof(out), &needed));
    CHECK(needed == 124 && bytes_equal(out, stored, 124));

    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(event_sec, 0xF00101FFu, out, (U)sizeof(out), &needed));
    CHECK(needed == 124 && bytes_equal(out, stored, 124));

    U disable_audit[4] = {1, 21, 0, 0};
    U enable_audit[4] = {1, 21, 0, 2};
    CHECK(!NtAdjustPrivilegesToken(privilege_token, 0, disable_audit, 0, 0, 0));
    static const uint16_t audit_name[] = {'S', 'e', 'c', 0};
    struct UnicodeString audit_us = {6, 8, 0, (H)audit_name};
    CHECK(NtCloseObjectAuditAlarm(&audit_us, 0x1234, 1) == 0xc0000061u);
    CHECK(NtCloseObjectAuditAlarm(0, 0, 1) == 0xc0000061u);
    CHECK(!NtAdjustPrivilegesToken(privilege_token, 0, enable_audit, 0, 0, 0));
    CHECK(!NtCloseObjectAuditAlarm(&audit_us, 0x1234, 1));
    CHECK(!NtCloseObjectAuditAlarm(0, 0, 0));
    CHECK(NtCloseObjectAuditAlarm(0, 0, 1) == 0xc0000005u);
    CHECK(NtCloseObjectAuditAlarm((const void *)1, 0, 1) == 0xc0000005u);
    struct UnicodeString bad_us = {2, 2, 0, 0};
    CHECK(NtCloseObjectAuditAlarm(&bad_us, 0, 1) == 0xc0000005u);
    bad_us.buffer = 1;
    CHECK(NtCloseObjectAuditAlarm(&bad_us, 0, 1) == 0xc0000005u);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    struct UnicodeString *guard_us_exact = (struct UnicodeString *)(guard - sizeof(struct UnicodeString));
    guard_us_exact->length = 0;
    guard_us_exact->capacity = 0;
    guard_us_exact->padding = 0;
    guard_us_exact->buffer = 0;
    CHECK(!NtCloseObjectAuditAlarm(guard_us_exact, 0, 1));
    struct UnicodeString *guard_us = (struct UnicodeString *)(guard - 32);
    guard_us->length = 2;
    guard_us->capacity = 2;
    guard_us->padding = 0;
    guard_us->buffer = (H)(guard - 2);
    guard[-2] = 'S';
    guard[-1] = 0;
    CHECK(!NtCloseObjectAuditAlarm(guard_us, 0, 1));
    guard_us->buffer = (H)(guard - 1);
    CHECK(NtCloseObjectAuditAlarm(guard_us, 0, 1) == 0xc0000005u);
    CHECK(NtCloseObjectAuditAlarm((const void *)(guard - 14), 0, 1) == 0xc0000005u);

    H denied = 0;
    CHECK(!NtCreateEvent(&denied, 0x00100000, 0, 1, 0));
    saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(denied, 4, out, (U)sizeof(out), &saved_needed) ==
        0xc0000022u);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);
    H readonly = 0;
    CHECK(!NtCreateEvent(&readonly, 0x00020000, 0, 1, 0));
    CHECK(!NtQuerySecurityObject(readonly, 4, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && get_u16(out + 2) == 0x8004u);

    H gen = 0;
    CHECK(!NtCreateEvent(&gen, 0x1f0003, 0, 1, 0));
    CHECK(NtSetSecurityObject(gen, 0x200u, stored) == 0xc000000du);
    CHECK(NtSetSecurityObject(gen, 0x01000000u, (const void *)1) == 0xc000000du);
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 0, out, (U)sizeof(out), &needed));
    CHECK(needed == 20 && out[0] == 1 && get_u16(out + 2) == 0x8000u);
    CHECK(get_u32(out + 4) == 0 && get_u32(out + 8) == 0 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 0);
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 1, out, (U)sizeof(out), &needed));
    CHECK(needed == 32 && get_u16(out + 2) == 0x8000u && get_u32(out + 4) == 20);
    CHECK(bytes_equal(out + 20, tok_sid_system, (U)sizeof(tok_sid_system)));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 2, out, (U)sizeof(out), &needed));
    CHECK(needed == 32 && get_u16(out + 2) == 0x8000u && get_u32(out + 8) == 20);
    CHECK(bytes_equal(out + 20, tok_sid_system, (U)sizeof(tok_sid_system)));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 7, out, (U)sizeof(out), &needed));
    CHECK(needed == 72 && out[0] == 1 && get_u16(out + 2) == 0x8004u);
    CHECK(get_u32(out + 4) == 20 && get_u32(out + 8) == 32 &&
        get_u32(out + 12) == 0 && get_u32(out + 16) == 44);
    CHECK(bytes_equal(out + 20, tok_sid_system, (U)sizeof(tok_sid_system)));
    CHECK(bytes_equal(out + 32, tok_sid_system, (U)sizeof(tok_sid_system)));
    CHECK(out[44] == 2 && get_u16(out + 46) == 28 && get_u16(out + 48) == 1);
    CHECK(out[52] == 0 && out[53] == 0 && get_u16(out + 54) == 20 &&
        get_u32(out + 56) == 0x001f01ffu);
    CHECK(bytes_equal(out + 60, tok_sid_system, (U)sizeof(tok_sid_system)));

    saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(gen, 0x10u, out, (U)sizeof(out), &saved_needed) ==
        0xc00000bbu);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);
    CHECK(NtQuerySecurityObject(gen, 0x20u, out, (U)sizeof(out), &saved_needed) ==
        0xc00000bbu);
    CHECK(NtQuerySecurityObject(gen, 0x200u, out, (U)sizeof(out), &saved_needed) ==
        0xc000000du);
    CHECK(NtQuerySecurityObject(gen, 0x01000000u, out, (U)sizeof(out), &saved_needed) ==
        0xc000000du);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 0x80000001u, out, (U)sizeof(out), &needed));
    CHECK(needed == 32 && bytes_equal(out + 20, tok_sid_system,
        (U)sizeof(tok_sid_system)));

    saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(0, 1, out, (U)sizeof(out), &saved_needed) ==
        0xc0000008u);
    CHECK(NtQuerySecurityObject((H)0x7fffffff, 1, out, (U)sizeof(out), &saved_needed) ==
        0xc0000008u);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);

    needed = 0;
    CHECK(NtQuerySecurityObject(gen, 1, 0, 0, &needed) == 0xc0000023u && needed == 32);
    saved_needed = 0;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(gen, 1, out, 31, &saved_needed) == 0xc0000023u);
    CHECK(saved_needed == 32 && out[0] == 0xa5 && out[31] == 0xa5);
    saved_needed = 0x12345678u;
    CHECK(NtQuerySecurityObject(gen, 1, out, 32, &saved_needed) == 0);
    CHECK(saved_needed == 32 && out[0] == 1 && get_u32(out + 4) == 20);
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(gen, 1, out, (U)sizeof(out), 0));
    CHECK(out[0] == 1 && get_u32(out + 4) == 20);

    U *fit_needed = (U *)(guard - sizeof(U));
    *fit_needed = 0;
    CHECK(NtQuerySecurityObject(gen, 1, 0, 0, fit_needed) == 0xc0000023u);
    CHECK(*fit_needed == 32);
    uint8_t *fit_sd = guard - 32;
    fill_bytes(fit_sd, 32, 0xa5);
    U guard_needed = 0;
    CHECK(!NtQuerySecurityObject(gen, 1, fit_sd, 32, &guard_needed));
    CHECK(guard_needed == 32 && fit_sd[0] == 1 && get_u16(fit_sd + 2) == 0x8000u);
    fill_bytes(guard - 16, 16, 0xa5);
    saved_needed = 0x12345678u;
    CHECK(NtQuerySecurityObject(gen, 1, guard - 16, 32, &saved_needed) == 0xc0000005u);
    CHECK(saved_needed == 0x12345678u && guard[-16] == 0xa5 && guard[-1] == 0xa5);
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(gen, 1, out, (U)sizeof(out), (U *)(guard - 2)) ==
        0xc0000005u);
    CHECK(out[0] == 0xa5);
    free_pages(base);
    CHECK(!NtClose(gen) && !NtClose(readonly) && !NtClose(denied));
    CHECK(!NtClose(event) && !NtClose(event_sec));

    H token = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 0x02000000, 0, &token));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(token, 0x10u, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && get_u16(out + 2) == 0x8010u && get_u32(out + 12) == 20);
    CHECK(out[20] == 2 && get_u16(out + 22) == 28 && get_u16(out + 24) == 1);
    CHECK(out[28] == 0x11 && get_u16(out + 30) == 20 && get_u32(out + 32) == 1);
    CHECK(bytes_equal(out + 36, tok_sid_medium, (U)sizeof(tok_sid_medium)));

    uint8_t custom_acl[28];
    make_acl_one_ace(custom_acl, 0x10000000u, tok_sid_authenticated,
        (U)sizeof(tok_sid_authenticated));
    H acl_ptr = (H)custom_acl;
    CHECK(!NtSetInformationToken(token, 6, &acl_ptr, sizeof(acl_ptr)));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(token, 4, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && get_u16(out + 2) == 0x8004u && get_u32(out + 16) == 20);
    CHECK(bytes_equal(out + 20, custom_acl, 28));
    H null_acl = 0;
    CHECK(!NtSetInformationToken(token, 6, &null_acl, sizeof(null_acl)));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(token, 4, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && get_u16(out + 2) == 0x8004u && get_u32(out + 16) == 20);
    CHECK(out[20] == 2 && get_u16(out + 22) == 28 && get_u16(out + 24) == 1);
    CHECK(out[28] == 0 && out[29] == 0 && get_u16(out + 30) == 20 &&
        get_u32(out + 32) == 0x000f01ffu);
    CHECK(bytes_equal(out + 36, tok_sid_system, (U)sizeof(tok_sid_system)));

    H admins_ptr = (H)tok_sid_admins;
    CHECK(!NtSetInformationToken(token, 4, &admins_ptr, sizeof(admins_ptr)));
    CHECK(!NtSetInformationToken(token, 5, &admins_ptr, sizeof(admins_ptr)));
    CHECK(!NtQuerySecurityObject(token, 1, out, (U)sizeof(out), &needed));
    CHECK(needed == 36 && bytes_equal(out + 20, tok_sid_admins,
        (U)sizeof(tok_sid_admins)));
    CHECK(!NtQuerySecurityObject(token, 2, out, (U)sizeof(out), &needed));
    CHECK(needed == 36 && bytes_equal(out + 20, tok_sid_admins,
        (U)sizeof(tok_sid_admins)));
    H system_ptr = (H)tok_sid_system;
    CHECK(!NtSetInformationToken(token, 4, &system_ptr, sizeof(system_ptr)));
    CHECK(!NtSetInformationToken(token, 5, &system_ptr, sizeof(system_ptr)));

    struct MandatoryLabel token_label = {(H)tok_sid_high, 0x20, 0};
    CHECK(!NtSetInformationToken(token, 25, &token_label, sizeof(token_label)));
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(!NtQuerySecurityObject(token, 0x10u, out, (U)sizeof(out), &needed));
    CHECK(needed == 48 && get_u16(out + 2) == 0x8010u &&
        bytes_equal(out + 36, tok_sid_high, (U)sizeof(tok_sid_high)));
    token_label.sid = (H)tok_sid_medium;
    token_label.attributes = 0x60;
    CHECK(!NtSetInformationToken(token, 25, &token_label, sizeof(token_label)));

    H query_only = 0;
    CHECK(!NtOpenProcessTokenEx((H)-1, 8, 0, &query_only));
    saved_needed = 0x12345678u;
    fill_bytes(out, (U)sizeof(out), 0xa5);
    CHECK(NtQuerySecurityObject(query_only, 1, out, (U)sizeof(out), &saved_needed) ==
        0xc0000022u);
    CHECK(saved_needed == 0x12345678u && out[0] == 0xa5);
    CHECK(!NtClose(query_only));

    CHECK(!NtAdjustPrivilegesToken(privilege_token, 0, disable_sec, 0, 0, 0));
    CHECK(!NtClose(privilege_token));
    CHECK(!NtClose(token));
}

void Entry(void) {
    wait_multiple_zero();
    query_object_type();
    query_thread_last();
    query_system_policy();
    guard_system_policy();
    guard_atoms();
    delete_atoms();
    trace_control();
    trace_event();
    stub_contracts();
    guard_object_queries();
    guard_security_descriptor();
    set_virtual_memory_information();
    set_system_information();
    set_token_information();
    security_object_contracts();
    unaligned_ldapr();
    PASS("NtQueryObject NtQueryInformationThread NtQuerySystemInformation");
}
