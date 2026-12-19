#include "guest.h"

typedef struct {
    U data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} Guid;
typedef struct { Guid type_id; } WnfTypeId;
typedef struct {
    H id;
    H name;
    U stamp;
    U size;
    U mask;
    WnfTypeId type;
    U offset;
    U data;
    U guard;
} Delivery;
_Static_assert(sizeof(WnfTypeId) == 16, "WNF type GUID");
_Static_assert(sizeof(Delivery) == 56, "WNF delivery with payload and guard");

NT(NtCreateWnfStateName, 0x00d4, H *, U, U, unsigned char, const WnfTypeId *, U, const void *)
NT(NtDeleteWnfStateName, 0x00e1, const H *)
NT(NtDeleteWnfStateData, 0x00e0, const H *, const void *)
NT(NtQueryWnfStateData, 0x0170, const H *, const WnfTypeId *, const void *, U *, void *, U *)
NT(NtQueryWnfStateNameInformation, 0x0171, const H *, U, const void *, void *, U)
NT(NtUpdateWnfStateData, 0x01e1, const H *, const void *, U, const WnfTypeId *, const void *, U, U)
NT(NtCreateEvent, 0x0048, H *, U, const void *, U, unsigned char)
NT(NtSetWnfProcessNotificationEvent, 0x01c5, H)
NT(NtSubscribeWnfStateChange, 0x01cd, const H *, U, U, H *)
NT(NtUnsubscribeWnfStateChange, 0x01e0, const H *)
NT(NtGetCompleteWnfStateSubscription, 0x00fa, const H *, const H *, U, U, Delivery *, U)
NT(NtWaitForSingleObject, 0x0004, H, unsigned char, const int64_t *)
NT(NtAllocateVirtualMemory, 0x0018, H, void **, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, void **, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001e, H, void **, H *, U)

static const H rpc_state = 0x07851e3fa3bc0875ULL;
static const WnfTypeId type = {{0x12345678, 0x9abc, 0xdef0, {1, 2, 3, 4, 5, 6, 7, 8}}};
static const WnfTypeId other_type = {{0x12345678, 0x9abc, 0xdef0, {1, 2, 3, 4, 5, 6, 7, 9}}};
static const U payload = 0x65af7368;
static const U replacement = 0x99887766;
static const U readonly_count = sizeof(U);

static void check_value(const H *name, const WnfTypeId *id, U change, U expected) {
    U stamp = 99, size = 8;
    U output[2] = {0xdeadbeef, 0xfeedface};
    CHECK(!NtQueryWnfStateData(name, id, 0, &stamp, output, &size));
    CHECK(stamp == change && size == 4 && output[0] == expected && output[1] == 0xfeedface);
}

static void query_errors(const H *name) {
    U stamp = 99, size = 4, output = 0xdeadbeef;
    CHECK(NtQueryWnfStateData(0, &type, 0, &stamp, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData((const H *)1, &type, 0, &stamp, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, (const WnfTypeId *)1, 0, &stamp, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &other_type, 0, &stamp, &output, &size) == 0xc00000bbu);
    CHECK(NtQueryWnfStateData(name, &type, 0, 0, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, (U *)1, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, (U *)&readonly_count, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, &output, 0) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, &output, (U *)1) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, &output, (U *)&readonly_count) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, 0, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, (void *)1, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, (void *)&readonly_count, &size) == 0xc0000005u);
    U session = 0;
    const U sid[3] = {0x101, 0x01000000, 0};
    CHECK(NtQueryWnfStateData(name, &type, &session, &stamp, &output, &size) == 0xc00000bbu);
    CHECK(NtQueryWnfStateData(name, &type, sid, &stamp, &output, &size) == 0xc00000bbu);
    CHECK(NtQueryWnfStateData(name, &type, (const void *)(H)-1, &stamp, &output, &size) == 0xc00000bbu);
    CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef && readonly_count == 4);
    check_value(name, &type, 1, payload);

    size = 3;
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, &output, &size) == 0xc0000023u);
    CHECK(size == 4 && stamp == 1 && output == 0xdeadbeef);
    size = 0;
    stamp = 99;
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, 0, &size) == 0xc0000023u);
    CHECK(size == 4 && stamp == 1);
    check_value(name, &type, 1, payload);
}

static void update_errors(const H *name) {
    CHECK(NtUpdateWnfStateData(0, &replacement, 4, &type, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData((const H *)1, &replacement, 4, &type, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, 0, 4, &type, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, (const void *)1, 4, &type, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, (const WnfTypeId *)1, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &other_type, 0, 1, 1) == 0xc00000bbu);
    CHECK(NtUpdateWnfStateData(name, &replacement, 5, &type, 0, 1, 1) == 0xc000000du);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4097, &type, 0, 1, 1) == 0xc000000du);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &type, 0, 0, 1) == 0xc0000001u);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &type, 0, 2, 0x100) == 0xc0000001u);
    CHECK(NtUpdateWnfStateData(name, 0, 0, &type, 0, 0, 1) == 0xc0000001u);
    U session = 0;
    const U sid[3] = {0x101, 0x01000000, 0};
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &type, &session, 1, 1) == 0xc00000bbu);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &type, sid, 1, 1) == 0xc00000bbu);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, &type, (const void *)(H)-1, 1, 1) == 0xc00000bbu);
    check_value(name, &type, 1, payload);
}

static void boundary_errors(const H *name) {
    void *memory = 0;
    H bytes = 0x20000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &memory, 0, &bytes, 0x3000, 4));
    void *guard = (uint8_t *)memory + 0x10000;
    bytes = 0x10000;
    U old;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard, &bytes, 1, &old));
    const void *crossed = (uint8_t *)guard - 2;
    const WnfTypeId *crossed_type = (const WnfTypeId *)((uint8_t *)guard - 8);
    U stamp = 99, size = 4, output = 0xdeadbeef;
    CHECK(NtQueryWnfStateData((const H *)crossed, &type, 0, &stamp, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, crossed_type, 0, &stamp, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, (U *)crossed, &output, &size) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, &output, (U *)crossed) == 0xc0000005u);
    CHECK(NtQueryWnfStateData(name, &type, 0, &stamp, (void *)crossed, &size) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, crossed, 4, &type, 0, 1, 1) == 0xc0000005u);
    CHECK(NtUpdateWnfStateData(name, &replacement, 4, crossed_type, 0, 1, 1) == 0xc0000005u);
    CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef);
    check_value(name, &type, 1, payload);
    bytes = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &memory, &bytes, 0x8000));
}

#ifndef GUEST_DYNAMIC
static void notifications(const H *name) {
    H event = 0, id = 0;
    const int64_t now = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    CHECK(!NtSetWnfProcessNotificationEvent(event));
    CHECK(!NtSubscribeWnfStateChange(name, 1, 1, &id) && id);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    update_errors(name);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    Delivery delivery = {.guard = 0x11223344};
    CHECK(NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)) == 0x8000001au);
    CHECK(!NtUpdateWnfStateData(name, &replacement, 4, &type, 0, 1, 0x100));
    CHECK(!NtWaitForSingleObject(event, 0, &now));
    CHECK(!NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)));
    CHECK(delivery.id == id && delivery.name == *name && delivery.stamp == 2);
    CHECK(delivery.size == 4 && delivery.mask == 1 && delivery.offset == 48);
    CHECK(delivery.data == replacement && delivery.guard == 0x11223344);
    const uint8_t *actual = (const uint8_t *)&delivery.type;
    const uint8_t *expected = (const uint8_t *)&type;
    for (U i = 0; i < sizeof(type); ++i) CHECK(actual[i] == expected[i]);
    CHECK(NtUpdateWnfStateData(name, &payload, 4, &type, 0, 1, 1) == 0xc0000001u);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    CHECK(!NtGetCompleteWnfStateSubscription(name, &id, 1, 0, 0, 0));
    CHECK(NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)) == 0x8000001au);
    check_value(name, &type, 2, replacement);
    CHECK(!NtUnsubscribeWnfStateChange(name));
    H process = 0;
    U sd[5] = {0x80040001u, 0, 0, 0, 0};
    const void *self = (const void *)(H)-1;
    CHECK(!NtCreateWnfStateName(&process, 3, 3, 0, &type, 4, sd));
    CHECK(!NtSubscribeWnfStateChange(&process, 0, 1, &id) && id);
    const H process_id = id;
    U info = 99;
    CHECK(!NtQueryWnfStateNameInformation(&process, 1, self, &info, 4) && info == 1);
    CHECK(!NtQueryWnfStateNameInformation(&process, 2, self, &info, 4) && info == 1);
    CHECK(!NtUpdateWnfStateData(&process, &payload, 4, &type, self, 0, 1));
    CHECK(!NtWaitForSingleObject(event, 0, &now));
    CHECK(!NtQueryWnfStateNameInformation(&process, 2, self, &info, 4) && !info);
    CHECK(NtDeleteWnfStateData(&process, (const void *)(H)-2) == 0xc00000bbu);
    CHECK(NtUpdateWnfStateData(&process, &replacement, 4, &other_type, self, 1, 1) == 0xc00000bbu);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    CHECK(!NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)));
    CHECK(delivery.id == process_id && delivery.name == process && delivery.stamp == 1 && delivery.data == payload);
    CHECK(!NtDeleteWnfStateData(&process, self));
    CHECK(!NtQueryWnfStateNameInformation(&process, 1, self, &info, 4) && info == 1);
    CHECK(!NtQueryWnfStateNameInformation(&process, 2, self, &info, 4) && info == 1);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    CHECK(NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)) == 0x8000001au);
    CHECK(NtGetCompleteWnfStateSubscription(&process, &process_id, 1, 0, 0, 0) == 0xc000000du);
    CHECK(NtUpdateWnfStateData(&process, &replacement, 4, &type, self, 1, 1) == 0xc0000001u);
    CHECK(NtWaitForSingleObject(event, 0, &now) == 0x102);
    CHECK(!NtUpdateWnfStateData(&process, &replacement, 4, &type, self, 0, 1));
    CHECK(!NtWaitForSingleObject(event, 0, &now));
    CHECK(!NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &delivery, sizeof(delivery)));
    CHECK(delivery.id == process_id && delivery.name == process && delivery.stamp == 1 && delivery.data == replacement);
    CHECK(!NtGetCompleteWnfStateSubscription(&process, &process_id, 1, 0, 0, 0));
    CHECK(!NtUnsubscribeWnfStateChange(&process));
    CHECK(!NtDeleteWnfStateName(&process));
    CHECK(!NtClose(event));
}
#endif

static void explicit_scopes(const void *sd) {
    const void *self = (const void *)(H)-1;
    U session = 0;
    const U sid[3] = {0x101, 0x01000000, 0};
    H stale = 0;
    CHECK(!NtCreateEvent(&stale, 0x1f0003, 0, 1, 0));
    CHECK(!NtClose(stale));
    const void *unsupported_scopes[] = {&session, sid, (const void *)1, (const void *)(H)-2, (const void *)stale};
    for (U scope = 0; scope < 5; ++scope) {
        H name = 0;
        CHECK(!NtCreateWnfStateName(&name, scope == 3 ? 2 : 3, scope, 0, &type, 4, sd));
        CHECK(!NtUpdateWnfStateData(&name, &payload, 4, &type, 0, 0, 1));
        U stamp = 99, size = 4, output = 0xdeadbeef;
        U change = 1;
        U info = 99;
        CHECK(!NtQueryWnfStateNameInformation(&name, 0, 0, &info, 4) && info == 1);
        info = 99;
        CHECK(NtQueryWnfStateNameInformation(&name, 0, self, &info, 4) == 0xc00000bbu && info == 99);
        CHECK(NtQueryWnfStateNameInformation(&name, 3, 0, &info, 4) == 0xc00000bbu && info == 99);
        if (scope == 3) {
            CHECK(!NtQueryWnfStateData(&name, &type, self, &stamp, &output, &size));
            CHECK(stamp == 1 && size == 4 && output == payload);
            CHECK(!NtUpdateWnfStateData(&name, &replacement, 4, &type, self, 1, 1));
            check_value(&name, &type, 2, replacement);
            CHECK(!NtUpdateWnfStateData(&name, &payload, 4, 0, 0, 2, 1));
            size = 4;
            CHECK(!NtQueryWnfStateData(&name, 0, self, &stamp, &output, &size));
            CHECK(stamp == 3 && size == 4 && output == payload);
            CHECK(NtUpdateWnfStateData(&name, &replacement, 4, &type, self, 2, 1) == 0xc0000001u);
            CHECK(NtUpdateWnfStateData(&name, &replacement, 4, &other_type, self, 3, 1) == 0xc00000bbu);
            change = 3;
            CHECK(!NtQueryWnfStateNameInformation(&name, 1, self, &info, 4) && !info);
            CHECK(!NtQueryWnfStateNameInformation(&name, 2, self, &info, 4) && info == 1);
            CHECK(NtQueryWnfStateNameInformation(&name, 1, self, (void *)&readonly_count, 4) == 0xc0000005u);
            CHECK(NtQueryWnfStateNameInformation(&name, 2, self, (void *)1, 4) == 0xc0000005u);
        } else {
            CHECK(NtQueryWnfStateData(&name, &type, self, &stamp, &output, &size) == 0xc00000bbu);
            CHECK(NtUpdateWnfStateData(&name, &replacement, 4, &type, self, 1, 1) == 0xc00000bbu);
            CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef);
            CHECK(NtQueryWnfStateNameInformation(&name, 1, self, &info, 4) == 0xc00000bbu && info == 99);
            CHECK(NtQueryWnfStateNameInformation(&name, 2, self, &info, 4) == 0xc00000bbu && info == 99);
            CHECK(NtDeleteWnfStateData(&name, self) == 0xc00000bbu);
        }
        stamp = 99;
        size = 4;
        output = 0xdeadbeef;
        for (U i = 0; i < sizeof(unsupported_scopes) / sizeof(unsupported_scopes[0]); ++i) {
            const void *invalid_scope = unsupported_scopes[i];
            CHECK(NtQueryWnfStateData(&name, &type, invalid_scope, &stamp, &output, &size) == 0xc00000bbu);
            CHECK(NtUpdateWnfStateData(&name, &replacement, 4, &type, invalid_scope, change, 1) == 0xc00000bbu);
            info = 99;
            CHECK(NtQueryWnfStateNameInformation(&name, 1, invalid_scope, &info, 4) == 0xc00000bbu && info == 99);
            CHECK(NtQueryWnfStateNameInformation(&name, 2, invalid_scope, &info, 4) == 0xc00000bbu && info == 99);
            CHECK(NtDeleteWnfStateData(&name, invalid_scope) == 0xc00000bbu);
        }
        CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef);
        check_value(&name, &type, change, payload);
        if (scope == 3) {
            CHECK(!NtDeleteWnfStateData(&name, self));
            CHECK(!NtQueryWnfStateData(&name, &type, self, &stamp, &output, &size));
            CHECK(!stamp && !size && output == 0xdeadbeef);
            CHECK(NtUpdateWnfStateData(&name, &replacement, 4, &type, self, change, 1) == 0xc0000001u);
            CHECK(!NtUpdateWnfStateData(&name, &payload, 4, &type, self, 0, 1));
            check_value(&name, &type, 1, payload);
        }
        CHECK(!NtDeleteWnfStateName(&name));
    }
}

void Entry(void) {
    CHECK(NtDeleteWnfStateData(0, 0) == 0xc0000005u);
    CHECK(NtDeleteWnfStateData(&rpc_state, 0) == 0xc00000bbu);
    CHECK(NtDeleteWnfStateData(&rpc_state, (const void *)1) == 0xc00000bbu);

    H name = 0;
    U sd[5] = {0x80040001u, 0, 0, 0, 0};
    WnfTypeId mutable_type = type;
    CHECK(!NtCreateWnfStateName(&name, 3, 0, 0, &mutable_type, 4, sd) && name);
    mutable_type = other_type;
    U stamp = 99, size = 0, output = 0xdeadbeef;
    CHECK(!NtQueryWnfStateData(&name, &type, 0, &stamp, 0, &size));
    CHECK(stamp == 0 && size == 0);
    CHECK(NtQueryWnfStateData(&name, &mutable_type, 0, &stamp, 0, &size) == 0xc00000bbu);
    CHECK(NtUpdateWnfStateData(&name, &payload, 4, &type, 0, 1, 1) == 0xc0000001u);
    CHECK(!NtQueryWnfStateData(&name, &type, 0, &stamp, 0, &size));
    CHECK(stamp == 0 && size == 0);
    CHECK(!NtUpdateWnfStateData(&name, &payload, 4, &type, 0, 0, 1));
    check_value(&name, &type, 1, payload);
    check_value(&name, 0, 1, payload);
    query_errors(&name);
    boundary_errors(&name);
#ifdef GUEST_DYNAMIC
    update_errors(&name);
    CHECK(!NtUpdateWnfStateData(&name, &replacement, 4, 0, 0, 1, 0x100));
    check_value(&name, &type, 2, replacement);
#else
    notifications(&name);
#endif
    CHECK(!NtUpdateWnfStateData(&name, &payload, 4, 0, 0, 99, 0));
    check_value(&name, &type, 3, payload);
    CHECK(!NtUpdateWnfStateData(&name, 0, 0, &type, 0, 3, 1));
    size = 4;
    CHECK(!NtQueryWnfStateData(&name, &type, 0, &stamp, &output, &size));
    CHECK(stamp == 4 && size == 0 && output == 0xdeadbeef);
    CHECK(!NtUpdateWnfStateData(&name, 0, 0, 0, 0, 0, 0));
    size = 0;
    CHECK(!NtQueryWnfStateData(&name, 0, 0, &stamp, 0, &size));
    CHECK(stamp == 5 && size == 0);
    CHECK(!NtDeleteWnfStateData(&name, 0));
    CHECK(!NtUpdateWnfStateData(&name, &payload, 4, &type, 0, 0, 1));
    check_value(&name, &type, 1, payload);
    CHECK(!NtDeleteWnfStateName(&name));

    H untyped = 0;
    CHECK(!NtCreateWnfStateName(&untyped, 3, 0, 0, 0, 4, sd) && untyped);
    CHECK(!NtUpdateWnfStateData(&untyped, &payload, 4, 0, 0, 0, 1));
    check_value(&untyped, 0, 1, payload);
    stamp = 99;
    size = 4;
    CHECK(NtQueryWnfStateData(&untyped, &type, 0, &stamp, &output, &size) == 0xc00000bbu);
    CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef);
    CHECK(NtUpdateWnfStateData(&untyped, &replacement, 4, &type, 0, 1, 1) == 0xc00000bbu);
    check_value(&untyped, 0, 1, payload);
    CHECK(!NtUpdateWnfStateData(&untyped, &replacement, 4, 0, 0, 1, 0x100));
    check_value(&untyped, 0, 2, replacement);
    CHECK(!NtDeleteWnfStateName(&untyped));
    explicit_scopes(sd);
    PASS("WNF typed query, checked update, pointers, scopes and notifications");
}
