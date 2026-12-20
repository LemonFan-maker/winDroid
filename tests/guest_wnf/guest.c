#include <stdint.h>

typedef uint32_t U;
typedef uint64_t H;
typedef struct {
    H id;
    H name;
    U stamp;
    U size;
    U mask;
    U type[4];
    U offset;
    U data;
    U guard;
} Delivery;
_Static_assert(sizeof(Delivery) == 56, "WNF descriptor");
#ifdef RAW
#define NT(name, number, ...) \
    extern U name(__VA_ARGS__); \
    __asm__(".section .text.syscalls,\"xr\"\n.align 2\n.global " #name \
        "\n" #name ":\nsvc #" #number "\nret\n");
#else
#define NT(name, number, ...) __declspec(dllimport) U name(__VA_ARGS__);
#endif
NT(NtWriteFile, 0x08, H, H, H, H, H *, const char *, U, H, H)
NT(NtTerminateProcess, 0x2c, H, U)
NT(NtCreateEvent, 0x48, H *, U, void *, U, unsigned char)
NT(NtSetEvent, 0x0e, H, U *)
NT(NtClose, 0x0f, H)
NT(NtWaitForSingleObject, 0x04, H, U, const int64_t *)
NT(NtDuplicateObject, 0x3c, H, H, H, H *, U, U, U)
NT(NtSetWnfProcessNotificationEvent, 0x1c5, H)
NT(NtSubscribeWnfStateChange, 0x1cd, const H *, U, U, H *)
NT(NtUnsubscribeWnfStateChange, 0x1e0, const H *)
NT(NtQueryWnfStateNameInformation, 0x171, const H *, U, const void *, void *, U)
NT(NtQueryWnfStateData, 0x170, const H *, const void *, const void *, U *, void *, U *)
NT(NtUpdateWnfStateData, 0x1e1, const H *, const void *, U, const void *, const void *, U, U)
NT(NtCreateWnfStateName, 0xd4, H *, U, U, unsigned char, const void *, U, const void *)
NT(NtDeleteWnfStateName, 0xe1, const H *)
NT(NtDeleteWnfStateData, 0xe0, const H *, const void *)
NT(NtGetCompleteWnfStateSubscription, 0xfa, const H *, const H *, U, U, Delivery *, U)

static void report(const char *text, U size) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, text, size, 0, 0);
}

#define SAY(s) report(s "\n", sizeof(s))
#define CHECK(expr) do { if (!(expr)) { SAY("[FAIL] " #expr); NtTerminateProcess(~(H)0, 1); } } while (0)

static const H writable = 0x0c870b39a3bc1075ULL;
static const H rpc = 0x07851e3fa3bc0875ULL;
static const H cmfc = 0x0280032ea3bc0875ULL;
static const H wer = 0x41940b3aa3bc0875ULL;
static const H missing = 0x158e1506a3bc0875ULL;
static const U payload = 0x65af7368;

#ifdef RAW
typedef struct {
    uint16_t length;
    uint16_t capacity;
    const uint16_t *text;
} Name;
typedef struct {
    H size;
    H root;
    const Name *name;
    H flags;
    H sd;
    H qos;
} Attr;
#define NAME(s) {sizeof(s) - 2, sizeof(s), s}
NT(NtOpenKey, 0x12, H *, U, const Attr *)
NT(NtQueryValueKey, 0x17, H, const Name *, U, void *, U, U *)
NT(NtSetValueKey, 0x60, H, const Name *, U, U, const void *, U)

static void overlay(void) {
    static const Name path = NAME(L"\\Registry\\Machine\\System\\ControlSet001\\Control\\Notifications");
    static const Name public_name = NAME(L"0C870B39A3BC1075");
    static const Name protected_name = NAME(L"07851E3FA3BC0875");
    Attr attr = {sizeof(attr), 0, &path, 0x40, 0, 0};
    H key = 0;
    U source[96], result[96], bytes;
    CHECK(!NtOpenKey(&key, 3, &attr));
    CHECK(!NtQueryValueKey(key, &public_name, 2, source, sizeof(source), &bytes));
    CHECK(source[1] == 3 && source[2] && source[2] <= sizeof(source) - 12);
    CHECK(!NtSetValueKey(key, &protected_name, 0, 3, source + 3, source[2]));
    CHECK(!NtQueryValueKey(key, &protected_name, 2, result, sizeof(result), &bytes));
    CHECK(result[1] == 3 && result[2] == source[2]);
    for (U i = 0; i < source[2]; ++i)
        CHECK(((uint8_t *)(source + 3))[i] == ((uint8_t *)(result + 3))[i]);
    CHECK(NtUpdateWnfStateData(&rpc, 0, 0, 0, 0, 0, 0) == 0xc0000022);
    CHECK(NtDeleteWnfStateData(&rpc, 0) == 0xc0000022);
    CHECK(!NtClose(key));
    SAY("[PASS] Registry overlay cannot grant WNF write or delete");
}

static void exercise(void) {
    overlay();
    H event = 0, waiter = 0, id = 0;
    const int64_t now = 0;
    CHECK(NtSetWnfProcessNotificationEvent(0) == 0xc0000008);
    CHECK(NtSetWnfProcessNotificationEvent(8) == 0xc0000024);
    CHECK(!NtCreateEvent(&event, 0x100000, 0, 1, 0));
    CHECK(NtSetWnfProcessNotificationEvent(event) == 0xc0000022);
    CHECK(!NtClose(event));
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    CHECK(!NtDuplicateObject(~(H)0, event, ~(H)0, &waiter, 0, 0, 2));
    CHECK(!NtSetWnfProcessNotificationEvent(event));
    CHECK(!NtClose(event));
    H input = writable;
    CHECK(NtSubscribeWnfStateChange(&input, 0, 0x11, &input) == 0xc000000d);
    CHECK(input == writable);
    CHECK(!NtSubscribeWnfStateChange(&writable, 0, 0x11, &id) && id);
    CHECK(NtWaitForSingleObject(waiter, 0, &now) == 0x102);
    CHECK(!NtUpdateWnfStateData(&writable, &payload, 4, 0, 0, 0, 0));
    CHECK(!NtWaitForSingleObject(waiter, 0, &now));
    Delivery d = {.guard = 0x99887766};
    CHECK(NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &d, 48) == 0xc0000023);
    CHECK(!d.id && !d.data);
    CHECK(!NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &d, sizeof(d)));
    CHECK(d.name == writable && d.id == id && d.mask == 1 && d.stamp == 1);
    CHECK(d.offset == 48 && d.size == 4 && d.data == payload && d.guard == 0x99887766);
    U value = 9;
    CHECK(!NtUpdateWnfStateData(&writable, &value, 4, 0, 0, 0, 0));
    CHECK(NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &d, sizeof(d)) == 0x8000001a);
    H stale = id + 1;
    CHECK(NtGetCompleteWnfStateSubscription(&d.name, &stale, d.mask, 0, 0, 0) == 0xc000000d);
    CHECK(!NtGetCompleteWnfStateSubscription(&d.name, &d.id, d.mask, 0, 0, 0));
    CHECK(!NtWaitForSingleObject(waiter, 0, &now));
    CHECK(!NtGetCompleteWnfStateSubscription(0, 0, 0, 0, &d, sizeof(d)));
    CHECK(d.stamp == 2 && d.data == 9 && d.guard == 0x99887766);
    CHECK(!NtGetCompleteWnfStateSubscription(&d.name, &d.id, d.mask, 0, 0, 0));
    H saved = id;
    CHECK(!NtSubscribeWnfStateChange(&writable, 2, 0, &id) && id == saved);
    CHECK(!NtUpdateWnfStateData(&writable, &value, 4, 0, 0, 0, 0));
    CHECK(NtWaitForSingleObject(waiter, 0, &now) == 0x102);
    CHECK(!NtSubscribeWnfStateChange(&writable, 3, 0x11, &id) && id == saved);
    CHECK(NtWaitForSingleObject(waiter, 0, &now) == 0x102);
    CHECK(!NtUnsubscribeWnfStateChange(&writable));
    CHECK(!NtUpdateWnfStateData(&writable, &payload, 4, 0, 0, 0, 0));
    CHECK(NtWaitForSingleObject(waiter, 0, &now) == 0x102);
    CHECK(!NtClose(waiter));
    SAY("[PASS] WNF retained event, payload and in-flight acknowledgement");
}
#else
static const H theme = 0x048b0639a3bc0875ULL;
typedef U (*Notify)(H, U, const void *, void *, const void *, U);
NT(RtlQueryWnfMetaNotification, 0, U *, U, H, const void *)
NT(RtlSubscribeWnfStateChangeNotification, 0, H *, H, U, Notify, void *, const void *, U, U)
NT(RtlUnsubscribeWnfStateChangeNotification, 0, H)
NT(RtlPublishWnfStateData, 0, H, const void *, const void *, U, const void *)
NT(RtlQueryWnfStateData, 0, U *, H, Notify, void *, const void *)

static H done;
static U publisher;
static U deliveries;

static U tid(void) {
    H teb;
    __asm__("mov %0, x18" : "=r"(teb));
    return *(const U *)(teb + 0x48);
}

static U changed(H name, U stamp, const void *type, void *user, const void *data, U size) {
    CHECK(name == writable && !type && user == &deliveries && size == 4);
    CHECK(tid() && tid() != publisher && *(const U *)data == payload);
    CHECK(__atomic_add_fetch(&deliveries, 1, __ATOMIC_SEQ_CST) == stamp);
    CHECK(!NtSetEvent(done, 0));
    return 0;
}

static U notify(H name, U stamp, const void *type, void *user, const void *data, U size) {
    CHECK(name == writable && stamp == 1 && !type && user && size == 4);
    CHECK(*(const U *)data == payload);
    ++*(U *)user;
    return 0;
}

static void exercise(void) {
    H handle = 0;
    U reply = 99, calls = 0, stamp = 0;
    CHECK(!RtlQueryWnfMetaNotification(&reply, 1, theme, 0) && !reply);
    CHECK(!RtlSubscribeWnfStateChangeNotification(&handle, theme, 0, notify, 0, 0, 0, 0));
    CHECK(handle && !RtlQueryWnfMetaNotification(&reply, 1, theme, 0) && reply == 1);
    CHECK(!RtlUnsubscribeWnfStateChangeNotification(handle));
    CHECK(!RtlQueryWnfMetaNotification(&reply, 1, theme, 0) && !reply);
    publisher = tid();
    const int64_t limit = -50000000;
    CHECK(!NtCreateEvent(&done, 0x1f0003, 0, 1, 0));
    CHECK(!RtlSubscribeWnfStateChangeNotification(&handle, writable, 0, changed, &deliveries, 0, 0, 0));
    CHECK(!RtlPublishWnfStateData(writable, 0, &payload, 4, 0));
    CHECK(!NtWaitForSingleObject(done, 0, &limit));
    CHECK(!RtlQueryWnfStateData(&stamp, writable, notify, &calls, 0));
    CHECK(stamp == 1 && calls == 1);
    CHECK(!RtlPublishWnfStateData(writable, 0, &payload, 4, 0));
    CHECK(!NtWaitForSingleObject(done, 0, &limit));
    CHECK(!RtlUnsubscribeWnfStateChangeNotification(handle));
    CHECK(__atomic_load_n(&deliveries, __ATOMIC_SEQ_CST) == 2);
    CHECK(!NtClose(done));
    SAY("[PASS] NTDLL WNF two worker callbacks, query and unsubscribe");
}
#endif

static void process_scope(void) {
    const void *self = (const void *)~(H)0;
    const void *thread = (const void *)(H)-2;
    const U type[4] = {0x12345678, 0x9abcdef0, 0x10203040, 0x50607080};
    const U wrong_type[4] = {0x12345678, 0x9abcdef0, 0x10203040, 0x50607081};
    U sd[5] = {0x80040001u, 0, 0, 0, 0};
    H name = 0;
    U info = 99, size = 4, stamp = 99, output = 0xdeadbeef;
    CHECK(!NtCreateWnfStateName(&name, 3, 3, 0, type, 4, sd) && name);
    CHECK(!NtUpdateWnfStateData(&name, &payload, 4, type, self, 0, 1));
    CHECK(NtQueryWnfStateNameInformation(&name, 0, self, &info, 4) == 0xc00000bb && info == 99);
    CHECK(!NtQueryWnfStateNameInformation(&name, 1, self, &info, 4) && !info);
    CHECK(!NtQueryWnfStateNameInformation(&name, 2, self, &info, 4) && info == 1);
    CHECK(NtQueryWnfStateNameInformation(&name, 1, self, (void *)&payload, 4) == 0xc0000005);
    CHECK(NtDeleteWnfStateData(&name, thread) == 0xc00000bb);
    info = 99;
    CHECK(NtQueryWnfStateNameInformation(&name, 1, thread, &info, 4) == 0xc00000bb && info == 99);
    CHECK(NtQueryWnfStateNameInformation(&name, 2, thread, &info, 4) == 0xc00000bb && info == 99);
    CHECK(NtQueryWnfStateData(&name, wrong_type, self, &stamp, &output, &size) == 0xc00000bb);
    CHECK(stamp == 99 && size == 4 && output == 0xdeadbeef);
    CHECK(NtUpdateWnfStateData(&name, &info, 4, wrong_type, self, 1, 1) == 0xc00000bb);
    CHECK(!NtQueryWnfStateData(&name, type, self, &stamp, &output, &size));
    CHECK(stamp == 1 && size == 4 && output == payload);
    CHECK(!NtDeleteWnfStateData(&name, self));
    CHECK(!NtQueryWnfStateNameInformation(&name, 0, 0, &info, 4) && info == 1);
    CHECK(!NtQueryWnfStateData(&name, type, self, &stamp, &output, &size));
    CHECK(!stamp && !size && output == payload);
    CHECK(NtUpdateWnfStateData(&name, &info, 4, type, self, 1, 1) == 0xc0000001);
    CHECK(!NtUpdateWnfStateData(&name, &payload, 4, type, self, 0, 1));
    size = 4;
    CHECK(!NtQueryWnfStateData(&name, type, 0, &stamp, &output, &size));
    CHECK(stamp == 1 && size == 4 && output == payload);
    CHECK(!NtDeleteWnfStateName(&name));
    SAY("[PASS] WNF owned process scope, typed errors and delete reuse");
}

void Entry(void) {
    const H canary = 0x1234567887654321ULL;
    H name = rpc, id = canary;
    U value = 99, size = 4, stamp = 99;
#ifndef RAW
    U status = NtSubscribeWnfStateChange(&name, 0, 0x11, &id);
    CHECK(name == rpc && !status && id && id != canary);
    CHECK(!NtUnsubscribeWnfStateChange(&name));
    id = canary;
#endif
    CHECK(NtSubscribeWnfStateChange(&missing, 0, 0x11, &id) == 0xc0000034);
    CHECK(id == canary);
    CHECK(NtQueryWnfStateNameInformation(&name, 0, &value, 0, 4) == 0xc00000bb);
    CHECK(NtQueryWnfStateNameInformation(&name, 0, 0, &value, 2) == 0xc0000004);
    CHECK(value == 99 && name == rpc);
    CHECK(!NtQueryWnfStateNameInformation(&name, 0, 0, &value, 4) && value == 1);
    value = 99;
    CHECK(!NtQueryWnfStateNameInformation(&wer, 0, 0, &value, 4) && value == 1);
    const U wrong_type[4] = {0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00};
    stamp = 99;
    size = 4;
    value = 0xdeadbeef;
    CHECK(NtQueryWnfStateData(&cmfc, wrong_type, 0, &stamp, &value, &size) == 0xc00000bb);
    CHECK(stamp == 99 && size == 4 && value == 0xdeadbeef);
    CHECK(!NtQueryWnfStateData(&cmfc, 0, 0, &stamp, &value, &size));
    CHECK(!stamp && !size && value == 0xdeadbeef);
    CHECK(NtUpdateWnfStateData(&cmfc, &payload, 4, 0, 0, 0, 0) == 0xc0000022);
    CHECK(NtDeleteWnfStateData(&cmfc, 0) == 0xc0000022);
    stamp = 99;
    value = 1;
    size = 4;
    CHECK(NtUpdateWnfStateData(&rpc, 0, 0, 0, 0, 0, 0) == 0xc0000022);
    CHECK(NtDeleteWnfStateData(&rpc, 0) == 0xc0000022);
    CHECK(NtQueryWnfStateData(&missing, 0, 0, &stamp, &value, &size) == 0xc0000034);
    CHECK(stamp == 99 && value == 1 && size == 4);
    CHECK(!NtQueryWnfStateData(&rpc, 0, 0, &stamp, &value, &size));
    CHECK(!stamp && value == 1 && !size);
    CHECK(NtUpdateWnfStateData(&writable, &name, 8, 0, 0, 0, 0) == 0xc000000d);
    exercise();
    process_scope();
    size = 2;
    CHECK(NtQueryWnfStateData(&writable, 0, 0, &stamp, &value, &size) == 0xc0000023);
    CHECK(size == 4 && stamp && value == 1);
    CHECK(!NtQueryWnfStateData(&writable, 0, 0, &stamp, &value, &size));
    CHECK(size == 4 && stamp && value == payload);
    H dyn = 0;
    U sd[5] = {0x80040001u, 0, 0, 0, 0};
    U dval = 0x55aa1234u, out_val = 0;
    CHECK(!NtCreateWnfStateName(&dyn, 3, 0, 0, 0, 4, sd) && dyn);
    CHECK(NtUpdateWnfStateData(&dyn, &name, 8, 0, 0, 0, 0) == 0xc000000d);
    CHECK(!NtUpdateWnfStateData(&dyn, &dval, 4, 0, 0, 0, 0));
    size = 4;
    stamp = 0;
    CHECK(!NtQueryWnfStateData(&dyn, 0, 0, &stamp, &out_val, &size));
    CHECK(size == 4 && stamp == 1 && out_val == dval);
    CHECK(!NtDeleteWnfStateName(&dyn));
    CHECK(NtDeleteWnfStateName(&dyn) == 0xc0000034);
    SAY("[PASS] WNF input, output, scope and access checks");
    NtTerminateProcess(~(H)0, 0);
}
