#include <stdint.h>
#include <stddef.h>

typedef uint64_t H;
typedef uint32_t U;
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
typedef struct {
    uint16_t length;
    uint16_t total;
    uint16_t type;
    uint16_t offset;
    H pid;
    H tid;
    U id;
    U reserved;
    H tail;
    U value;
    U guard;
} Msg;
_Static_assert(offsetof(Msg, value) == 40 && sizeof(Msg) == 48, "ARM64 message");
#define NAME(text) {sizeof(text) - 2, sizeof(text), text}
#define NT(name, number, ...) \
    extern U name(__VA_ARGS__); \
    __asm__(".section .text.syscalls,\"xr\"\n.align 2\n.global " #name \
        "\n" #name ":\nsvc #" #number "\nret\n");
NT(wait1, 0x04, H, U, const int64_t *)
NT(write1, 0x08, H, H, H, H, H *, const char *, U, H, H)
NT(release1, 0x0a, H, U, int32_t *)
NT(close1, 0x0f, H)
NT(map1, 0x28, H, H, H *, H, H, H, H *, U, U, U)
NT(unmap1, 0x2a, H, H)
NT(section_open, 0x37, H *, U, const Attr *)
NT(section_create, 0x4a, H *, U, const Attr *, H *, U, U, H)
NT(exit1, 0x2c, H, U)
NT(duplicate, 0x3c, H, H, H, H *, U, U, U)
NT(accept1, 0x79, H *, H, U, H, H, H, Msg *, H, U)
NT(create, 0x7d, H *, const Attr *, H)
NT(thread, 0xc9, H *, U, H, H, H (*)(H), H, U, H, H, H, H)
NT(open_sem, 0x136, H *, U, const Attr *)
#ifdef NT_26100
NT(connect1, 0x7b, H *, const Name *, H, H, U, H, Msg *, H *, H, H, const int64_t *)
NT(exchange, 0x8e, H, U, Msg *, H, Msg *, H *, H, const int64_t *)
NT(create_sem, 0xc7, H *, U, const Attr *, U, U)
#else
NT(connect1, 0x7e, H *, const Name *, H, H, U, H, Msg *, H *, H, H, const int64_t *)
NT(exchange, 0x8a, H, U, Msg *, H, Msg *, H *, H, const int64_t *)
NT(create_sem, 0xc2, H *, U, const Attr *, U, U)
#endif

static const int64_t timeout = -40000000;
static const Name arrived = NAME(L"\\BaseNamedObjects\\WindroidAlpcArrived");
static const Name gate = NAME(L"\\BaseNamedObjects\\WindroidAlpcGate");
#ifdef CONTROL
static const Name ready = NAME(L"\\BaseNamedObjects\\WindroidAlpcReady");
#else
static const Name port = NAME(L"\\RPC Control\\WinDroidFixture");
#endif

static void report(const char *s, U size) {
    H io[2];
    write1(8, 0, 0, 0, io, s, size, 0, 0);
}

#define SAY(s) report(s "\n", sizeof(s))
#define CHECK(expr, code) do { if (!(expr)) { SAY("FAIL " #code ": " #expr); exit1(~(H)0, code); } } while (0)

static H semaphore(const Name *name) {
    Attr oa = {sizeof(Attr), 0, name, 0x40, 0, 0};
    H sem = 0;
#ifdef SERVER
    CHECK(!create_sem(&sem, 0x1f0003, &oa, 0, 1) && sem, 10);
#else
    CHECK(!open_sem(&sem, 0x1f0003, &oa) && sem, 11);
#endif
    return sem;
}

static void signal_sem(H sem) {
    int32_t previous = -1;
    CHECK(!release1(sem, 1, &previous) && previous == 0, 12);
}

#ifndef CONTROL
static volatile U *section(void) {
    static const Name name = NAME(L"\\BaseNamedObjects\\WindroidAlpcSection");
    Attr oa = {sizeof(Attr), 0, &name, 0x40, 0, 0};
    H handle = 0;
    H size = 65536;
#ifdef SERVER
    CHECK(!section_create(&handle, 7, &oa, &size, 4, 0x8000000u, 0) && handle, 54);
#else
    CHECK(!section_open(&handle, 7, &oa) && handle, 55);
#endif
    H address = 0;
    CHECK(!map1(handle, ~(H)0, &address, 0, 0, 0, &size, 2, 0, 4) && address, 56);
    CHECK(!close1(handle), 57);
    return (volatile U *)address;
}

static void check_msg(const Msg *m, H len, U type, U value) {
    CHECK(len == 44 && m->total == 44 && m->length == 4, 13);
    CHECK((m->type & 255) == type && m->value == value, 14);
    CHECK(m->guard == 0xabcdef01, 15);
}
#endif

#ifdef SERVER
void Entry(void) {
    H arrived_sem = semaphore(&arrived);
    H gate_sem = semaphore(&gate);
#ifdef CONTROL
    H ready_sem = semaphore(&ready);
    SAY("READY");
    CHECK(!wait1(ready_sem, 0, &timeout), 16);
#else
    Attr oa = {sizeof(Attr), 0, &port, 0x40, 0, 0};
    H listener = 0;
    CHECK(!create(&listener, &oa, 0) && listener, 17);
    H unused = 0;
    CHECK(create(&unused, &oa, 0) == 0xc0000035u && !unused, 43);
    static const int64_t short_wait = -150000;
    Msg early = {.length = 4, .total = 44, .value = 0xcafecafe, .guard = 0xabcdef01};
    H size = 44;
    CHECK(connect1(&unused, &port, 0, 0, 0, 0, &early, &size, 0, 0, &short_wait) == 0x102u, 44);
    CHECK(!unused && size == 44 && early.guard == 0xabcdef01, 45);
    CHECK(exchange(listener, 0, 0, 0, &early, &size, 0, &short_wait) == 0x102u, 46);
    CHECK(size == 44 && early.value == 0xcafecafe, 47);
    SAY("READY");
    Msg m = {.guard = 0xabcdef01};
    H len = 40;
    CHECK(exchange(listener, 0, 0, 0, &m, &len, 0, &timeout) == 0xc0000023u, 18);
    CHECK(len == 44 && m.value == 0 && m.guard == 0xabcdef01, 19);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, 0, &timeout), 20);
    check_msg(&m, len, 10, 0x11223344);
    CHECK(m.pid && m.tid && m.id, 21);
    CHECK(m.pid != ~(H)0 && m.tid != ~(H)0 && m.id != ~(U)0, 48);
    H sender = m.pid;
    H worker_tid = m.tid;
    U connect_id = m.id;
    volatile U *shared = section();
    *shared = 0x11112222;
#endif
    signal_sem(arrived_sem);
    CHECK(!wait1(gate_sem, 0, &timeout), 22);
#ifndef CONTROL
    CHECK(*shared == 0x33334444 && !unmap1(~(H)0, (H)shared), 58);
    H peer = 0;
    m.value = 0x55667788;
    CHECK(!accept1(&peer, listener, 0, 0, 0, 0, &m, 0, 1) && peer, 23);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, 0, &timeout), 24);
    check_msg(&m, len, 1, 0xaabbccdd);
    CHECK(m.pid && m.tid && m.id && m.id != connect_id, 25);
    CHECK(m.pid == sender && m.tid != worker_tid, 49);
    U request_id = m.id;
    m.value ^= 0x12345678;
    CHECK(!exchange(peer, 1, &m, 0, 0, 0, 0, 0), 26);
    CHECK(exchange(peer, 1, &m, 0, 0, 0, 0, 0) != 0, 27);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, 0, &timeout), 28);
    check_msg(&m, len, 1, 0xdeadcafe);
    CHECK(m.id && m.id != request_id, 29);
    CHECK(!close1(peer) && !close1(listener), 30);
    CHECK(!create(&listener, &oa, 0) && listener && !close1(listener), 31);
    SAY("PASS listener, retry, accept, replay, disconnect, reuse");
#else
    SAY("PASS server semaphore control");
#endif
    exit1(~(H)0, 0);
}
#else
#ifndef CONTROL
static H client;
#endif
static H worker(H argument) {
    (void)argument;
#ifdef CONTROL
    signal_sem(semaphore(&ready));
#else
    Msg m = {.length = 4, .total = 44, .value = 0x11223344, .guard = 0xabcdef01};
    H len = 44;
    H unused = 0;
    static const Name missing = NAME(L"\\RPC Control\\WinDroidUnserved");
    CHECK(connect1(&unused, &missing, 0, 0, 0, 0, &m, &len, 0, 0, &timeout) == 0xc0000034u, 50);
    CHECK(!unused && len == 44 && m.value == 0x11223344, 51);
    static const Name theme = NAME(L"\\ThemeApiPort");
    Attr theme_attr = {sizeof(Attr), 0, &theme, 0x40, 0, 0};
    CHECK(create(&unused, &theme_attr, 0) == 0xc00000bbu && !unused, 65);
    CHECK(connect1(&unused, &theme, 0, 0, 0x20000, 0, &m, &len, 0, 0, &timeout)
        == 0xc0000034u, 66);
    CHECK(!unused && len == 44 && m.value == 0x11223344 && m.guard == 0xabcdef01, 67);
    CHECK(connect1(&unused, &port, 0, 0, 0, 1, &m, &len, 0, 0, &timeout) == 0xc00000bbu, 61);
    CHECK(!unused && len == 44 && m.value == 0x11223344, 62);
    m.pid = ~(H)0;
    m.tid = ~(H)0;
    m.id = ~(U)0;
    CHECK(!connect1(&client, &port, 0, 0, 0, 0, &m, &len, 0, 0, &timeout) && client, 32);
    CHECK(len == 44 && m.length == 4 && m.total == 44 && m.value == 0x55667788, 33);
    CHECK(m.guard == 0xabcdef01, 34);
#endif
    return 0;
}

void Entry(void) {
    H arrived_sem = semaphore(&arrived);
    H gate_sem = semaphore(&gate);
    H work = 0;
    CHECK(!thread(&work, 0x1fffff, 0, ~(H)0, worker, 0, 0, 0, 0, 0, 0) && work, 35);
    CHECK(!wait1(arrived_sem, 0, &timeout), 36);
#ifndef CONTROL
    volatile U *shared = section();
    CHECK(*shared == 0x11112222, 59);
    *shared = 0x33334444;
    CHECK(!unmap1(~(H)0, (H)shared), 60);
#endif
    signal_sem(gate_sem);
    CHECK(!wait1(work, 0, &timeout) && !close1(work), 37);
#ifndef CONTROL
    H copy = 0;
    CHECK(!duplicate(~(H)0, client, ~(H)0, &copy, 0, 0, 2) && copy && copy != client, 38);
    CHECK(!close1(client), 39);
    Msg m = {.length = 4, .total = 44, .value = 0xaabbccdd, .guard = 0xabcdef01};
    H len = 44;
    CHECK(exchange(client, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc0000008u, 63);
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 1, &timeout) == 0xc00000bbu, 64);
    m.offset = 4;
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc00000bbu, 52);
    m.offset = 0;
    m.total = 43;
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc000000du, 53);
    m.total = 44;
    CHECK(!exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout), 40);
    check_msg(&m, len, 2, 0xaabbccdd ^ 0x12345678);
    Msg last = {.length = 4, .total = 44, .value = 0xdeadcafe, .guard = 0xabcdef01};
    CHECK(exchange(copy, 0x20000, &last, 0, &last, &len, 0, &timeout) == 0xc0000037u, 41);
    CHECK(last.guard == 0xabcdef01 && !close1(copy), 42);
    SAY("PASS deferred connect, SyncWait, shared section, duplicate, in-place reply, disconnect");
#else
    SAY("PASS client thread and semaphore control");
#endif
    exit1(~(H)0, 0);
}
#endif
