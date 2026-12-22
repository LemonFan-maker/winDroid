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
typedef struct {
    U exit_status, padding;
    H peb, affinity;
    int32_t base_priority;
    U padding2;
    H pid, ppid;
} ProcessBasicInfo;
_Static_assert(sizeof(ProcessBasicInfo) == 48, "ARM64 process basic info");
typedef struct {
    U flags, qos_size, level;
    uint8_t tracking, effective;
    uint16_t pad;
    H max_length, bandwidth, pool, section, view, total;
    U types, reserved;
} PortAttr;
typedef struct {
    U allocated, valid;
    H security[3], view[4];
    H port, message;
    U sequence, id, callback, padding;
    H guard;
} MessageAttr;
_Static_assert(sizeof(PortAttr) == 72 && offsetof(MessageAttr, port) == 64, "ALPC attributes");
typedef struct {
    U allocated, valid;
    H view[4];
    H port, message;
    U sequence, id, callback, padding;
    H handles[3], token[3], direct, work_ticket, guard;
} MessageWorkAttr;
_Static_assert(offsetof(MessageWorkAttr, port) == 40 &&
    offsetof(MessageWorkAttr, work_ticket) == 128 && sizeof(MessageWorkAttr) == 144,
    "ALPC work ticket attribute layout");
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
NT(connect_ex, 0x7c, H *, const Attr *, const Attr *, const PortAttr *, U,
    const void *, Msg *, H *, H, MessageAttr *, const int64_t *)
NT(create, 0x7d, H *, const Attr *, H)
NT(open_dir, 0x58, H *, U, const Attr *)
NT(query_process, 0x19, H, U, void *, U, U *)
NT(query_security, 0x168, H, U, void *, U, U *)
NT(query_port, 0x8b, H, U, void *, U, U *)
NT(query_msg, 0x8c, H, Msg *, U, void *, U, U *)
NT(open_sender_process, 0x89, H *, H, Msg *, U, U, const Attr *)
NT(impersonate_port, 0x88, H, Msg *, U)
NT(open_thread_token, 0x24, H, U, U, H *)
NT(query_token, 0x21, H, U, void *, U, U *)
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
static const PortAttr settings = {
    .flags = 0x2080000, .qos_size = 12, .tracking = 1, .effective = 1, .max_length = 44, .types = 0xffd
};
// Self-relative DACL: deny PORT_CONNECT for S-1-5-18.
static U sd[] = {0x80040001, 0, 0, 0, 20, 0x001c0002, 1, 0x00140001, 1, 0x00000101, 0x05000000, 18};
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

static void check_sender(H port, const Msg *m) {
    H proc = 0;
    CHECK(!open_sender_process(&proc, port, (Msg *)m, 0, 0x1000, 0) && proc, 121);
    ProcessBasicInfo info = {0};
    U len = 0;
    CHECK(!query_process(proc, 0, &info, sizeof(info), &len) && len == sizeof(info), 122);
    CHECK(info.pid == m->pid && info.pid, 123);
    uint8_t protection = 0xaa;
    U protection_len = 0xdead;
    CHECK(!query_process(proc, 61, &protection, 1, &protection_len) &&
        protection == 0 && protection_len == 1, 124);
    U session = 0xdead, session_len = 0;
    CHECK(!query_process(proc, 24, &session, sizeof(session), &session_len) &&
        session == 1 && session_len == sizeof(session), 136);
    CHECK(!close1(proc), 125);
    H bad = 0;
    CHECK(open_sender_process(&bad, port, (Msg *)m, 1, 0x1000, 0) == 0xc000000du && !bad, 126);
    CHECK(open_sender_process(&bad, 0x7ffc, (Msg *)m, 0, 0x1000, 0) == 0xc0000008u && !bad, 127);
    CHECK(open_sender_process(&bad, port, 0, 0, 0x1000, 0) == 0xc000000du && !bad, 128);
    CHECK(open_sender_process(&bad, port, (Msg *)m, 0, 0x1000, (const Attr *)0x100)
        == 0xc0000005u && !bad, 129);
    Attr bad_oa = {0};
    CHECK(open_sender_process(&bad, port, (Msg *)m, 0, 0x1000, &bad_oa)
        == 0xc000000du && !bad, 130);
}

#ifndef SERVER
static void check_self_sender(H port) {
    ProcessBasicInfo self = {0};
    U len = 0;
    CHECK(!query_process(~(H)0, 0, &self, sizeof(self), &len) &&
        len == sizeof(self) && self.pid, 131);
    Msg header = {.length = 4, .total = 44, .type = 1, .pid = self.pid, .tid = 1, .id = 2};
    H proc = 0;
    CHECK(!open_sender_process(&proc, port, &header, 0, 0x1000, 0) && proc, 132);
    ProcessBasicInfo info = {0};
    CHECK(!query_process(proc, 0, &info, sizeof(info), &len) && info.pid == self.pid, 133);
    uint8_t protection = 0xaa;
    CHECK(!query_process(proc, 61, &protection, 1, 0) && protection == 0, 134);
    CHECK(!close1(proc), 135);
}
#endif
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
    PortAttr bad = {.qos_size = 12, .max_length = 39};
    CHECK(create(&listener, &oa, (H)&bad) == 0xc000000du && !listener, 68);
    bad.max_length = 44;
    bad.flags = 0x80000000;
    CHECK(create(&listener, &oa, (H)&bad) == 0xc00000bbu && !listener, 69);
    oa.sd = (H)sd;
    CHECK(!create(&listener, &oa, (H)&settings) && listener, 79);
    H denied = 0;
    CHECK(connect1(&denied, &port, 0, 0, 0, 0, 0, 0, 0, 0, &timeout) == 0xc0000022u && !denied, 80);
    CHECK(!close1(listener), 81);
    oa.sd = 0;
    CHECK(!create(&listener, &oa, (H)&settings) && listener, 17);
    H unused = 0;
    CHECK(create(&unused, &oa, 0) == 0xc0000035u && !unused, 43);
    static const int64_t short_wait = -150000;
    Msg early = {.length = 4, .total = 44, .value = 0xcafecafe, .guard = 0xabcdef01};
    H size = 44;
    CHECK(connect1(&unused, &port, 0, 0, 0, 0, &early, &size, 0, 0, &short_wait) == 0x102u, 44);
    CHECK(!unused && size == 44 && early.guard == 0xabcdef01, 45);
    CHECK(exchange(listener, 0, 0, 0, &early, &size, 0, &short_wait) == 0x102u, 46);
    CHECK(size == 44 && early.value == 0xcafecafe, 47);
    Msg self_post = {.length = 4, .total = 44, .value = 0x20202020, .guard = 0xabcdef01};
    CHECK(!exchange(listener, 0x10000, &self_post, 0, 0, 0, 0, 0) && self_post.id, 136);
    Msg self_got = {.guard = 0xabcdef01};
    H self_size = 44;
    CHECK(!exchange(listener, 0, 0, 0, &self_got, &self_size, 0, &short_wait), 137);
    CHECK(self_got.guard == 0xabcdef01 && self_got.id == self_post.id, 138);
    check_msg(&self_got, self_size, 1, 0x20202020);
    CHECK(exchange(listener, 0, 0, 0, &early, &size, 0, &short_wait) == 0x102u, 139);
    SAY("READY");
    Msg m = {.guard = 0xabcdef01};
    H len = 40;
    MessageAttr attrs = {.allocated = 0xe0000000, .valid = 0x40000000, .guard = 0x76543210};
    CHECK(exchange(listener, 0, 0, 0, &m, &len, (H)&attrs, &timeout) == 0xc0000023u, 18);
    CHECK(attrs.valid == 0x40000000 && attrs.guard == 0x76543210, 70);
    CHECK(len == 44 && m.value == 0 && m.guard == 0xabcdef01, 19);
    CHECK(!exchange(listener, 0x100000, 0, 0, &m, &len, (H)&attrs, &timeout), 20);
    CHECK(attrs.valid == 0x20000000 && !attrs.port && attrs.id == m.id && attrs.sequence, 71);
    check_msg(&m, len, 10, 0x11223344);
    CHECK(m.pid && m.tid && m.id, 21);
    CHECK(m.pid != ~(H)0 && m.tid != ~(H)0 && m.id != ~(U)0, 48);
    H sender = m.pid;
    CHECK(exchange(listener, 0x410000, &m, 0, 0, 0, 0, 0) == 0xc000000du, 96);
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
    const H context = 0xbadf00d123456789ULL;
    ++attrs.id;
    CHECK(accept1(&peer, listener, 0, 0, (H)&settings, context, &m, (H)&attrs, 1)
        == 0xc000000du && !peer, 93);
    --attrs.id;
    CHECK(!accept1(&peer, listener, 0, 0, (H)&settings, context, &m, (H)&attrs, 1) && peer, 23);
    struct { U flags, sequence; H context; } basic = {0};
    U returned = 0;
    CHECK(query_port(peer, 0, &basic, 8, &returned) == 0xc0000004u && !basic.flags, 89);
    CHECK(!query_port(peer, 0, &basic, sizeof(basic), &returned) && returned == sizeof(basic), 90);
    CHECK(basic.context == context && basic.flags == settings.flags && basic.sequence, 91);
    U peer_sequence = basic.sequence;
    CHECK(!query_port(listener, 0, &basic, sizeof(basic), 0) && !basic.context &&
        basic.sequence != peer_sequence && basic.flags == settings.flags, 92);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, (H)&attrs, &timeout), 24);
    CHECK(attrs.valid == 0x20000000 && attrs.port == context && attrs.id == m.id, 72);
    CHECK(!attrs.message && !attrs.callback && attrs.guard == 0x76543210, 73);
    check_msg(&m, len, 1, 0xaabbccdd);
    CHECK(m.pid && m.tid && m.id && m.id != connect_id, 25);
    check_sender(listener, &m);
    CHECK(m.pid == sender && m.tid != worker_tid, 49);
    U request_id = m.id;
    m.value ^= 0x12345678;
    ++attrs.sequence;
    CHECK(exchange(peer, 0x10001, &m, (H)&attrs, 0, 0, 0, 0) == 0xc000000du, 94);
    --attrs.sequence;
    CHECK(!exchange(peer, 0x10001, &m, (H)&attrs, 0, 0, 0, 0), 26);
    CHECK(exchange(peer, 1, &m, 0, 0, 0, 0, 0) != 0, 27);
    CHECK(exchange(listener, 0x410000, &m, 0, 0, 0, 0, 0) == 0xc000000du, 97);
    MessageWorkAttr work_attrs = {.allocated = 0x7e000000, .direct = 0x13572468, .guard = 0x76543210};
    len = 40;
    CHECK(exchange(listener, 0, 0, 0, &m, &len, (H)&work_attrs, &timeout) == 0xc0000023u, 99);
    CHECK(len == 44 && !work_attrs.valid && !work_attrs.work_ticket, 100);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, (H)&work_attrs, &timeout), 28);
    CHECK(work_attrs.valid == 0x22000000 && work_attrs.work_ticket == 0x1122334455667788ULL &&
        work_attrs.id == m.id && work_attrs.guard == 0x76543210, 98);
    CHECK(work_attrs.port == context && !work_attrs.message && work_attrs.direct == 0x13572468, 101);
    check_msg(&m, len, 1, 0x12345678);
    struct { U allocated, valid; H ticket; } reply = {0x02000000, 0x02000000, 0};
    m.value = 0x87654321;
    CHECK(!exchange(listener, 0x410000, &m, (H)&reply, 0, 0, 0, 0), 102);
    CHECK(!exchange(listener, 0, 0, 0, &m, &len, (H)&work_attrs, &timeout), 103);
    CHECK(work_attrs.valid == 0x20000000 && work_attrs.id == m.id, 104);
    check_msg(&m, len, 1, 0xdeadcafe);
    CHECK(m.id && m.id != request_id, 29);
    CHECK(!close1(peer) && !close1(listener), 30);
    CHECK(!create(&listener, &oa, 0) && listener && !close1(listener), 31);
    {
        static const Name late_port = NAME(L"\\RPC Control\\WinDroidLate");
        Attr late_oa = {sizeof(Attr), 0, &late_port, 0x40, 0, 0};
        H late_listener = 0;
        CHECK(!create(&late_listener, &late_oa, (H)&settings) && late_listener, 140);
        signal_sem(arrived_sem);
        Msg cm = {.guard = 0xabcdef01};
        H clen = 44;
        MessageAttr cattrs = {.allocated = 0xe0000000, .valid = 0x40000000, .guard = 0x76543210};
        CHECK(!exchange(late_listener, 0, 0, 0, &cm, &clen, (H)&cattrs, &timeout), 141);
        CHECK((cm.type & 255) == 10 && cm.value == 0x51525354 && cm.id, 142);
        CHECK(cattrs.valid == 0x20000000 && cattrs.id == cm.id && cattrs.sequence, 143);
        H late_peer = 0;
        CHECK(!accept1(&late_peer, late_listener, 0, 0, (H)&settings, 0x1234, &cm, (H)&cattrs, 1)
            && late_peer, 144);
        Msg req = {.guard = 0xabcdef01};
        H rlen = 44;
        CHECK(!exchange(late_listener, 0, 0, 0, &req, &rlen, 0, &timeout), 145);
        CHECK((req.type & 255) == 1 && req.value == 0x61626364 && req.id, 146);
        CHECK(!wait1(gate_sem, 0, &timeout), 147);
        req.value ^= 0x01010101;
        CHECK(!exchange(late_listener, 1, &req, 0, 0, 0, 0, 0), 148);
        CHECK(!close1(late_peer) && !close1(late_listener), 149);
        signal_sem(arrived_sem);
    }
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
    Attr absent = {sizeof(Attr), 0, &missing, 0, 0, 0};
    CHECK(connect_ex(&unused, &absent, 0, 0, 0x20000, sd, 0, 0, 0, 0, &timeout)
        == 0xc0000034u && !unused, 82);
    static const Name rpc = NAME(L"\\RPC Control");
    Attr dir = {sizeof(Attr), 0, &rpc, 0x40, 0, 0};
    H root = 0;
    U descriptor[32] = {0xdeadbeef}, needed = 0;
    CHECK(!open_dir(&root, 0x20001, &dir), 83);
    CHECK(query_security(root, 0x17, descriptor, 20, &needed) == 0xc0000023u &&
        descriptor[0] == 0xdeadbeef && needed > 20 && needed <= sizeof(descriptor), 84);
    CHECK(!query_security(root, 0x17, descriptor, needed, &needed) && !close1(root), 85);
    CHECK((descriptor[0] & 0x800400ff) == 0x80040001 && descriptor[1] && descriptor[2] &&
        descriptor[4] && descriptor[4] + 8 <= needed, 86);
    CHECK(!open_dir(&root, 1, &dir), 87);
    CHECK(query_security(root, 4, descriptor, sizeof(descriptor), &needed) == 0xc0000022u && !close1(root), 88);
    static const Name theme = NAME(L"\\ThemeApiPort");
    Attr theme_attr = {sizeof(Attr), 0, &theme, 0x40, 0, 0};
    H theme_port = 0;
    CHECK(!create(&theme_port, &theme_attr, 0) && theme_port && !close1(theme_port), 65);
    CHECK(connect1(&unused, &theme, 0, 0, 0x20000, 0, &m, &len, 0, 0, &timeout)
        == 0xc0000034u, 66);
    static const Name fontcache = NAME(L"\\BaseNamedObjects\\FontCachePort");
    Attr fontcache_attr = {sizeof(Attr), 0, &fontcache, 0x40, 0, 0};
    H fontcache_port = 0;
    CHECK(!create(&fontcache_port, &fontcache_attr, 0) && fontcache_port, 121);
    Msg fc_msg = {.length = 4, .total = 44};
    H fc_len = sizeof(fc_msg);
    int64_t short_timeout = -500000;
    CHECK(exchange(fontcache_port, 0, 0, 0, &fc_msg, &fc_len, 0, &short_timeout)
        == 0x102u, 122);
    CHECK(!close1(fontcache_port), 123);
    CHECK(connect1(&unused, &fontcache, 0, 0, 0x20000, 0, &m, &len, 0, 0, &timeout)
        == 0xc0000034u, 124);
    CHECK(!unused && len == 44 && m.value == 0x11223344 && m.guard == 0xabcdef01, 67);
    CHECK(connect1(&unused, &port, 0, 0, 0, 1, &m, &len, 0, 0, &timeout) == 0xc0000005u, 61);
    CHECK(!unused && len == 44 && m.value == 0x11223344, 62);
    const U other_sid[3] = {0x00000101u, 0x05000000u, 19};
    CHECK(connect1(&unused, &port, 0, 0, 0, (H)other_sid, &m, &len, 0, 0, &timeout)
        == 0xc0000022u && !unused && len == 44 && m.value == 0x11223344, 120);
    m.pid = ~(H)0;
    m.tid = ~(H)0;
    m.id = ~(U)0;
    Attr server = {sizeof(Attr), 0, &port, 0, 0, 0};
    Attr local = {.size = sizeof(Attr)};
    PortAttr client_attr = settings;
    client_attr.flags |= 0x10000;
    client_attr.level = 2;
    client_attr.effective = 0;
    MessageAttr attrs = {.allocated = 0xe0000000, .guard = 0x76543210};
    CHECK(connect_ex(&client, &server, &local, &client_attr, 0x20000, sd, &m, &len, 0, &attrs, &timeout)
        == 0xc0000022u && !client && !attrs.valid, 74);
    sd[7] = 0x00140000;
    CHECK(!connect_ex(&client, &server, &local, &client_attr, 0x20000, sd, &m, &len, 0, &attrs, &timeout)
        && client, 32);
    CHECK(attrs.valid == 0x20000000 && !attrs.port && attrs.id == m.id && attrs.guard == 0x76543210, 75);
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
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 1, &timeout) == 0xc0000005u, 64);
    H invalid = 0x2000000040000000ULL;
    CHECK(exchange(copy, 0x20000, &m, (H)&invalid, &m, &len, 0, &timeout) == 0xc000000du, 76);
    m.length = 8;
    m.total = 48;
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc000002fu, 77);
    m.length = 4;
    m.total = 44;
    m.offset = 4;
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc00000bbu, 52);
    m.offset = 0;
    m.total = 43;
    CHECK(exchange(copy, 0x20000, &m, 0, &m, &len, 0, &timeout) == 0xc000000du, 53);
    m.total = 44;
    MessageAttr attrs = {.allocated = 0xe0000000, .valid = 0x20000000,
        .message = 0xfedcba9876543210ULL, .guard = 0x76543210};
    CHECK(!exchange(copy, 0x120000, &m, (H)&attrs, &m, &len, (H)&attrs, &timeout), 40);
    CHECK(attrs.valid == 0x20000000 && attrs.id == m.id && !attrs.port && attrs.guard == 0x76543210, 78);
    CHECK(attrs.message == 0xfedcba9876543210ULL, 95);
    check_msg(&m, len, 2, 0xaabbccdd ^ 0x12345678);
    check_sender(copy, &m);
    check_self_sender(copy);
    MessageWorkAttr work_attrs = {.allocated = 0x7e000000, .valid = 0x22000000,
        .message = 0xfedcba9876543210ULL, .work_ticket = 0x1122334455667788ULL, .guard = 0x76543210};
    Msg request = {.length = 4, .total = 44, .value = 0x12345678, .guard = 0xabcdef01};
    CHECK(!exchange(copy, 0x20000, &request, (H)&work_attrs, &request, &len, (H)&work_attrs, &timeout), 105);
    check_msg(&request, len, 2, 0x87654321);
    CHECK(work_attrs.valid == 0x22000000 && !work_attrs.work_ticket && work_attrs.id == request.id &&
        work_attrs.message == 0xfedcba9876543210ULL && work_attrs.guard == 0x76543210, 106);
    U modified[3] = {0xdeadbeef, 0xdeadbeef, 0xdeadbeef}, info_len = 0xdead;
    CHECK(!query_msg(copy, &request, 1, modified, sizeof(modified), &info_len) &&
        modified[0] == 0x3e7 && modified[1] == 0 && modified[2] == 0xdeadbeef && info_len == 8, 107);
    modified[0] = 0xdeadbeef;
    info_len = 0xdead;
    CHECK(query_msg(copy, &request, 1, modified, 4, &info_len) == 0xc0000004u &&
        modified[0] == 0xdeadbeef && info_len == 0xdead, 108);
    CHECK(query_msg(copy, &request, 99, modified, sizeof(modified), &info_len) == 0xc0000002u, 109);
    CHECK(query_msg(0x7ffc, &request, 1, modified, sizeof(modified), &info_len) == 0xc0000008u, 110);
    CHECK(query_msg(copy, 0, 1, modified, sizeof(modified), &info_len) == 0xc000000du, 111);
    H thread_token = 0;
    U token_stats[14] = {0}, token_len = 0;
    CHECK(!impersonate_port(copy, &request, 0), 112);
    CHECK(!open_thread_token((H)-2, 8, 0, &thread_token) && thread_token, 113);
    CHECK(!query_token(thread_token, 10, token_stats, sizeof(token_stats), &token_len) &&
        token_len == 56 && token_stats[6] == 2 && token_stats[7] == 2, 114);
    CHECK(!close1(thread_token), 115);
    CHECK(impersonate_port(copy, &request, 2) == 0xc000000du, 116);
    CHECK(impersonate_port(0x7ffc, &request, 0) == 0xc0000008u, 117);
    CHECK(impersonate_port(copy, 0, 0) == 0xc000000du, 118);
    CHECK(!impersonate_port(copy, &request, 1), 119);
    Msg last = {.length = 4, .total = 44, .value = 0xdeadcafe, .guard = 0xabcdef01};
    CHECK(exchange(copy, 0x20000, &last, 0, &last, &len, 0, &timeout) == 0xc0000037u, 41);
    CHECK(last.guard == 0xabcdef01 && !close1(copy), 42);
    {
        static const Name late_port = NAME(L"\\RPC Control\\WinDroidLate");
        Attr server = {sizeof(Attr), 0, &late_port, 0, 0, 0};
        Attr local = {.size = sizeof(Attr)};
        PortAttr client_attr = settings;
        client_attr.flags |= 0x10000;
        client_attr.level = 2;
        client_attr.effective = 0;
        MessageAttr cattrs = {.allocated = 0xe0000000, .guard = 0x76543210};
        Msg cm = {.length = 4, .total = 44, .value = 0x51525354, .guard = 0xabcdef01};
        H clen = 44;
        H late_client = 0;
        CHECK(!wait1(arrived_sem, 0, &timeout), 144);
        CHECK(!connect_ex(&late_client, &server, &local, &client_attr, 0x20000, sd, &cm, &clen, 0,
            &cattrs, &timeout) && late_client, 140);
        Msg req = {.length = 4, .total = 44, .value = 0x61626364, .guard = 0xabcdef01};
        CHECK(!exchange(late_client, 0, &req, 0, 0, 0, 0, 0) && req.id, 141);
        CHECK(!close1(late_client), 142);
        signal_sem(gate_sem);
        CHECK(!wait1(arrived_sem, 0, &timeout), 143);
    }
    SAY("PASS deferred connect, SyncWait, shared section, duplicate, in-place reply, disconnect");
#else
    SAY("PASS client thread and semaphore control");
#endif
    exit1(~(H)0, 0);
}
#endif
