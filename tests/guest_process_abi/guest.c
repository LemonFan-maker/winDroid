#include <stdint.h>

typedef uint64_t H;
typedef uint32_t U;
typedef uint16_t W;
typedef unsigned char B;

#define NT(fn, ...) __declspec(dllimport) U fn(__VA_ARGS__)
NT(NtQueryInformationProcess, H, U, void*, U, U*);
NT(NtSetInformationProcess, H, U, const void*, U);
NT(NtQueryInformationThread, H, U, void*, U, U*);
NT(NtCreateEvent, H*, U, void*, U, U);
NT(NtOpenProcessToken, H, U, H*);
NT(NtOpenProcess, H*, U, void*, void*);
NT(NtClose, H);
NT(NtTerminateProcess, H, U);
NT(NtWriteFile, H, H, H, H, H*, const char*, U, H, H);

static const H self_proc = (H)-1;
static const H self_thread = (H)-2;
static const U bad_handle = 0xc0000008;
static const U bad_class = 0xc0000003;
static const U bad_length = 0xc0000004;
static const U bad_pointer = 0xc0000005;
static const U invalid = 0xc000000d;
static const U misaligned = 0x80000002u;
static const U buffer_too_small = 0xc0000023;

static void say(const char* text, U len) {
    H io[2];
    NtWriteFile(8, 0, 0, 0, io, text, len, 0, 0);
}

#define SAY(s) say(s "\n", sizeof(s))
#define CHECK(x) do { if (!(x)) { SAY("[FAIL] " #x); NtTerminateProcess((H)-1, 1); } } while (0)

static void fill(B* p, U n, B v) {
    for (U i = 0; i < n; ++i) p[i] = v;
}

static U all(const B* p, U n, B v) {
    for (U i = 0; i < n; ++i) {
        if (p[i] != v) return 0;
    }
    return 1;
}

static U same(const B* a, const B* b, U n) {
    for (U i = 0; i < n; ++i) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

struct BasicProcessInfo {
    U exit_status;
    U padding0;
    H peb;
    H affinity;
    int32_t base_priority;
    U padding1;
    H pid;
    H ppid;
};

_Static_assert(sizeof(struct BasicProcessInfo) == 48, "PROCESS_BASIC_INFORMATION");

static H open_self_process(H* out_ppid) {
    struct BasicProcessInfo bi;
    U ret = 0;
    CHECK(!NtQueryInformationProcess(self_proc, 0, &bi, sizeof(bi), &ret));
    CHECK(ret == sizeof(bi) && bi.pid);
    if (out_ppid) *out_ppid = bi.ppid;
    struct {
        H pid;
        H tid;
    } cid = {bi.pid, 0};
    H proc = 0;
    CHECK(!NtOpenProcess(&proc, 0x1f0fff, 0, &cid) && proc);
    return proc;
}

static void check_process_handles(H event, H token) {
    const U classes8[2] = {7, 26};
    for (U i = 0; i < 2; ++i) {
        B buf[12];
        U ret = 0;
        fill(buf, sizeof(buf), 0xa5);
        CHECK(NtQueryInformationProcess(0x7fffffffu, classes8[i], buf, 8, &ret) ==
            bad_handle);
        CHECK(ret == 8 && all(buf, sizeof(buf), 0xa5));
        ret = 0x11111111u;
        CHECK(NtQueryInformationProcess(event, classes8[i], buf, 8, &ret) ==
            bad_handle);
        CHECK(ret == 8 && all(buf, sizeof(buf), 0xa5));
        ret = 0;
        CHECK(NtQueryInformationProcess(token, classes8[i], buf, 8, &ret) ==
            bad_handle);
        CHECK(ret == 8 && all(buf, sizeof(buf), 0xa5));
        ret = 0;
        CHECK(!NtQueryInformationProcess(self_proc, classes8[i], buf, 8, &ret));
        CHECK(ret == 8);
        for (U j = 0; j < 8; ++j) CHECK(buf[j] == 0);
        CHECK(buf[8] == 0xa5 && buf[11] == 0xa5);
    }

    const U classes4[2] = {12, 19};
    for (U i = 0; i < 2; ++i) {
        U val = 0xa5a5a5a5u;
        U ret = 0;
        CHECK(NtQueryInformationProcess(0x7fffffffu, classes4[i], &val, 4, &ret) ==
            bad_handle);
        CHECK(ret == 4 && val == 0xa5a5a5a5u);
        ret = 0x22222222u;
        CHECK(NtQueryInformationProcess(event, classes4[i], &val, 4, &ret) ==
            bad_handle);
        CHECK(ret == 4 && val == 0xa5a5a5a5u);
        ret = 0;
        CHECK(NtQueryInformationProcess(token, classes4[i], &val, 4, &ret) ==
            bad_handle);
        CHECK(ret == 4 && val == 0xa5a5a5a5u);
        ret = 0;
        CHECK(!NtQueryInformationProcess(self_proc, classes4[i], &val, 4, &ret));
        CHECK(ret == 4 && val == 0);
    }

    U cookie = 0xa5a5a5a5u;
    U ret = 0;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 36, &cookie, 4, &ret) == bad_handle);
    CHECK(ret == 4 && cookie == 0xa5a5a5a5u);
    ret = 0x33333333u;
    CHECK(NtQueryInformationProcess(event, 36, &cookie, 4, &ret) == bad_handle);
    CHECK(ret == 4 && cookie == 0xa5a5a5a5u);
    ret = 0;
    CHECK(NtQueryInformationProcess(token, 36, &cookie, 4, &ret) == bad_handle);
    CHECK(ret == 4 && cookie == 0xa5a5a5a5u);
    ret = 0;
    CHECK(!NtQueryInformationProcess(self_proc, 36, &cookie, 4, &ret));
    CHECK(ret == 4 && cookie == 0x57494e44u);

    H parent_pid = 0;
    H proc = open_self_process(&parent_pid);
    cookie = 0;
    ret = 0;
    CHECK(!NtQueryInformationProcess(proc, 36, &cookie, 4, &ret));
    CHECK(ret == 4 && cookie == 0x57494e44u);
    CHECK(!NtClose(proc));
    if (parent_pid) {
        struct {
            H pid;
            H tid;
        } pcid = {parent_pid, 0};
        H parent = 0;
        if (!NtOpenProcess(&parent, 0x1f0fff, 0, &pcid) && parent) {
            cookie = 0xa5a5a5a5u;
            ret = 0;
            CHECK(NtQueryInformationProcess(parent, 36, &cookie, 4, &ret) == invalid);
            CHECK(ret == 4 && cookie == 0xa5a5a5a5u);
            CHECK(!NtClose(parent));
        }
    }

    B img[72];
    fill(img, sizeof(img), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 37, img, 0x40, &ret) == bad_handle);
    CHECK(ret == 0x40 && all(img, sizeof(img), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(event, 37, img, 0x40, &ret) == bad_handle);
    CHECK(ret == 0x40 && all(img, sizeof(img), 0xa5));
    ret = 0x44444444u;
    CHECK(NtQueryInformationProcess(token, 37, img, 0x40, &ret) == bad_handle);
    CHECK(ret == 0x40 && all(img, sizeof(img), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 37, img, 0x3f, &ret) == bad_length);
    CHECK(ret == 0x40 && all(img, sizeof(img), 0xa5));
    ret = 0;
    CHECK(!NtQueryInformationProcess(self_proc, 37, img, 0x40, &ret));
    CHECK(ret == 0x40 && img[0] == 0 && img[0x40] == 0xa5 && img[71] == 0xa5);

    B mit[12];
    fill(mit, sizeof(mit), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 52, mit, 8, &ret) == bad_handle);
    CHECK(ret == 8 && all(mit, sizeof(mit), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(event, 52, mit, 8, &ret) == bad_handle);
    CHECK(ret == 8 && all(mit, sizeof(mit), 0xa5));
    ret = 0x55555555u;
    CHECK(NtQueryInformationProcess(token, 52, mit, 8, &ret) == bad_handle);
    CHECK(ret == 8 && all(mit, sizeof(mit), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 52, 0, 0, &ret) == bad_length);
    CHECK(ret == 8);
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 52, 0, 8, &ret) == bad_length);
    CHECK(ret == 8);
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 52, mit, 4, &ret) == bad_length);
    CHECK(ret == 8 && all(mit, sizeof(mit), 0xa5));
    ret = 0;
    CHECK(!NtQueryInformationProcess(self_proc, 52, mit, 8, &ret));
    CHECK(ret == 8);
    for (U i = 0; i < 8; ++i) CHECK(mit[i] == 0);
    CHECK(mit[8] == 0xa5 && mit[11] == 0xa5);
    fill(mit, sizeof(mit), 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationProcess(self_proc, 52, mit, sizeof(mit), &ret));
    CHECK(ret == 8);
    for (U i = 0; i < 8; ++i) CHECK(mit[i] == 0);
    CHECK(mit[8] == 0xa5 && mit[11] == 0xa5);

    B text[64];
    fill(text, sizeof(text), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 27, text, sizeof(text), &ret) ==
        bad_handle);
    CHECK(all(text, sizeof(text), 0xa5));
    CHECK(NtQueryInformationProcess(0x7fffffffu, 27, text, sizeof(text), (U*)1) ==
        bad_pointer);
    CHECK(all(text, sizeof(text), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 27, text, 8, &ret) == bad_length);
    CHECK(ret > 8 && all(text, sizeof(text), 0xa5));
    ret = 0;
    CHECK(NtQueryInformationProcess(self_proc, 27, 0, 0, &ret) == bad_length);
    CHECK(ret > 8);
}

static void process_tls_tests(void) {
    struct ThreadTls {
        U flags;
        U padding;
        H tls_data;
        H thread_id;
    };
    struct ProcessTls {
        U reserved;
        U op;
        U count;
        U index;
        struct ThreadTls data[3];
    };
    _Static_assert(sizeof(struct ThreadTls) == 24, "THREAD_TLS_INFORMATION");
    _Static_assert(sizeof(struct ProcessTls) == 16 + 3 * 24, "PROCESS_TLS_INFORMATION");

    struct ProcessTls req;
    fill((B*)&req, sizeof(req), 0);
    CHECK(!NtSetInformationProcess(self_proc, 0x23, &req, 40));

    fill((B*)&req, sizeof(req), 0);
    req.op = 2;
    CHECK(NtSetInformationProcess(self_proc, 0x23, &req, 40) == invalid);

    fill((B*)&req, sizeof(req), 0xa5);
    req.reserved = 0;
    req.op = 1;
    req.count = 2;
    req.index = 0;
    B snap[sizeof(req)];
    for (U i = 0; i < sizeof(req); ++i) snap[i] = ((const B*)&req)[i];
    CHECK(NtSetInformationProcess(self_proc, 0x23, &req, 40) == bad_length);
    CHECK(same((const B*)&req, snap, sizeof(req)));

    fill((B*)&req, sizeof(req), 0);
    req.op = 1;
    req.count = 4;
    CHECK(NtSetInformationProcess(self_proc, 0x23, &req, sizeof(req)) == bad_length);
}

static void thread_query_tests(void) {
    typedef struct {
        W length;
        W max;
        U pad;
        const void* buffer;
    } ThreadName;
    typedef struct {
        ThreadName hdr;
        W data[8];
    } NameQuery;
    typedef struct {
        U thread_id;
        U creation_time_low;
        U flags;
        U reserved2;
    } Ticket;
    typedef struct {
        Ticket value;
        U tail;
    } TicketQuery;
    _Static_assert(sizeof(NameQuery) == 32, "NameQuery");
    _Static_assert(sizeof(TicketQuery) == 20, "TicketQuery");

    NameQuery qn;
    fill((B*)&qn, sizeof(qn), 0xa5);
    U ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 38, (B*)&qn + 1, 22, &ret) ==
        misaligned);
    CHECK(all((const B*)&qn, sizeof(qn), 0xa5) && ret == 0xdeadbeefu);
    ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 38, (B*)&qn + 2, 22, &ret) ==
        misaligned);
    CHECK(all((const B*)&qn, sizeof(qn), 0xa5) && ret == 0xdeadbeefu);
    ret = 0;
    CHECK(NtQueryInformationThread(self_thread, 38, (B*)&qn + 1, 22, &ret) ==
        misaligned);
    CHECK(ret == 0);
    ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 38, 0, 0, &ret) == buffer_too_small);
    CHECK(ret == 16);
    ret = 0;
    CHECK(NtQueryInformationThread(self_thread, 38, 0, 0, &ret) == buffer_too_small);
    CHECK(ret == 16);
    fill((B*)&qn, sizeof(qn), 0);
    ret = 0;
    CHECK(!NtQueryInformationThread(self_thread, 38, &qn, sizeof(qn), &ret));
    CHECK(ret == 16 && qn.hdr.length == 0 && qn.hdr.max == 0);
    CHECK(qn.hdr.buffer == (const void*)qn.data);
    CHECK(((const B*)&qn)[16] == 0);

    CHECK(NtQueryInformationThread(0x7ffc, 38, &qn, sizeof(qn), (U*)1) ==
        bad_pointer);
    CHECK(NtQueryInformationThread(0x7ffc, 44, 0, 0, (U*)1) == bad_pointer);
    CHECK(NtQueryInformationThread(0x7ffc, 38, &qn, sizeof(qn), &ret) ==
        bad_handle);
    CHECK(NtQueryInformationThread(0x7ffc, 44, 0, 0, &ret) == bad_handle);

    TicketQuery tq;
    fill((B*)&tq, sizeof(tq), 0xa5);
    ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 44, (B*)&tq + 1, 16, &ret) ==
        misaligned);
    CHECK(all((const B*)&tq, sizeof(tq), 0xa5) && ret == 0xdeadbeefu);
    ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 44, (B*)&tq + 2, 16, &ret) ==
        misaligned);
    CHECK(all((const B*)&tq, sizeof(tq), 0xa5) && ret == 0xdeadbeefu);
    ret = 0xdeadbeefu;
    CHECK(NtQueryInformationThread(self_thread, 44, (B*)&tq + 1, 8, &ret) ==
        bad_length);
    CHECK(all((const B*)&tq, sizeof(tq), 0xa5) && ret == 0xdeadbeefu);
    fill((B*)&tq, sizeof(tq), 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationThread(self_thread, 44, &tq, 16, &ret));
    CHECK(ret == 16 && tq.value.flags == 1 && tq.value.reserved2 == 0);
    CHECK(tq.tail == 0xa5a5a5a5u);

    B buf[8];
    fill(buf, sizeof(buf), 0xa5);
    ret = 0x66666666u;
    CHECK(NtQueryInformationThread(self_thread, 7, buf, sizeof(buf), &ret) ==
        bad_class);
    CHECK(ret == 0x66666666u && all(buf, sizeof(buf), 0xa5));
}

static void unknown_process_class(void) {
    B buf[8];
    fill(buf, sizeof(buf), 0xa5);
    U ret = 0x77777777u;
    CHECK(NtQueryInformationProcess(self_proc, 3, buf, sizeof(buf), &ret) ==
        bad_class);
    CHECK(ret == 0x77777777u && all(buf, sizeof(buf), 0xa5));
    ret = 0x88888888u;
    CHECK(NtQueryInformationProcess(self_proc, 3, buf, sizeof(buf), (U*)1) ==
        bad_class);
    CHECK(ret == 0x88888888u && all(buf, sizeof(buf), 0xa5));
}

void Entry(void) {
    H token = 0;
    CHECK(!NtOpenProcessToken(self_proc, 8, &token) && token);
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0) && event);
    check_process_handles(event, token);
    SAY("[PASS] Process information handle validation and output contracts");
    process_tls_tests();
    SAY("[PASS] ProcessTlsInformation validation");
    thread_query_tests();
    SAY("[PASS] Thread information return-length and alignment contracts");
    unknown_process_class();
    SAY("[PASS] Unknown process information class");
    CHECK(!NtClose(event));
    CHECK(!NtClose(token));
    NtTerminateProcess((H)-1, 0);
}
