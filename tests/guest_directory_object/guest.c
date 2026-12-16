#include <stdint.h>

typedef uint64_t HANDLE;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint32_t NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t pad;
    uint64_t Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    uint32_t pad0;
    HANDLE RootDirectory;
    const UNICODE_STRING* ObjectName;
    ULONG Attributes;
    uint32_t pad1;
    uint64_t SecurityDescriptor;
    uint64_t SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} OBJECT_DIRECTORY_INFORMATION;

static NTSTATUS svc1(uint32_t ssn, uint64_t a0) {
    register uint64_t x0 __asm__("x0") = a0;
    switch (ssn) {
    case 0x000f: __asm__ volatile("svc #0x000f" : "+r"(x0) :: "memory"); break;
    default: return 0xc0000002u;
    }
    return (NTSTATUS)x0;
}

static NTSTATUS svc2(uint32_t ssn, uint64_t a0, uint64_t a1) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    switch (ssn) {
    case 0x002c: __asm__ volatile("svc #0x002c" : "+r"(x0) : "r"(x1) : "memory"); break;
    default: return 0xc0000002u;
    }
    return (NTSTATUS)x0;
}

static NTSTATUS svc3(uint32_t ssn, uint64_t a0, uint64_t a1, uint64_t a2) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    switch (ssn) {
    case 0x0058: __asm__ volatile("svc #0x0058" : "+r"(x0) : "r"(x1), "r"(x2) : "memory"); break;
    default: return 0xc0000002u;
    }
    return (NTSTATUS)x0;
}

static NTSTATUS svc5(uint32_t ssn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    switch (ssn) {
    case 0x0048:
        __asm__ volatile("svc #0x0048" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
        break;
    case 0x00c2:
        __asm__ volatile("svc #0x00c2" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
        break;
    default: return 0xc0000002u;
    }
    return (NTSTATUS)x0;
}

static NTSTATUS nt_query_directory_object(HANDLE h, void* buf, ULONG len, uint8_t single,
    uint8_t restart, ULONG* ctx, ULONG* ret_len) {
    register uint64_t x0 __asm__("x0") = h;
    register uint64_t x1 __asm__("x1") = (uint64_t)buf;
    register uint64_t x2 __asm__("x2") = len;
    register uint64_t x3 __asm__("x3") = single;
    register uint64_t x4 __asm__("x4") = restart;
    register uint64_t x5 __asm__("x5") = (uint64_t)ctx;
    register uint64_t x6 __asm__("x6") = (uint64_t)ret_len;
    __asm__ volatile("svc #0x014e"
        : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6) : "memory");
    return (NTSTATUS)x0;
}

static void fail(uint32_t code) {
    svc2(0x002c, (uint64_t)-1, code);
    for (;;) {}
}

static void make_us(UNICODE_STRING* us, const uint16_t* str) {
    uint16_t n = 0;
    while (str[n]) ++n;
    us->Length = (USHORT)(n * 2);
    us->MaximumLength = (USHORT)((n + 1) * 2);
    us->pad = 0;
    us->Buffer = (uint64_t)str;
}

static void init_oa(OBJECT_ATTRIBUTES* oa, HANDLE root, const UNICODE_STRING* name) {
    oa->Length = sizeof(*oa);
    oa->pad0 = 0;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = 0x40;
    oa->pad1 = 0;
    oa->SecurityDescriptor = 0;
    oa->SecurityQualityOfService = 0;
}

static int eq_us(const UNICODE_STRING* us, const char* ascii) {
    uint16_t len = 0;
    while (ascii[len]) ++len;
    if (us->Length != len * 2) return 0;
    const uint16_t* p = (const uint16_t*)us->Buffer;
    if (!p) return 0;
    for (uint16_t i = 0; i < len; ++i) {
        if (p[i] != (uint16_t)(uint8_t)ascii[i]) return 0;
    }
    return p[len] == 0;
}

void Entry(void) {
    uint8_t buf[1024];
    ULONG ctx = 0;
    ULONG ret_len = 99;
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;

    // empty directory returns STATUS_NO_MORE_ENTRIES
    static const uint16_t ds_nodes[] = u"\\DriverStore\\Nodes";
    make_us(&us, ds_nodes);
    init_oa(&oa, 0, &us);
    HANDLE h_nodes = 0;
    if (svc3(0x0058, (uint64_t)&h_nodes, 0x1, (uint64_t)&oa) != 0) fail(1);
    if (nt_query_directory_object(h_nodes, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0x8000001au) {
        fail(2);
    }
    if (ret_len != 0) fail(3);
    svc1(0x000f, h_nodes);

    // missing DIRECTORY_QUERY right fails with STATUS_ACCESS_DENIED
    static const uint16_t known_dlls[] = u"\\KnownDlls";
    make_us(&us, known_dlls);
    init_oa(&oa, 0, &us);
    HANDLE h_traverse = 0;
    if (svc3(0x0058, (uint64_t)&h_traverse, 0x2, (uint64_t)&oa) != 0) fail(4);
    if (nt_query_directory_object(h_traverse, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0xc0000022u) {
        fail(5);
    }
    svc1(0x000f, h_traverse);

    // built-in KnownDllPath symlink entry with zeroed terminator
    HANDLE h_known = 0;
    if (svc3(0x0058, (uint64_t)&h_known, 0x1, (uint64_t)&oa) != 0) fail(6);
    ctx = 123;
    if (nt_query_directory_object(h_known, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0) fail(7);
    const OBJECT_DIRECTORY_INFORMATION* rec = (const OBJECT_DIRECTORY_INFORMATION*)buf;
    if (!eq_us(&rec[0].Name, "KnownDllPath") || !eq_us(&rec[0].TypeName, "SymbolicLink")) fail(8);
    if (rec[1].Name.Length != 0 || rec[1].Name.Buffer != 0) fail(9);
    if (nt_query_directory_object(h_known, buf, sizeof(buf), 1, 0, &ctx, &ret_len) != 0x8000001au) {
        fail(10);
    }
    svc1(0x000f, h_known);

    // create live named objects under \BaseNamedObjects\DirTest
    static const uint16_t ev_a[] = u"\\BaseNamedObjects\\DirTest\\Alpha";
    static const uint16_t ev_b[] = u"\\BaseNamedObjects\\DirTest\\Beta";
    static const uint16_t sem_g[] = u"\\BaseNamedObjects\\DirTest\\Gamma";
    HANDLE h_a = 0, h_b = 0, h_g = 0;
    make_us(&us, ev_a);
    init_oa(&oa, 0, &us);
    if (svc5(0x0048, (uint64_t)&h_a, 0x1f0003, (uint64_t)&oa, 1, 0) != 0) fail(11);
    make_us(&us, ev_b);
    init_oa(&oa, 0, &us);
    if (svc5(0x0048, (uint64_t)&h_b, 0x1f0003, (uint64_t)&oa, 1, 0) != 0) fail(12);
    make_us(&us, sem_g);
    init_oa(&oa, 0, &us);
    if (svc5(0x00c2, (uint64_t)&h_g, 0x1f0003, (uint64_t)&oa, 0, 1) != 0) fail(13);

    // wrong object type, bad handle, null context
    if (nt_query_directory_object(0xdead, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0xc0000008u) {
        fail(14);
    }
    if (nt_query_directory_object(h_a, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0xc0000024u) {
        fail(15);
    }
    static const uint16_t bno[] = u"\\BaseNamedObjects";
    make_us(&us, bno);
    init_oa(&oa, 0, &us);
    HANDLE h_bno = 0;
    if (svc3(0x0058, (uint64_t)&h_bno, 0x3, (uint64_t)&oa) != 0) fail(16);
    if (nt_query_directory_object(h_bno, buf, sizeof(buf), 1, 1, 0, &ret_len) != 0xc0000005u) {
        fail(17);
    }

    // intermediate Directory entry visible in parent
    if (nt_query_directory_object(h_bno, buf, sizeof(buf), 0, 1, &ctx, &ret_len) != 0) fail(18);
    int saw_dir = 0;
    for (uint32_t i = 0; rec[i].Name.Length != 0; ++i) {
        if (eq_us(&rec[i].Name, "DirTest") && eq_us(&rec[i].TypeName, "Directory")) saw_dir = 1;
    }
    if (!saw_dir) fail(19);

    // relative open via RootDirectory
    static const uint16_t rel_dir[] = u"DirTest";
    make_us(&us, rel_dir);
    init_oa(&oa, h_bno, &us);
    HANDLE h_dir = 0;
    if (svc3(0x0058, (uint64_t)&h_dir, 0x1, (uint64_t)&oa) != 0) fail(20);

    // buffer too small reports required size
    ret_len = 0;
    if (nt_query_directory_object(h_dir, buf, 32, 1, 1, &ctx, &ret_len) != 0xc0000023u) fail(21);
    ULONG one_size = ret_len;
    if (one_size < 64) fail(22);

    // single-entry iteration
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0) fail(23);
    if (!eq_us(&rec[0].Name, "Alpha") || !eq_us(&rec[0].TypeName, "Event")) fail(24);
    if (rec[1].Name.Length != 0) fail(25);
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 1, 0, &ctx, &ret_len) != 0) fail(26);
    if (!eq_us(&rec[0].Name, "Beta") || !eq_us(&rec[0].TypeName, "Event")) fail(27);
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 1, 0, &ctx, &ret_len) != 0) fail(28);
    if (!eq_us(&rec[0].Name, "Gamma") || !eq_us(&rec[0].TypeName, "Semaphore")) fail(29);
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 1, 0, &ctx, &ret_len) != 0x8000001au) {
        fail(30);
    }

    // multi-entry pagination with STATUS_MORE_ENTRIES
    if (nt_query_directory_object(h_dir, buf, one_size, 0, 1, &ctx, &ret_len) != 0x00000105u) {
        fail(31);
    }
    if (!eq_us(&rec[0].Name, "Alpha") || rec[1].Name.Length != 0) fail(32);
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 0, 0, &ctx, &ret_len) != 0) fail(33);
    if (!eq_us(&rec[0].Name, "Beta") || !eq_us(&rec[1].Name, "Gamma") || rec[2].Name.Length != 0) {
        fail(34);
    }
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 0, 0, &ctx, &ret_len) != 0x8000001au) {
        fail(35);
    }

    // closing named objects empties directory
    svc1(0x000f, h_a);
    svc1(0x000f, h_b);
    svc1(0x000f, h_g);
    if (nt_query_directory_object(h_dir, buf, sizeof(buf), 1, 1, &ctx, &ret_len) != 0x8000001au) {
        fail(36);
    }

    svc1(0x000f, h_dir);
    svc1(0x000f, h_bno);
    svc2(0x002c, (uint64_t)-1, 0);
}
