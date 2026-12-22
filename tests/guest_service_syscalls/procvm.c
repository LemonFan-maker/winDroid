#include "guest.h"

NT(NtQueryInformationProcess, 0x0019, H, U, void *, U, U *)
NT(NtReadVirtualMemory, 0x003F, H, H, void *, H, H *)
NT(NtWriteVirtualMemory, 0x003A, H, H, const void *, H, H *)
NT(NtAllocateVirtualMemory, 0x0018, H, H *, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, H *, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001E, H, H *, H *, U)
NT(NtAllocateVirtualMemoryEx, 0x0078, H, H *, H *, U, U, const void *, U)
NT(NtQueryVirtualMemory, 0x0023, H, H, U, void *, H, H *)
NT(NtCreateEvent, 0x0048, H *, U, void *, U, U)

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

struct ExtendedBasicProcessInfo {
    H size;
    struct BasicProcessInfo basic;
    U flags;
    U padding;
};

struct MemoryBasicInfo {
    H base_address;
    H allocation_base;
    U allocation_protect;
    uint16_t partition_id;
    uint16_t padding0;
    H region_size;
    U state;
    U protect;
    U type;
    U padding1;
};

_Static_assert(sizeof(struct BasicProcessInfo) == 48, "PROCESS_BASIC_INFORMATION");
_Static_assert(sizeof(struct ExtendedBasicProcessInfo) == 64, "PROCESS_EXTENDED_BASIC_INFORMATION");
_Static_assert(sizeof(struct MemoryBasicInfo) == 48, "MEMORY_BASIC_INFORMATION");

static void fill(uint8_t *p, U n, uint8_t v) {
    for (U i = 0; i < n; ++i) p[i] = v;
}

static U rd16(const uint8_t *p, U off) {
    return (U)p[off] | ((U)p[off + 1] << 8);
}

static U rd32(const uint8_t *p, U off) {
    return rd16(p, off) | (rd16(p, off + 2) << 16);
}

static uint8_t *guard_pages(void) {
    H base = 0;
    H bytes = 0x2000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &bytes, 0x3000, 4));
    CHECK(base != 0 && bytes >= 0x2000);
    H guard = base + 0x1000;
    H guard_bytes = 0x1000;
    U old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &guard, &guard_bytes, 1, &old));
    return (uint8_t *)base;
}

static void free_pages(void *base) {
    H b = (H)base;
    H bytes = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &b, &bytes, 0x8000));
}

static void check_basic_info(const struct BasicProcessInfo *p) {
    CHECK(p->exit_status == 0x103u);
    CHECK(p->padding0 == 0);
    CHECK(p->affinity == 1);
    CHECK(p->base_priority == 8);
    CHECK(p->padding1 == 0);
    CHECK(p->pid >= 1);
}

static void query_basic_process(void) {
    struct BasicProcessInfo pbi;
    fill((uint8_t *)&pbi, sizeof(pbi), 0xa5);
    U ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 0, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(pbi));
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 0, 0, sizeof(pbi), &ret) == 0xc0000004u);
    CHECK(ret == sizeof(pbi));

    uint8_t shortbuf[56];
    fill(shortbuf, sizeof(shortbuf), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 0, shortbuf, sizeof(pbi) - 1, &ret) ==
        0xc0000004u);
    CHECK(ret == sizeof(pbi));
    CHECK(shortbuf[0] == 0xa5 && shortbuf[47] == 0xa5 && shortbuf[48] == 0xa5);

    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 0, shortbuf, sizeof(pbi), &ret));
    CHECK(ret == sizeof(pbi));
    check_basic_info((const struct BasicProcessInfo *)shortbuf);
    CHECK(shortbuf[48] == 0xa5 && shortbuf[55] == 0xa5);

    uint8_t b63[63];
    fill(b63, sizeof(b63), 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationProcess(0, 0, b63, sizeof(b63), &ret));
    CHECK(ret == sizeof(pbi));
    check_basic_info((const struct BasicProcessInfo *)b63);
    CHECK(b63[48] == 0xa5 && b63[62] == 0xa5);

    struct ExtendedBasicProcessInfo pebi;
    fill((uint8_t *)&pebi, sizeof(pebi), 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 0, &pebi, sizeof(pebi), &ret));
    CHECK(ret == sizeof(pebi) && pebi.size == sizeof(pebi));
    check_basic_info(&pebi.basic);
    CHECK(pebi.flags == 0 && pebi.padding == 0);

    fill((uint8_t *)&pbi, sizeof(pbi), 0xa5);
    CHECK(!NtQueryInformationProcess(0, 0, &pbi, sizeof(pbi), 0));
    check_basic_info(&pbi);

    H bogus = 0x7fffffffu;
    fill(shortbuf, sizeof(shortbuf), 0xa5);
    ret = 0x12345678u;
    CHECK(NtQueryInformationProcess(bogus, 0, shortbuf, sizeof(pbi), &ret) == 0xc0000008u);
    CHECK(ret == sizeof(pbi) && shortbuf[0] == 0xa5);
    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    ret = 0x22222222u;
    CHECK(NtQueryInformationProcess((H)event, 0, shortbuf, sizeof(pbi), &ret) == 0xc0000008u);
    CHECK(ret == sizeof(pbi) && shortbuf[0] == 0xa5);
    CHECK(!NtClose(event));

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    fill(guard - 32, 32, 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 0, guard - 32, sizeof(pbi), &ret) == 0xc0000005u);
    CHECK(ret == sizeof(pbi) && *(guard - 32) == 0xa5 && *(guard - 1) == 0xa5);
    U *bad_ret = (U *)(guard - 2);
    fill(shortbuf, sizeof(shortbuf), 0xa5);
    CHECK(NtQueryInformationProcess((H)-1, 0, shortbuf, sizeof(pbi), bad_ret) == 0xc0000005u);
    CHECK(shortbuf[0] == 0xa5);
    free_pages(base);
}

static void query_zero8_process(U cls) {
    uint8_t buf[12];
    fill(buf, sizeof(buf), 0xa5);
    U ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 8);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, cls, buf, 8, &ret));
    CHECK(ret == 8);
    for (U i = 0; i < 8; ++i) CHECK(buf[i] == 0);
    CHECK(buf[8] == 0xa5 && buf[11] == 0xa5);

    fill(buf, sizeof(buf), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, buf, 7, &ret) == 0xc0000004u);
    CHECK(ret == 8 && buf[0] == 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, 0, 8, &ret) == 0xc0000004u);
    CHECK(ret == 8);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    fill(guard - 4, 4, 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, guard - 4, 8, &ret) == 0xc0000005u);
    CHECK(ret == 8 && guard[-4] == 0xa5 && guard[-1] == 0xa5);
    fill(buf, sizeof(buf), 0xa5);
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtQueryInformationProcess((H)-1, cls, buf, 8, bad_ret) == 0xc0000005u);
    CHECK(buf[0] == 0xa5);
    free_pages(base);
}

static void query_zero4_process(U cls) {
    U val = 0xa5a5a5a5u;
    U ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 4);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, cls, &val, 4, &ret));
    CHECK(ret == 4 && val == 0);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    uint8_t *cross = guard - 2;
    cross[0] = 0x5a;
    cross[1] = 0x5b;
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, cls, cross, 4, &ret) == 0xc0000005u);
    CHECK(ret == 4 && cross[0] == 0x5a && cross[1] == 0x5b);
    free_pages(base);
}

static void query_misc_process(void) {
    U val = 0xa5a5a5a5u;
    U ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 24, &val, sizeof(val), &ret));
    CHECK(val == 1 && ret == sizeof(val));
    val = 0xa5a5a5a5u;
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 24, &val, 3, &ret) == 0xc0000004u);
    CHECK(val == 0xa5a5a5a5u && ret == 4);
    ret = 0x11111111u;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 24, &val, sizeof(val), &ret) == 0xc0000008u);
    CHECK(val == 0xa5a5a5a5u && ret == 4);

    val = 0;
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 36, &val, sizeof(val), &ret));
    CHECK(val == 0x57494e44u && ret == 4);
    val = 0xa5a5a5a5u;
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 36, &val, 3, &ret) == 0xc0000004u);
    CHECK(val == 0xa5a5a5a5u && ret == 4);

    uint8_t img[72];
    fill(img, sizeof(img), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 37, img, 0x3f, &ret) == 0xc0000004u);
    CHECK(ret == 0x40 && img[0] == 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 37, img, 0x40, &ret));
    CHECK(ret == 0x40);
    for (U i = 0; i < 0x40; ++i) {
        if (i == 0x20 || i == 0x21 || i == 0x22 || i == 0x23 || i == 0x26 || i == 0x27 ||
            i == 0x30 || i == 0x31 || i == 0x32) continue;
        CHECK(img[i] == 0);
    }
    CHECK(rd32(img, 0x20) == 2);
    CHECK(rd16(img, 0x26) == 10);
    CHECK(rd16(img, 0x30) == 0xaa64u);
    CHECK(img[0x32] == 1);
    CHECK(img[0x40] == 0xa5 && img[0x47] == 0xa5);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    fill(guard - 32, 32, 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 37, guard - 32, 0x40, &ret) == 0xc0000005u);
    CHECK(ret == 0x40 && guard[-32] == 0xa5 && guard[-1] == 0xa5);
    free_pages(base);

    uint8_t mit[12];
    fill(mit, sizeof(mit), 0xa5);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 52, mit, 8, &ret));
    CHECK(ret == 8);
    for (U i = 0; i < 8; ++i) CHECK(mit[i] == 0);
    CHECK(mit[8] == 0xa5 && mit[11] == 0xa5);

    uint8_t prot = 0xa5;
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 61, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 1);
    ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 61, &prot, 1, &ret));
    CHECK(prot == 0 && ret == 1);
    prot = 0xa5;
    ret = 0x33333333u;
    CHECK(NtQueryInformationProcess(0x7fffffffu, 61, &prot, 1, &ret) == 0xc0000008u);
    CHECK(prot == 0xa5 && ret == 1);

    base = guard_pages();
    guard = base + 0x1000;
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 61, guard, 1, &ret) == 0xc0000005u);
    CHECK(ret == 1);
    free_pages(base);

    uint8_t *g2 = guard_pages();
    uint8_t *guard2 = g2 + 0x1000;
    fill(guard2 - 4, 4, 0xa5);
    fill(mit, sizeof(mit), 0xa5);
    ret = 0;
    CHECK(NtQueryInformationProcess((H)-1, 52, guard2 - 4, 8, &ret) == 0xc0000005u);
    CHECK(ret == 0 && guard2[-4] == 0xa5 && guard2[-1] == 0xa5);
    U *bad_ret = (U *)(guard2 - 2);
    fill(mit, sizeof(mit), 0xa5);
    CHECK(NtQueryInformationProcess((H)-1, 52, mit, 8, bad_ret) == 0xc0000005u);
    CHECK(mit[0] == 0xa5);
    free_pages(g2);

    uint8_t *g3 = guard_pages();
    uint8_t *guard3 = g3 + 0x1000;
    fill(mit, sizeof(mit), 0xa5);
    ret = 0x44444444u;
    CHECK(NtQueryInformationProcess((H)-1, 3, mit, 8, &ret) == 0xc0000003u);
    CHECK(ret == 0x44444444u && mit[0] == 0xa5);
    fill(mit, sizeof(mit), 0xa5);
    ret = 0x55555555u;
    CHECK(NtQueryInformationProcess((H)-1, 61, mit, 1, (U *)(guard3 - 2)) == 0xc0000005u);
    CHECK(mit[0] == 0xa5);
    free_pages(g3);
}

static void process_tests(void) {
    query_basic_process();
    query_zero8_process(7);
    query_zero8_process(26);
    query_zero4_process(12);
    query_zero4_process(19);
    query_misc_process();
}

static void vm_copy_tests(void) {
    uint8_t src[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t dst[8];
    H got = 0xdeadbeefu;
    fill(dst, sizeof(dst), 0xa5);
    CHECK(!NtReadVirtualMemory((H)-1, (H)src, dst, sizeof(dst), &got));
    CHECK(got == sizeof(dst));
    for (U i = 0; i < sizeof(dst); ++i) CHECK(dst[i] == src[i]);

    got = 0xdeadbeefu;
    CHECK(!NtReadVirtualMemory((H)-1, 0, 0, 0, &got));
    CHECK(got == 0);
    got = 0xdeadbeefu;
    CHECK(NtReadVirtualMemory((H)-1, (H)src, 0, 8, &got) == 0xc000000du);
    CHECK(got == 0xdeadbeefu);
    got = 0xdeadbeefu;
    CHECK(NtReadVirtualMemory(0xdeadbeefu, (H)src, dst, 8, &got) == 0xc0000008u);
    CHECK(got == 0xdeadbeefu);
    got = 0xdeadbeefu;
    CHECK(NtReadVirtualMemory((H)-1, 0, dst, 8, &got) == 0xc0000005u);
    CHECK(got == 0xdeadbeefu);
    got = 0xdeadbeefu;
    CHECK(NtReadVirtualMemory((H)-1, (H)1, dst, 8, &got) == 0xc0000005u);
    CHECK(got == 0xdeadbeefu);

    uint8_t value = 0x5a;
    H wrote = 0xdeadbeefu;
    CHECK(!NtWriteVirtualMemory(0, (H)&value, src, 1, &wrote));
    CHECK(wrote == 1 && value == 1);
    wrote = 0xdeadbeefu;
    CHECK(!NtWriteVirtualMemory((H)-1, 0, 0, 0, &wrote));
    CHECK(wrote == 0);
    value = 0x5a;
    wrote = 0xdeadbeefu;
    CHECK(NtWriteVirtualMemory((H)-1, (H)&value, 0, 1, &wrote) == 0xc000000du);
    CHECK(wrote == 0xdeadbeefu && value == 0x5a);
    wrote = 0xdeadbeefu;
    CHECK(NtWriteVirtualMemory(0xdeadbeefu, (H)&value, src, 1, &wrote) == 0xc0000008u);
    CHECK(wrote == 0xdeadbeefu && value == 0x5a);
    wrote = 0xdeadbeefu;
    CHECK(NtWriteVirtualMemory((H)-1, (H)&value, (const void *)(H)1, 1, &wrote) ==
        0xc0000005u);
    CHECK(wrote == 0xdeadbeefu && value == 0x5a);
    wrote = 0xdeadbeefu;
    CHECK(NtWriteVirtualMemory((H)-1, 0, src, 1, &wrote) == 0xc0000005u);
    CHECK(wrote == 0xdeadbeefu);

    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    got = 0x11111111u;
    CHECK(NtReadVirtualMemory((H)event, (H)src, dst, 8, &got) == 0xc0000008u);
    CHECK(got == 0x11111111u);
    CHECK(!NtClose(event));

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    fill(dst, sizeof(dst), 0xa5);
    got = 0x22222222u;
    CHECK(NtReadVirtualMemory((H)-1, (H)(guard - 4), dst, 8, &got) == 0xc0000005u);
    CHECK(got == 0x22222222u && dst[0] == 0xa5);
    fill(dst, sizeof(dst), 0xa5);
    got = 0x33333333u;
    CHECK(NtReadVirtualMemory((H)-1, (H)src, guard - 4, 8, &got) == 0xc0000005u);
    CHECK(got == 0x33333333u);
    fill(guard - 4, 4, 0xa5);
    got = 0x44444444u;
    CHECK(NtReadVirtualMemory((H)-1, (H)src, dst, 8, (H *)(guard - 2)) == 0xc0000005u);
    CHECK(got == 0x44444444u && dst[0] == 0xa5);

    value = 0x5a;
    wrote = 0x55555555u;
    CHECK(NtWriteVirtualMemory((H)-1, (H)&value, guard - 4, 8, &wrote) == 0xc0000005u);
    CHECK(wrote == 0x55555555u && value == 0x5a);
    fill(guard - 4, 4, 0xa5);
    wrote = 0x66666666u;
    CHECK(NtWriteVirtualMemory((H)-1, (H)(guard - 4), src, 8, &wrote) == 0xc0000005u);
    CHECK(wrote == 0x66666666u && guard[-4] == 0xa5 && guard[-1] == 0xa5);
    value = 0x5a;
    wrote = 0x77777777u;
    CHECK(NtWriteVirtualMemory((H)-1, (H)&value, src, 1, (H *)(guard - 2)) == 0xc0000005u);
    CHECK(wrote == 0x77777777u && value == 0x5a);
    free_pages(base);
}

static void vm_alloc_tests(void) {
    H base = 0;
    H size = 0x1000;
    U old = 0;

    CHECK(NtAllocateVirtualMemory((H)-1, 0, 0, &size, 0x3000, 4) == 0xc000000du);
    CHECK(NtAllocateVirtualMemory((H)-1, &base, 0, 0, 0x3000, 4) == 0xc000000du);
    CHECK(NtFreeVirtualMemory((H)-1, 0, &size, 0x8000) == 0xc000000du);
    CHECK(NtFreeVirtualMemory((H)-1, &base, 0, 0x8000) == 0xc000000du);
    CHECK(NtProtectVirtualMemory((H)-1, 0, &size, 4, &old) == 0xc000000du);
    CHECK(NtProtectVirtualMemory((H)-1, &base, 0, 4, &old) == 0xc000000du);

    CHECK(NtAllocateVirtualMemoryEx((H)-1, 0, &size, 0x3000, 4, 0, 0) == 0xc000000du);
    CHECK(NtAllocateVirtualMemoryEx((H)-1, &base, 0, 0x3000, 4, 0, 0) == 0xc000000du);
    CHECK(NtAllocateVirtualMemoryEx((H)-1, (H *)(H)1, &size, 0x3000, 4, 0, 0) ==
        0xc0000005u);
    CHECK(NtAllocateVirtualMemoryEx((H)-1, &base, (H *)(H)1, 0x3000, 4, 0, 0) ==
        0xc0000005u);

    H sz_sentinel = 0x4321;
    base = 0;
    size = 0x1000;
    CHECK(NtAllocateVirtualMemoryEx((H)-1, &base, &size, 0x3000, 4,
        (const void *)(H)1, 1) == 0xc0000005u);
    CHECK(base == 0 && size == 0x1000);

    uint8_t *g = guard_pages();
    uint8_t *guard = g + 0x1000;
    base = 0;
    size = 0x1000;
    CHECK(NtAllocateVirtualMemoryEx((H)-1, &base, &size, 0x3000, 4,
        guard - 8, 1) == 0xc0000005u);
    CHECK(base == 0 && size == 0x1000);
    CHECK(NtFreeVirtualMemory((H)-1, (H *)(guard - 4), &sz_sentinel, 0x8000) ==
        0xc0000005u);
    CHECK(sz_sentinel == 0x4321);
    base = 0;
    CHECK(NtFreeVirtualMemory((H)-1, &base, (H *)(guard - 4), 0x8000) == 0xc0000005u);
    CHECK(base == 0);
    base = 0;
    size = 0x1000;
    CHECK(NtProtectVirtualMemory((H)-1, (H *)(guard - 4), &size, 4, &old) ==
        0xc0000005u);
    CHECK(size == 0x1000 && old == 0);
    CHECK(NtProtectVirtualMemory((H)-1, &base, (H *)(guard - 4), 4, &old) ==
        0xc0000005u);
    CHECK(base == 0 && old == 0);
    CHECK(NtProtectVirtualMemory((H)-1, &base, &size, 4, (U *)(guard - 2)) ==
        0xc0000005u);
    CHECK(base == 0 && size == 0x1000);
    free_pages(g);

    base = 0;
    size = 0x1234;
    CHECK(!NtAllocateVirtualMemoryEx(0, &base, &size, 0x3000, 4, 0, 0));
    CHECK(base != 0 && (base & 0xffffu) == 0 && size >= 0x1234);
    ((volatile uint8_t *)base)[0] = 0x5a;
    CHECK(((volatile uint8_t *)base)[0] == 0x5a);
    H reg_base = base;
    H reg_size = size;
    CHECK(!NtFreeVirtualMemory((H)-1, &reg_base, &reg_size, 0x8000));

    struct AddressRequirements {
        H low;
        H high;
        H alignment;
    };
    struct ExtendedParameter {
        H type;
        H value;
    };
    struct AddressRequirements req = {0, 0, 0x20000};
    struct ExtendedParameter param = {1, (H)&req};
    base = 0;
    size = 0x1234;
    CHECK(!NtAllocateVirtualMemoryEx((H)-1, &base, &size, 0x3000, 4, &param, 1));
    CHECK(base != 0 && (base & 0x1ffffu) == 0 && size >= 0x1234);
    reg_base = base;
    reg_size = size;
    CHECK(!NtFreeVirtualMemory((H)-1, &reg_base, &reg_size, 0x8000));

    struct ExtendedParameter bad_req = {1, 1};
    base = 0;
    size = 0x1000;
    CHECK(NtAllocateVirtualMemoryEx((H)-1, &base, &size, 0x3000, 4, &bad_req, 1) ==
        0xc0000005u);
    CHECK(base == 0 && size == 0x1000);

    base = 0;
    size = 0x1000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &size, 0x3000, 4));
    CHECK(base != 0 && (base & 0xffffu) == 0 && size >= 0x1000);
    H probe_base = base;
    H probe_size = 0x1000;
    old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &probe_base, &probe_size, 1, &old));
    CHECK(old == 4 && probe_base == base && probe_size >= 0x1000);
    probe_size = 0x1000;
    U old2 = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &probe_base, &probe_size, 4, &old2));
    CHECK(old2 == 1);
    reg_base = base;
    reg_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &reg_base, &reg_size, 0x8000));
}

static void vm_query_tests(void) {
    H base = 0;
    H size = 0x1000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &base, 0, &size, 0x3000, 4));
    CHECK(base != 0);

    uint8_t raw[56];
    fill(raw, sizeof(raw), 0xa5);
    H ret = 0;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 48);
    fill(raw, sizeof(raw), 0xa5);
    ret = 0;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0, raw, 47, &ret) == 0xc0000004u);
    CHECK(ret == 48 && raw[0] == 0xa5);
    fill(raw, sizeof(raw), 0xa5);
    ret = 0;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0, 0, 48, &ret) == 0xc0000004u);
    CHECK(ret == 48);
    ret = 0;
    CHECK(!NtQueryVirtualMemory((H)-1, base, 0, raw, 48, &ret));
    CHECK(ret == 48);
    const struct MemoryBasicInfo *mbi = (const void *)raw;
    CHECK(mbi->base_address == base && mbi->allocation_base == base);
    CHECK(mbi->allocation_protect == 4);
    CHECK(mbi->region_size >= 0x1000);
    CHECK(mbi->state == 0x3000 && mbi->protect == 4 && mbi->type == 0x20000);
    CHECK(raw[48] == 0xa5 && raw[55] == 0xa5);

    uint8_t *g = guard_pages();
    uint8_t *guard = g + 0x1000;
    fill(guard - 32, 32, 0xa5);
    ret = 0x12345678u;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0, guard - 32, 48, &ret) == 0xc0000005u);
    CHECK(ret == 0x12345678u && guard[-32] == 0xa5 && guard[-1] == 0xa5);
    fill(raw, sizeof(raw), 0xa5);
    ret = 0x23456789u;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0, raw, 48, (H *)(guard - 2)) == 0xc0000005u);
    CHECK(raw[0] == 0xa5);
    free_pages(g);

    uint8_t extra[16];
    fill(extra, sizeof(extra), 0xa5);
    ret = 0;
    CHECK(!NtQueryVirtualMemory((H)-1, 0, 0xe, extra, 12, &ret));
    CHECK(ret == 12);
    for (U i = 0; i < 12; ++i) CHECK(extra[i] == 0);
    CHECK(extra[12] == 0xa5 && extra[15] == 0xa5);

    g = guard_pages();
    guard = g + 0x1000;
    fill(extra, sizeof(extra), 0xa5);
    fill(guard - 4, 4, 0xa5);
    ret = 0x3456789au;
    CHECK(NtQueryVirtualMemory((H)-1, 0, 0xe, guard - 4, 12, &ret) == 0xc0000005u);
    CHECK(ret == 0x3456789au && guard[-4] == 0xa5 && guard[-1] == 0xa5);
    free_pages(g);

    fill(raw, sizeof(raw), 0xa5);
    ret = 0x456789abu;
    CHECK(NtQueryVirtualMemory((H)-1, base, 0x7fffffff, raw, sizeof(raw), &ret) ==
        0xc0000003u);
    CHECK(ret == 0x456789abu && raw[0] == 0xa5);

    H reg_base = base;
    H reg_size = 0;
    CHECK(!NtFreeVirtualMemory((H)-1, &reg_base, &reg_size, 0x8000));
}

void Entry(void) {
    process_tests();
    vm_copy_tests();
    vm_alloc_tests();
    vm_query_tests();
    PASS("NtQueryInformationProcess NtReadVirtualMemory NtWriteVirtualMemory "
        "NtAllocateVirtualMemoryEx NtQueryVirtualMemory");
}
