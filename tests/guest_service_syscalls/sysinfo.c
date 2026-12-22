#include "guest.h"

NT(NtCreateEvent, 0x0048, H *, U, void *, U, U)
NT(NtAllocateVirtualMemory, 0x0018, H, void **, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, void **, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001e, H, void **, H *, U)
NT(NtQuerySystemInformationEx, 0x016E, U, const void *, U, void *, U, U *)
NT(NtQueryLicenseValue, 0x0160, const void *, U *, void *, U, U *)
NT(NtQueryInstallUILanguage, 0x015C, uint16_t *)
NT(NtQueryDefaultLocale, 0x0015, U, U *)
NT(NtGetNlsSectionPtr, 0x0102, U, U, U, H *, H *)
NT(NtInitializeNlsFiles, 0x0108, H *, U *, H *)

struct UnicodeString {
    uint16_t length;
    uint16_t capacity;
    U padding;
    H buffer;
};

_Static_assert(sizeof(struct UnicodeString) == 16, "UNICODE_STRING layout");
_Static_assert(sizeof(L"x") == 4, "wide literal size");
#define WIDE_CHARS(s) ((U)(sizeof(s) / 2 - 1))

static void set_wide(struct UnicodeString *us, const void *text, U chars) {
    us->length = (uint16_t)(chars * 2);
    us->capacity = (uint16_t)(chars * 2 + 2);
    us->padding = 0;
    us->buffer = (H)text;
}

static U rd16(const uint8_t *p, U off) {
    return (U)p[off] | ((U)p[off + 1] << 8);
}

static U rd32(const uint8_t *p, U off) {
    return rd16(p, off) | (rd16(p, off + 2) << 16);
}

static H rd64(const uint8_t *p, U off) {
    return (H)rd32(p, off) | ((H)rd32(p, off + 4) << 32);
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

static void system_basic(void) {
    struct BasicInfo {
        U reserved;
        U timer_resolution;
        U page_size;
        U phys_pages;
        U low_page;
        U high_page;
        U alloc_gran;
        H min_user;
        H max_user;
        H affinity;
        uint8_t num_procs;
        uint8_t padding[7];
    };
    _Static_assert(sizeof(struct BasicInfo) == 64, "SYSTEM_BASIC_INFORMATION");

    struct BasicInfo info;
    U ret = 0;
    CHECK(NtQuerySystemInformation(0, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(info));
    for (U i = 0; i < sizeof(info); ++i) ((uint8_t *)&info)[i] = 0xa5;
    ret = 0;
    CHECK(NtQuerySystemInformation(0, &info, sizeof(info) - 1, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(info) && ((const uint8_t *)&info)[0] == 0xa5);
    ret = 0;
    CHECK(NtQuerySystemInformation(0, 0, sizeof(info), &ret) == 0xc0000004u);
    CHECK(ret == sizeof(info));

    for (U i = 0; i < sizeof(info); ++i) ((uint8_t *)&info)[i] = 0xa5;
    ret = 0;
    CHECK(!NtQuerySystemInformation(0, &info, sizeof(info), &ret));
    CHECK(ret == sizeof(info));
    CHECK(info.reserved == 0);
    CHECK(info.timer_resolution == 156250u);
    CHECK(info.page_size >= 4096u && (info.page_size & (info.page_size - 1u)) == 0);
    CHECK(info.phys_pages == 4u * 1024u * 1024u);
    CHECK(info.low_page == 1 && info.high_page == 4u * 1024u * 1024u);
    CHECK(info.alloc_gran == 65536u);
    CHECK(info.min_user == 0x10000ULL);
    CHECK(info.max_user == 0x7ffffffeffffULL);
    CHECK(info.affinity != 0 && info.num_procs >= 1);

    struct BasicInfo info2;
    for (U i = 0; i < sizeof(info2); ++i) ((uint8_t *)&info2)[i] = 0xa5;
    ret = 0;
    CHECK(!NtQuerySystemInformation(0x3e, &info2, sizeof(info2), &ret));
    CHECK(ret == sizeof(info2));
    CHECK(info2.timer_resolution == info.timer_resolution &&
        info2.page_size == info.page_size && info2.affinity == info.affinity &&
        info2.num_procs == info.num_procs);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    struct BasicInfo *cross = (struct BasicInfo *)(guard - 32);
    for (U i = 0; i < 32; ++i) ((uint8_t *)cross)[i] = 0xa5;
    U needed = 0;
    CHECK(NtQuerySystemInformation(0, cross, sizeof(*cross), &needed) == 0xc0000005u);
    CHECK(needed == sizeof(*cross));
    for (U i = 0; i < 32; ++i) CHECK(((const uint8_t *)cross)[i] == 0xa5);
    struct BasicInfo keep;
    for (U i = 0; i < sizeof(keep); ++i) ((uint8_t *)&keep)[i] = 0xa5;
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtQuerySystemInformation(0, &keep, sizeof(keep), bad_ret) == 0xc0000005u);
    CHECK(((const uint8_t *)&keep)[0] == 0xa5);
    free_pages(base);
}

static void system_processor_time_range(void) {
    struct ProcessorInfo {
        uint16_t arch;
        uint16_t level;
        uint16_t revision;
        uint16_t max_procs;
        U features;
    };
    struct TimeInfo {
        H boot_time;
        H current_time;
        H time_zone_bias;
        U time_zone_id;
        U reserved;
        H boot_bias;
        H sleep_bias;
    };
    _Static_assert(sizeof(struct ProcessorInfo) == 12, "SYSTEM_PROCESSOR_INFORMATION");
    _Static_assert(sizeof(struct TimeInfo) == 48, "SYSTEM_TIMEOFDAY_INFORMATION");

    struct ProcessorInfo pi;
    U ret = 0;
    CHECK(NtQuerySystemInformation(1, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(pi));
    for (U i = 0; i < sizeof(pi); ++i) ((uint8_t *)&pi)[i] = 0xa5;
    ret = 0;
    CHECK(NtQuerySystemInformation(1, &pi, sizeof(pi) - 1, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(pi));
    ret = 0;
    CHECK(!NtQuerySystemInformation(1, &pi, sizeof(pi), &ret));
    CHECK(ret == sizeof(pi));
    CHECK(pi.arch == 12 && pi.level == 8 && pi.revision == 0x0100);
    CHECK(pi.max_procs >= 1 && pi.features == 0);

    struct TimeInfo ti;
    for (U i = 0; i < sizeof(ti); ++i) ((uint8_t *)&ti)[i] = 0xa5;
    ret = 0;
    CHECK(NtQuerySystemInformation(3, &ti, sizeof(ti) - 1, &ret) == 0xc0000004u);
    CHECK(ret == sizeof(ti));
    ret = 0;
    CHECK(!NtQuerySystemInformation(3, &ti, sizeof(ti), &ret));
    CHECK(ret == sizeof(ti));
    CHECK(ti.boot_time <= ti.current_time);
    CHECK(ti.current_time > 116444736000000000ULL);
    CHECK(ti.time_zone_bias == 0 && ti.time_zone_id == 0);
    CHECK(ti.boot_bias == 0 && ti.sleep_bias == 0);

    H range = 0;
    ret = 0;
    CHECK(NtQuerySystemInformation(0x32, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 8);
    ret = 0;
    CHECK(NtQuerySystemInformation(0x32, &range, 4, &ret) == 0xc0000004u);
    CHECK(ret == 8 && range == 0);
    ret = 0;
    CHECK(!NtQuerySystemInformation(0x32, &range, 8, &ret));
    CHECK(ret == 8 && range == 0xffff800000000000ULL);
    ret = 0;
    CHECK(NtQuerySystemInformation(0x32, 0, 8, &ret) == 0xc0000004u);
    CHECK(ret == 8);
}

static void system_numa_alignment_integrity(void) {
    union Numa {
        H words[3];
        uint8_t bytes[24];
    };
    _Static_assert(sizeof(union Numa) == 24, "NUMA map");
    union Numa numa;
    U ret = 0x12345678u;
    CHECK(NtQuerySystemInformation(0x37, numa.bytes, 23, &ret) == 0xc0000004u);
    CHECK(ret == 0x12345678u);
    for (U i = 0; i < sizeof(numa.bytes); ++i) numa.bytes[i] = 0xa5;
    ret = 0;
    CHECK(!NtQuerySystemInformation(0x37, numa.bytes, sizeof(numa.bytes), &ret));
    CHECK(ret == 24);
    CHECK(numa.words[0] == 0 && numa.words[2] == 0 && numa.words[1] != 0);
    ret = 0x55667788u;
    CHECK(NtQuerySystemInformation(0x37, 0, 24, &ret) == 0xc0000005u);
    CHECK(ret == 0x55667788u);

    U align = 0;
    ret = 0;
    CHECK(NtQuerySystemInformation(0x3a, 0, 0, &ret) == 0xc0000004u);
    CHECK(ret == 4);
    ret = 0;
    CHECK(NtQuerySystemInformation(0x3a, &align, 3, &ret) == 0xc0000004u);
    CHECK(ret == 4);
    ret = 0;
    CHECK(!NtQuerySystemInformation(0x3a, &align, 4, &ret));
    CHECK(ret == 4);
    CHECK(align >= 64 && align <= 4096 && (align & (align - 1u)) == 0);
    ret = 0;
    CHECK(NtQuerySystemInformation(0x3a, 0, 4, &ret) == 0xc0000005u);
    CHECK(ret == 4);

    uint8_t ci[32 + 4];
    for (U i = 0; i < sizeof(ci); ++i) ci[i] = 0xa5;
    ret = 0;
    CHECK(NtQuerySystemInformation(0xa4, ci, 31, &ret) == 0xc0000004u);
    CHECK(ret == 32);
    ret = 0;
    CHECK(!NtQuerySystemInformation(0xa4, ci, sizeof(ci), &ret));
    CHECK(ret == 32);
    for (U i = 0; i < 32; ++i) CHECK(ci[i] == 0);
    CHECK(ci[32] == 0xa5 && ci[35] == 0xa5);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    for (U i = 0; i < sizeof(numa.bytes); ++i) numa.bytes[i] = 0xa5;
    uint8_t *cross = guard - 16;
    for (U i = 0; i < 16; ++i) cross[i] = 0xa5;
    ret = 0;
    CHECK(NtQuerySystemInformation(0x37, cross, 24, &ret) == 0xc0000005u);
    CHECK(ret == 0 && cross[0] == 0xa5 && cross[15] == 0xa5);
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtQuerySystemInformation(0x37, numa.bytes, 24, bad_ret) == 0xc0000005u);
    CHECK(numa.bytes[0] == 0xa5);
    U keep_align = 0x5a5a5a5a;
    CHECK(NtQuerySystemInformation(0x3a, &keep_align, 4, bad_ret) == 0xc0000005u);
    CHECK(keep_align == 0x5a5a5a5a);
    free_pages(base);
}

static void system_info_ex_relations(void) {
    uint8_t out[0x60];
    U rel = 4;
    U ret = 0x11111111u;
    for (U i = 0; i < sizeof(out); ++i) out[i] = 0xa5;
    CHECK(NtQuerySystemInformationEx(0x6b, &rel, 4, out, 0x4f, &ret) == 0xc0000004u);
    CHECK(ret == 0x50 && out[0] == 0xa5);
    ret = 0;
    CHECK(!NtQuerySystemInformationEx(0x6b, &rel, 4, out, 0x50, &ret));
    CHECK(ret == 0x50);
    CHECK(rd32(out, 0) == 4 && rd32(out, 4) == 0x50);
    CHECK(rd16(out, 8) == 1 && rd16(out, 0x0a) == 1);
    CHECK(out[0x20] >= 1 && out[0x20] == out[0x21]);
    CHECK(rd64(out, 0x48) != 0);

    U rel1 = 1;
    for (U i = 0; i < sizeof(out); ++i) out[i] = 0xa5;
    ret = 0;
    CHECK(!NtQuerySystemInformationEx(0x6b, &rel1, 4, out, 0x30, &ret));
    CHECK(ret == 0x30);
    CHECK(rd32(out, 0) == 1 && rd32(out, 4) == 0x30);
    CHECK(rd16(out, 0x1e) == 1 && rd64(out, 0x20) != 0);

    for (U i = 0; i < sizeof(out); ++i) out[i] = 0xa5;
    ret = 0;
    CHECK(!NtQuerySystemInformationEx(0x6b, 0, 0, out, 0x30, &ret));
    CHECK(ret == 0x30);
    CHECK(rd32(out, 0) == 3 && rd32(out, 4) == 0x30);
    CHECK(rd16(out, 0x1e) == 1 && rd64(out, 0x20) != 0);

    ret = 0;
    CHECK(NtQuerySystemInformationEx(0x6b, &rel1, 4, 0, 0x30, &ret) == 0xc0000004u);
    CHECK(ret == 0x30);
    ret = 0xaaaaaaaa;
    CHECK(NtQuerySystemInformationEx(0x6b, (const void *)(H)1, 4, out, 0x50, &ret) ==
        0xc0000005u);
    CHECK(ret == 0xaaaaaaaa);
    ret = 0xbbbbbbbb;
    U bad = 99;
    CHECK(NtQuerySystemInformationEx(0x7fffffff, &bad, 4, out, 8, &ret) == 0xc0000003u);
    CHECK(ret == 0xbbbbbbbb);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    for (U i = 0; i < sizeof(out); ++i) out[i] = 0xa5;
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtQuerySystemInformationEx(0x6b, &rel1, 4, out, 0x30, bad_ret) == 0xc0000005u);
    CHECK(out[0] == 0xa5);
    free_pages(base);
}

static void system_info_ex_architectures(void) {
    H proc_zero = 0;
    H proc_self = (H)-1;
    H proc_bad = 0xdeadbeefu;
    U out_arch[2];
    U ret = 0x11111111u;
    CHECK(NtQuerySystemInformationEx(0xb5, 0, 0, out_arch, 8, &ret) == 0xc0000004u);
    CHECK(ret == 0x11111111u);
    ret = 0x11111111u;
    CHECK(NtQuerySystemInformationEx(0xb5, &proc_zero, 7, out_arch, 8, &ret) == 0xc0000004u);
    CHECK(ret == 0x11111111u);
    ret = 0x11111111u;
    CHECK(NtQuerySystemInformationEx(0xb5, (const void *)(H)1, 8, out_arch, 8, &ret) ==
        0xc0000005u);
    CHECK(ret == 0x11111111u);

    out_arch[0] = 0xa5a5a5a5u;
    out_arch[1] = 0xa5a5a5a5u;
    ret = 0;
    CHECK(NtQuerySystemInformationEx(0xe6, &proc_zero, 8, out_arch, 7, &ret) == 0xc0000023u);
    CHECK(ret == 8 && out_arch[0] == 0xa5a5a5a5u);

    const U expected = 0xaa64u | (1u << 16) | (1u << 17) | (1u << 18);
    out_arch[0] = out_arch[1] = 0;
    ret = 0;
    CHECK(!NtQuerySystemInformationEx(0xe6, &proc_zero, 8, out_arch, 8, &ret));
    CHECK(ret == 8 && out_arch[0] == expected && out_arch[1] == 0);

    out_arch[0] = out_arch[1] = 0;
    ret = 0;
    CHECK(!NtQuerySystemInformationEx(0xb5, &proc_self, 8, out_arch, 8, &ret));
    CHECK(ret == 8 && out_arch[0] == (expected | (1u << 19)) && out_arch[1] == 0);

    ret = 0x22222222u;
    CHECK(NtQuerySystemInformationEx(0xe6, &proc_bad, 8, out_arch, 8, &ret) == 0xc0000008u);
    CHECK(ret == 0x22222222u);

    H event = 0;
    CHECK(!NtCreateEvent(&event, 0x1f0003, 0, 1, 0));
    H proc_event = (H)event;
    ret = 0x33333333u;
    CHECK(NtQuerySystemInformationEx(0xe6, &proc_event, 8, out_arch, 8, &ret) == 0xc0000024u);
    CHECK(ret == 0x33333333u);
    CHECK(!NtClose(event));

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    ret = 0;
    CHECK(NtQuerySystemInformationEx(0xe6, &proc_zero, 8, (void *)(guard - 4), 8, &ret) ==
        0xc0000005u);
    CHECK(ret == 8);
    out_arch[0] = 0x5a5a5a5au;
    out_arch[1] = 0x5a5a5a5au;
    U *bad_ret = (U *)(guard - 2);
    CHECK(NtQuerySystemInformationEx(0xe6, &proc_zero, 8, out_arch, 8, bad_ret) ==
        0xc0000005u);
    CHECK(out_arch[0] == 0x5a5a5a5au && out_arch[1] == 0x5a5a5a5au);
    free_pages(base);
}

static void license_queries(void) {
    struct UnicodeString name;
    U type = 0;
    U res = 0;
    U data = 0;

    set_wide(&name, L"Kernel-ProductInfo", WIDE_CHARS(L"Kernel-ProductInfo"));
    CHECK(!NtQueryLicenseValue(&name, &type, &data, sizeof(data), &res));
    CHECK(type == 4 && res == 4 && data == 0x30u);

    type = 0;
    res = 0;
    data = 0;
    set_wide(&name, L"Kernel-BrandingInfo", WIDE_CHARS(L"Kernel-BrandingInfo"));
    CHECK(!NtQueryLicenseValue(&name, &type, &data, sizeof(data), &res));
    CHECK(type == 4 && res == 4 && data == 0x30u);

    type = 0;
    res = 0;
    data = 0;
    set_wide(&name, L"Security-SPP-GenuineLocalStatus",
        WIDE_CHARS(L"Security-SPP-GenuineLocalStatus"));
    CHECK(!NtQueryLicenseValue(&name, &type, &data, sizeof(data), &res));
    CHECK(type == 4 && res == 4 && data == 1u);

    type = 0;
    res = 0;
    data = 0;
    set_wide(&name, L"Kernel-MUI-Number-Allowed", WIDE_CHARS(L"Kernel-MUI-Number-Allowed"));
    CHECK(!NtQueryLicenseValue(&name, &type, &data, sizeof(data), &res));
    CHECK(type == 4 && res == 4 && data == 1000u);

    uint8_t lang_data[4] = {0xaa, 0xaa, 0xaa, 0xaa};
    type = 0;
    res = 0;
    set_wide(&name, L"Kernel-MUI-Language-Allowed", WIDE_CHARS(L"Kernel-MUI-Language-Allowed"));
    CHECK(!NtQueryLicenseValue(&name, &type, lang_data, sizeof(lang_data), &res));
    CHECK(type == 7 && res == 2);
    CHECK(lang_data[0] == 0 && lang_data[1] == 0 && lang_data[2] == 0xaa && lang_data[3] == 0xaa);

    set_wide(&name, L"Kernel-ProductInfo", WIDE_CHARS(L"Kernel-ProductInfo"));
    U short_data = 0xdeadbeefu;
    type = 0;
    res = 0;
    CHECK(NtQueryLicenseValue(&name, &type, &short_data, 0, &res) == 0xc0000023u);
    CHECK(type == 4 && res == 4 && short_data == 0xdeadbeefu);
    type = 0;
    res = 0;
    CHECK(NtQueryLicenseValue(&name, &type, 0, 0, &res) == 0xc0000023u);
    CHECK(type == 4 && res == 4);

    uint8_t lang_short = 0xaa;
    type = 0;
    res = 0;
    set_wide(&name, L"Kernel-MUI-Language-Allowed", WIDE_CHARS(L"Kernel-MUI-Language-Allowed"));
    CHECK(NtQueryLicenseValue(&name, &type, &lang_short, 1, &res) == 0xc0000023u);
    CHECK(type == 7 && res == 2 && lang_short == 0xaa);

    set_wide(&name, L"Unknown-Value", WIDE_CHARS(L"Unknown-Value"));
    type = 0x11;
    res = 0x22;
    data = 0x33;
    CHECK(NtQueryLicenseValue(&name, &type, &data, sizeof(data), &res) == 0xc0000034u);
    CHECK(type == 0x11 && res == 0x22 && data == 0x33);

    CHECK(NtQueryLicenseValue(0, 0, 0, 0, 0) == 0xc000000du);
    set_wide(&name, L"Kernel-ProductInfo", WIDE_CHARS(L"Kernel-ProductInfo"));
    CHECK(NtQueryLicenseValue(&name, 0, &data, sizeof(data), 0) == 0xc000000du);

    U bad_res = 0x55555555u;
    CHECK(NtQueryLicenseValue((const void *)(H)1, &type, &data, sizeof(data), &bad_res) ==
        0xc0000005u);
    CHECK(bad_res == 0x55555555u);
    struct UnicodeString bad_name;
    set_wide(&bad_name, L"Kernel-ProductInfo", WIDE_CHARS(L"Kernel-ProductInfo"));
    bad_name.length = 2;
    bad_name.buffer = (H)1;
    CHECK(NtQueryLicenseValue(&bad_name, &type, &data, sizeof(data), &bad_res) == 0xc0000005u);
    CHECK(bad_res == 0x55555555u);

    U res2 = 0x66666666u;
    U d2 = 0;
    CHECK(NtQueryLicenseValue(&name, (U *)(H)1, &d2, sizeof(d2), &res2) == 0xc0000005u);
    CHECK(res2 == 0x66666666u);
    CHECK(NtQueryLicenseValue(&name, &type, &d2, sizeof(d2), (U *)(H)1) == 0xc0000005u);
    U t3 = 0x77777777u;
    U r3 = 0x88888888u;
    CHECK(NtQueryLicenseValue(&name, &t3, (void *)(H)1, 4, &r3) == 0xc0000005u);
    CHECK(t3 == 0x77777777u && r3 == 0x88888888u);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    uint8_t *tail = guard - 2;
    tail[0] = 0x5a;
    tail[1] = 0x5b;
    U t4 = 0;
    U r4 = 0;
    CHECK(NtQueryLicenseValue(&name, &t4, tail, 4, &r4) == 0xc0000005u);
    CHECK(tail[0] == 0x5a && tail[1] == 0x5b && t4 == 0 && r4 == 0);
    free_pages(base);
}

static void locale_queries(void) {
    uint16_t lang = 0;
    CHECK(NtQueryInstallUILanguage(0) == 0xc000000du);
    CHECK(NtQueryInstallUILanguage((uint16_t *)(H)1) == 0xc0000005u);
    CHECK(!NtQueryInstallUILanguage(&lang) && lang == 0x0804u);

    U lcid = 0;
    CHECK(!NtQueryDefaultLocale(1, &lcid) && lcid == 0x0804u);
    lcid = 0;
    CHECK(!NtQueryDefaultLocale(0, &lcid) && lcid == 0x0804u);
    CHECK(NtQueryDefaultLocale(1, 0) == 0xc0000005u);
    CHECK(NtQueryDefaultLocale(1, (U *)(H)1) == 0xc0000005u);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    uint8_t *tail = guard - 1;
    *tail = 0x5a;
    CHECK(NtQueryInstallUILanguage((uint16_t *)tail) == 0xc0000005u);
    CHECK(*tail == 0x5a);
    U *bad_lcid = (U *)(guard - 2);
    CHECK(NtQueryDefaultLocale(1, bad_lcid) == 0xc0000005u);
    free_pages(base);
}

static void nls_queries(void) {
    H ptr = 0;
    H size = 0;
    CHECK(NtGetNlsSectionPtr(10, 0, 0, 0, 0) == 0xc000000du);
    CHECK(NtGetNlsSectionPtr(10, 0, 0, (H *)(H)1, 0) == 0xc0000005u);
    H saved = 0x12345678u;
    CHECK(NtGetNlsSectionPtr(10, 0, 0, &saved, (H *)(H)1) == 0xc0000005u);
    CHECK(saved == 0x12345678u);
    ptr = 0;
    size = 0;
    CHECK(!NtGetNlsSectionPtr(10, 0, 0, &ptr, &size));
    CHECK(ptr != 0 && size > 0);
    ptr = 0;
    size = 0;
    CHECK(!NtGetNlsSectionPtr(11, 1252, 0, &ptr, &size));
    CHECK(ptr != 0 && size > 0);
    ptr = 0;
    size = 0;
    CHECK(!NtGetNlsSectionPtr(99, 0, 0, &ptr, &size));
    CHECK(ptr != 0 && size > 0);

    H base_addr = 0;
    U lcid = 0;
    H casing = 0x12345678u;
    CHECK(NtInitializeNlsFiles(0, &lcid, &casing) == 0xc000000du);
    CHECK(NtInitializeNlsFiles((H *)(H)1, &lcid, &casing) == 0xc0000005u);
    CHECK(NtInitializeNlsFiles(&base_addr, (U *)(H)1, &casing) == 0xc0000005u);
    CHECK(NtInitializeNlsFiles(&base_addr, &lcid, (H *)(H)1) == 0xc0000005u);
    base_addr = 0;
    lcid = 0;
    casing = 0x12345678u;
    CHECK(!NtInitializeNlsFiles(&base_addr, &lcid, &casing));
    CHECK(base_addr != 0 && lcid == 0x0804u && casing == 0);

    uint8_t *base = guard_pages();
    uint8_t *guard = base + 0x1000;
    H gp = 0;
    U gl = 0;
    CHECK(NtInitializeNlsFiles((H *)(guard - 4), &gl, 0) == 0xc0000005u);
    CHECK(gl == 0);
    CHECK(NtInitializeNlsFiles(&gp, &gl, (H *)(guard - 2)) == 0xc0000005u);
    CHECK(gp == 0 && gl == 0);
    H keep = 0x1234;
    CHECK(NtGetNlsSectionPtr(10, 0, 0, &keep, (H *)(guard - 4)) == 0xc0000005u);
    CHECK(keep == 0x1234);
    free_pages(base);
}

void Entry(void) {
    system_basic();
    system_processor_time_range();
    system_numa_alignment_integrity();
    system_info_ex_relations();
    system_info_ex_architectures();
    license_queries();
    locale_queries();
    nls_queries();
    PASS("NtQuerySystemInformationEx NtQueryLicenseValue NtInitializeNlsFiles NtGetNlsSectionPtr");
}
