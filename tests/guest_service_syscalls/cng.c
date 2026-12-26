#include "guest.h"

NT(NtCreateFile, 0x0055, H *, U, const Attr *, H *, H, U, U, U, U, H, U)
NT(NtDeviceIoControlFile, 0x0007, H, H, H, H, H *, U, const void *, U, void *, U)
NT(NtAllocateVirtualMemory, 0x0018, H, H *, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, H *, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001E, H, H *, H *, U)

static const Name ksec_path = NAME(L"\\Device\\KsecDD");
static const Name cng_path = NAME(L"\\Device\\CNG");
static const Name rng_name = NAME(L"RNG");
static const Name sha256_name = NAME(L"SHA256");
static const Name zzz_name = NAME(L"ZZZ");
static const Name provider_name = NAME(L"Microsoft Primitive Provider");
static const Name image_name = NAME(L"bcryptprimitives.dll");

static void fill(uint8_t *p, U n, uint8_t v) {
    for (U i = 0; i < n; ++i) p[i] = v;
}

static U rd16(const uint8_t *p, H off) {
    return (U)p[off] | ((U)p[off + 1] << 8);
}

static U rd32(const uint8_t *p, H off) {
    return rd16(p, off) | (rd16(p, off + 2) << 16);
}

static H rd64(const uint8_t *p, H off) {
    return (H)rd32(p, off) | ((H)rd32(p, off + 4) << 32);
}

static void wr32(uint8_t *p, H off, U v) {
    p[off] = (uint8_t)v;
    p[off + 1] = (uint8_t)(v >> 8);
    p[off + 2] = (uint8_t)(v >> 16);
    p[off + 3] = (uint8_t)(v >> 24);
}

static void wr64(uint8_t *p, H off, H v) {
    wr32(p, off, (U)v);
    wr32(p, off + 4, (U)(v >> 32));
}

static void put_name(uint8_t *p, H off, const Name *name) {
    for (U i = 0; i < name->capacity; i += 2) {
        uint16_t ch = name->text[i / 2];
        p[off + i] = (uint8_t)ch;
        p[off + i + 1] = (uint8_t)(ch >> 8);
    }
}

static void expect_name(const uint8_t *out, H size, H off, const Name *name) {
    CHECK(off >= 96 && off + name->capacity <= size);
    for (U i = 0; i < name->capacity; i += 2) {
        CHECK(rd16(out, off + i) == name->text[i / 2]);
    }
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

static void base_request(uint8_t *req) {
    fill(req, 64, 0);
    wr64(req, 0, 0x000200001a2b3c4dULL);
    wr64(req, 8, ~0ULL);
    wr64(req, 16, 0);
    wr64(req, 24, ~0ULL);
    wr64(req, 32, ~0ULL);
    wr64(req, 40, 1);
}

static void fail_ioctl(H device, H *io, U code, const void *in, U in_len, U cap, U expected) {
    uint8_t out[384];
    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    U st = NtDeviceIoControlFile(device, 0, 0, 0, io, code, in, in_len, out, cap);
    CHECK(st == expected);
    CHECK((U)io[0] == expected && io[1] == 0);
    CHECK(out[0] == 0xa5 && out[sizeof(out) - 1] == 0xa5);
}

static void check_meta(const uint8_t *out, H size, const Name *function) {
    CHECK(rd64(out, 0) == 1);
    H ref = rd64(out, rd64(out, 8));
    CHECK(ref >= 16 && ref + 24 <= size);
    CHECK(rd64(out, ref) != 0);
    H fn = rd64(out, ref + 8);
    H prov = rd64(out, ref + 16);
    H image = rd64(out, 80);
    expect_name(out, size, fn, function);
    expect_name(out, size, prov, &provider_name);
    expect_name(out, size, image, &image_name);
}

static void resolve_tests(H device) {
    uint8_t req[64];
    uint8_t out[384];
    H io[2] = {0, 0};

    base_request(req);
    wr32(req, 16, 6);
    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    U st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 48, out,
        sizeof(out));
    CHECK(!st && !(U)io[0]);
    H iface_size = io[1];
    CHECK(iface_size > 96 && iface_size < sizeof(out));
    CHECK(out[iface_size] == 0xa5 && out[sizeof(out) - 1] == 0xa5);
    CHECK(rd64(out, 24) == 6);
    check_meta(out, iface_size, &rng_name);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 48, out,
        iface_size - 1);
    CHECK(st == 0x80000005u);
    CHECK((U)io[0] == 0x80000005u && io[1] == 8);
    CHECK(rd32(out, 0) == 0xc0000023u && rd32(out, 4) == iface_size);
    CHECK(out[8] == 0xa5 && out[sizeof(out) - 1] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 48, out, 7);
    CHECK(st == 0xc0000023u);
    CHECK((U)io[0] == 0xc0000023u && io[1] == 0);
    CHECK(out[0] == 0xa5 && out[7] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 48, out,
        iface_size);
    CHECK(!st && !(U)io[0] && io[1] == iface_size);
    check_meta(out, iface_size, &rng_name);
    CHECK(out[iface_size] == 0xa5);

    base_request(req);
    wr64(req, 24, 48);
    wr64(req, 40, 0x200000001ULL);
    put_name(req, 48, &sha256_name);
    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 64, out,
        sizeof(out));
    CHECK(!st && !(U)io[0]);
    H sha_size = io[1];
    CHECK(sha_size > 96 && sha_size < sizeof(out));
    CHECK(out[sha_size] == 0xa5 && out[sizeof(out) - 1] == 0xa5);
    check_meta(out, sha_size, &sha256_name);

    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 64, out,
        sha_size - 1);
    CHECK(st == 0x80000005u);
    CHECK((U)io[0] == 0x80000005u && io[1] == 8);
    CHECK(rd32(out, 0) == 0xc0000023u && rd32(out, 4) == sha_size);
    CHECK(out[8] == 0xa5 && out[sizeof(out) - 1] == 0xa5);

    base_request(req);
    wr32(req, 16, 6);
    fail_ioctl(device, io, 0x00390400, req, 7, sizeof(out), 0xc000000du);
    fail_ioctl(device, io, 0x00390400, req, 47, sizeof(out), 0xc000000du);

    base_request(req);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc000000du);

    base_request(req);
    wr64(req, 0, 0x00020000deadbeefULL);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc000000du);

    base_request(req);
    wr64(req, 0, 0xdeadbeef1a2b3c4dULL);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc0000010u);

    base_request(req);
    wr64(req, 40, 0x200000002ULL);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc00000bbu);

    base_request(req);
    wr64(req, 40, 0x100000001ULL);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc00000bbu);

    base_request(req);
    wr64(req, 8, 0);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc00000bbu);

    base_request(req);
    wr32(req, 16, 0xdeadbeefu);
    fail_ioctl(device, io, 0x00390400, req, 48, sizeof(out), 0xc00000bbu);

    base_request(req);
    wr64(req, 24, 48);
    wr64(req, 40, 0x200000001ULL);
    put_name(req, 48, &sha256_name);
    fail_ioctl(device, io, 0x00390400, req, 60, sizeof(out), 0xc000000du);

    base_request(req);
    wr64(req, 24, 48);
    put_name(req, 48, &zzz_name);
    fail_ioctl(device, io, 0x00390400, req, 56, sizeof(out), 0xc00000bbu);

    fail_ioctl(device, io, 0x00390400, (const void *)(H)1, 64, sizeof(out), 0xc0000005u);

    uint8_t *g = guard_pages();
    uint8_t *guard = g + 0x1000;
    fill(guard - 4, 4, 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, guard - 4, 8, out,
        sizeof(out));
    CHECK(st == 0xc0000005u);
    CHECK((U)io[0] == 0xc0000005u && io[1] == 0);
    CHECK(guard[-4] == 0xa5 && guard[-1] == 0xa5);
    fill(out, sizeof(out), 0xa5);
    fill(guard - 16, 16, 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, (H *)(guard - 8), 0x00390400, req, 48,
        out, sizeof(out));
    CHECK(st == 0xc0000005u);
    CHECK(guard[-8] == 0xa5 && guard[-1] == 0xa5 && out[0] == 0xa5);
    free_pages(g);

    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, 0, 0x00390400, req, 48, out,
        sizeof(out));
    CHECK(st == 0xc0000005u && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390400, req, 48,
        (void *)(H)1, 8);
    CHECK(st == 0xc0000005u);
    CHECK((U)io[0] == 0xc0000005u && io[1] == 0);

    fill(out, sizeof(out), 0xa5);
    io[0] = io[1] = 0xdeadbeefu;
    st = NtDeviceIoControlFile(device, (H)1, 0, 0, io, 0x00390400, req, 48, out,
        sizeof(out));
    CHECK(st == 0xc00000bbu);
    CHECK((U)io[0] == 0xc00000bbu && io[1] == 0 && out[0] == 0xa5);
}

static void misc_ioctls(H device) {
    uint8_t out[384];
    H io[2] = {0, 0};

    fill(out, sizeof(out), 0xa5);
    U st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00398000, 0, 0, out, 3);
    CHECK(st == 0xc0000023u);
    CHECK((U)io[0] == 0xc0000023u && io[1] == 0 && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00398000, 0, 0, out, 4);
    CHECK(!st && !(U)io[0] && io[1] == 4);
    CHECK(out[0] == 0 && out[1] == 0 && out[2] == 0 && out[3] == 0 && out[4] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390008, 0, 0, out, 16);
    CHECK(!st && !(U)io[0] && io[1] == 16);
    int changed = 0;
    for (U i = 0; i < 16; ++i) {
        if (out[i] != 0xa5) changed = 1;
    }
    CHECK(changed);

    uint8_t one = 0x7b;
    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00390008, &one, 1, out, 16);
    CHECK(st == 0xc0000010u);
    CHECK((U)io[0] == 0xc0000010u && io[1] == 0 && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x0039006a, 0, 0, out, 8);
    CHECK(st == 0x103u);
    CHECK((U)io[0] == 0x103u && io[1] == 0 && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, (H)io, io, 0x0039006a, 0, 0, out, 8);
    CHECK(st == 0x103u);
    CHECK((U)io[0] == 0x103u && io[1] == 0 && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x0039006a, 0, 0, out, 7);
    CHECK(st == 0xc0000010u);
    CHECK((U)io[0] == 0xc0000010u && io[1] == 0 && out[0] == 0xa5);

    fill(out, sizeof(out), 0xa5);
    st = NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00398001, 0, 0, out, sizeof(out));
    CHECK(st == 0xc0000010u);
    CHECK((U)io[0] == 0xc0000010u && io[1] == 0 && out[0] == 0xa5);
}

void Entry(void) {
    H io[2] = {0, 0};
    H device = 0;
    H alias = 0;
    Attr ksec_attr = {sizeof(Attr), 0, &ksec_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&device, 0xc0000000, &ksec_attr, io, 0, 0, 3, 1, 0, 0, 0));
    Attr cng_attr = {sizeof(Attr), 0, &cng_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&alias, 0xc0000000, &cng_attr, io, 0, 0, 3, 1, 0, 0, 0));

    misc_ioctls(device);
    resolve_tests(device);

    uint8_t out[16];
    fill(out, sizeof(out), 0xa5);
    H bio[2] = {0, 0};
    U st = NtDeviceIoControlFile(alias, 0, 0, 0, bio, 0x00390008, 0, 0, out,
        sizeof(out));
    CHECK(!st && !(U)bio[0] && bio[1] == sizeof(out));
    CHECK(!NtClose(alias));
    CHECK(!NtClose(device));
    PASS("NtDeviceIoControlFile KsecDD CNG resolve entropy pending");
}
