#include "guest.h"

NT(NtCreateFile, 0x0055, H *, U, const Attr *, H *, H, U, U, U, U, H, U)
NT(NtDeviceIoControlFile, 0x0007, H, H, H, H, H *, U, const void *, U, void *, U)
NT(NtLockFile, 0x0114, H, H, H, H, H *, const H *, const H *, U, U, U)
NT(NtUnlockFile, 0x01db, H, H *, const H *, const H *, U)
NT(NtReadFile, 0x0006, H, H, H, H, H *, void *, U, const H *, const U *)
NT(NtQueryVolumeInformationFile, 0x0049, H, H *, void *, U, U)
NT(NtSetInformationFile, 0x0027, H, H *, const void *, U, U)
NT(NtQueryInformationFile, 0x0011, H, H *, void *, U, U)
NT(NtQueryDirectoryFile, 0x0035, H, H, H, H, H *, void *, U, U, U, const void *, U)
NT(NtQueryDirectoryFileEx, 0x0158, H, H, H, H, H *, void *, U, U, U, const void *)
NT(NtFsControlFile, 0x0039, H, H, H, H, H *, U, const void *, U, void *, U)
NT(NtCreateIoCompletion, 0x00b2, H *, U, const void *, U)
NT(NtAllocateVirtualMemory, 0x0018, H, void **, H, H *, U, U)
NT(NtProtectVirtualMemory, 0x0050, H, void **, H *, U, U *)
NT(NtFreeVirtualMemory, 0x001e, H, void **, H *, U)

static const Name path = NAME(L"\\??\\C:\\service-lock.bin");
static const Name ksec = NAME(L"\\Device\\KsecDD");
static const Name server = NAME(L"\\Device\\ConDrv\\Server");
static const Name abi_path = NAME(L"\\??\\C:\\service-abi.bin");
static const Name dir_path = NAME(L"\\??\\C:\\service-dir");
static const Name del_path = NAME(L"\\??\\C:\\service-del.bin");
static const Name ren_path = NAME(L"\\??\\C:\\service-ren.bin");
static const uint16_t moved_name[] = L"\\??\\C:\\service-moved.bin";

static uint8_t *guard_pages(void) {
    static uint8_t *base;
    if (base) return base;
    void *p = 0;
    H bytes = 0x2000;
    CHECK(!NtAllocateVirtualMemory((H)-1, &p, 0, &bytes, 0x3000, 4));
    void *g = (uint8_t *)p + 0x1000;
    H gs = 0x1000;
    U old = 0;
    CHECK(!NtProtectVirtualMemory((H)-1, &g, &gs, 1, &old));
    base = (uint8_t *)p;
    return base;
}

static void copy_bytes(uint8_t *dst, const void *src, U n) {
    const uint8_t *in = (const uint8_t *)src;
    for (U i = 0; i < n; ++i) dst[i] = in[i];
}

static void controls(H file) {
    H io[2] = {123, 456}, device = 0;
    U out[2] = {0x11223344, 0x55667788};
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, io, 0x0022fffc, 0, 0, out, sizeof(out)) == 0xc0000010);
    CHECK(out[0] == 0x11223344 && out[1] == 0x55667788 && io[0] == 123 && io[1] == 456);
    uint16_t mount_short[4] = {0};
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, io, 0x004d0008, 0, 0, mount_short, sizeof(mount_short)) == 0x80000005u);
    CHECK(mount_short[0] == 46 && io[1] == 2);
    uint16_t mount_buf[64] = {0};
    CHECK(!NtDeviceIoControlFile(file, 0, 0, 0, io, 0x004d0008, 0, 0, mount_buf, sizeof(mount_buf)));
    CHECK(!io[0] && io[1] == 48 && mount_buf[0] == 46 && mount_buf[1] == L'\\' && mount_buf[2] == L'D');

    uint8_t *g = guard_pages();
    H dio[2] = {123, 456};
    U dout[2] = {0x11223344, 0x55667788};
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, 0, 0x004d0008, 0, 0, dout, sizeof(dout)) == 0xc0000005u);
    CHECK(dout[0] == 0x11223344 && dout[1] == 0x55667788);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, (H *)(g + 0x1000 - 2), 0x004d0008, 0, 0, dout, sizeof(dout)) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5 && dout[0] == 0x11223344 && dout[1] == 0x55667788);
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, dio, 0x004d0008, 0, 0, (void *)(g + 0x1000 - 2), 4) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, dio, 0x004d0008, 0, 0, 0, 8) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456);
    uint16_t mb_one = 0;
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, dio, 0x004d0008, 0, 0, &mb_one, 1) == 0xc000000du);
    CHECK(dio[0] == 123 && dio[1] == 456 && mb_one == 0);
    uint16_t amb[4] = {0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa};
    CHECK(NtDeviceIoControlFile(file, 1, 0, 0, dio, 0x004d0008, 0, 0, amb, sizeof(amb)) == 0xc00000bbu);
    CHECK(dio[0] == 123 && dio[1] == 456 && amb[0] == 0xaaaa);
    CHECK(NtDeviceIoControlFile(file, 0, 0, (H)dio, dio, 0x004d0008, 0, 0, amb, sizeof(amb)) == 0xc00000bbu);
    CHECK(dio[0] == 123 && dio[1] == 456 && amb[0] == 0xaaaa);
    CHECK(NtDeviceIoControlFile(file, 0, 0, 0, dio, 0x004d0008, (const void *)(g + 0x1000 - 2), 4, amb, sizeof(amb)) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456 && amb[0] == 0xaaaa);

    Attr attr = {sizeof(Attr), 0, &ksec, 0x40, 0, 0};
    CHECK(!NtCreateFile(&device, 0xc0000000, &attr, io, 0, 0, 3, 1, 0, 0, 0));
    CHECK(!NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00398000, 0, 0, out, sizeof(out)));
    CHECK(!io[0] && io[1] == 4 && !out[0] && out[1] == 0x55667788);
    H iocp = 0;
    CHECK(!NtCreateIoCompletion(&iocp, 0x1f0003, 0, 0));
    H ksec_assoc[2] = {iocp, 0x1234};
    CHECK(!NtSetInformationFile(device, io, ksec_assoc, sizeof(ksec_assoc), 30));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtClose(iocp));
    CHECK(!NtClose(device));
    H console = 0;
    Attr console_attr = {sizeof(Attr), 0, &server, 0x40, 0, 0};
    CHECK(!NtCreateFile(&console, 0xc0000000, &console_attr, io, 0, 0, 3, 1, 0, 0, 0));
    static U launch[454];
    CHECK(!NtDeviceIoControlFile(console, 0, 0, 0, io, 0x00500037, launch,
        sizeof(launch), 0, 0));
    CHECK(!io[0] && !io[1]);
    CHECK(NtDeviceIoControlFile(console, 0, 0, 0, io, 0x0050003b, 0, 0, out, sizeof(out)) ==
        0xc0000010u);
    H cio[2] = {123, 456};
    CHECK(NtDeviceIoControlFile(console, 1, 0, 0, cio, 0x00500037, launch, sizeof(launch), 0, 0) == 0xc00000bbu);
    CHECK(cio[0] == 123 && cio[1] == 456);
    CHECK(NtDeviceIoControlFile(console, 0, 0, (H)cio, cio, 0x00500037, launch, sizeof(launch), 0, 0) == 0xc00000bbu);
    CHECK(cio[0] == 123 && cio[1] == 456);
    CHECK(NtDeviceIoControlFile(console, 0, 0, 0, cio, 0x00500037, (const void *)(g + 0x1000 - 2), 4, 0, 0) == 0xc0000005u);
    CHECK(cio[0] == 123 && cio[1] == 456);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtDeviceIoControlFile(console, 0, 0, 0, cio, 0x00500037, launch, sizeof(launch), (void *)(g + 0x1000 - 2), 4) == 0xc0000005u);
    CHECK(cio[0] == 123 && cio[1] == 456 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(!NtClose(console));

    U sector[7] = {0};
    CHECK(NtQueryVolumeInformationFile(file, io, sector, 24, 11) == 0xc0000004u);
    CHECK(!NtQueryVolumeInformationFile(file, io, sector, sizeof(sector), 11));
    CHECK(!io[0] && io[1] == sizeof(sector) && sector[0] == 512 && sector[1] == 4096 && sector[4] == 3);
    U vbuf[16];
    for (int i = 0; i < 16; ++i) vbuf[i] = 0xdeadbeef;
    H vio[2] = {123, 456};
    CHECK(NtQueryVolumeInformationFile(file, vio, vbuf, 64, 0x7ffe) == 0xc0000003u);
    CHECK(vio[0] == 123 && vio[1] == 456 && vbuf[0] == 0xdeadbeef);
    CHECK(NtQueryVolumeInformationFile(file, 0, vbuf, 64, 11) == 0xc0000005u);
    CHECK(vbuf[0] == 0xdeadbeef);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtQueryVolumeInformationFile(file, (H *)(g + 0x1000 - 2), vbuf, 64, 11) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5 && vbuf[0] == 0xdeadbeef);
    CHECK(NtQueryVolumeInformationFile(file, vio, vbuf, 24, 11) == 0xc0000004u);
    CHECK(vio[0] == 123 && vio[1] == 456 && vbuf[0] == 0xdeadbeef);
    CHECK(NtQueryVolumeInformationFile(file, vio, 0, 28, 11) == 0xc0000005u);
    CHECK(vio[0] == 123 && vio[1] == 456);
    for (int i = 0; i < 4; ++i) g[0xffc + i] = 0x5a;
    CHECK(NtQueryVolumeInformationFile(file, vio, (void *)(g + 0x1000 - 4), 28, 11) == 0xc0000005u);
    CHECK(g[0xffc] == 0x5a && g[0xffd] == 0x5a && g[0xffe] == 0x5a && g[0xfff] == 0x5a);
    CHECK(NtQueryVolumeInformationFile(file, vio, vbuf, 33, 1) == 0x80000005u);
    CHECK(vio[0] == 123 && vio[1] == 456 && vbuf[0] == 0xdeadbeef);
    CHECK(NtQueryVolumeInformationFile(file, vio, 0, 34, 1) == 0xc0000005u);
    CHECK(vio[0] == 123 && vio[1] == 456);
    CHECK(!NtQueryVolumeInformationFile(file, vio, vbuf, 34, 1));
    CHECK(!vio[0] && vio[1] == 34);
    CHECK(!NtQueryVolumeInformationFile(file, vio, vbuf, sizeof(vbuf), 11));
    CHECK(!vio[0] && vio[1] == 28 && vbuf[0] == 512 && vbuf[1] == 4096 && vbuf[4] == 3);
}

static void setinfo(H file) {
    uint8_t buf[16] = {0};
    int64_t zero = 0;
    H io[2] = {123, 456};
    CHECK(NtSetInformationFile(file, io, buf, sizeof(buf), 0x7ffe) == 0xc0000003u);
    H assoc[2] = {0, 0};
    CHECK(NtSetInformationFile(file, io, assoc, sizeof(assoc), 30) == 0xc0000002u);
    CHECK(NtSetInformationFile(file, io, &zero, 4, 14) == 0xc0000004u);
    CHECK(NtSetInformationFile(file, io, 0, sizeof(zero), 14) == 0xc0000005u);
    CHECK(!NtSetInformationFile(file, io, &zero, sizeof(zero), 14));
    CHECK(!io[0] && !io[1]);
    int64_t neg = -1;
    int64_t eof = 32;
    int64_t alloc = 64;
    uint8_t std_info[24] = {0};
    CHECK(NtSetInformationFile(file, io, &eof, 4, 20) == 0xc0000004u);
    CHECK(NtSetInformationFile(file, io, 0, sizeof(eof), 20) == 0xc0000005u);
    CHECK(NtSetInformationFile(file, io, &neg, sizeof(neg), 20) == 0xc000000du);
    CHECK(!NtSetInformationFile(file, io, &eof, sizeof(eof), 20));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtQueryInformationFile(file, io, std_info, sizeof(std_info), 5));
    CHECK(*(int64_t *)(std_info + 8) == 32);
    CHECK(!NtSetInformationFile(file, io, &alloc, sizeof(alloc), 19));
    CHECK(!NtQueryInformationFile(file, io, std_info, sizeof(std_info), 5));
    CHECK(*(int64_t *)(std_info + 8) == 32);
    eof = 16;
    CHECK(!NtSetInformationFile(file, io, &eof, sizeof(eof), 19));
    CHECK(!NtQueryInformationFile(file, io, std_info, sizeof(std_info), 5));
    CHECK(*(int64_t *)(std_info + 8) == 16);
}

static void read_write_abi(H rw, H ro, H wo) {
    uint8_t *g = guard_pages();
    H io[2] = {11, 22};
    U data = 0x12345678, rd = 0xdeadbeef;
    H start = 0;
    CHECK(!NtWriteFile(rw, 0, 0, 0, io, &data, 4, (H)&start, 0));
    CHECK(!io[0] && io[1] == 4);
    CHECK(NtWriteFile(rw, 0, 0, 0, 0, &data, 4, (H)&start, 0) == 0xc0000005u);
    io[0] = 11; io[1] = 22;
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtWriteFile(rw, 0, 0, 0, (H *)(g + 0x1000 - 2), &data, 4, (H)&start, 0) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(NtWriteFile(ro, 0, 0, 0, io, &data, 4, (H)&start, 0) == 0xc0000022u);
    CHECK(io[0] == 11 && io[1] == 22);
    CHECK(NtReadFile(wo, 0, 0, 0, io, &rd, 4, &start, 0) == 0xc0000022u);
    CHECK(io[0] == 11 && io[1] == 22 && rd == 0xdeadbeef);
    H neg = ~(H)0, huge = 0x7fffffffffffffffULL - 1;
    CHECK(NtWriteFile(rw, 0, 0, 0, io, &data, 4, (H)&neg, 0) == 0xc000000du);
    CHECK(io[0] == 11 && io[1] == 22);
    CHECK(NtReadFile(rw, 0, 0, 0, io, &rd, 4, (const H *)&huge, 0) == 0xc000000du);
    CHECK(io[0] == 11 && io[1] == 22 && rd == 0xdeadbeef);
    CHECK(NtWriteFile(rw, 0, 0, 0, io, &data, 4, (H)(g + 0x1000 - 2), 0) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22);
    CHECK(NtWriteFile(rw, 0, 0, 0, io, &data, 4, (H)&start, (H)(g + 0x1000 - 2)) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22);
    CHECK(NtReadFile(rw, 0, 0, 0, io, &rd, 4, &start, (const U *)(g + 0x1000 - 2)) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22 && rd == 0xdeadbeef);
    CHECK(NtWriteFile(rw, 0, 0, 0, io, (const void *)(g + 0x1000 - 2), 4, (H)&start, 0) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(NtReadFile(rw, 0, 0, 0, io, (void *)(g + 0x1000 - 2), 4, &start, 0) == 0xc0000005u);
    CHECK(io[0] == 11 && io[1] == 22 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(!NtWriteFile(rw, 0, 0, 0, io, 0, 0, (H)&start, 0));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtReadFile(rw, 0, 0, 0, io, 0, 0, &start, 0));
    CHECK(!io[0] && !io[1]);
    U tail = 0xdeadbeef;
    H eofpos = 0x100;
    io[0] = 11; io[1] = 22;
    CHECK(NtReadFile(ro, 0, 0, 0, io, &tail, 4, &eofpos, 0) == 0xc0000011u);
    CHECK(tail == 0xdeadbeef && (U)io[0] == 0xc0000011u && !io[1]);
    rd = 0xdeadbeef;
    CHECK(!NtReadFile(ro, 0, 0, 0, io, &rd, 8, &start, 0));
    CHECK(!io[0] && io[1] == 4 && rd == data);
}

static void query_abi(H file) {
    uint8_t *g = guard_pages();
    H io[2] = {123, 456};
    U qbuf[16];
    for (int i = 0; i < 16; ++i) qbuf[i] = 0xdeadbeef;
    CHECK(NtQueryInformationFile(file, io, qbuf, 32, 0x7ffe) == 0xc0000003u);
    CHECK(io[0] == 123 && io[1] == 456 && qbuf[0] == 0xdeadbeef);
    CHECK(NtQueryInformationFile(file, 0, qbuf, sizeof(qbuf), 14) == 0xc0000005u);
    CHECK(qbuf[0] == 0xdeadbeef);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtQueryInformationFile(file, (H *)(g + 0x1000 - 2), qbuf, sizeof(qbuf), 14) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5 && qbuf[0] == 0xdeadbeef);
    CHECK(NtQueryInformationFile(file, io, qbuf, 4, 14) == 0xc0000004u);
    CHECK(io[0] == 123 && io[1] == 456 && qbuf[0] == 0xdeadbeef);
    CHECK(NtQueryInformationFile(file, io, 0, sizeof(qbuf), 4) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    for (int i = 0; i < 4; ++i) g[0xffc + i] = 0x5a;
    CHECK(NtQueryInformationFile(file, io, (void *)(g + 0x1000 - 4), 64, 4) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(g[0xffc] == 0x5a && g[0xffd] == 0x5a && g[0xffe] == 0x5a && g[0xfff] == 0x5a);
    H pos = 3, got = 0xdeadbeef;
    CHECK(!NtSetInformationFile(file, io, &pos, sizeof(pos), 14));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtQueryInformationFile(file, io, &got, sizeof(got), 14));
    CHECK(!io[0] && io[1] == 8 && got == 3);
    CHECK(!NtQueryInformationFile(file, io, qbuf, sizeof(qbuf), 4));
    CHECK(!io[0] && io[1] == 40);
}

static void setinfo_abi(H rw) {
    uint8_t *g = guard_pages();
    H io[2] = {123, 456};
    uint8_t one = 1, none = 0;
    CHECK(NtSetInformationFile(rw, 0, &one, 1, 13) == 0xc0000005u);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtSetInformationFile(rw, (H *)(g + 0x1000 - 2), &one, 1, 13) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(NtSetInformationFile(rw, io, &one, 4, 13) == 0xc0000004u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, 0, 1, 13) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, &one, 1, 13) == 0xc0000022u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, &none, 1, 13) == 0xc0000022u);
    CHECK(io[0] == 123 && io[1] == 456);
    U badflags = 0;
    CHECK(NtSetInformationFile(rw, io, &badflags, sizeof(badflags), 64) == 0xc00000bbu);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, &badflags, 8, 64) == 0xc0000004u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, 0, sizeof(badflags), 64) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    H neg = ~(H)0, pos = 2;
    CHECK(NtSetInformationFile(rw, io, &neg, sizeof(neg), 14) == 0xc000000du);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(!NtSetInformationFile(rw, io, &pos, sizeof(pos), 14));
    CHECK(!io[0] && !io[1]);
    io[0] = 123; io[1] = 456;
    CHECK(NtSetInformationFile(rw, io, 0, sizeof(pos), 14) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    U moved_size = sizeof(moved_name) - 2;
    uint8_t rb[128] = {0};
    U rflags = 0;
    H rroot = 0;
    copy_bytes(rb, &rflags, 4);
    copy_bytes(rb + 8, &rroot, sizeof(rroot));
    copy_bytes(rb + 16, &moved_size, 4);
    copy_bytes(rb + 20, moved_name, moved_size);
    CHECK(NtSetInformationFile(rw, io, rb, 19, 65) == 0xc0000004u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, 0, 20 + moved_size, 65) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, rb, 20 + moved_size, 65) == 0xc0000022u);
    CHECK(io[0] == 123 && io[1] == 456);
    H rh = 0;
    Attr ren_attr = {sizeof(Attr), 0, &ren_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&rh, 0x00110000, &ren_attr, io, 0, 0, 3, 3, 0x60, 0, 0));
    CHECK(!NtSetInformationFile(rh, io, rb, 20 + moved_size, 65));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtClose(rh));
    H old_open = 0;
    CHECK(NtCreateFile(&old_open, 0x00100000, &ren_attr, io, 0, 0, 3, 1, 0x60, 0, 0) == 0xc0000034u);
    H dh = 0;
    Attr del_attr = {sizeof(Attr), 0, &del_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&dh, 0x00110000, &del_attr, io, 0, 0, 3, 3, 0x60, 0, 0));
    io[0] = 123; io[1] = 456;
    CHECK(!NtSetInformationFile(dh, io, &one, 1, 13));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtClose(dh));
    H gone = 0;
    CHECK(NtCreateFile(&gone, 0x00100000, &del_attr, io, 0, 0, 3, 1, 0x60, 0, 0) == 0xc0000034u);
    U cf = 1, qcf = 0xdeadbeef;
    io[0] = 123; io[1] = 456;
    CHECK(NtSetInformationFile(rw, io, &cf, 3, 41) == 0xc0000004u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, 0, sizeof(cf), 41) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtSetInformationFile(rw, io, &cf, sizeof(cf), 41) == 0xc000000du);
    CHECK(io[0] == 123 && io[1] == 456);
    H ov = 0;
    Attr ov_attr = {sizeof(Attr), 0, &abi_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&ov, 0xc0100000, &ov_attr, io, 0, 0, 3, 1, 0x40, 0, 0));
    CHECK(!NtQueryInformationFile(ov, io, &qcf, sizeof(qcf), 41));
    CHECK(!io[0] && io[1] == 4 && qcf == 0);
    cf = 2;
    CHECK(!NtSetInformationFile(ov, io, &cf, sizeof(cf), 41));
    CHECK(!io[0] && !io[1]);
    cf = 1;
    CHECK(!NtSetInformationFile(ov, io, &cf, sizeof(cf), 41));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtQueryInformationFile(ov, io, &qcf, sizeof(qcf), 41));
    CHECK(!io[0] && io[1] == 4 && qcf == 3);
    CHECK(NtQueryInformationFile(ov, io, &qcf, 3, 41) == 0xc0000004u);
    CHECK(!NtClose(ov));
}

static void lock_abi(H file) {
    uint8_t *g = guard_pages();
    H io[2] = {123, 456};
    H start = 0, length = 4, neg = ~(H)0, zero_len = 0;
    H huge = 0x7fffffffffffffffULL - 3, len8 = 8;
    CHECK(NtLockFile(file, 0, 0, 0, 0, &start, &length, 0, 1, 1) == 0xc0000005u);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtLockFile(file, 0, 0, 0, (H *)(g + 0x1000 - 2), &start, &length, 0, 1, 1) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5);
    CHECK(NtLockFile(file, 0, 0, 0, io, 0, &length, 0, 1, 1) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtLockFile(file, 0, 0, 0, io, (const H *)(g + 0x1000 - 2), &length, 0, 1, 1) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtLockFile(file, 0, 0, 0, io, &start, (const H *)(g + 0x1000 - 2), 0, 1, 1) == 0xc0000005u);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtLockFile(file, 0, 0, 0, io, &neg, &length, 0, 1, 1) == 0xc000000du);
    CHECK((U)io[0] == 0xc000000du && !io[1]);
    io[0] = 123; io[1] = 456;
    CHECK(NtLockFile(file, 0, 0, 0, io, &start, &zero_len, 0, 1, 1) == 0xc000000du);
    CHECK((U)io[0] == 0xc000000du && !io[1]);
    io[0] = 123; io[1] = 456;
    CHECK(NtLockFile(file, 0, 0, 0, io, &huge, &len8, 0, 1, 1) == 0xc000000du);
    CHECK((U)io[0] == 0xc000000du && !io[1]);
    io[0] = 123; io[1] = 456;
    CHECK(NtUnlockFile(file, io, &neg, &length, 0) == 0xc000000du);
    CHECK((U)io[0] == 0xc000000du && !io[1]);
    io[0] = 123; io[1] = 456;
    CHECK(NtUnlockFile(file, io, &start, &length, 0) == 0xc000007eu);
    CHECK((U)io[0] == 0xc000007eu && !io[1]);
    CHECK(NtUnlockFile(file, 0, &start, &length, 0) == 0xc0000005u);
    io[0] = 123; io[1] = 456;
    CHECK(NtLockFile(file, 1, 0, 0, io, &start, &length, 0, 1, 1) == 0xc00000bbu);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(NtLockFile(file, 0, 1, 0, io, &start, &length, 0, 1, 1) == 0xc00000bbu);
    CHECK(io[0] == 123 && io[1] == 456);
    CHECK(!NtLockFile(file, 0, 0, 0, io, &start, &length, 7, 1, 1));
    CHECK(!io[0] && !io[1]);
    CHECK(!NtUnlockFile(file, io, &start, &length, 7));
    CHECK(!io[0] && !io[1]);
}

static void fscontrol_abi(H file) {
    uint8_t *g = guard_pages();
    H io[2] = {123, 456};
    U out[2] = {0x11223344, 0x55667788};
    CHECK(NtFsControlFile(file, 0, 0, 0, io, 0x00110008, 0, 0, out, sizeof(out)) == 0xc0000010u);
    CHECK(io[0] == 123 && io[1] == 456 && out[0] == 0x11223344 && out[1] == 0x55667788);
    CHECK(NtFsControlFile(file, 0, 0, 0, 0, 0x00110008, 0, 0, out, sizeof(out)) == 0xc0000005u);
    CHECK(out[0] == 0x11223344 && out[1] == 0x55667788);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtFsControlFile(file, 0, 0, 0, (H *)(g + 0x1000 - 2), 0x00110008, 0, 0, out, sizeof(out)) == 0xc0000005u);
    CHECK(g[0xffe] == 0x5a && g[0xfff] == 0xa5 && out[0] == 0x11223344 && out[1] == 0x55667788);
    CHECK(NtFsControlFile(0xdeadbeef, 0, 0, 0, io, 0x00110008, 0, 0, out, sizeof(out)) == 0xc0000008u);
    CHECK(io[0] == 123 && io[1] == 456 && out[0] == 0x11223344 && out[1] == 0x55667788);
    CHECK(NtFsControlFile(file, 0, 0, 0, io, 0x00110008, (const void *)(g + 0x1000 - 2), 4, (void *)(g + 0x1000 - 2), 4) == 0xc0000010u);
    CHECK(io[0] == 123 && io[1] == 456 && g[0xffe] == 0x5a && g[0xfff] == 0xa5);
}

static void directory_abi(void) {
    uint8_t *g = guard_pages();
    H io[2] = {123, 456};
    Attr dattr = {sizeof(Attr), 0, &dir_path, 0x40, 0, 0};
    H dir = 0;
    CHECK(!NtCreateFile(&dir, 0x00100000, &dattr, io, 0, 0, 3, 3, 1, 0, 0));
    H sio[2] = {123, 456};
    U dent[4] = {0, 0, 0, 0};
    CHECK(NtSetInformationFile(dir, sio, dent, 4, 30) == 0xc0000004u);
    CHECK(sio[0] == 123 && sio[1] == 456);
    CHECK(NtSetInformationFile(dir, sio, dent, 16, 30) == 0xc0000008u);
    CHECK(sio[0] == 123 && sio[1] == 456);
    CHECK(NtSetInformationFile(dir, sio, 0, 16, 30) == 0xc0000005u);
    CHECK(sio[0] == 123 && sio[1] == 456);
    uint8_t buf[64];
    for (int i = 0; i < 64; ++i) buf[i] = 0xaa;
    H dio[2] = {123, 456};
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, dio, buf, sizeof(buf), 0x7ffe, 0, 0, 0) == 0xc0000003u);
    CHECK(dio[0] == 123 && dio[1] == 456 && buf[0] == 0xaa);
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, 0, buf, sizeof(buf), 12, 0, 0, 0) == 0xc0000005u);
    CHECK(buf[0] == 0xaa);
    g[0xffe] = 0x5a; g[0xfff] = 0xa5;
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, (H *)(g + 0x1000 - 2), buf, sizeof(buf), 12, 0, 0, 0) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456 && g[0xffe] == 0x5a && g[0xfff] == 0xa5 && buf[0] == 0xaa);
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, dio, buf, 4, 12, 0, 0, 0) == 0xc0000004u);
    CHECK(dio[0] == 123 && dio[1] == 456 && buf[0] == 0xaa);
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, dio, 0, 12, 12, 0, 0, 0) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456);
    for (int i = 0; i < 4; ++i) g[0xffc + i] = 0x5a;
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, dio, (void *)(g + 0x1000 - 4), 16, 12, 0, 0, 0) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456 && g[0xffc] == 0x5a && g[0xffd] == 0x5a && g[0xffe] == 0x5a && g[0xfff] == 0x5a);
    struct { uint16_t len, max; U pad; H buf; } filt = {4, 4, 0, (H)(g + 0x1000 - 2)};
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, dio, buf, sizeof(buf), 12, 0, &filt, 0) == 0xc0000005u);
    CHECK(dio[0] == 123 && dio[1] == 456 && buf[0] == 0xaa && g[0xffe] == 0x5a && g[0xfff] == 0x5a);
    H oio[2] = {111, 222};
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, oio, buf, 12, 12, 0, 0, 1) == 0x80000005u);
    CHECK((U)oio[0] == 0x80000005u && !oio[1] && buf[0] == 0xaa);
    uint8_t dbuf[16];
    H xio[2] = {123, 456};
    CHECK(!NtQueryDirectoryFile(dir, 0, 0, 0, xio, dbuf, sizeof(dbuf), 12, 1, 0, 1));
    CHECK(!xio[0] && xio[1] == 14 && dbuf[8] == 2 && !dbuf[9] && !dbuf[10] && !dbuf[11] && dbuf[12] == '.' && !dbuf[13]);
    CHECK(!NtQueryDirectoryFile(dir, 0, 0, 0, xio, dbuf, sizeof(dbuf), 12, 1, 0, 0));
    CHECK(!xio[0]);
    CHECK(xio[1] == 16);
    CHECK(dbuf[12] == '.');
    CHECK(dbuf[13] == 0);
    CHECK(dbuf[14] == '.');
    CHECK(dbuf[15] == 0);
    CHECK(NtQueryDirectoryFile(dir, 0, 0, 0, xio, dbuf, sizeof(dbuf), 12, 1, 0, 0) == 0x80000006u);
    CHECK((U)xio[0] == 0x80000006u && !xio[1]);
    CHECK(!NtQueryDirectoryFile(dir, 0, 0, 0, xio, dbuf, sizeof(dbuf), 12, 1, 0, 1));
    CHECK(!xio[0] && xio[1] == 14 && dbuf[12] == '.' && !dbuf[13]);
    CHECK(NtQueryDirectoryFileEx(dir, 0, 0, 0, dio, buf, 14, 12, 4, 0) == 0xc00000bbu);
    CHECK(dio[0] == 123 && dio[1] == 456 && buf[0] == 0xaa);
    CHECK(!NtQueryDirectoryFileEx(dir, 0, 0, 0, xio, dbuf, sizeof(dbuf), 12, 3, 0));
    CHECK(!xio[0] && xio[1] == 14 && dbuf[12] == '.' && !dbuf[13]);
    CHECK(!NtClose(dir));
}

void Entry(void) {
    const U denied = 0xc0000055, not_locked = 0xc000007e, conflict = 0xc0000054;
    Attr attr = {sizeof(Attr), 0, &path, 0x40, 0, 0};
    H first = 0, second = 0, io[2];
    CHECK(!NtCreateFile(&first, 0xc0100000, &attr, io, 0, 0, 3, 3, 0x60, 0, 0));
    CHECK(!NtCreateFile(&second, 0xc0100000, &attr, io, 0, 0, 3, 1, 0x60, 0, 0));
    setinfo(first);
    controls(first);

    H start = 8, size = 4, overlap = 10, adjacent = 12;
    U data = 0x12345678, readback = 0;
    CHECK(!NtWriteFile(first, 0, 0, 0, io, &data, sizeof(data), (H)&start, 0));
    CHECK(!NtLockFile(first, 0, 0, (H)io, io, &start, &size, 0, 1, 1));
    CHECK(!io[0] && !io[1]);
    CHECK(NtLockFile(second, 0, 0, 0, io, &overlap, &size, 0, 1, 0) == denied);
    CHECK((U)io[0] == denied && !io[1]);
    CHECK(NtUnlockFile(second, io, &start, &size, 0) == not_locked);
    CHECK(NtUnlockFile(first, io, &start, &size, 1) == not_locked);
    CHECK(NtUnlockFile(first, io, &overlap, &size, 0) == not_locked);
    CHECK(NtReadFile(second, 0, 0, 0, io, &readback, sizeof(readback), &start, 0) == conflict);
    CHECK(!readback && (U)io[0] == conflict && !io[1]);
    CHECK(!NtLockFile(second, 0, 0, 0, io, &adjacent, &size, 1, 1, 1));
    CHECK(!NtUnlockFile(second, io, &adjacent, &size, 1));
    CHECK(!NtUnlockFile(first, io, &start, &size, 0));
    CHECK(NtUnlockFile(first, io, &start, &size, 0) == not_locked);

    CHECK(!NtLockFile(first, 0, 0, 0, io, &start, &size, 0, 1, 0));
    CHECK(!NtLockFile(second, 0, 0, 0, io, &start, &size, 0, 1, 0));
    CHECK(!NtReadFile(second, 0, 0, 0, io, &readback, sizeof(readback), &start, 0));
    CHECK(readback == data && io[1] == sizeof(data));
    CHECK(NtWriteFile(first, 0, 0, 0, io, &data, sizeof(data), (H)&start, 0) == conflict);
    CHECK(!NtUnlockFile(second, io, &start, &size, 0));
    CHECK(NtLockFile(second, 0, 0, 0, io, &start, &size, 0, 1, 1) == denied);
    CHECK(!NtClose(first));
    CHECK(!NtLockFile(second, 0, 0, 0, io, &start, &size, 0, 1, 1));
    CHECK(!NtUnlockFile(second, io, &start, &size, 0));
    CHECK(!NtClose(second));
    H rw = 0, ro = 0, wo = 0;
    Attr abi_attr = {sizeof(Attr), 0, &abi_path, 0x40, 0, 0};
    CHECK(!NtCreateFile(&rw, 0xc0100000, &abi_attr, io, 0, 0, 3, 3, 0x60, 0, 0));
    CHECK(!NtCreateFile(&ro, 0x80100000, &abi_attr, io, 0, 0, 3, 1, 0x60, 0, 0));
    CHECK(!NtCreateFile(&wo, 0x40100000, &abi_attr, io, 0, 0, 3, 1, 0x60, 0, 0));
    read_write_abi(rw, ro, wo);
    query_abi(rw);
    setinfo_abi(rw);
    lock_abi(rw);
    fscontrol_abi(rw);
    directory_abi();
    CHECK(!NtClose(rw));
    CHECK(!NtClose(ro));
    CHECK(!NtClose(wo));
    PASS("NtDeviceIoControlFile NtLockFile NtUnlockFile");
}
