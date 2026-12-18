#include "guest.h"

NT(NtCreateFile, 0x0055, H *, U, const Attr *, H *, H, U, U, U, U, H, U)
NT(NtDeviceIoControlFile, 0x0007, H, H, H, H, H *, U, const void *, U, void *, U)
NT(NtLockFile, 0x0114, H, H, H, H, H *, const H *, const H *, U, U, U)
NT(NtUnlockFile, 0x01db, H, H *, const H *, const H *, U)
NT(NtReadFile, 0x0006, H, H, H, H, H *, void *, U, const H *, const U *)
NT(NtQueryVolumeInformationFile, 0x0049, H, H *, void *, U, U)

static const Name path = NAME(L"\\??\\C:\\service-lock.bin");
static const Name ksec = NAME(L"\\Device\\KsecDD");
static const Name server = NAME(L"\\Device\\ConDrv\\Server");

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

    Attr attr = {sizeof(Attr), 0, &ksec, 0x40, 0, 0};
    CHECK(!NtCreateFile(&device, 0xc0000000, &attr, io, 0, 0, 3, 1, 0, 0, 0));
    CHECK(!NtDeviceIoControlFile(device, 0, 0, 0, io, 0x00398000, 0, 0, out, sizeof(out)));
    CHECK(!io[0] && io[1] == 4 && !out[0] && out[1] == 0x55667788);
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
    CHECK(!NtClose(console));

    U sector[7] = {0};
    CHECK(NtQueryVolumeInformationFile(file, io, sector, 24, 11) == 0xc0000004u);
    CHECK(!NtQueryVolumeInformationFile(file, io, sector, sizeof(sector), 11));
    CHECK(!io[0] && io[1] == sizeof(sector) && sector[0] == 512 && sector[1] == 4096 && sector[4] == 3);
}

void Entry(void) {
    const U denied = 0xc0000055, not_locked = 0xc000007e, conflict = 0xc0000054;
    Attr attr = {sizeof(Attr), 0, &path, 0x40, 0, 0};
    H first = 0, second = 0, io[2];
    CHECK(!NtCreateFile(&first, 0xc0100000, &attr, io, 0, 0, 3, 3, 0x60, 0, 0));
    CHECK(!NtCreateFile(&second, 0xc0100000, &attr, io, 0, 0, 3, 1, 0x60, 0, 0));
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
    PASS("NtDeviceIoControlFile NtLockFile NtUnlockFile");
}
