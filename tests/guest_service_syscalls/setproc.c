#include "guest.h"

NT(NtSetInformationProcess, 0x001c, H, U, void *, U)
NT(NtQueryInformationProcess, 0x0019, H, U, void *, U, U *)
NT(NtOpenProcessToken, 0x0129, H, U, H *)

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

void Entry(void) {
    uint8_t buf[0x60] = {0};
    CHECK(NtSetInformationProcess((H)-1, 0x7ffe, buf, sizeof(buf)) == 0xc0000003u);
    CHECK(NtSetInformationProcess((H)-1, 0, buf, sizeof(buf)) == 0xc0000003u);
    CHECK(NtSetInformationProcess((H)-1, 12, buf, 4) == 0xc0000003u);
    CHECK(NtSetInformationProcess(0x7fffffffu, 5, buf, 4) == 0xc0000008u);

    H assignment[2] = {0x12345678, 0};
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 8) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 9, 0, 16) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 16) == 0xc0000008u);
    H token = 0;
    CHECK(!NtOpenProcessToken((H)-1, 11, &token) && token);
    assignment[0] = token;
    CHECK(NtSetInformationProcess((H)-1, 9, assignment, 16) == 0xc00000bbu);
    CHECK(!NtClose(token));

    int32_t prio = 5;
    CHECK(!NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)));
    struct BasicProcessInfo pbi = {0};
    U ret = 0;
    CHECK(!NtQueryInformationProcess((H)-1, 0, &pbi, sizeof(pbi), &ret));
    CHECK(ret == sizeof(pbi) && pbi.base_priority == 5);
    prio = 0;
    CHECK(!NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)));
    prio = 31;
    CHECK(!NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)));
    prio = -1;
    CHECK(NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)) == 0xc000000du);
    prio = 32;
    CHECK(NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)) == 0xc000000du);
    CHECK(NtSetInformationProcess((H)-1, 5, &prio, 3) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 5, 0, sizeof(prio)) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 5, (void *)1, sizeof(prio)) == 0xc0000005u);
    prio = 8;
    CHECK(!NtSetInformationProcess((H)-1, 5, &prio, sizeof(prio)));

    U u32 = 1;
    CHECK(!NtSetInformationProcess((H)-1, 29, &u32, sizeof(u32)));
    u32 = 0;
    CHECK(!NtSetInformationProcess((H)-1, 29, &u32, sizeof(u32)));
    CHECK(NtSetInformationProcess((H)-1, 29, &u32, 3) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 29, 0, sizeof(u32)) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 29, (void *)1, sizeof(u32)) == 0xc0000005u);

    H u64 = 0x123456789abcdef0ull;
    CHECK(!NtSetInformationProcess((H)-1, 49, &u64, sizeof(u64)));
    CHECK(NtSetInformationProcess((H)-1, 49, &u64, 4) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 49, 0, sizeof(u64)) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 49, (void *)1, sizeof(u64)) == 0xc0000005u);

    uint8_t mit[8] = {0};
    *(U *)(mit + 0) = 0;
    *(U *)(mit + 4) = 7;
    CHECK(!NtSetInformationProcess((H)-1, 52, mit, sizeof(mit)));
    *(U *)(mit + 0) = 19;
    CHECK(!NtSetInformationProcess((H)-1, 52, mit, sizeof(mit)));
    *(U *)(mit + 0) = 20;
    CHECK(NtSetInformationProcess((H)-1, 52, mit, sizeof(mit)) == 0xc000000du);
    CHECK(NtSetInformationProcess((H)-1, 52, mit, 4) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 52, 0, sizeof(mit)) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 52, (void *)1, sizeof(mit)) == 0xc0000005u);

    u32 = 1;
    CHECK(!NtSetInformationProcess((H)-1, 54, &u32, sizeof(u32)));
    u32 = 0;
    CHECK(!NtSetInformationProcess((H)-1, 54, &u32, sizeof(u32)));
    CHECK(NtSetInformationProcess((H)-1, 54, &u32, 3) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 54, 0, sizeof(u32)) == 0xc0000005u);
    CHECK(NtSetInformationProcess((H)-1, 54, (void *)1, sizeof(u32)) == 0xc0000005u);

    uint8_t tls[0x28] = {0};
    CHECK(!NtSetInformationProcess((H)-1, 0x23, tls, sizeof(tls)));
    CHECK(NtSetInformationProcess((H)-1, 0x23, tls, sizeof(tls) - 1) == 0xc0000004u);
    CHECK(NtSetInformationProcess((H)-1, 0x23, 0, sizeof(tls)) == 0xc0000004u);
    PASS("NtSetInformationProcess classes 5/12/29/49/52/54/0x23/unknown");
}
