#include "guest.h"

NT(NtAllocateUuids, 0x7004, H *, U *, U *, uint8_t *)

void Entry(void) {
    H t1 = 0, t2 = 0;
    U r1 = 0, r2 = 0, s1 = 0, s2 = 0;
    uint8_t seed[6] = {0};

    CHECK(NtAllocateUuids(0, &r1, &s1, seed) == 0xc000000du);
    CHECK(NtAllocateUuids(&t1, 0, &s1, seed) == 0xc000000du);
    CHECK(NtAllocateUuids(&t1, &r1, 0, seed) == 0xc000000du);

    CHECK(!NtAllocateUuids(&t1, &r1, &s1, seed));
    CHECK(t1 != 0 && r1 > 0);
    CHECK(seed[0] || seed[1] || seed[2] || seed[3] || seed[4] || seed[5]);

    CHECK(!NtAllocateUuids(&t2, &r2, &s2, 0));
    CHECK(t2 >= t1 + r1 && r2 > 0 && s2 != s1);
    PASS("NtAllocateUuids");
}
