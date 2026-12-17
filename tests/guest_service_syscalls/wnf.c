#include "guest.h"

NT(NtDeleteWnfStateData, 0x00e0, const H *, const void *)

static const H rpc_state = 0x07851e3fa3bc0875ULL;

void Entry(void) {
    CHECK(NtDeleteWnfStateData(0, 0) == 0xc0000005u);
    CHECK(NtDeleteWnfStateData(&rpc_state, 0) == 0xc00000bbu);
    CHECK(NtDeleteWnfStateData(&rpc_state, (const void *)1) == 0xc00000bbu);
    PASS("NtDeleteWnfStateData");
}
