#pragma once

#include "ntkernel/nt_types.hpp"

#include <string>

namespace ntkernel {
void cng_changed(const std::string& path);
NTSTATUS cng_request(int fd, ULONG code, const uint8_t* in, ULONG len,
    uint8_t* out, ULONG cap, IO_STATUS_BLOCK* iosb, bool async = false);
}
