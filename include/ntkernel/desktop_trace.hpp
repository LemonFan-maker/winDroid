#pragma once

#include <atomic>
#include <cstdlib>
#include <cstring>

namespace ntkernel {
inline bool desktop_trace_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_DESKTOP");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

inline bool sample_desktop_trace(std::atomic_uint& events) {
    const unsigned n = events.fetch_add(1, std::memory_order_relaxed) + 1;
    return n <= 32 || (n & (n - 1)) == 0;
}
}
