#pragma once

#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <sys/syscall.h>
#include <unistd.h>

namespace ntkernel {
inline bool shell_flow_enabled() {
    static const bool enabled = [] {
        const char* value = std::getenv("WINDROID_TRACE_SHELLFLOW");
        return value && std::strcmp(value, "1") == 0;
    }();
    return enabled;
}

inline bool is_desktop_path(std::string_view path) {
    while (!path.empty()) {
        const size_t end = path.find_first_of("/\\");
        const auto part = path.substr(0, end);
        constexpr std::string_view desktop = "desktop";
        if (part.size() == desktop.size()) {
            size_t i = 0;
            while (i < part.size() &&
                std::tolower(static_cast<unsigned char>(part[i])) == desktop[i]) ++i;
            if (i == part.size()) return true;
        }
        if (end == std::string_view::npos) break;
        path.remove_prefix(end + 1);
    }
    return false;
}

inline std::atomic<int64_t> shell_activation_until{0};

inline int64_t shell_flow_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

inline void mark_shell_activation() {
    if (!shell_flow_enabled()) return;
    shell_activation_until.store(shell_flow_now_ms() + 2500, std::memory_order_relaxed);
    std::fprintf(stderr, "[SHELLFLOW] op=start-release tid=%ld\n", ::syscall(SYS_gettid));
}

inline bool shell_activation_active() {
    if (!shell_flow_enabled()) return false;
    const auto until = shell_activation_until.load(std::memory_order_relaxed);
    return until && shell_flow_now_ms() <= until;
}

inline void trace_shell_activation(const char* op, const char* detail, uint32_t status,
    uint64_t lr) {
    static std::atomic_uint entries{0};
    if (entries.fetch_add(1, std::memory_order_relaxed) >= 192) return;
    std::fprintf(stderr, "[SHELLFLOW] op=%s tid=%ld status=0x%08x lr=0x%llx detail='%s'\n",
        op, ::syscall(SYS_gettid), status, static_cast<unsigned long long>(lr), detail);
}
}
