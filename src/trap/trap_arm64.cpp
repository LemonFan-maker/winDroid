#include <ctime>
#include "ntkernel/trap.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/syscall.hpp"

#include <algorithm>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

namespace ntkernel {
namespace {
constexpr uint32_t kSvcBrkMask = 0xFFE0001Fu;
constexpr uint32_t kSvcPattern = 0xD4000001u;
constexpr uint32_t kBrkPattern = 0xD4200000u;

TrapMode g_active_mode = TrapMode::Patch;
std::vector<std::pair<uint64_t, uint64_t>> g_host_exec_ranges;

inline uint16_t extract_imm16(uint32_t insn) {
    return static_cast<uint16_t>((insn >> 5) & 0xFFFFu);
}

void dispatch_from_ucontext(ucontext_t* uc, uint16_t ssn, bool advance_pc) {
#if defined(__aarch64__)
    TrapFrame tf{};
    for (int i = 0; i < 31; ++i) {
        tf.x[i] = uc->uc_mcontext.regs[i];
    }
    tf.sp = uc->uc_mcontext.sp;
    tf.pc = uc->uc_mcontext.pc + (advance_pc ? 4 : 0);
    tf.pstate = uc->uc_mcontext.pstate;
    tf.ssn = ssn;

    NTSTATUS status = SyscallTable::instance().dispatch(tf);

    if (!tf.preserve_x0) {
        tf.x[0] = static_cast<uint64_t>(static_cast<int64_t>(status));
    }
    for (int i = 0; i < 31; ++i) {
        uc->uc_mcontext.regs[i] = tf.x[i];
    }
    uc->uc_mcontext.sp = tf.sp;
    uc->uc_mcontext.pc = tf.pc;
    uc->uc_mcontext.pstate = tf.pstate;
#else
    (void)uc;
    (void)ssn;
    (void)advance_pc;
#endif
}

void sigsys_handler(int /*sig*/, siginfo_t* /*info*/, void* uctx) {
#if defined(__aarch64__)
    auto* uc = reinterpret_cast<ucontext_t*>(uctx);
    uint64_t pc = uc->uc_mcontext.pc;
    uint32_t insn = *reinterpret_cast<const uint32_t*>(pc - 4);
    if ((insn & kSvcBrkMask) != kSvcPattern) {
        std::fprintf(stderr,
            "[ntkernel][FATAL] SIGSYS at pc=0x%llx but *(pc-4)=0x%08x is not svc!\n",
            static_cast<unsigned long long>(pc), insn);
        _exit(127);
    }
    uint16_t ssn = extract_imm16(insn);
    dispatch_from_ucontext(uc, ssn, false);
#else
    (void)uctx;
#endif
}

void sigtrap_handler(int /*sig*/, siginfo_t* /*info*/, void* uctx) {
#if defined(__aarch64__)
    auto* uc = reinterpret_cast<ucontext_t*>(uctx);
    uint64_t pc = uc->uc_mcontext.pc;
    uint32_t insn = *reinterpret_cast<const uint32_t*>(pc);
    if ((insn & kSvcBrkMask) != kBrkPattern) {
        std::fprintf(stderr,
            "[ntkernel][FATAL] Unexpected SIGTRAP at pc=0x%llx insn=0x%08x\n",
            static_cast<unsigned long long>(pc), insn);
        _exit(127);
    }
    uint16_t ssn = extract_imm16(insn);
    dispatch_from_ucontext(uc, ssn, true);
#else
    (void)uctx;
#endif
}

void sigsegv_handler(int sig, siginfo_t* info, void* uctx) {
#if defined(__aarch64__)
    auto* uc = reinterpret_cast<ucontext_t*>(uctx);
    uint64_t pc = uc->uc_mcontext.pc;

    if (sig == SIGBUS && info && info->si_code == BUS_ADRALN && pc > 0x10000 && (pc & 3) == 0) {
        uint32_t insn = *reinterpret_cast<const uint32_t*>(pc);
        uint32_t masked = insn & 0xFFFFFC00u;
        // emulate armv8.4 lse2 unaligned acquire/release on armv8.2 cores
        bool is_load64 = (masked == 0xF8BFC000u || masked == 0xC8DFFC00u);
        bool is_load32 = (masked == 0xB8BFC000u || masked == 0x88DFFC00u);
        bool is_store64 = (masked == 0xC89FFC00u);
        bool is_store32 = (masked == 0x889FFC00u);
        if (is_load64 || is_load32 || is_store64 || is_store32) {
            uint32_t rt = insn & 0x1Fu;
            uint32_t rn = (insn >> 5) & 0x1Fu;
            uint64_t addr = (rn == 31) ? uc->uc_mcontext.sp : uc->uc_mcontext.regs[rn];
            if (is_load64) {
                uint64_t v = 0;
                std::memcpy(&v, reinterpret_cast<const void*>(addr), 8);
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (rt < 31) uc->uc_mcontext.regs[rt] = v;
            } else if (is_load32) {
                uint32_t v = 0;
                std::memcpy(&v, reinterpret_cast<const void*>(addr), 4);
                __atomic_thread_fence(__ATOMIC_ACQUIRE);
                if (rt < 31) uc->uc_mcontext.regs[rt] = v;
            } else if (is_store64) {
                uint64_t v = (rt < 31) ? uc->uc_mcontext.regs[rt] : 0;
                __atomic_thread_fence(__ATOMIC_RELEASE);
                std::memcpy(reinterpret_cast<void*>(addr), &v, 8);
            } else {
                uint32_t v = (rt < 31) ? static_cast<uint32_t>(uc->uc_mcontext.regs[rt]) : 0;
                __atomic_thread_fence(__ATOMIC_RELEASE);
                std::memcpy(reinterpret_cast<void*>(addr), &v, 4);
            }
            uc->uc_mcontext.pc += 4;
            return;
        }
    }

    if (sig == SIGILL && pc > 0x10000 && (pc & 3) == 0) {
        uint32_t insn = *reinterpret_cast<const uint32_t*>(pc);
        // linux traps these in el0, windows doesn't
        if ((insn & 0xFFFFFFE0u) == 0xD5384240u || (insn & 0xFFFFF000u) == 0xD5380000u) {
            uint32_t rt = insn & 0x1Fu;
            if (rt < 31) {
                uc->uc_mcontext.regs[rt] = 0;
            }
            uc->uc_mcontext.pc += 4;
            return;
        }
        if ((insn & 0xFFFFFC00u) == 0xD53B9C00u) {
            uint32_t rt = insn & 0x1Fu;
            if (rt < 31) {
                struct timespec ts{};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                uc->uc_mcontext.regs[rt] = static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
                    static_cast<uint64_t>(ts.tv_nsec);
            }
            uc->uc_mcontext.pc += 4;
            return;
        }
    }

    std::fprintf(stderr,
        "[ntkernel][CRASH] signal=%d code=%d fault_addr=%p pc=0x%llx lr=0x%llx sp=0x%llx x18=0x%llx\n"
        "                  x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n"
        "                  x8=0x%llx x9=0x%llx x10=0x%llx\n",
        sig,
        info ? info->si_code : 0,
        info ? info->si_addr : nullptr,
        static_cast<unsigned long long>(pc),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[30]),
        static_cast<unsigned long long>(uc->uc_mcontext.sp),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[18]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[0]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[1]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[2]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[3]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[8]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[9]),
        static_cast<unsigned long long>(uc->uc_mcontext.regs[10]));
    if (info && info->si_addr) {
        const auto fa = reinterpret_cast<uint64_t>(info->si_addr);
        if (FILE* f = std::fopen("/proc/self/maps", "r")) {
            char line[512];
            while (std::fgets(line, sizeof(line), f)) {
                unsigned long long s = 0, e = 0;
                if (std::sscanf(line, "%llx-%llx", &s, &e) == 2 && fa >= s && fa < e) {
                    std::fprintf(stderr, "                  map: %s", line);
                    break;
                }
            }
            std::fclose(f);
        }
    }
    if (pc > 0x10000 && (pc & 3) == 0) {
        uint32_t insn = *reinterpret_cast<const uint32_t*>(pc);
        uint32_t prev = *reinterpret_cast<const uint32_t*>(pc - 4);
        std::fprintf(stderr, "                  [pc-4]=0x%08x [pc]=0x%08x\n", prev, insn);
    }
    uint64_t fp = uc->uc_mcontext.regs[29];
    const uint64_t sp = uc->uc_mcontext.sp;
    if (fp >= sp && fp < sp + 0x200000 && (fp & 7) == 0) {
        std::fprintf(stderr, "                  bt=[");
        for (int depth = 0; depth < 12; ++depth) {
            if (fp < sp || fp >= sp + 0x200000 || (fp & 7) != 0) break;
            const auto* frame = reinterpret_cast<const uint64_t*>(fp);
            const uint64_t next_fp = frame[0];
            const uint64_t ret_pc = frame[1];
            if (!ret_pc) break;
            std::fprintf(stderr, "%s0x%llx", depth ? " <- " : "",
                static_cast<unsigned long long>(ret_pc));
            if (next_fp <= fp) break;
            fp = next_fp;
        }
        std::fprintf(stderr, "]\n");
    }
    dump_recent_syscalls();
#else
    (void)sig; (void)info; (void)uctx;
#endif
    _exit(139);
}

bool install_inverted_seccomp_filter(std::string& err) {
#if defined(__aarch64__)
    if (g_host_exec_ranges.empty()) {
        err = "Host executable ranges were not snapshotted before seccomp install";
        return false;
    }

    auto merged = g_host_exec_ranges;
    std::sort(merged.begin(), merged.end());
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const auto& r : merged) {
        if (!ranges.empty() && r.first <= ranges.back().second) {
            ranges.back().second = std::max(ranges.back().second, r.second);
        } else {
            ranges.push_back(r);
        }
    }

    std::vector<sock_filter> prog;

    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        static_cast<uint32_t>(offsetof(seccomp_data, arch))));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    const uint32_t off_ip_lo = static_cast<uint32_t>(offsetof(seccomp_data, instruction_pointer));
    const uint32_t off_ip_hi = off_ip_lo + 4;

    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_hi));
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x00008000u, 0, 1));
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    for (const auto& [start, end] : ranges) {
        uint32_t start_hi = static_cast<uint32_t>(start >> 32);
        uint32_t start_lo = static_cast<uint32_t>(start & 0xFFFFFFFFu);
        uint32_t end_hi = static_cast<uint32_t>(end >> 32);
        uint32_t end_lo = static_cast<uint32_t>(end & 0xFFFFFFFFu);

        if (start_hi == end_hi) {
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_hi));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, start_hi, 0, 4));
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_lo));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, start_lo, 0, 2));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_lo, 1, 0));
            prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        } else {
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_hi));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, start_hi, 0, 8));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_hi, 7, 0));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, start_hi, 0, 2));
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_lo));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, start_lo, 3, 4));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, end_hi, 0, 2));
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, off_ip_lo));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_lo, 1, 0));
            prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        }
    }

    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        err = "prctl(PR_SET_NO_NEW_PRIVS) failed";
        return false;
    }

    sock_fprog fprog{};
    fprog.len = static_cast<unsigned short>(prog.size());
    fprog.filter = prog.data();

    if (::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog) != 0 &&
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) {
        err = "seccomp(SECCOMP_SET_MODE_FILTER) failed (likely running under qemu-user or restricted kernel)";
        return false;
    }
    return true;
#else
    err = "seccomp ARM64 trap requires an AArch64 build";
    return false;
#endif
}
}

void snapshot_host_exec_ranges() {
    g_host_exec_ranges.clear();
    FILE* f = std::fopen("/proc/self/maps", "r");
    if (!f) return;

    char line[512];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0;
        char perms[8] = {0};
        if (std::sscanf(line, "%llx-%llx %7s", &start, &end, perms) == 3) {
            if (std::strchr(perms, 'x') != nullptr) {
                g_host_exec_ranges.emplace_back(static_cast<uint64_t>(start),
                    static_cast<uint64_t>(end));
            }
        }
    }
    std::fclose(f);
}

TrapMode active_trap_mode() {
    return g_active_mode;
}

size_t patch_svc_in_range(uint64_t start, size_t len) {
    if (g_active_mode != TrapMode::Patch || len < 4) {
        return 0;
    }

    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const uint64_t aligned_start = start & ~(static_cast<uint64_t>(page_size) - 1);
    const size_t aligned_len =
        ((start + len - aligned_start) + page_size - 1) & ~(page_size - 1);

    if (host_mprotect(reinterpret_cast<void*>(aligned_start),
        aligned_len,
        PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return 0;
    }

    auto* words = reinterpret_cast<uint32_t*>(start);
    const size_t count = len / 4;
    size_t patched = 0;

    for (size_t i = 0; i < count; ++i) {
        uint32_t insn = words[i];
        if ((insn & kSvcBrkMask) == kSvcPattern) {
            bool after_ret = (i > 0 && words[i - 1] == 0xD65F03C0u);
            bool before_ret = (i + 1 < count && words[i + 1] == 0xD65F03C0u);
            if (after_ret && !before_ret) {
                continue; // skip post-ret literal/EH data (e.g. sppc.dll)
            }
            words[i] = kBrkPattern | (insn & 0x001FFFE0u);
            ++patched;
        }
    }

    if (patched > 0) {
        __builtin___clear_cache(reinterpret_cast<char*>(start),
            reinterpret_cast<char*>(start + len));
    }

    host_mprotect(reinterpret_cast<void*>(aligned_start), aligned_len, PROT_READ | PROT_EXEC);
    return patched;
}

bool install_trap_engine(TrapMode mode,
    const GuestProcessContext& ctx,
    TrapMode& active_mode,
    std::string& err) {
    sigset_t unblock_mask;
    sigemptyset(&unblock_mask);
    sigaddset(&unblock_mask, SIGTRAP);
    sigaddset(&unblock_mask, SIGSYS);
    sigprocmask(SIG_UNBLOCK, &unblock_mask, nullptr);

    struct sigaction sa_trap{};
    sa_trap.sa_sigaction = sigtrap_handler;
    sa_trap.sa_flags = SA_SIGINFO | SA_NODEFER; // nested callbacks hang without this
    sigemptyset(&sa_trap.sa_mask);
    if (sigaction(SIGTRAP, &sa_trap, nullptr) != 0) {
        err = "sigaction(SIGTRAP) failed";
        return false;
    }

    struct sigaction sa_sys{};
    sa_sys.sa_sigaction = sigsys_handler;
    sa_sys.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa_sys.sa_mask);
    if (sigaction(SIGSYS, &sa_sys, nullptr) != 0) {
        err = "sigaction(SIGSYS) failed";
        return false;
    }

    struct sigaction sa_segv{};
    sa_segv.sa_sigaction = sigsegv_handler;
    sa_segv.sa_flags = SA_SIGINFO;
    sigemptyset(&sa_segv.sa_mask);
    sigaction(SIGSEGV, &sa_segv, nullptr);
    sigaction(SIGBUS, &sa_segv, nullptr);
    sigaction(SIGILL, &sa_segv, nullptr);

    auto apply_patch_mode = [&]() -> bool {
        g_active_mode = TrapMode::Patch;
        active_mode = TrapMode::Patch;
        size_t total = 0;
        for (const auto& [s, e] : ctx.main_image.exec_ranges) {
            total += patch_svc_in_range(s, static_cast<size_t>(e - s));
        }
        if (ctx.has_ntdll) {
            for (const auto& [s, e] : ctx.ntdll_image.exec_ranges) {
                total += patch_svc_in_range(s, static_cast<size_t>(e - s));
            }
        }
        std::fprintf(stderr, "[ntkernel] trap=patch active (%zu svc->brk instructions rewritten)\n", total);
        return true;
    };

    if (mode == TrapMode::Patch) {
        return apply_patch_mode();
    }

    if (mode == TrapMode::Seccomp) {
        if (!install_inverted_seccomp_filter(err)) {
            return false;
        }
        g_active_mode = TrapMode::Seccomp;
        active_mode = TrapMode::Seccomp;
        std::fprintf(stderr,
            "[ntkernel] trap=seccomp active (inverted zero-patch SIGSYS, %zu host ranges allowed)\n",
            g_host_exec_ranges.size());
        return true;
    }

    bool under_qemu = false;
    if (FILE* f = std::fopen("/proc/cpuinfo", "r")) {
        char line[256];
        while (std::fgets(line, sizeof(line), f)) {
            if (std::strstr(line, "GenuineIntel") || std::strstr(line, "AuthenticAMD")) {
                under_qemu = true;
                break;
            }
        }
        std::fclose(f);
    }

    if (!under_qemu) {
        std::string seccomp_err;
        if (install_inverted_seccomp_filter(seccomp_err)) {
            g_active_mode = TrapMode::Seccomp;
            active_mode = TrapMode::Seccomp;
            std::fprintf(stderr,
                "[ntkernel] trap=auto -> seccomp active (inverted zero-patch SIGSYS, %zu host ranges allowed)\n",
                g_host_exec_ranges.size());
            return true;
        }
        std::fprintf(stderr, "[ntkernel] seccomp unavailable (%s), falling back to patch mode\n",
            seccomp_err.c_str());
    } else {
        std::fprintf(stderr, "[ntkernel] trap=auto detected qemu-user host -> using patch mode\n");
    }

    return apply_patch_mode();
}
}
