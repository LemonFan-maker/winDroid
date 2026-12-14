#include "ntkernel/trap.hpp"
#include "ntkernel/syscall.hpp"

#include <csignal>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <ucontext.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

namespace ntkernel {
namespace {
constexpr uint32_t kSvcBrkMask = 0xFFE0001Fu;
constexpr uint32_t kSvcPattern = 0xD4000001u;
constexpr uint32_t kBrkPattern = 0xD4200000u;

TrapMode g_active_mode = TrapMode::Patch;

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

    tf.x[0] = static_cast<uint64_t>(static_cast<int64_t>(status));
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

bool install_seccomp_filter(const GuestProcessContext& ctx, std::string& err) {
#if defined(__aarch64__)
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const auto& r : ctx.main_image.exec_ranges) {
        ranges.push_back(r);
    }
    if (ctx.has_ntdll) {
        for (const auto& r : ctx.ntdll_image.exec_ranges) {
            ranges.push_back(r);
        }
    }
    if (ranges.empty()) {
        err = "No guest executable ranges to filter with seccomp";
        return false;
    }

    std::vector<sock_filter> prog;

    prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        static_cast<uint32_t>(offsetof(seccomp_data, arch))));
    size_t arch_fail_idx = prog.size();
    prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 0, 0));

    std::vector<size_t> trap_jumps;
    for (const auto& [start, end] : ranges) {
        uint32_t start_hi = static_cast<uint32_t>(start >> 32);
        uint32_t start_lo = static_cast<uint32_t>(start & 0xFFFFFFFFu);
        uint32_t end_hi = static_cast<uint32_t>(end >> 32);
        uint32_t end_lo = static_cast<uint32_t>(end & 0xFFFFFFFFu);

        if (start_hi == end_hi) {
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                static_cast<uint32_t>(offsetof(seccomp_data, instruction_pointer) + 4)));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, start_hi, 0, 3));
            prog.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                static_cast<uint32_t>(offsetof(seccomp_data, instruction_pointer))));
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, start_lo, 0, 1));
            size_t jmp_trap = prog.size();
            prog.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, end_lo, 0, 0));
            trap_jumps.push_back(jmp_trap);
        }
    }

    size_t allow_idx = prog.size();
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    size_t trap_idx = prog.size();
    prog.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP));

    prog[arch_fail_idx].jf = static_cast<uint8_t>(allow_idx - arch_fail_idx - 1);
    for (size_t idx : trap_jumps) {
        prog[idx].jt = 0;
        prog[idx].jf = static_cast<uint8_t>(trap_idx - idx - 1);
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        err = "prctl(PR_SET_NO_NEW_PRIVS) failed";
        return false;
    }

    sock_fprog fprog{};
    fprog.len = static_cast<unsigned short>(prog.size());
    fprog.filter = prog.data();

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) != 0) {
        err = "prctl(PR_SET_SECCOMP) failed (likely running under qemu-user or restricted kernel)";
        return false;
    }
    return true;
#else
    (void)ctx;
    err = "seccomp ARM64 trap requires an AArch64 build";
    return false;
#endif
}
}

size_t patch_svc_in_range(uint64_t start, size_t len) {
    if (g_active_mode != TrapMode::Patch || len < 4) {
        return 0;
    }

    const size_t page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const uint64_t aligned_start = start & ~(static_cast<uint64_t>(page_size) - 1);
    const size_t aligned_len =
        ((start + len - aligned_start) + page_size - 1) & ~(page_size - 1);

    if (mprotect(reinterpret_cast<void*>(aligned_start),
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
            words[i] = kBrkPattern | (insn & 0x001FFFE0u);
            ++patched;
        }
    }

    if (patched > 0) {
        __builtin___clear_cache(reinterpret_cast<char*>(start),
            reinterpret_cast<char*>(start + len));
    }

    mprotect(reinterpret_cast<void*>(aligned_start), aligned_len, PROT_READ | PROT_EXEC);
    return patched;
}

bool install_trap_engine(TrapMode mode,
    const GuestProcessContext& ctx,
    TrapMode& active_mode,
    std::string& err) {
    struct sigaction sa_trap{};
    sa_trap.sa_sigaction = sigtrap_handler;
    sa_trap.sa_flags = SA_SIGINFO;
    sigemptyset(&sa_trap.sa_mask);
    if (sigaction(SIGTRAP, &sa_trap, nullptr) != 0) {
        err = "sigaction(SIGTRAP) failed";
        return false;
    }

    struct sigaction sa_sys{};
    sa_sys.sa_sigaction = sigsys_handler;
    sa_sys.sa_flags = SA_SIGINFO;
    sigemptyset(&sa_sys.sa_mask);
    if (sigaction(SIGSYS, &sa_sys, nullptr) != 0) {
        err = "sigaction(SIGSYS) failed";
        return false;
    }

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
        if (!install_seccomp_filter(ctx, err)) {
            return false;
        }
        g_active_mode = TrapMode::Seccomp;
        active_mode = TrapMode::Seccomp;
        std::fprintf(stderr, "[ntkernel] trap=seccomp active (zero-patch SIGSYS mode)\n");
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
        if (install_seccomp_filter(ctx, seccomp_err)) {
            g_active_mode = TrapMode::Seccomp;
            active_mode = TrapMode::Seccomp;
            std::fprintf(stderr, "[ntkernel] trap=auto -> seccomp active (native ARM64 SIGSYS)\n");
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
