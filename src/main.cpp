#include "ntkernel/object.hpp"
#include "ntkernel/pe_loader.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/trap.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;

namespace {
void print_usage(const char* argv0) {
    std::fprintf(stderr,
        "winDroid ntkernel — User-mode Windows ARM64 NT Kernel for Linux / Android\n"
        "Usage:\n"
        "  %s [options] <target_arm64.exe>\n\n"
        "Options:\n"
        "  --root <dir>             Sandbox C:\\ root directory (default: current dir)\n"
        "  --ntdll <path>           Optional real Windows ARM64 ntdll.dll for dynamic SSN extraction\n"
        "  --trap=<auto|seccomp|patch>\n"
        "                           Syscall interception engine (default: auto)\n"
        "  --trace                  Log every trapped Windows NT syscall\n"
        "  -h, --help               Show this help\n",
        argv0);
}
}

int main(int argc, char** argv) {
    using namespace ntkernel;

    std::string root_dir = ".";
    std::string ntdll_path;
    std::string target_exe;
    TrapMode trap_mode = TrapMode::Auto;
    bool trace = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--trace") {
            trace = true;
        } else if (arg == "--root" && i + 1 < argc) {
            root_dir = argv[++i];
        } else if (arg == "--ntdll" && i + 1 < argc) {
            ntdll_path = argv[++i];
        } else if (arg == "--trap=auto") {
            trap_mode = TrapMode::Auto;
        } else if (arg == "--trap=seccomp") {
            trap_mode = TrapMode::Seccomp;
        } else if (arg == "--trap=patch") {
            trap_mode = TrapMode::Patch;
        } else if (!arg.empty() && arg[0] != '-') {
            target_exe = arg;
            break;
        } else {
            std::fprintf(stderr, "[ntkernel] Unknown option: %s\n", arg.c_str());
            print_usage(argv[0]);
            return 1;
        }
    }

    if (target_exe.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    register_builtin_syscalls();
    SyscallTable::instance().set_trace(trace);
    NtVfs::instance().set_root(root_dir);
    ObjectManager::instance().init_standard_handles();

    std::fprintf(stderr,
        "[ntkernel] winDroid v0.1.0-poc (%zu built-in NT syscalls registered)\n",
        SyscallTable::instance().implemented_count());

    GuestProcessContext ctx{};
    std::string err;

    if (!load_pe64_image(target_exe, ctx.main_image, err)) {
        std::fprintf(stderr, "[ntkernel][ERROR] %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr,
        "[ntkernel] Mapped PE32+ ARM64 '%s' base=0x%llx size=0x%zx entry=0x%llx\n",
        target_exe.c_str(),
        static_cast<unsigned long long>(ctx.main_image.base),
        ctx.main_image.size,
        static_cast<unsigned long long>(ctx.main_image.entry_point));

    if (!ntdll_path.empty()) {
        if (!load_pe64_image(ntdll_path, ctx.ntdll_image, err)) {
            std::fprintf(stderr, "[ntkernel][ERROR] Failed to load ntdll: %s\n", err.c_str());
            return 1;
        }
        ctx.has_ntdll = true;
        size_t ssn_count = extract_ssns_from_pe(ctx.ntdll_image, ctx.ssn_to_name);
        SyscallTable::instance().bind_dynamic_ssns(ctx.ssn_to_name);
        std::fprintf(stderr,
            "[ntkernel] Mapped ntdll.dll base=0x%llx (dynamically resolved %zu NT SSNs)\n",
            static_cast<unsigned long long>(ctx.ntdll_image.base),
            ssn_count);
    }

    std::string win_path = "C:\\" + fs::path(target_exe).filename().string();
    if (!setup_guest_process_env(ctx, win_path, win_path, err)) {
        std::fprintf(stderr, "[ntkernel][ERROR] %s\n", err.c_str());
        return 1;
    }
    std::fprintf(stderr,
        "[ntkernel] Ready: KUSER_SHARED_DATA=0x%llx PEB=%p TEB(x18)=%p SP=%p\n",
        static_cast<unsigned long long>(KUSER_SHARED_DATA_ADDR),
        static_cast<void*>(ctx.peb),
        static_cast<void*>(ctx.teb),
        ctx.stack_base);

    TrapMode active_mode = TrapMode::Patch;
    if (!install_trap_engine(trap_mode, ctx, active_mode, err)) {
        std::fprintf(stderr, "[ntkernel][ERROR] Trap setup failed: %s\n", err.c_str());
        return 1;
    }

    uint64_t ret = windroid_enter_guest(ctx.main_image.entry_point,
        reinterpret_cast<uint64_t>(ctx.stack_base) - 64,
        reinterpret_cast<uint64_t>(ctx.teb),
        reinterpret_cast<uint64_t>(ctx.peb));

    std::fprintf(stderr, "[ntkernel] Guest returned normally with x0=0x%llx\n",
        static_cast<unsigned long long>(ret));
    return static_cast<int>(ret & 0xFF);
}
