#include "ntkernel/drm_panthor.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/pe_loader.hpp"
#include "ntkernel/regf.hpp"
#include "ntkernel/remote_display.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;

namespace {
void print_usage(const char* argv0) {
    std::fprintf(stderr,
        "winDroid ntkernel — User-mode Windows ARM64 NT & Win32k Kernel for Linux / Android\n"
        "Usage:\n"
        "  %s [options] <target_arm64.exe>\n"
        "  %s --drm-info\n\n"
        "Options:\n"
        "  --root <dir>             Sandbox C:\\ root directory (default: current dir)\n"
        "  --ntdll <path>           Real Windows ARM64 ntdll.dll (auto-resolves SSNs)\n"
        "  --boot-ntdll             Enter via ntdll!LdrInitializeThunk(PCONTEXT, ntdll_base)\n"
        "  --cmdline <str>          Explicit Windows CommandLine for PEB\n"
        "  --hive <prefix>=<file>   Mount an extra regf registry hive file\n"
        "  --trap=<auto|seccomp|patch>\n"
        "                           Syscall interception engine (default: auto)\n"
        "  --listen <[ip:]port>     Interactive HTTP remote display & mouse/keyboard server\n"
        "                           for headless boards (e.g. --listen 8080 over SSH -L)\n"
        "  --server <unix_sock>     Run multi-process Win32k session daemon (ntserver)\n"
        "  --native                 Display the session in an SDL2 window with local input\n"
        "  --launcher               Enable local app menu with --server, --listen and --root\n"
        "  --session <unix_sock>    Connect this process to a running --server session\n"
        "  --wait-clients <N>       With --server, exit after N clients commit a frame\n"
        "  --timeout <sec>          With --server, max run duration in seconds\n"
        "  --window-offset <x,y>    Offset top-level window placement in session mode\n"
        "  --drm-info               Probe Linux DRM / Mainline Panthor GPU + GEM/DMA-BUF & exit\n"
        "  --dump-ppm <path>        Render Win32k desktop & GUI windows to a PPM file on exit\n"
        "  --dump-bmp <path>        Render Win32k desktop & GUI windows to a 32-bit BMP file on exit\n"
        "  --fbdev <dev>            Present Win32k desktop directly to Linux fbdev (e.g. /dev/fb0)\n"
        "  --font <ttf_path>        Preferred TrueType (.ttf/.ttc) UI font for Win32k text rendering\n"
        "  --headless-frames <N>    Idle PeekMessage cycles before delivering WM_QUIT (default: 4)\n"
        "  --trace                  Log every trapped Windows NT / Win32k syscall\n"
        "  -h, --help               Show this help\n",
        argv0, argv0);
}
}

int main(int argc, char** argv) {
    using namespace ntkernel;

    snapshot_host_exec_ranges();

    std::string root_dir = ".";
    std::string ntdll_path;
    std::string target_exe;
    std::string extra_args;
    std::string explicit_cmdline;
    std::string trap_arg = "--trap=auto";
    std::string dump_ppm_path;
    std::string dump_bmp_path;
    std::string fbdev_path;
    std::string custom_font_path;
    std::string listen_spec;
    std::string server_sock;
    std::string session_sock;
    int wait_clients = 0;
    int server_timeout = 0;
    int win_off_x = 0;
    int win_off_y = 0;
    int headless_frames = 4;
    int child_state_fd = -1;
    int child_ready_fd = -1;
    int child_go_fd = -1;
    int child_ctrl_fd = -1;
    std::vector<std::pair<std::string, std::string>> extra_hives;
    TrapMode trap_mode = TrapMode::Auto;
    bool trace = false;
    bool boot_ntdll = false;
    bool drm_info = false;
    bool launcher = false;
    bool native_display = false;
    bool root_given = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--drm-info") {
            drm_info = true;
        } else if (arg == "--trace") {
            trace = true;
        } else if (arg == "--boot-ntdll") {
            boot_ntdll = true;
        } else if (arg == "--launcher") {
            launcher = true;
        } else if (arg == "--native") {
            native_display = true;
        } else if (arg == "--root" && i + 1 < argc) {
            root_dir = argv[++i];
            root_given = true;
        } else if (arg == "--ntdll" && i + 1 < argc) {
            ntdll_path = argv[++i];
        } else if (arg == "--cmdline" && i + 1 < argc) {
            explicit_cmdline = argv[++i];
        } else if (arg == "--child-state-fd" && i + 1 < argc) {
            child_state_fd = std::atoi(argv[++i]);
        } else if (arg == "--child-ready-fd" && i + 1 < argc) {
            child_ready_fd = std::atoi(argv[++i]);
        } else if (arg == "--child-go-fd" && i + 1 < argc) {
            child_go_fd = std::atoi(argv[++i]);
        } else if (arg == "--child-ctrl-fd" && i + 1 < argc) {
            child_ctrl_fd = std::atoi(argv[++i]);
        } else if (arg == "--listen" && i + 1 < argc) {
            listen_spec = argv[++i];
        } else if (arg == "--server" && i + 1 < argc) {
            server_sock = argv[++i];
        } else if (arg == "--session" && i + 1 < argc) {
            session_sock = argv[++i];
        } else if (arg == "--wait-clients" && i + 1 < argc) {
            wait_clients = std::atoi(argv[++i]);
        } else if (arg == "--timeout" && i + 1 < argc) {
            server_timeout = std::atoi(argv[++i]);
        } else if (arg == "--window-offset" && i + 1 < argc) {
            std::string off = argv[++i];
            auto comma = off.find(',');
            if (comma != std::string::npos) {
                win_off_x = std::atoi(off.substr(0, comma).c_str());
                win_off_y = std::atoi(off.substr(comma + 1).c_str());
            }
        } else if (arg == "--dump-ppm" && i + 1 < argc) {
            dump_ppm_path = argv[++i];
        } else if (arg == "--dump-bmp" && i + 1 < argc) {
            dump_bmp_path = argv[++i];
        } else if (arg == "--fbdev" && i + 1 < argc) {
            fbdev_path = argv[++i];
        } else if (arg == "--font" && i + 1 < argc) {
            custom_font_path = argv[++i];
        } else if (arg == "--headless-frames" && i + 1 < argc) {
            headless_frames = std::atoi(argv[++i]);
        } else if (arg == "--hive" && i + 1 < argc) {
            std::string spec = argv[++i];
            auto eq = spec.find('=');
            if (eq == std::string::npos) {
                std::fprintf(stderr, "[ntkernel] Invalid --hive format (expected prefix=path): %s\n",
                    spec.c_str());
                return 1;
            }
            extra_hives.emplace_back(spec.substr(0, eq), spec.substr(eq + 1));
        } else if (arg == "--trap=auto") {
            trap_mode = TrapMode::Auto;
            trap_arg = arg;
        } else if (arg == "--trap=seccomp") {
            trap_mode = TrapMode::Seccomp;
            trap_arg = arg;
        } else if (arg == "--trap=patch") {
            trap_mode = TrapMode::Patch;
            trap_arg = arg;
        } else if (!arg.empty() && arg[0] != '-') {
            target_exe = arg;
            for (int j = i + 1; j < argc; ++j) {
                extra_args += " ";
                extra_args += argv[j];
            }
            break;
        } else {
            std::fprintf(stderr, "[ntkernel] Unknown option: %s\n", arg.c_str());
            print_usage(argv[0]);
            return 1;
        }
    }

    if (drm_info) {
        PanthorDrmBackend::instance().probe();
        PanthorDrmBackend::instance().allocate_scanout_bo(1280, 720);
        PanthorDrmBackend::instance().print_diagnostic_report();
        return 0;
    }

    if (native_display && (server_sock.empty() || !listen_spec.empty() || launcher)) {
        std::fprintf(stderr, "[ntserver] --native requires --server without --listen or --launcher\n");
        return 1;
    }
#ifndef WINDROID_SDL2
    if (native_display) {
        std::fprintf(stderr, "[ntserver] Rebuild with -DWINDROID_STATIC=OFF -DWINDROID_SDL2=ON for --native\n");
        return 1;
    }
#endif
    if (launcher && (server_sock.empty() || !root_given || root_dir.empty() ||
        listen_spec.empty() || (listen_spec.find(':') != std::string::npos &&
        listen_spec.rfind("127.0.0.1:", 0) != 0))) {
        std::fprintf(stderr, "[ntserver] --launcher requires --server, --root and --listen [127.0.0.1:]port\n");
        return 1;
    }
    if (!server_sock.empty()) {
        SessionServer::Config scfg{};
        scfg.sock_path = server_sock;
        scfg.native_display = native_display;
        scfg.listen_spec = listen_spec;
        scfg.dump_bmp_path = dump_bmp_path;
        scfg.dump_ppm_path = dump_ppm_path;
        scfg.fbdev_path = fbdev_path;
        scfg.wait_clients = wait_clients;
        scfg.timeout_sec = server_timeout;
        if (launcher) {
            scfg.root_dir = root_dir;
            scfg.trap_arg = trap_arg;
            scfg.self_exe = "/proc/self/exe";
        }
        return SessionServer::instance().run(scfg);
    }

    if (session_sock.empty()) {
        if (const char* env_s = std::getenv("WINDROID_SESSION")) {
            session_sock = env_s;
        }
    }

    if (target_exe.empty()) {
        print_usage(argv[0]);
        return 1;
    }

    register_builtin_syscalls();
    SyscallTable::instance().set_trace(trace);
    NtVfs::instance().set_root(root_dir);
    if (boot_ntdll && ntdll_path.empty()) {
        std::string resolved_ntdll;
        if (NtVfs::instance().resolve_nt_path("C:\\Windows\\System32\\ntdll.dll", resolved_ntdll)) {
            ntdll_path = resolved_ntdll;
        }
    }
    ObjectManager::instance().init_standard_handles();

    Win32kState::instance().set_dump_ppm_path(dump_ppm_path);
    Win32kState::instance().set_dump_bmp_path(dump_bmp_path);
    Win32kState::instance().set_fbdev_path(fbdev_path);
    Win32kState::instance().set_custom_font(custom_font_path);
    Win32kState::instance().set_headless_frames(headless_frames);
    Win32kState::instance().set_window_offset(win_off_x, win_off_y);

    if (!session_sock.empty()) {
        if (!SessionClient::instance().connect(session_sock)) {
            std::fprintf(stderr, "[ntkernel][ERROR] Failed to connect --session %s\n", session_sock.c_str());
            return 1;
        }
    }

    if (!listen_spec.empty()) {
        if (!RemoteDisplayServer::instance().start(listen_spec)) {
            std::fprintf(stderr, "[ntkernel][ERROR] Failed to bind --listen %s\n", listen_spec.c_str());
            return 1;
        }
    }

    {
        auto& cfg = kernel_launch_config();
        std::error_code ec;
        auto self_path = fs::read_symlink("/proc/self/exe", ec);
        cfg.self_exe = (!ec && !self_path.empty()) ? self_path.string() : argv[0];
        cfg.target_exe = target_exe;
        cfg.root_dir = root_dir;
        cfg.ntdll_path = ntdll_path;
        cfg.trap_arg = trap_arg;
        cfg.session_sock = session_sock;
        cfg.trace = trace;
    }

    RegistryManager::instance().mount_standard_hives(root_dir);
    for (const auto& [prefix, path] : extra_hives) {
        if (!RegistryManager::instance().mount_hive(prefix, path)) {
            std::fprintf(stderr, "[ntkernel][WARN] Failed to mount hive '%s' -> %s\n",
                path.c_str(), prefix.c_str());
        }
    }

    std::fprintf(stderr,
        "[ntkernel] winDroid v0.7.0 (%zu built-in NT & Win32k syscalls registered)\n",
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
        kernel_launch_config().ki_user_exception_dispatcher =
            find_pe_export(ctx.ntdll_image, "KiUserExceptionDispatcher");
        std::fprintf(stderr,
            "[ntkernel] Mapped ntdll.dll base=0x%llx (dynamically resolved %zu NT SSNs)\n",
            static_cast<unsigned long long>(ctx.ntdll_image.base),
            ssn_count);
    }

    std::string win_path = "C:\\Windows\\System32\\" + fs::path(target_exe).filename().string();
    auto try_rel_win_path = [&](const fs::path& base, const fs::path& exe) -> bool {
        fs::path rel = exe.lexically_relative(base);
        if (rel.empty()) return false;
        std::string rs = rel.generic_string();
        if (rs == "." || rs.rfind("..", 0) == 0) return false;
        for (char& c : rs) if (c == '/') c = '\\';
        win_path = "C:\\" + rs;
        return true;
    };
    {
        std::error_code ec;
        fs::path lex_root = fs::absolute(root_dir, ec).lexically_normal();
        fs::path lex_exe = fs::absolute(target_exe, ec).lexically_normal();
        if (ec || !try_rel_win_path(lex_root, lex_exe)) {
            ec.clear();
            fs::path abs_root = fs::weakly_canonical(root_dir, ec);
            fs::path abs_exe = fs::weakly_canonical(target_exe, ec);
            if (!ec) try_rel_win_path(abs_root, abs_exe);
        }
    }
    auto load_child_state = [](int fd, std::string* out_cwd, std::vector<uint8_t>* out_env) -> bool {
        auto read_exact = [](int rfd, void* dst, size_t len) -> bool {
            auto* p = static_cast<uint8_t*>(dst);
            size_t got = 0;
            while (got < len) {
                ssize_t n = ::read(rfd, p + got, len - got);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    return false;
                }
                if (n == 0) return false;
                got += static_cast<size_t>(n);
            }
            return true;
        };
        if (::lseek(fd, 0, SEEK_SET) < 0) {
            std::fprintf(stderr, "[ntkernel][ERROR] child state seek failed\n");
            return false;
        }
        ChildLaunchHeader hdr{};
        if (!read_exact(fd, &hdr, sizeof(hdr))) {
            std::fprintf(stderr, "[ntkernel][ERROR] child state header truncated\n");
            return false;
        }
        if (hdr.magic != kChildLaunchMagic || hdr.token_len > 65536 ||
            hdr.cwd_len > 4096 || hdr.env_len > 65536 ||
            (hdr.env_len != 0 && (hdr.env_len < 4 || (hdr.env_len & 1u)))) {
            std::fprintf(stderr,
                "[ntkernel][ERROR] invalid child state header magic=0x%x token=%u cwd=%u env=%u\n",
                hdr.magic, hdr.token_len, hdr.cwd_len, hdr.env_len);
            return false;
        }
        std::vector<uint8_t> token_bytes;
        if (hdr.token_len) {
            token_bytes.resize(hdr.token_len);
            if (!read_exact(fd, token_bytes.data(), token_bytes.size())) {
                std::fprintf(stderr, "[ntkernel][ERROR] child state token truncated\n");
                return false;
            }
            if (!deserialize_token_blob(token_bytes.data(), token_bytes.size())) {
                std::fprintf(stderr, "[ntkernel][ERROR] child state token invalid\n");
                return false;
            }
        }
        std::string cwd;
        if (hdr.cwd_len) {
            cwd.resize(hdr.cwd_len);
            if (!read_exact(fd, cwd.data(), cwd.size())) {
                std::fprintf(stderr, "[ntkernel][ERROR] child state cwd truncated\n");
                return false;
            }
        }
        std::vector<uint8_t> env;
        if (hdr.env_len) {
            env.resize(hdr.env_len);
            if (!read_exact(fd, env.data(), env.size())) {
                std::fprintf(stderr, "[ntkernel][ERROR] child state environment truncated\n");
                return false;
            }
        }
        if (!token_bytes.empty())
            init_process_token_from_blob(token_bytes.data(), token_bytes.size());
        if (out_cwd) *out_cwd = std::move(cwd);
        if (out_env) *out_env = std::move(env);
        return true;
    };
    std::string child_cwd;
    std::vector<uint8_t> child_env;
    if (child_state_fd >= 0) {
        if (!load_child_state(child_state_fd, &child_cwd, &child_env)) {
            if (child_state_fd >= 0) ::close(child_state_fd);
            if (child_ready_fd >= 0) ::close(child_ready_fd);
            if (child_go_fd >= 0) ::close(child_go_fd);
            return 1;
        }
        if (child_go_fd < 0) {
            ::close(child_state_fd);
            child_state_fd = -1;
        }
    }

    std::string win_cmd = explicit_cmdline.empty() ? (win_path + extra_args) : explicit_cmdline;
    if (!setup_guest_process_env(ctx, win_path, win_cmd, root_dir, err, child_cwd, child_env)) {
        std::fprintf(stderr, "[ntkernel][ERROR] %s\n", err.c_str());
        return 1;
    }
    kernel_launch_config().peb_addr = reinterpret_cast<uint64_t>(ctx.peb);
    kernel_launch_config().main_teb_addr = reinterpret_cast<uint64_t>(ctx.teb);
    if (ctx.has_ntdll) {
        kernel_launch_config().ntdll_base = ctx.ntdll_image.base;
        kernel_launch_config().ldr_initialize_thunk = find_pe_export(ctx.ntdll_image, "LdrInitializeThunk");
        kernel_launch_config().rtl_user_thread_start = find_pe_export(ctx.ntdll_image, "RtlUserThreadStart");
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

    uint64_t guest_sp = reinterpret_cast<uint64_t>(ctx.stack_base) - 64;
    uint64_t entry_pc = ctx.main_image.entry_point;
    uint64_t arg0 = reinterpret_cast<uint64_t>(ctx.peb);
    uint64_t arg1 = 0;

    if (boot_ntdll) {
        if (!ctx.has_ntdll) {
            std::fprintf(stderr, "[ntkernel][ERROR] --boot-ntdll requires --ntdll <path>\n");
            return 1;
        }
        uint64_t ldr_init = find_pe_export(ctx.ntdll_image, "LdrInitializeThunk");
        if (ldr_init == 0) {
            std::fprintf(stderr, "[ntkernel][ERROR] ntdll.dll does not export LdrInitializeThunk\n");
            return 1;
        }

        guest_sp = (reinterpret_cast<uint64_t>(ctx.stack_base) - sizeof(ARM64_CONTEXT) - 128) & ~0xFULL;
        auto* init_ctx = reinterpret_cast<ARM64_CONTEXT*>(guest_sp);
        std::memset(init_ctx, 0, sizeof(ARM64_CONTEXT));
        init_ctx->ContextFlags = CONTEXT_FULL_ARM64;
        init_ctx->X[0] = reinterpret_cast<uint64_t>(ctx.peb);
        init_ctx->X[18] = reinterpret_cast<uint64_t>(ctx.teb);
        init_ctx->Sp = (guest_sp - 64) & ~0xFULL;
        init_ctx->Pc = ctx.main_image.entry_point;

        entry_pc = ldr_init;
        arg0 = reinterpret_cast<uint64_t>(init_ctx);
        arg1 = ctx.ntdll_image.base;
        guest_sp = (guest_sp - 64) & ~0xFULL;

        std::fprintf(stderr,
            "[ntkernel] Booting via ntdll!LdrInitializeThunk @ 0x%llx (target entry 0x%llx)\n",
            static_cast<unsigned long long>(ldr_init),
            static_cast<unsigned long long>(ctx.main_image.entry_point));
    }

    if (child_ctrl_fd >= 0) {
        start_child_vm_server(child_ctrl_fd);
    }
    if (child_ready_fd >= 0) {
        const uint64_t tid = static_cast<uint64_t>(::syscall(SYS_gettid));
        uint64_t ready_info[4] = {
            reinterpret_cast<uint64_t>(ctx.peb),
            ctx.peb ? ctx.peb->ProcessParameters : 0,
            reinterpret_cast<uint64_t>(ctx.teb),
            tid,
        };
        bool ready_ok = tid != 0 && ready_info[0] != 0 && ready_info[1] != 0 &&
            ready_info[2] != 0;
        const auto* p = reinterpret_cast<const uint8_t*>(ready_info);
        size_t sent = 0;
        while (ready_ok && sent < sizeof(ready_info)) {
            ssize_t n = ::write(child_ready_fd, p + sent, sizeof(ready_info) - sent);
            if (n < 0) {
                if (errno == EINTR) continue;
                ready_ok = false;
                break;
            }
            if (n == 0) {
                ready_ok = false;
                break;
            }
            sent += static_cast<size_t>(n);
        }
        ::close(child_ready_fd);
        child_ready_fd = -1;
        if (!ready_ok) {
            std::fprintf(stderr, "[ntkernel][ERROR] child ready handshake write failed\n");
            stop_child_vm_server();
            if (child_state_fd >= 0) ::close(child_state_fd);
            if (child_go_fd >= 0) ::close(child_go_fd);
            return 1;
        }
    }
    if (child_go_fd >= 0) {
        char go = 0;
        ssize_t n = 0;
        do {
            n = ::read(child_go_fd, &go, 1);
        } while (n < 0 && errno == EINTR);
        ::close(child_go_fd);
        child_go_fd = -1;
        if (n != 1 || go != 'G') {
            stop_child_vm_server();
            if (child_state_fd >= 0) ::close(child_state_fd);
            std::_Exit(0);
        }
        if (child_state_fd >= 0) {
            if (!load_child_state(child_state_fd, nullptr, nullptr)) {
                ::close(child_state_fd);
                child_state_fd = -1;
                stop_child_vm_server();
                std::_Exit(1);
            }
            ::close(child_state_fd);
            child_state_fd = -1;
        }
    }

    uint64_t ret = windroid_enter_guest(entry_pc,
        guest_sp,
        reinterpret_cast<uint64_t>(ctx.teb),
        arg0,
        arg1,
        current_thread_saved_host_sp_slot());

    if (main_thread_exited()) {
        wait_for_remaining_guest_threads();
    }
    stop_child_vm_server();

    Win32kState::instance().present_outputs();
    std::fprintf(stderr, "[ntkernel] Guest returned normally with x0=0x%llx\n",
        static_cast<unsigned long long>(ret));
    int status = static_cast<int>(ret & 0xFF);
    if (headless_frames == 0 && listen_spec.empty() && session_sock.empty() &&
        active_guest_thread_count() != 0) {
        // Live guest workers.
        std::fflush(stdout);
        std::fflush(stderr);
        std::_Exit(status);
    }
    return status;
}
