#include "ntkernel/object.hpp"
#include "ntkernel/session.hpp"
#include "ntkernel/shell_flow_trace.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/token.hpp"
#include "ntkernel/trap.hpp"
#include "ntkernel/vm.hpp"
#include "ntkernel/win32k.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace ntkernel {
namespace {
thread_local NtObject* g_tls_thread_obj = nullptr;
thread_local uint64_t g_tls_saved_host_sp = 0;
std::atomic<bool> g_main_thread_exited{false};

std::mutex g_thread_map_mu;
std::unordered_map<int, std::weak_ptr<NtObject>> g_threads_by_tid;

std::atomic<int> g_self_base_priority{8};
std::atomic<bool> g_self_break_on_termination{false};
std::atomic<uint32_t> g_self_handle_checking_mode{0};
std::atomic<uint64_t> g_self_console_host{0};
std::mutex g_self_mitigation_mu;
uint32_t g_self_mitigation[20] = {};

constexpr NTSTATUS STATUS_OBJECT_TYPE_MISMATCH = static_cast<NTSTATUS>(0xC0000024u);

std::mutex g_child_lifecycle_mu;
std::unordered_map<uint64_t, std::weak_ptr<NtObject>> g_child_procs_by_pid;
std::unordered_map<uint64_t, std::weak_ptr<NtObject>> g_child_threads_by_tid;

uint64_t child_thread_key(uint64_t pid, uint64_t tid) {
    return (pid << 32) | (tid & 0xffffffffULL);
}

std::shared_ptr<NtObject> find_child_process_locked(uint64_t pid) {
    auto it = g_child_procs_by_pid.find(pid);
    if (it == g_child_procs_by_pid.end()) return nullptr;
    auto proc = it->second.lock();
    if (!proc) g_child_procs_by_pid.erase(it);
    return proc;
}

std::shared_ptr<NtObject> find_child_thread_locked(uint64_t pid, uint64_t tid) {
    auto it = g_child_threads_by_tid.find(child_thread_key(pid, tid));
    if (it == g_child_threads_by_tid.end()) return nullptr;
    auto th = it->second.lock();
    if (!th) g_child_threads_by_tid.erase(it);
    return th;
}

void register_child_locked(const std::shared_ptr<NtObject>& proc,
    const std::shared_ptr<NtObject>& th) {
    if (!proc || proc->child_pid <= 0) return;
    const uint64_t pid = static_cast<uint64_t>(proc->child_pid);
    for (auto it = g_child_procs_by_pid.begin(); it != g_child_procs_by_pid.end();) {
        if (it->second.expired()) it = g_child_procs_by_pid.erase(it);
        else ++it;
    }
    for (auto it = g_child_threads_by_tid.begin(); it != g_child_threads_by_tid.end();) {
        if (it->second.expired()) it = g_child_threads_by_tid.erase(it);
        else ++it;
    }
    g_child_procs_by_pid[pid] = proc;
    if (th && proc->child_main_tid > 0)
        g_child_threads_by_tid[child_thread_key(pid, static_cast<uint64_t>(proc->child_main_tid))] = th;
}

struct THREAD_NAME_INFORMATION {
    UNICODE_STRING ThreadName;
};
static_assert(sizeof(THREAD_NAME_INFORMATION) == sizeof(UNICODE_STRING));

struct ALPC_WORK_ON_BEHALF_TICKET {
    ULONG ThreadId;
    ULONG ThreadCreationTimeLow;
};
static_assert(sizeof(ALPC_WORK_ON_BEHALF_TICKET) == 8);

struct RTL_WORK_ON_BEHALF_TICKET_EX {
    ALPC_WORK_ON_BEHALF_TICKET Ticket;
    ULONG Flags;
    ULONG Reserved2;
};
static_assert(sizeof(RTL_WORK_ON_BEHALF_TICKET_EX) == 16);
static_assert(offsetof(RTL_WORK_ON_BEHALF_TICKET_EX, Flags) == 8);
static_assert(offsetof(RTL_WORK_ON_BEHALF_TICKET_EX, Reserved2) == 12);

static NTSTATUS thread_info_target(HANDLE thread, std::shared_ptr<NtObject>& target) {
    if (thread == NT_CURRENT_THREAD) {
        target = current_guest_thread_object();
        return target ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    }
    if (thread == 0) return STATUS_INVALID_HANDLE;
    target = ObjectManager::instance().get(thread);
    if (!target) return STATUS_INVALID_HANDLE;
    if (target->type != NtObjectType::Thread)
        return static_cast<NTSTATUS>(0xC0000024u);
    if (!target->thread_is_local || target->thread_tid <= 0) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] thread information on non-local thread unsupported\n");
        return STATUS_NOT_SUPPORTED;
    }
    std::lock_guard lock(global_sync_mutex());
    if (target->thread_exited) return static_cast<NTSTATUS>(0xC000004Bu);
    return STATUS_SUCCESS;
}

std::vector<TEB*> local_guest_tebs(TEB* caller) {
    std::vector<TEB*> tebs;
    auto add = [&](TEB* teb) {
        if (teb && std::find(tebs.begin(), tebs.end(), teb) == tebs.end()) tebs.push_back(teb);
    };
    add(caller);
    add(reinterpret_cast<TEB*>(kernel_launch_config().main_teb_addr));
    std::lock_guard<std::mutex> lk(g_thread_map_mu);
    for (const auto& [tid, weak] : g_threads_by_tid) {
        auto thread = weak.lock();
        if (thread && !thread->thread_exited && thread->thread_teb_va)
            add(reinterpret_cast<TEB*>(thread->thread_teb_va));
    }
    return tebs;
}

struct GuestThreadBootArg {
    std::shared_ptr<NtObject> th;
    std::mutex start_mu;
    std::condition_variable start_cv;
    bool started = false;
};

NTSTATUS read_param_unicode_string_checked(const RTL_USER_PROCESS_PARAMETERS* params,
    const UNICODE_STRING& us, std::string& out, const char* field) {
    out.clear();
    if (!params || us.Length == 0) return STATUS_SUCCESS;
    if (us.Length & 1u) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess %s has odd Length=%u\n",
            field, static_cast<unsigned>(us.Length));
        return STATUS_INVALID_PARAMETER;
    }
    if (us.Buffer == 0) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess %s has null Buffer for Length=%u\n",
            field, static_cast<unsigned>(us.Length));
        return STATUS_INVALID_PARAMETER;
    }
    UNICODE_STRING resolved = us;
    const bool normalized = (params->Flags & 1u) != 0;
    if (!normalized && us.Buffer < 0x100000ULL) {
        const uint64_t params_va = reinterpret_cast<uint64_t>(params);
        if (params_va > 0x00007FFFFFFF0000ULL - us.Buffer) {
            std::fprintf(stderr,
                "[ntkernel][PROC] NtCreateUserProcess %s relative address overflow\n", field);
            return STATUS_ACCESS_VIOLATION;
        }
        resolved.Buffer = params_va + us.Buffer;
    }
    if (!resolved.Buffer ||
        !readable_user_buffer(reinterpret_cast<const void*>(resolved.Buffer), resolved.Length)) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess %s unreadable at 0x%llx len=%u\n",
            field, static_cast<unsigned long long>(resolved.Buffer),
            static_cast<unsigned>(resolved.Length));
        return STATUS_ACCESS_VIOLATION;
    }
    out = NtVfs::utf16_to_utf8(resolved);
    return STATUS_SUCCESS;
}

uint16_t read_pe_subsystem(const std::string& host_exe) {
    std::ifstream f(host_exe, std::ios::binary);
    if (!f) return 3;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return 3;
    f.seekg(dos.e_lfanew, std::ios::beg);
    uint32_t sig = 0;
    IMAGE_FILE_HEADER fh{};
    IMAGE_OPTIONAL_HEADER64 oh{};
    f.read(reinterpret_cast<char*>(&sig), sizeof(sig));
    f.read(reinterpret_cast<char*>(&fh), sizeof(fh));
    f.read(reinterpret_cast<char*>(&oh), sizeof(oh));
    if (!f || sig != IMAGE_NT_SIGNATURE || oh.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 3;
    return oh.Subsystem;
}

NTSTATUS read_param_env_block_checked(const RTL_USER_PROCESS_PARAMETERS* params,
    std::vector<uint8_t>& out, bool& present) {
    out.clear();
    present = false;
    if (!params || params->Environment == 0) return STATUS_SUCCESS;
    present = true;
    const uint64_t env_va = params->Environment;
    if (env_va < 0x10000ULL || env_va >= 0x00007FFFFFFF0000ULL) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess environment block unreadable at 0x%llx\n",
            static_cast<unsigned long long>(env_va));
        return STATUS_ACCESS_VIOLATION;
    }
    if (env_va & 1u) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess environment block misaligned at 0x%llx\n",
            static_cast<unsigned long long>(env_va));
        return STATUS_INVALID_PARAMETER;
    }
    const auto* base = reinterpret_cast<const uint8_t*>(env_va);
    constexpr size_t max_bytes = 65536;
    size_t pos = 0;
    uint16_t prev = 1;
    while (pos < max_bytes) {
        const size_t remaining = max_bytes - pos;
        if (remaining < 2) break;
        const size_t page_rem = 4096 - static_cast<size_t>((env_va + pos) & 0xfffULL);
        size_t probe = std::min<size_t>(4096, std::min<size_t>(page_rem, remaining));
        if (probe < 2) probe = 2;
        if (!readable_user_buffer(base + pos, probe)) {
            if (probe > 2 && readable_user_buffer(base + pos, 2)) {
                probe = 2;
            } else {
                std::fprintf(stderr,
                    "[ntkernel][PROC] NtCreateUserProcess environment block unreadable at 0x%llx\n",
                    static_cast<unsigned long long>(env_va + pos));
                return STATUS_ACCESS_VIOLATION;
            }
        }
        size_t off = 0;
        for (; off + 2 <= probe; off += 2) {
            uint16_t ch = 0;
            std::memcpy(&ch, base + pos + off, 2);
            const size_t next = pos + off + 2;
            if (ch == 0 && prev == 0) {
                out.assign(base, base + next);
                return STATUS_SUCCESS;
            }
            prev = ch;
        }
        if (off == 0) {
            std::fprintf(stderr,
                "[ntkernel][PROC] NtCreateUserProcess environment block unreadable at 0x%llx\n",
                static_cast<unsigned long long>(env_va + pos));
            return STATUS_ACCESS_VIOLATION;
        }
        pos += off;
    }
    std::fprintf(stderr,
        "[ntkernel][PROC] NtCreateUserProcess environment block lacks double NUL terminator\n");
    return STATUS_INVALID_PARAMETER;
}

bool write_all_fd(int fd, const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool write_child_state_fd(int fd, const NtObject& proc) {
    if (fd < 0) return false;
    if (proc.child_token_blob.size() > 65536 || proc.child_cwd.size() > 4096 ||
        proc.child_env.size() > 65536 || (proc.child_env.size() & 1u)) {
        std::fprintf(stderr,
            "[ntkernel][PROC] child state out of range token=%zu cwd=%zu env=%zu\n",
            proc.child_token_blob.size(), proc.child_cwd.size(), proc.child_env.size());
        return false;
    }
    ChildLaunchHeader hdr{};
    hdr.magic = kChildLaunchMagic;
    hdr.token_len = static_cast<uint32_t>(proc.child_token_blob.size());
    hdr.cwd_len = static_cast<uint32_t>(proc.child_cwd.size());
    hdr.env_len = static_cast<uint32_t>(proc.child_env.size());
    if (::ftruncate(fd, 0) != 0 || ::lseek(fd, 0, SEEK_SET) < 0) return false;
    if (!write_all_fd(fd, &hdr, sizeof(hdr))) return false;
    if (!proc.child_token_blob.empty() &&
        !write_all_fd(fd, proc.child_token_blob.data(), proc.child_token_blob.size()))
        return false;
    if (!proc.child_cwd.empty() &&
        !write_all_fd(fd, proc.child_cwd.data(), proc.child_cwd.size()))
        return false;
    if (!proc.child_env.empty() &&
        !write_all_fd(fd, proc.child_env.data(), proc.child_env.size()))
        return false;
    return ::lseek(fd, 0, SEEK_SET) >= 0;
}

bool resume_child_process_locked(const std::shared_ptr<NtObject>& proc) {
    if (!proc || proc->child_started) return true;
    if (proc->child_resume_fd < 0) return false;
    if (proc->child_state_fd >= 0) {
        if (!write_child_state_fd(proc->child_state_fd, *proc)) {
            std::fprintf(stderr,
                "[ntkernel][PROC] failed to write resumed child state pid=%d\n", proc->child_pid);
            return false;
        }
        ::close(proc->child_state_fd);
        proc->child_state_fd = -1;
    }
    const char go = 'G';
    if (!write_all_fd(proc->child_resume_fd, &go, 1)) {
        std::fprintf(stderr,
            "[ntkernel][PROC] failed to release suspended child pid=%d\n", proc->child_pid);
        ::close(proc->child_resume_fd);
        proc->child_resume_fd = -1;
        return false;
    }
    ::close(proc->child_resume_fd);
    proc->child_resume_fd = -1;
    proc->child_started = true;
    return true;
}

NTSTATUS spawn_child_process(const std::shared_ptr<NtObject>& proc, bool start_suspended) {
    if (!proc || proc->child_pid > 0 || proc->child_host_exe.empty()) return STATUS_INVALID_PARAMETER;

    const auto& cfg = kernel_launch_config();
    uint16_t subsystem = read_pe_subsystem(proc->child_host_exe);
    bool use_boot_ntdll = (!cfg.ntdll_path.empty() && subsystem != 1);

    int ready_pipe[2] = {-1, -1};
    if (::pipe(ready_pipe) != 0) return STATUS_NO_MEMORY;
    int go_pipe[2] = {-1, -1};
    if (start_suspended && ::pipe(go_pipe) != 0) {
        ::close(ready_pipe[0]);
        ::close(ready_pipe[1]);
        return STATUS_NO_MEMORY;
    }
    int ctrl_pair[2] = {-1, -1};
    if (cfg.session_sock.empty() && ::socketpair(AF_UNIX, SOCK_STREAM, 0, ctrl_pair) != 0) {
        ::close(ready_pipe[0]);
        ::close(ready_pipe[1]);
        if (go_pipe[0] >= 0) ::close(go_pipe[0]);
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        return STATUS_NO_MEMORY;
    }
    int state_mfd = static_cast<int>(::syscall(SYS_memfd_create, "windroid_child", 0));
    if (state_mfd < 0) {
        ::close(ready_pipe[0]);
        ::close(ready_pipe[1]);
        if (go_pipe[0] >= 0) ::close(go_pipe[0]);
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        if (ctrl_pair[0] >= 0) ::close(ctrl_pair[0]);
        if (ctrl_pair[1] >= 0) ::close(ctrl_pair[1]);
        return STATUS_NO_MEMORY;
    }
    if (!write_child_state_fd(state_mfd, *proc)) {
        std::fprintf(stderr, "[ntkernel][PROC] failed to initialize child state\n");
        ::close(ready_pipe[0]);
        ::close(ready_pipe[1]);
        if (go_pipe[0] >= 0) ::close(go_pipe[0]);
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        if (ctrl_pair[0] >= 0) ::close(ctrl_pair[0]);
        if (ctrl_pair[1] >= 0) ::close(ctrl_pair[1]);
        ::close(state_mfd);
        return STATUS_NO_MEMORY;
    }

    std::vector<std::string> args;
    args.push_back(cfg.self_exe);
    args.push_back("--root");
    args.push_back(cfg.root_dir);
    if (!cfg.ntdll_path.empty()) {
        args.push_back("--ntdll");
        args.push_back(cfg.ntdll_path);
    }
    if (use_boot_ntdll) {
        args.push_back("--boot-ntdll");
    }
    if (!cfg.trap_arg.empty()) {
        args.push_back(cfg.trap_arg);
    }
    if (!cfg.session_sock.empty()) {
        args.push_back("--session");
        args.push_back(cfg.session_sock);
    }
    if (cfg.trace) {
        args.push_back("--trace");
    }
    if (!proc->child_cmdline.empty()) {
        args.push_back("--cmdline");
        args.push_back(proc->child_cmdline);
    }
    args.push_back("--child-state-fd");
    args.push_back(std::to_string(state_mfd));
    args.push_back("--child-ready-fd");
    args.push_back(std::to_string(ready_pipe[1]));
    if (start_suspended) {
        args.push_back("--child-go-fd");
        args.push_back(std::to_string(go_pipe[0]));
    }
    if (ctrl_pair[1] >= 0) {
        args.push_back("--child-ctrl-fd");
        args.push_back(std::to_string(ctrl_pair[1]));
    }
    args.push_back(proc->child_host_exe);

    // pre-build argv arrays before fork so child only runs async-signal-safe calls
    std::string qemu_bin = "qemu-aarch64-static";
    std::vector<char*> argv_exec;
    argv_exec.reserve(args.size() + 1);
    for (auto& s : args) argv_exec.push_back(s.data());
    argv_exec.push_back(nullptr);

    std::vector<char*> qemu_argv;
    qemu_argv.reserve(args.size() + 2);
    qemu_argv.push_back(qemu_bin.data());
    for (auto& s : args) qemu_argv.push_back(s.data());
    qemu_argv.push_back(nullptr);

    std::fflush(stdout);
    std::fflush(stderr);

    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(ready_pipe[0]);
        ::close(ready_pipe[1]);
        if (go_pipe[0] >= 0) ::close(go_pipe[0]);
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        if (ctrl_pair[0] >= 0) ::close(ctrl_pair[0]);
        if (ctrl_pair[1] >= 0) ::close(ctrl_pair[1]);
        ::close(state_mfd);
        return STATUS_NO_MEMORY;
    }
    if (pid == 0) {
        ::close(ready_pipe[0]);
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        if (ctrl_pair[0] >= 0) ::close(ctrl_pair[0]);
        sigset_t empty_mask;
        sigemptyset(&empty_mask);
        ::sigprocmask(SIG_SETMASK, &empty_mask, nullptr);

        ::execv(cfg.self_exe.c_str(), argv_exec.data());
        if (errno == ENOEXEC) {
            ::execvp("qemu-aarch64-static", qemu_argv.data());
        }
        _exit(127);
    }

    ::close(ready_pipe[1]);
    if (go_pipe[0] >= 0) ::close(go_pipe[0]);
    if (ctrl_pair[1] >= 0) ::close(ctrl_pair[1]);

    uint64_t ready_info[4] = {0, 0, 0, 0};
    auto* ready_dst = reinterpret_cast<uint8_t*>(ready_info);
    size_t got = 0;
    while (got < sizeof(ready_info)) {
        ssize_t n = ::read(ready_pipe[0], ready_dst + got, sizeof(ready_info) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    ::close(ready_pipe[0]);

    const bool bad_ready = got != sizeof(ready_info) ||
        ready_info[0] == 0 || ready_info[1] == 0 || ready_info[2] == 0 ||
        ready_info[3] == 0 || ready_info[3] > static_cast<uint64_t>(INT_MAX);
    if (bad_ready) {
        if (go_pipe[1] >= 0) ::close(go_pipe[1]);
        if (ctrl_pair[0] >= 0) ::close(ctrl_pair[0]);
        ::close(state_mfd);
        ::kill(pid, SIGKILL);
        int wstatus = 0;
        while (::waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
        std::fprintf(stderr,
            "[ntkernel][PROC] child ready handshake failed pid=%d got=%zu\n",
            static_cast<int>(pid), got);
        return static_cast<NTSTATUS>(0xC000007Bu); // STATUS_INVALID_IMAGE_FORMAT
    }

    proc->child_pid = static_cast<int>(pid);
    proc->child_peb_va = ready_info[0];
    proc->child_params_va = ready_info[1];
    proc->child_teb_va = ready_info[2];
    proc->child_main_tid = static_cast<int>(ready_info[3]);
    if (ctrl_pair[0] >= 0) {
        ::fcntl(ctrl_pair[0], F_SETFD, FD_CLOEXEC);
        proc->child_ctrl_fd = ctrl_pair[0];
    }
    if (start_suspended) {
        ::fcntl(go_pipe[1], F_SETFD, FD_CLOEXEC);
        ::fcntl(state_mfd, F_SETFD, FD_CLOEXEC);
        proc->child_resume_fd = go_pipe[1];
        proc->child_state_fd = state_mfd;
        proc->child_started = false;
    } else {
        ::close(state_mfd);
        proc->child_started = true;
    }
    return STATUS_SUCCESS;
}

NTSTATUS child_wstatus_to_status(int wstatus) {
    if (WIFEXITED(wstatus)) return static_cast<NTSTATUS>(WEXITSTATUS(wstatus));
    if (WIFSIGNALED(wstatus)) return static_cast<NTSTATUS>(0xC0000005u);
    return STATUS_SUCCESS;
}

void finalize_child_exit_locked(NtObject& proc, NTSTATUS status) {
    proc.child_exited = true;
    proc.signaled = true;
    proc.child_exit_status = status;
    if (proc.child_resume_fd >= 0) {
        ::close(proc.child_resume_fd);
        proc.child_resume_fd = -1;
    }
    if (proc.child_state_fd >= 0) {
        ::close(proc.child_state_fd);
        proc.child_state_fd = -1;
    }
    {
        std::lock_guard<std::mutex> clk(proc.child_ctrl_mu);
        if (proc.child_ctrl_fd >= 0) {
            ::close(proc.child_ctrl_fd);
            proc.child_ctrl_fd = -1;
        }
    }
}

bool poll_child_process_locked(NtObject& proc) {
    if (proc.child_exited) return true;
    if (proc.child_pid <= 0) {
        if (proc.name == "\\Process\\Self" || proc.has_process_session_id) return false;
        if (proc.sender_pid > 0 && proc.sender_pid <= static_cast<uint64_t>(INT_MAX)) {
            if (::kill(static_cast<pid_t>(proc.sender_pid), 0) == 0 || errno == EPERM)
                return false;
            proc.child_exited = true;
            proc.signaled = true;
            proc.child_exit_status = STATUS_SUCCESS;
            return true;
        }
        return true;
    }
    int wstatus = 0;
    pid_t r = ::waitpid(static_cast<pid_t>(proc.child_pid), &wstatus, WNOHANG);
    if (r == static_cast<pid_t>(proc.child_pid)) {
        finalize_child_exit_locked(proc, child_wstatus_to_status(wstatus));
        return true;
    }
    if (r < 0 && errno == ECHILD) {
        const NTSTATUS status = proc.child_exit_status == STATUS_PENDING
            ? STATUS_SUCCESS : proc.child_exit_status;
        finalize_child_exit_locked(proc, status);
        return true;
    }
    return false;
}

void* guest_pthread_entry(void* raw_arg) {
    std::unique_ptr<std::shared_ptr<GuestThreadBootArg>> boot_holder(
        static_cast<std::shared_ptr<GuestThreadBootArg>*>(raw_arg));
    std::shared_ptr<GuestThreadBootArg> boot = *boot_holder;
    std::shared_ptr<NtObject> th = boot->th;

    sigset_t unblock_mask;
    sigemptyset(&unblock_mask);
    sigaddset(&unblock_mask, SIGTRAP);
    sigaddset(&unblock_mask, SIGSYS);
    sigaddset(&unblock_mask, SIGILL);
    ::pthread_sigmask(SIG_UNBLOCK, &unblock_mask, nullptr);

    int tid = static_cast<int>(::gettid());
    th->thread_tid = tid;
    auto* teb = reinterpret_cast<TEB*>(th->thread_teb_va);
    teb->ClientId.UniqueThread = static_cast<HANDLE>(tid);

    {
        std::lock_guard<std::mutex> lk(g_thread_map_mu);
        g_threads_by_tid[tid] = th;
    }

    g_tls_thread_obj = th.get();
    on_guest_thread_started();

    {
        std::lock_guard<std::mutex> lk(boot->start_mu);
        boot->started = true;
    }
    boot->start_cv.notify_one();

    {
        std::unique_lock<std::mutex> lk(global_sync_mutex());
        global_sync_cv().wait(lk, [&]() {
            return !th->thread_suspended || th->thread_exited;
        });
        if (th->thread_exited) {
            lk.unlock();
            {
                std::lock_guard<std::mutex> tlk(g_thread_map_mu);
                g_threads_by_tid.erase(tid);
            }
            clear_thread_impersonation(tid);
            complete_local_thread_waits(th, th->thread_teb_va);
            on_guest_thread_exited();
            g_tls_thread_obj = nullptr;
            return nullptr;
        }
    }

    const auto& cfg = kernel_launch_config();
    uint64_t guest_sp = (th->thread_stack_base - 64) & ~0xFULL;
    uint64_t entry_pc = th->thread_start_routine;
    uint64_t arg0 = th->thread_start_param;
    uint64_t arg1 = 0;

    if (cfg.ldr_initialize_thunk != 0) {
        uint64_t ctx_sp = (th->thread_stack_base - sizeof(ARM64_CONTEXT) - 128) & ~0xFULL;
        auto* init_ctx = reinterpret_cast<ARM64_CONTEXT*>(ctx_sp);
        std::memset(init_ctx, 0, sizeof(ARM64_CONTEXT));
        init_ctx->ContextFlags = CONTEXT_FULL_ARM64;
        init_ctx->X[18] = th->thread_teb_va;
        init_ctx->Sp = (ctx_sp - 64) & ~0xFULL;
        if (cfg.rtl_user_thread_start != 0 && th->thread_start_routine != cfg.rtl_user_thread_start) {
            init_ctx->Pc = cfg.rtl_user_thread_start;
            init_ctx->X[0] = th->thread_start_routine;
            init_ctx->X[1] = th->thread_start_param;
        } else {
            init_ctx->Pc = th->thread_start_routine;
            init_ctx->X[0] = th->thread_start_param;
        }
        entry_pc = cfg.ldr_initialize_thunk;
        arg0 = ctx_sp;
        arg1 = cfg.ntdll_base;
        guest_sp = (ctx_sp - 64) & ~0xFULL;
    } else if (cfg.rtl_user_thread_start != 0) {
        entry_pc = cfg.rtl_user_thread_start;
        arg0 = th->thread_start_routine;
        arg1 = th->thread_start_param;
    }

    uint64_t ret = windroid_enter_guest(
        entry_pc, guest_sp, th->thread_teb_va, arg0, arg1, &g_tls_saved_host_sp);

    Win32kState::instance().discard_paint_dcs(static_cast<uint32_t>(tid));
    uint64_t stack_to_unmap = 0;
    size_t stack_len = 0;
    {
        std::lock_guard<std::mutex> lk(global_sync_mutex());
        if (!th->thread_exited) {
            th->thread_exit_status = static_cast<NTSTATUS>(ret);
            th->thread_exited = true;
            th->signaled = true;
        }
        if (th->thread_owns_mem && th->thread_stack_limit != 0 &&
            th->thread_stack_base > th->thread_stack_limit) {
            stack_to_unmap = th->thread_stack_limit;
            stack_len = static_cast<size_t>(th->thread_stack_base - th->thread_stack_limit);
            th->thread_stack_limit = 0;
            th->thread_stack_base = 0;
        }
    }
    {
        std::lock_guard<std::mutex> tlk(g_thread_map_mu);
        g_threads_by_tid.erase(tid);
    }
    clear_thread_impersonation(tid);
    Win32kState::instance().discard_callbacks(static_cast<uint32_t>(tid));
    if (stack_to_unmap != 0 && stack_len > 0) {
        auto guard = PendingUserWrite::revoke(stack_to_unmap, stack_len);
        host_munmap(reinterpret_cast<void*>(stack_to_unmap), stack_len);
    }
    complete_local_thread_waits(th, th->thread_teb_va);
    on_guest_thread_exited();
    g_tls_thread_obj = nullptr;
    return nullptr;
}

NTSTATUS create_local_guest_thread_impl(uint64_t start_routine, uint64_t start_param,
    uint64_t caller_teb_va, size_t stack_reserve, size_t stack_commit,
    bool suspended, bool skip_attach, std::shared_ptr<NtObject>& out_th) {
    if (start_routine < 0x10000ULL) {
        return STATUS_INVALID_PARAMETER;
    }

    size_t stack_sz = std::max<size_t>({stack_reserve, stack_commit, 1024u * 1024u});
    stack_sz = std::min<size_t>((stack_sz + 0xFFFFULL) & ~0xFFFFULL, 8u * 1024u * 1024u);

    void* stack_mem = mmap_win_va(stack_sz, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (stack_mem == MAP_FAILED) {
        return STATUS_NO_MEMORY;
    }

    // Win11 TEB accesses fields at +0x1720 (SubProcessTag), so map 2 pages
    void* teb_mem = mmap_win_va(8192, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, 65536);
    if (teb_mem == MAP_FAILED) {
        host_munmap(stack_mem, stack_sz);
        return STATUS_NO_MEMORY;
    }
    std::memset(teb_mem, 0, 8192);

    uint64_t stack_limit = reinterpret_cast<uint64_t>(stack_mem);
    uint64_t stack_base = stack_limit + stack_sz;
    uint64_t teb_va = reinterpret_cast<uint64_t>(teb_mem);

    auto* caller_teb = reinterpret_cast<const TEB*>(caller_teb_va);
    uint64_t peb_va = (caller_teb && caller_teb->ProcessEnvironmentBlock)
        ? caller_teb->ProcessEnvironmentBlock
        : kernel_launch_config().peb_addr;

    auto* teb = reinterpret_cast<TEB*>(teb_mem);
    teb->NtTib.StackBase = stack_base;
    teb->NtTib.StackLimit = stack_limit;
    teb->NtTib.Self = teb_va;
    teb->ClientId.UniqueProcess = static_cast<HANDLE>(::getpid());
    teb->ProcessEnvironmentBlock = peb_va;
    init_teb_string(*teb);

    auto* teb_bytes = reinterpret_cast<uint8_t*>(teb_mem);
    uint64_t actctx_base = reinterpret_cast<uint64_t>(teb_bytes + 0x290);
    uint64_t list_head = reinterpret_cast<uint64_t>(teb_bytes + 0x298);
    uint32_t actctx_flags = 2;
    uint32_t next_cookie = 1;
    std::memcpy(teb_bytes + 0x298, &list_head, 8);
    std::memcpy(teb_bytes + 0x2A0, &list_head, 8);
    std::memcpy(teb_bytes + 0x2A8, &actctx_flags, 4);
    std::memcpy(teb_bytes + 0x2AC, &next_cookie, 4);
    std::memcpy(teb_bytes + 0x2C8, &actctx_base, 8);
    if (caller_teb) {
        const auto* cbytes = reinterpret_cast<const uint8_t*>(caller_teb);
        std::memcpy(teb_bytes + 0x78, cbytes + 0x78, 8);
        std::memcpy(teb_bytes + 0x800, cbytes + 0x800, 0x60);
    }

    if (skip_attach) {
        uint16_t stf = 0x0020u; // SameTebFlags.SkipThreadAttach
        std::memcpy(teb_bytes + 0x17EE, &stf, 2);
    }

    auto th = std::make_shared<NtObject>();
    th->type = NtObjectType::Thread;
    th->name = "\\Thread\\Local";
    th->thread_is_local = true;
    th->thread_owns_mem = true;
    th->thread_suspended = suspended;
    th->thread_skip_attach = skip_attach;
    th->thread_suspend_count = suspended ? 1u : 0u;
    th->thread_teb_va = teb_va;
    th->thread_stack_base = stack_base;
    th->thread_stack_limit = stack_limit;
    th->thread_start_routine = start_routine;
    th->thread_start_param = start_param;

    auto boot = std::make_shared<GuestThreadBootArg>();
    boot->th = th;
    auto* boot_arg = new std::shared_ptr<GuestThreadBootArg>(boot);

    pthread_attr_t pattr;
    ::pthread_attr_init(&pattr);
    ::pthread_attr_setdetachstate(&pattr, PTHREAD_CREATE_DETACHED);
    pthread_t pt{};
    int rc = ::pthread_create(&pt, &pattr, guest_pthread_entry, boot_arg);
    ::pthread_attr_destroy(&pattr);
    if (rc != 0) {
        delete boot_arg;
        host_munmap(teb_mem, 8192);
        host_munmap(stack_mem, stack_sz);
        return STATUS_NO_MEMORY;
    }

    {
        std::unique_lock<std::mutex> lk(boot->start_mu);
        boot->start_cv.wait(lk, [&]() { return boot->started; });
    }
    out_th = std::move(th);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateThreadEx(TrapFrame& tf) {
    auto* out_th_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    HANDLE proc_h = arg_at(tf, 3);
    uint64_t start_routine = arg_at(tf, 4);
    uint64_t start_param = arg_at(tf, 5);
    ULONG create_flags = static_cast<ULONG>(arg_at(tf, 6));
    SIZE_T stack_commit = static_cast<SIZE_T>(arg_at(tf, 8));
    SIZE_T stack_reserve = static_cast<SIZE_T>(arg_at(tf, 9));
    auto* attr_list = reinterpret_cast<uint8_t*>(arg_at(tf, 10));

    if (!out_th_h || start_routine < 0x10000ULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!writable_user_buffer(out_th_h, sizeof(*out_th_h))) return STATUS_ACCESS_VIOLATION;
    if (proc_h != 0 && proc_h != NT_CURRENT_PROCESS) {
        auto pobj = ObjectManager::instance().get(proc_h);
        if (!pobj || pobj->type != NtObjectType::Process || pobj->child_pid > 0) {
            return STATUS_NOT_IMPLEMENTED;
        }
    }

    struct PS_ATTRIBUTE {
        ULONG_PTR Attribute;
        SIZE_T Size;
        ULONG_PTR Value;
        SIZE_T* ReturnLength;
    };
    struct ValidatedAttr {
        uint32_t prop;
        CLIENT_ID* cid;
        uint64_t* teb_out;
        SIZE_T* ret_len;
    };
    ValidatedAttr valid_attrs[16]{};
    size_t valid_count = 0;
    if (attr_list) {
        if (!readable_user_buffer(attr_list, sizeof(SIZE_T))) return STATUS_ACCESS_VIOLATION;
        SIZE_T total_len = 0;
        std::memcpy(&total_len, attr_list, sizeof(total_len));
        if (total_len >= sizeof(SIZE_T) + sizeof(PS_ATTRIBUTE)) {
            size_t count = (total_len - sizeof(SIZE_T)) / sizeof(PS_ATTRIBUTE);
            size_t processed = count < 16 ? count : 16;
            if (!readable_user_buffer(attr_list, sizeof(SIZE_T) + processed * sizeof(PS_ATTRIBUTE)))
                return STATUS_ACCESS_VIOLATION;
            for (size_t i = 0; i < processed; ++i) {
                PS_ATTRIBUTE attr{};
                std::memcpy(&attr, attr_list + sizeof(SIZE_T) + i * sizeof(PS_ATTRIBUTE), sizeof(attr));
                uint32_t prop = static_cast<uint32_t>(attr.Attribute & 0xFFFFu);
                if (prop == 3 && attr.Value && attr.Size >= sizeof(CLIENT_ID)) {
                    auto* cid = reinterpret_cast<CLIENT_ID*>(attr.Value);
                    if (!writable_user_buffer(cid, sizeof(*cid))) return STATUS_ACCESS_VIOLATION;
                    if (attr.ReturnLength && !writable_user_buffer(attr.ReturnLength, sizeof(*attr.ReturnLength)))
                        return STATUS_ACCESS_VIOLATION;
                    valid_attrs[valid_count++] = {prop, cid, nullptr, attr.ReturnLength};
                } else if (prop == 4 && attr.Value && attr.Size >= sizeof(uint64_t)) {
                    auto* teb_out = reinterpret_cast<uint64_t*>(attr.Value);
                    if (!writable_user_buffer(teb_out, sizeof(uint64_t))) return STATUS_ACCESS_VIOLATION;
                    if (attr.ReturnLength && !writable_user_buffer(attr.ReturnLength, sizeof(*attr.ReturnLength)))
                        return STATUS_ACCESS_VIOLATION;
                    valid_attrs[valid_count++] = {prop, nullptr, teb_out, attr.ReturnLength};
                }
            }
        }
    }

    bool suspended = (create_flags & 0x1u) != 0;
    bool skip_attach = (create_flags & 0x2u) != 0;
    std::shared_ptr<NtObject> th;
    NTSTATUS st = create_local_guest_thread_impl(start_routine, start_param, tf.x[18],
        stack_reserve, stack_commit, suspended, skip_attach, th);
    if (st != STATUS_SUCCESS) return st;
    uint64_t teb_va = th->thread_teb_va;

    for (size_t i = 0; i < valid_count; ++i) {
        const auto& attr = valid_attrs[i];
        if (attr.prop == 3) {
            attr.cid->UniqueProcess = static_cast<HANDLE>(::getpid());
            attr.cid->UniqueThread = static_cast<HANDLE>(th->thread_tid);
            if (attr.ret_len) *attr.ret_len = sizeof(CLIENT_ID);
        } else if (attr.prop == 4) {
            *attr.teb_out = teb_va;
            if (attr.ret_len) *attr.ret_len = sizeof(uint64_t);
        }
    }

    HANDLE th_h = ObjectManager::instance().insert(th);
    *out_th_h = th_h;

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[ntkernel][THREAD] NtCreateThreadEx start=0x%llx arg=0x%llx flags=0x%x -> h=0x%llx tid=%d teb=0x%llx\n",
            static_cast<unsigned long long>(start_routine),
            static_cast<unsigned long long>(start_param),
            create_flags,
            static_cast<unsigned long long>(th_h),
            th->thread_tid,
            static_cast<unsigned long long>(teb_va));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenProcess(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const auto desired = static_cast<ULONG>(arg_at(tf, 1));
    const auto* cid = reinterpret_cast<const CLIENT_ID*>(arg_at(tf, 3));
    if (!out_h || !cid) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return STATUS_ACCESS_VIOLATION;
    if (!readable_user_buffer(cid, sizeof(*cid))) return STATUS_ACCESS_VIOLATION;
    CLIENT_ID cid_local{};
    std::memcpy(&cid_local, cid, sizeof(cid_local));
    uint64_t target_pid = cid_local.UniqueProcess;
    uint64_t self_pid = static_cast<uint64_t>(::getpid());
    std::shared_ptr<NtObject> proc;
    if (target_pid == 0 || target_pid == self_pid) {
        proc = std::make_shared<NtObject>();
        proc->type = NtObjectType::Process;
        proc->name = "\\Process\\Self";
    } else if ((target_pid & 0xFFFF0000ULL) == 0x7FFF0000ULL) {
        proc = std::make_shared<NtObject>();
        proc->type = NtObjectType::Process;
        proc->name = "\\Process\\SmSession\\" + std::to_string((target_pid & 0xFFFFULL) >> 1);
        proc->sender_pid = target_pid;
        proc->process_session_id = static_cast<uint32_t>((target_pid & 0xFFFFULL) >> 1);
        proc->has_process_session_id = true;
    } else {
        proc = find_child_process_by_pid(target_pid);
        if (!proc) {
            if (target_pid <= static_cast<uint64_t>(INT_MAX) &&
                ::kill(static_cast<pid_t>(target_pid), 0) == 0) {
                proc = std::make_shared<NtObject>();
                proc->type = NtObjectType::Process;
                proc->name = "\\Process\\" + std::to_string(target_pid);
                proc->sender_pid = target_pid;
            } else {
                return STATUS_INVALID_CID;
            }
        }
    }
    *out_h = ObjectManager::instance().insert(std::move(proc), desired);
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetThreadExecutionState(TrapFrame& tf) {
    auto* prev = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    if (prev && !writable_user_buffer(prev, sizeof(*prev))) return STATUS_ACCESS_VIOLATION;
    if (prev) *prev = 0x80000000u;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtOpenThread(TrapFrame& tf) {
    auto* out_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    const auto desired = static_cast<ULONG>(arg_at(tf, 1));
    const auto* cid = reinterpret_cast<const CLIENT_ID*>(arg_at(tf, 3));
    if (!out_h || !cid) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_h, sizeof(*out_h))) return STATUS_ACCESS_VIOLATION;
    if (!readable_user_buffer(cid, sizeof(*cid))) return STATUS_ACCESS_VIOLATION;
    CLIENT_ID cid_local{};
    std::memcpy(&cid_local, cid, sizeof(cid_local));

    const uint64_t target_pid = cid_local.UniqueProcess;
    const uint64_t raw_tid = cid_local.UniqueThread;
    if (raw_tid == 0 || raw_tid > static_cast<uint64_t>(INT_MAX)) return STATUS_INVALID_CID;
    int target_tid = static_cast<int>(raw_tid);
    const uint64_t self_pid = static_cast<uint64_t>(::getpid());
    if ((target_pid == 0 || target_pid == self_pid) && target_tid == static_cast<int>(::gettid())) {
        auto self = current_guest_thread_object();
        if (!self) return STATUS_INVALID_CID;
        if (self->thread_teb_va == 0) self->thread_teb_va = tf.x[18];
        *out_h = ObjectManager::instance().insert(std::move(self), desired);
        return STATUS_SUCCESS;
    }

    if (target_pid == 0 || target_pid == self_pid) {
        std::shared_ptr<NtObject> found;
        {
            std::lock_guard<std::mutex> lk(g_thread_map_mu);
            auto it = g_threads_by_tid.find(target_tid);
            if (it != g_threads_by_tid.end()) {
                found = it->second.lock();
            }
        }
        if (found) {
            *out_h = ObjectManager::instance().insert(found, desired);
            return STATUS_SUCCESS;
        }
    }

    if (target_pid != 0 && target_pid != self_pid) {
        if (target_pid > static_cast<uint64_t>(INT_MAX)) return STATUS_INVALID_CID;
        if (auto child_th = find_child_thread_by_ids(target_pid, raw_tid)) {
            *out_h = ObjectManager::instance().insert(std::move(child_th), desired);
            return STATUS_SUCCESS;
        }
        std::string task_path = "/proc/" + std::to_string(target_pid) + "/task/" +
            std::to_string(target_tid);
        if (::access(task_path.c_str(), F_OK) == 0) {
            auto th = std::make_shared<NtObject>();
            th->type = NtObjectType::Thread;
            th->name = "\\Thread\\" + std::to_string(target_pid) + ":" + std::to_string(target_tid);
            th->sender_pid = target_pid;
            th->thread_tid = target_tid;
            th->thread_is_local = false;
            *out_h = ObjectManager::instance().insert(std::move(th), desired);
            return STATUS_SUCCESS;
        }
    } else if (target_pid == 0 && ::kill(static_cast<pid_t>(target_tid), 0) == 0) {
        uint64_t owner_pid = 0;
        std::string status_path = "/proc/" + std::to_string(target_tid) + "/status";
        if (FILE* f = std::fopen(status_path.c_str(), "r")) {
            char line[128];
            while (std::fgets(line, sizeof(line), f)) {
                if (std::strncmp(line, "Tgid:", 5) == 0) {
                    owner_pid = std::strtoull(line + 5, nullptr, 10);
                    break;
                }
            }
            std::fclose(f);
        }
        if (owner_pid != 0 && owner_pid != self_pid) {
            auto th = std::make_shared<NtObject>();
            th->type = NtObjectType::Thread;
            th->name = "\\Thread\\" + std::to_string(owner_pid) + ":" + std::to_string(target_tid);
            th->sender_pid = owner_pid;
            th->thread_tid = target_tid;
            th->thread_is_local = false;
            *out_h = ObjectManager::instance().insert(std::move(th), desired);
            return STATUS_SUCCESS;
        }
    }
    return STATUS_INVALID_CID;
}

NTSTATUS sys_NtSuspendThread(TrapFrame& tf) {
    HANDLE th_h = arg_at(tf, 0);
    auto* prev_cnt = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    if (th_h == 0) return STATUS_INVALID_HANDLE;
    auto th = ObjectManager::instance().get(th_h);
    if (!th) return STATUS_INVALID_HANDLE;
    if (th->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;
    if (prev_cnt && !writable_user_buffer(prev_cnt, sizeof(*prev_cnt)))
        return STATUS_ACCESS_VIOLATION;
    if (th->owner_process && th->owner_process->child_pid > 0) {
        std::lock_guard<std::mutex> lk(global_sync_mutex());
        std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
        auto& proc = th->owner_process;
        if (proc->child_started) {
            std::fprintf(stderr,
                "[ntkernel][PROC] NtSuspendThread on started child pid=%d unsupported\n",
                proc->child_pid);
            return STATUS_NOT_SUPPORTED;
        }
        if (prev_cnt) *prev_cnt = th->thread_suspend_count;
        ++th->thread_suspend_count;
        th->thread_suspended = true;
        return STATUS_SUCCESS;
    }
    std::lock_guard<std::mutex> lk(global_sync_mutex());
    if (prev_cnt) *prev_cnt = th->thread_suspend_count;
    ++th->thread_suspend_count;
    th->thread_suspended = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtAlertThread(TrapFrame& tf) {
    HANDLE th_h = arg_at(tf, 0);
    if (th_h == 0 || th_h == NT_CURRENT_THREAD) {
        alert_thread_by_tid(static_cast<uint32_t>(::gettid()));
        return STATUS_SUCCESS;
    }
    auto th = ObjectManager::instance().get(th_h);
    if (!th || th->type != NtObjectType::Thread) return STATUS_INVALID_HANDLE;
    if (th->thread_tid > 0) {
        alert_thread_by_tid(static_cast<uint32_t>(th->thread_tid));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtTestAlert(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtTerminateProcess(TrapFrame& tf) {
    HANDLE proc_handle = arg_at(tf, 0);
    NTSTATUS exit_status = static_cast<NTSTATUS>(arg_at(tf, 1));

    if (proc_handle == 0) {
        return STATUS_SUCCESS;
    }

    if (proc_handle == NT_CURRENT_PROCESS) {
        Win32kState::instance().present_outputs();
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr,
                "[ntkernel][TRACE] %-28s (SSN=0x%04x) exit_status=0x%08x -> exiting\n",
                "NtTerminateProcess", tf.ssn, static_cast<unsigned int>(exit_status));
            std::fprintf(stderr, "    [Exit] lr=0x%llx chain:", static_cast<unsigned long long>(tf.x[30]));
            uint64_t fp = tf.x[29];
            for (int i = 0; i < 24; ++i) {
                if (fp < 0x10000ULL || (fp & 7) || !readable_user_buffer(reinterpret_cast<const void*>(fp), 16)) break;
                const uint64_t next = *reinterpret_cast<const uint64_t*>(fp);
                const uint64_t ret = *reinterpret_cast<const uint64_t*>(fp + 8);
                std::fprintf(stderr, " 0x%llx", static_cast<unsigned long long>(ret));
                if (next <= fp || next - fp > 0x4000000ULL) break;
                fp = next;
            }
            std::fprintf(stderr, "\n");
        }
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(static_cast<int>(exit_status & 0xFF));
    }

    auto obj = ObjectManager::instance().get(proc_handle);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::Process) return STATUS_OBJECT_TYPE_MISMATCH;
    {
        std::lock_guard<std::mutex> lk(global_sync_mutex());
        std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
        if (!obj->child_exited) {
            if (obj->child_pid > 0) {
                ::kill(static_cast<pid_t>(obj->child_pid), SIGKILL);
                int wstatus = 0;
                while (::waitpid(static_cast<pid_t>(obj->child_pid), &wstatus, 0) < 0 &&
                    errno == EINTR) {}
            }
            finalize_child_exit_locked(*obj, exit_status);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtTerminateThread(TrapFrame& tf) {
    HANDLE th_handle = arg_at(tf, 0);
    NTSTATUS exit_status = static_cast<NTSTATUS>(arg_at(tf, 1));

    if (th_handle == 0 || th_handle == NT_CURRENT_THREAD) {
        if (g_tls_thread_obj != nullptr && g_tls_saved_host_sp != 0) {
            Win32kState::instance().discard_paint_dcs(static_cast<uint32_t>(::gettid()));
            {
                std::lock_guard<std::mutex> lk(global_sync_mutex());
                g_tls_thread_obj->thread_exit_status = exit_status;
                g_tls_thread_obj->thread_exited = true;
                g_tls_thread_obj->signaled = true;
            }
            notify_all_sync_waiters();
            tf.x[0] = g_tls_saved_host_sp;
            tf.x[1] = static_cast<uint64_t>(static_cast<uint32_t>(exit_status));
            tf.pc = reinterpret_cast<uint64_t>(&windroid_guest_exit_from_saved_sp);
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        // main thread exiting while worker threads remain alive
        if (g_tls_thread_obj == nullptr && g_tls_saved_host_sp != 0 &&
            active_guest_thread_count() > 0) {
            const int tid = static_cast<int>(::gettid());
            auto main_th = current_guest_thread_object();
            Win32kState::instance().discard_paint_dcs(static_cast<uint32_t>(tid));
            clear_thread_impersonation(tid);
            Win32kState::instance().discard_callbacks(static_cast<uint32_t>(tid));
            if (main_th) {
                {
                    std::lock_guard<std::mutex> lk(global_sync_mutex());
                    main_th->thread_exit_status = exit_status;
                    main_th->thread_exited = true;
                    main_th->signaled = true;
                }
                complete_local_thread_waits(main_th, main_th->thread_teb_va);
            }
            g_main_thread_exited.store(true, std::memory_order_release);
            notify_all_sync_waiters();
            tf.x[0] = g_tls_saved_host_sp;
            tf.x[1] = static_cast<uint64_t>(static_cast<uint32_t>(exit_status));
            tf.pc = reinterpret_cast<uint64_t>(&windroid_guest_exit_from_saved_sp);
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        Win32kState::instance().present_outputs();
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(static_cast<int>(exit_status & 0xFF));
    }

    auto th = ObjectManager::instance().get(th_handle);
    if (th && th->type == NtObjectType::Thread && th->thread_is_local) {
        if (th.get() == g_tls_thread_obj && g_tls_saved_host_sp != 0) {
            Win32kState::instance().discard_paint_dcs(static_cast<uint32_t>(::gettid()));
            {
                std::lock_guard<std::mutex> lk(global_sync_mutex());
                th->thread_exit_status = exit_status;
                th->thread_exited = true;
                th->signaled = true;
            }
            notify_all_sync_waiters();
            tf.x[0] = g_tls_saved_host_sp;
            tf.x[1] = static_cast<uint64_t>(static_cast<uint32_t>(exit_status));
            tf.pc = reinterpret_cast<uint64_t>(&windroid_guest_exit_from_saved_sp);
            tf.preserve_x0 = true;
            return STATUS_SUCCESS;
        }
        {
            std::lock_guard<std::mutex> lk(global_sync_mutex());
            th->thread_exit_status = exit_status;
            th->thread_exited = true;
            th->thread_suspended = false;
            th->signaled = true;
        }
        notify_all_sync_waiters();
    }
    return STATUS_SUCCESS;
}

NTSTATUS check_process_token(HANDLE handle, std::shared_ptr<TokenObject>* out_token = nullptr) {
    if (handle == static_cast<HANDLE>(-5)) return static_cast<NTSTATUS>(0xC000007Cu);
    if (handle == static_cast<HANDLE>(-4) || handle == static_cast<HANDLE>(-6))
        return STATUS_ACCESS_DENIED;
    ULONG requested = 0;
    auto token = ObjectManager::instance().get(handle, &requested);
    if (!token) return STATUS_INVALID_HANDLE;
    if (token->type != NtObjectType::Token) return STATUS_OBJECT_TYPE_MISMATCH;
    constexpr ULONG TOKEN_ASSIGN_PRIMARY = 1;
    constexpr ULONG MAXIMUM_ALLOWED = 0x02000000;
    constexpr ULONG GENERIC_ALL = 0x10000000;
    if (!(requested & (TOKEN_ASSIGN_PRIMARY | MAXIMUM_ALLOWED | GENERIC_ALL)))
        return STATUS_ACCESS_DENIED;
    const auto* model = as_token(token.get());
    if (model && model->token_type != TOKEN_PRIMARY) return STATUS_BAD_TOKEN_TYPE;
    if (out_token) {
        *out_token = std::static_pointer_cast<TokenObject>(token);
        return STATUS_SUCCESS;
    }
    if (SyscallTable::instance().trace_enabled())
        std::fprintf(stderr, "[ntkernel][PROC] explicit primary token assignment unsupported\n");
    return STATUS_NOT_SUPPORTED;
}

NTSTATUS sys_NtCreateUserProcess(TrapFrame& tf) {
    auto* out_proc_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* out_th_h = reinterpret_cast<HANDLE*>(arg_at(tf, 1));
    const ULONG process_flags = static_cast<ULONG>(arg_at(tf, 6));
    const ULONG thread_flags = static_cast<ULONG>(arg_at(tf, 7));
    auto* params = reinterpret_cast<const RTL_USER_PROCESS_PARAMETERS*>(arg_at(tf, 8));
    auto* create_info = reinterpret_cast<uint8_t*>(arg_at(tf, 9));
    auto* attr_list = reinterpret_cast<uint8_t*>(arg_at(tf, 10));

    if (!out_proc_h || !out_th_h) return STATUS_INVALID_PARAMETER;
    if (!writable_user_buffer(out_proc_h, sizeof(*out_proc_h))) return STATUS_ACCESS_VIOLATION;
    if (!writable_user_buffer(out_th_h, sizeof(*out_th_h))) return STATUS_ACCESS_VIOLATION;
    if (thread_flags & ~1u) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess invalid ThreadFlags=0x%x\n", thread_flags);
        return STATUS_INVALID_PARAMETER;
    }
    constexpr ULONG kKnownProcessFlags =
        0x1u | 0x2u | 0x4u | 0x8u | 0x10u | 0x20u | 0x40u | 0x80u |
        0x100u | 0x200u | 0x400u | 0x800u | 0x1000u | 0x2000u | 0x4000u |
        0x8000u | 0x20000u | 0x40000u | 0x80000u | 0x400000u;
    if (process_flags & ~kKnownProcessFlags) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess unknown ProcessFlags=0x%x\n", process_flags);
        return STATUS_INVALID_PARAMETER;
    }
    if (process_flags & ~(0x2u | 0x200u)) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess unsupported ProcessFlags=0x%x\n", process_flags);
        return STATUS_NOT_SUPPORTED;
    }
    if (params && !readable_user_buffer(params, sizeof(RTL_USER_PROCESS_PARAMETERS))) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess ProcessParameters unreadable\n");
        return STATUS_ACCESS_VIOLATION;
    }
    SIZE_T create_info_size = 0;
    if (create_info) {
        if (!readable_user_buffer(create_info, sizeof(create_info_size))) {
            std::fprintf(stderr,
                "[ntkernel][PROC] NtCreateUserProcess CreateInfo unreadable\n");
            return STATUS_ACCESS_VIOLATION;
        }
        std::memcpy(&create_info_size, create_info, sizeof(create_info_size));
        if (create_info_size >= 0x18) {
            const size_t touched = create_info_size > 0x90 ? 0x90 :
                static_cast<size_t>(create_info_size);
            if (!writable_user_buffer(create_info, touched)) {
                std::fprintf(stderr,
                    "[ntkernel][PROC] NtCreateUserProcess CreateInfo unwritable\n");
                return STATUS_ACCESS_VIOLATION;
            }
        }
    }

    struct PS_ATTRIBUTE {
        ULONG_PTR Attribute;
        SIZE_T Size;
        ULONG_PTR Value;
        SIZE_T* ReturnLength;
    };

    static_assert(sizeof(PS_ATTRIBUTE) == 32);
    constexpr ULONG_PTR PS_ATTRIBUTE_TOKEN = 0x00060002;
    constexpr ULONG_PTR PS_ATTRIBUTE_IMAGE_NAME = 0x00020005ULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_CLIENT_ID = 0x00010003ULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_IMAGE_INFO = 0x00000006ULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_STD_HANDLE_INFO = 0x0002000aULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_CHPE = 0x0006001aULL;

    std::string image_nt_path;
    std::shared_ptr<TokenObject> explicit_token;
    CLIENT_ID* out_client_id = nullptr;
    SIZE_T out_cid_size = 0;
    SIZE_T* out_cid_len = nullptr;
    uint8_t* out_img_info = nullptr;
    SIZE_T out_img_copy = 0;
    SIZE_T* out_img_len = nullptr;

    if (attr_list) {
        SIZE_T total_len = 0;
        if (!readable_user_buffer(attr_list, sizeof(total_len))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(&total_len, attr_list, sizeof(total_len));
        PS_ATTRIBUTE attrs[32];
        if (total_len < sizeof(total_len) || total_len > sizeof(total_len) + sizeof(attrs))
            return STATUS_INVALID_PARAMETER;
        const SIZE_T bytes = total_len - sizeof(total_len);
        if (bytes % sizeof(PS_ATTRIBUTE)) return STATUS_INVALID_PARAMETER;
        if (!readable_user_buffer(attr_list, total_len)) return STATUS_ACCESS_VIOLATION;
        std::memcpy(attrs, attr_list + sizeof(total_len), bytes);
        const size_t count = bytes / sizeof(PS_ATTRIBUTE);
        const PS_ATTRIBUTE* token = nullptr;
        for (size_t i = 0; i < count; ++i) {
            const auto& attr = attrs[i];
            if ((attr.Attribute & 0xffffu) != (PS_ATTRIBUTE_TOKEN & 0xffffu)) continue;
            if (token || attr.Attribute != PS_ATTRIBUTE_TOKEN || attr.Size != sizeof(HANDLE))
                return STATUS_INVALID_PARAMETER;
            token = &attr;
        }
        if (token) {
            if (NTSTATUS st = check_process_token(token->Value, &explicit_token); st != STATUS_SUCCESS)
                return st;
        }
        for (size_t i = 0; i < count; ++i) {
            const auto& attr = attrs[i];
            if (attr.Attribute == PS_ATTRIBUTE_TOKEN) {
                continue;
            } else if (attr.Attribute == PS_ATTRIBUTE_IMAGE_NAME) {
                if (!attr.Value || attr.Size == 0 || (attr.Size & 1u) || attr.Size > 0xFFFEu) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess malformed IMAGE_NAME attr size=%llu\n",
                        static_cast<unsigned long long>(attr.Size));
                    return STATUS_INVALID_PARAMETER;
                }
                if (!readable_user_buffer(reinterpret_cast<const void*>(attr.Value), attr.Size)) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess IMAGE_NAME unreadable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                UNICODE_STRING us{};
                us.Length = static_cast<USHORT>(attr.Size);
                us.MaximumLength = static_cast<USHORT>(attr.Size);
                us.Buffer = attr.Value;
                image_nt_path = NtVfs::utf16_to_utf8(us);
            } else if (attr.Attribute == PS_ATTRIBUTE_CLIENT_ID) {
                if (!attr.Value || attr.Size == 0) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess malformed CLIENT_ID attr\n");
                    return STATUS_INVALID_PARAMETER;
                }
                const SIZE_T copy = std::min<SIZE_T>(attr.Size, sizeof(CLIENT_ID));
                if (!writable_user_buffer(reinterpret_cast<void*>(attr.Value), copy)) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess CLIENT_ID output unwritable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                if (attr.ReturnLength &&
                    !writable_user_buffer(attr.ReturnLength, sizeof(SIZE_T))) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess CLIENT_ID ReturnLength unwritable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                out_client_id = reinterpret_cast<CLIENT_ID*>(attr.Value);
                out_cid_size = copy;
                out_cid_len = attr.ReturnLength;
            } else if (attr.Attribute == PS_ATTRIBUTE_IMAGE_INFO) {
                if (!attr.Value || attr.Size == 0) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess malformed IMAGE_INFO attr\n");
                    return STATUS_INVALID_PARAMETER;
                }
                const SIZE_T copy = std::min<SIZE_T>(attr.Size, 0x40);
                if (!writable_user_buffer(reinterpret_cast<void*>(attr.Value), attr.Size)) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess IMAGE_INFO output unwritable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                if (attr.ReturnLength &&
                    !writable_user_buffer(attr.ReturnLength, sizeof(SIZE_T))) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess IMAGE_INFO ReturnLength unwritable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                out_img_info = reinterpret_cast<uint8_t*>(attr.Value);
                out_img_copy = copy;
                out_img_len = attr.ReturnLength;
            } else if (attr.Attribute == PS_ATTRIBUTE_STD_HANDLE_INFO) {
                if (!attr.Value || attr.Size < 8) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess malformed STD_HANDLE_INFO attr\n");
                    return STATUS_INVALID_PARAMETER;
                }
                if (!readable_user_buffer(reinterpret_cast<const void*>(attr.Value), attr.Size)) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess STD_HANDLE_INFO unreadable\n");
                    return STATUS_ACCESS_VIOLATION;
                }
                uint32_t words[2] = {};
                std::memcpy(words, reinterpret_cast<const void*>(attr.Value), sizeof(words));
                const uint32_t state = words[0] & 3u;
                const uint32_t mask = (words[0] >> 2) & 7u;
                if ((words[0] & ~0x1fu) || state >= 3u) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess invalid STD_HANDLE_INFO flags=0x%x\n",
                        words[0]);
                    return STATUS_INVALID_PARAMETER;
                }
                if (mask != 0) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess STD_HANDLE_INFO mask=0x%x unsupported\n",
                        mask);
                    return STATUS_NOT_SUPPORTED;
                }
            } else if (attr.Attribute == PS_ATTRIBUTE_CHPE) {
                if (attr.Size != 1 || attr.Value > 1) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess malformed CHPE attr\n");
                    return STATUS_INVALID_PARAMETER;
                }
            } else {
                const uint32_t kind = static_cast<uint32_t>(attr.Attribute & 0xffffu);
                if (kind == 0 || (kind >= 1 && kind <= 32) ||
                    (kind >= 34 && kind <= 36)) {
                    std::fprintf(stderr,
                        "[ntkernel][PROC] NtCreateUserProcess unsupported attribute=0x%llx\n",
                        static_cast<unsigned long long>(attr.Attribute));
                    return STATUS_NOT_SUPPORTED;
                }
                std::fprintf(stderr,
                    "[ntkernel][PROC] NtCreateUserProcess unknown attribute=0x%llx\n",
                    static_cast<unsigned long long>(attr.Attribute));
                return STATUS_INVALID_PARAMETER;
            }
        }
    }

    std::string param_image;
    std::string cmdline;
    std::string cwd;
    std::vector<uint8_t> env_block;
    bool env_present = false;
    if (params) {
        if (NTSTATUS st = read_param_unicode_string_checked(
                params, params->ImagePathName, param_image, "ImagePathName");
            st != STATUS_SUCCESS) return st;
        if (NTSTATUS st = read_param_unicode_string_checked(
                params, params->CommandLine, cmdline, "CommandLine");
            st != STATUS_SUCCESS) return st;
        if (NTSTATUS st = read_param_unicode_string_checked(
                params, params->CurrentDirectoryPath, cwd, "CurrentDirectoryPath");
            st != STATUS_SUCCESS) return st;
        if (NTSTATUS st = read_param_env_block_checked(
                params, env_block, env_present);
            st != STATUS_SUCCESS) return st;
    }
    if (image_nt_path.empty()) image_nt_path = std::move(param_image);
    const bool activation = shell_activation_active();
    const auto report = [&](NTSTATUS status, const char* op = "create-process") {
        if (activation) {
            const auto sep = image_nt_path.find_last_of("/\\");
            const char* leaf = image_nt_path.c_str() + (sep == std::string::npos ? 0 : sep + 1);
            trace_shell_activation(op, leaf, static_cast<ULONG>(status), tf.x[30]);
        }
        return status;
    };

    std::string host_exe;
    if (!NtVfs::instance().resolve_nt_path(image_nt_path, host_exe)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "[ntkernel][PROC] NtCreateUserProcess path '%s' -> NOT_FOUND\n",
                image_nt_path.c_str());
        }
        return report(STATUS_OBJECT_NAME_NOT_FOUND);
    }

    if (::access(host_exe.c_str(), R_OK) != 0) {
        return report(STATUS_OBJECT_NAME_NOT_FOUND);
    }

    auto proc = std::make_shared<NtObject>();
    proc->type = NtObjectType::Process;
    proc->name = image_nt_path;
    proc->child_host_exe = host_exe;
    proc->child_cmdline = cmdline;
    proc->child_cwd = cwd;
    if (env_present) proc->child_env = std::move(env_block);
    if (explicit_token) {
        proc->child_token_blob = serialize_token_blob(*explicit_token, 0x000f01ffu);
    }

    auto th = std::make_shared<NtObject>();
    th->type = NtObjectType::Thread;
    th->name = image_nt_path + "#main";
    th->owner_process = proc;
    th->thread_is_local = false;

    const bool create_suspended =
        (thread_flags & 1u) != 0 || (process_flags & 0x200u) != 0;
    if (NTSTATUS st = spawn_child_process(proc, create_suspended); st != STATUS_SUCCESS) {
        return report(st);
    }
    th->thread_tid = proc->child_main_tid;
    th->thread_teb_va = proc->child_teb_va;
    th->thread_suspended = create_suspended;
    th->thread_suspend_count = create_suspended ? 1u : 0u;
    {
        std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
        register_child_locked(proc, th);
    }

    HANDLE proc_h = ObjectManager::instance().insert(proc);
    HANDLE th_h = ObjectManager::instance().insert(th);
    *out_proc_h = proc_h;
    *out_th_h = th_h;

    const uint64_t real_pid = static_cast<uint64_t>(proc->child_pid);
    CLIENT_ID client_id{};
    client_id.UniqueProcess = static_cast<HANDLE>(real_pid);
    client_id.UniqueThread = static_cast<HANDLE>(
        proc->child_main_tid > 0 ? static_cast<uint64_t>(proc->child_main_tid) : real_pid);
    if (out_client_id) {
        std::memcpy(out_client_id, &client_id, out_cid_size);
        if (out_cid_len) std::memcpy(out_cid_len, &out_cid_size, sizeof(out_cid_size));
    }

    if (out_img_info && out_img_copy) {
        uint8_t info[0x40] = {};
        uint32_t subsys = read_pe_subsystem(host_exe);
        uint16_t machine = IMAGE_FILE_MACHINE_ARM64;
        uint16_t maj_sub = 10;
        std::memcpy(info + 0x20, &subsys, 4);
        std::memcpy(info + 0x26, &maj_sub, 2);
        std::memcpy(info + 0x30, &machine, 2);
        info[0x32] = 1;
        std::memcpy(out_img_info, info, out_img_copy);
        if (out_img_len) std::memcpy(out_img_len, &out_img_copy, sizeof(out_img_copy));
    }

    if (create_info && create_info_size >= 0x18) {
        uint32_t state_success = 7;
        std::memcpy(create_info + 0x08, &state_success, 4);
        size_t clear_len = (create_info_size > 0x10) ? (create_info_size - 0x10) : 0;
        if (clear_len > 0x80) clear_len = 0x80;
        if (clear_len > 0) std::memset(create_info + 0x10, 0, clear_len);
        if (create_info_size >= 0x30) {
            std::memcpy(create_info + 0x28, &proc->child_params_va, sizeof(uint64_t));
        }
        if (create_info_size >= 0x40) {
            std::memcpy(create_info + 0x38, &proc->child_peb_va, sizeof(uint64_t));
        }
    }

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess exe='%s' cmd='%s' suspended=%d -> proc=0x%llx th=0x%llx\n",
            host_exe.c_str(), cmdline.c_str(), create_suspended ? 1 : 0,
            static_cast<unsigned long long>(proc_h),
            static_cast<unsigned long long>(th_h));
    }
    return report(STATUS_SUCCESS, create_suspended ? "create-suspended" : "create-process");
}

NTSTATUS sys_NtResumeThread(TrapFrame& tf) {
    const HANDLE th_h = arg_at(tf, 0);
    auto* prev_cnt = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    if (prev_cnt && !writable_user_buffer(prev_cnt, sizeof(*prev_cnt)))
        return STATUS_ACCESS_VIOLATION;

    if (th_h == 0) return STATUS_INVALID_HANDLE;
    auto th = ObjectManager::instance().get(th_h);
    if (!th) return STATUS_INVALID_HANDLE;
    if (th->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;

    if (th->owner_process && th->owner_process->child_pid > 0) {
        std::lock_guard<std::mutex> sync(global_sync_mutex());
        std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
        auto& proc = th->owner_process;
        const ULONG prev = th->thread_suspend_count;
        if (prev == 0) {
            if (prev_cnt) *prev_cnt = 0;
            return STATUS_SUCCESS;
        }
        --th->thread_suspend_count;
        if (th->thread_suspend_count > 0) {
            th->thread_suspended = true;
            if (prev_cnt) *prev_cnt = prev;
            return STATUS_SUCCESS;
        }
        th->thread_suspended = false;
        bool start_failed = false;
        if (!proc->child_started && !proc->child_exited) {
            const bool started = resume_child_process_locked(proc);
            if (!started) {
                ++th->thread_suspend_count;
                th->thread_suspended = true;
                start_failed = true;
            } else if (SyscallTable::instance().trace_enabled()) {
                std::fprintf(stderr, "[ntkernel][PROC] NtResumeThread resumed child pid=%d ('%s')\n",
                    proc->child_pid, proc->child_host_exe.c_str());
            }
        }
        if (shell_activation_active()) {
            const auto sep = proc->name.find_last_of("/\\");
            const char* leaf = proc->name.c_str() + (sep == std::string::npos ? 0 : sep + 1);
            trace_shell_activation("resume-process", leaf,
                static_cast<ULONG>(start_failed ? STATUS_NO_MEMORY : STATUS_SUCCESS), tf.x[30]);
        }
        if (start_failed) return STATUS_NO_MEMORY;
        if (prev_cnt) *prev_cnt = prev;
        return STATUS_SUCCESS;
    }

    if (th->thread_is_local) {
        {
            std::lock_guard<std::mutex> lk(global_sync_mutex());
            if (prev_cnt) *prev_cnt = th->thread_suspend_count;
            if (th->thread_suspend_count > 0) {
                --th->thread_suspend_count;
            }
            if (th->thread_suspend_count == 0) {
                th->thread_suspended = false;
            }
        }
        notify_all_sync_waiters();
        return STATUS_SUCCESS;
    }

    if (prev_cnt) *prev_cnt = 1;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationObject(TrapFrame& tf) {
    const HANDLE h = arg_at(tf, 0);
    const auto cls = static_cast<ULONG>(arg_at(tf, 1));
    const auto* buf = reinterpret_cast<const uint8_t*>(arg_at(tf, 2));
    const auto len = static_cast<ULONG>(arg_at(tf, 3));
    if (cls != 4) return STATUS_INVALID_INFO_CLASS;
    if (len != 2) return STATUS_INFO_LENGTH_MISMATCH;
    if (!buf || !readable_user_buffer(buf, 2)) return STATUS_ACCESS_VIOLATION;
    if (!ObjectManager::instance().set_handle_flags(h, buf[0] != 0, buf[1] != 0))
        return STATUS_INVALID_HANDLE;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationProcess(TrapFrame& tf) {
    HANDLE proc_h = arg_at(tf, 0);
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    constexpr ULONG ProcessBasicInformation = 0;
    constexpr ULONG ProcessDebugPort = 7;
    constexpr ULONG ProcessDeviceMap = 23;
    constexpr ULONG ProcessSessionInformation = 24;
    constexpr ULONG ProcessWow64Information = 26;
    constexpr ULONG ProcessCookie = 36;
    constexpr ULONG ProcessMitigationPolicy = 52;
    constexpr ULONG ProcessProtectionInformation = 61;

    auto validate_process = [&]() -> NTSTATUS {
        if (proc_h == 0 || proc_h == NT_CURRENT_PROCESS) return STATUS_SUCCESS;
        auto proc = ObjectManager::instance().get(proc_h);
        if (!proc || proc->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
        return STATUS_SUCCESS;
    };
    auto resolve_process = [&](std::shared_ptr<NtObject>& proc, bool& is_self) -> NTSTATUS {
        proc.reset();
        is_self = (proc_h == 0 || proc_h == NT_CURRENT_PROCESS);
        if (is_self) return STATUS_SUCCESS;
        proc = ObjectManager::instance().get(proc_h);
        if (!proc || proc->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
        if (proc->name == "\\Process\\Self" || proc->child_pid == getpid() ||
            proc->sender_pid == static_cast<uint64_t>(getpid()))
            is_self = true;
        return STATUS_SUCCESS;
    };

    if (info_class == ProcessBasicInformation) {
        struct PROCESS_BASIC_INFORMATION {
            NTSTATUS ExitStatus;
            ULONG Padding0;
            PVOID PebBaseAddress;
            ULONG_PTR AffinityMask;
            LONG BasePriority;
            ULONG Padding1;
            ULONG_PTR UniqueProcessId;
            ULONG_PTR InheritedFromUniqueProcessId;
        };
        struct PROCESS_EXTENDED_BASIC_INFORMATION {
            SIZE_T Size;
            PROCESS_BASIC_INFORMATION BasicInfo;
            ULONG Flags;
            ULONG Padding;
        };
        static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48);
        static_assert(sizeof(PROCESS_EXTENDED_BASIC_INFORMATION) == 64);
        const bool extended = (buf_len == sizeof(PROCESS_EXTENDED_BASIC_INFORMATION));
        const ULONG out_size = extended ? sizeof(PROCESS_EXTENDED_BASIC_INFORMATION) :
            sizeof(PROCESS_BASIC_INFORMATION);
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = out_size;
        if (!buf || buf_len < sizeof(PROCESS_BASIC_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        PROCESS_BASIC_INFORMATION pbi{};
        bool is_self = (proc_h == 0 || proc_h == NT_CURRENT_PROCESS);
        std::shared_ptr<NtObject> proc_obj;
        if (!is_self) {
            proc_obj = ObjectManager::instance().get(proc_h);
            if (!proc_obj || proc_obj->type != NtObjectType::Process) {
                return STATUS_INVALID_HANDLE;
            }
            if (proc_obj->name == "\\Process\\Self" || proc_obj->child_pid == getpid()) {
                is_self = true;
            }
        }
        if (!is_self) {
            if (proc_obj->sender_pid) {
                pbi.ExitStatus = STATUS_PENDING;
                pbi.PebBaseAddress = 0;
                pbi.AffinityMask = 1;
                pbi.BasePriority = proc_obj->process_base_priority;
                pbi.UniqueProcessId = static_cast<ULONG_PTR>(proc_obj->sender_pid);
                pbi.InheritedFromUniqueProcessId = 0;
            } else {
                std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
                poll_child_process_locked(*proc_obj);
                pbi.ExitStatus = proc_obj->child_exit_status;
                pbi.PebBaseAddress = proc_obj->child_peb_va;
                pbi.AffinityMask = 1;
                pbi.BasePriority = proc_obj->process_base_priority;
                pbi.UniqueProcessId = static_cast<ULONG_PTR>(proc_obj->child_pid > 0 ? proc_obj->child_pid : 0);
                pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(getpid());
            }
        } else {
            auto* teb = reinterpret_cast<const TEB*>(tf.x[18]);
            pbi.ExitStatus = STATUS_PENDING;
            pbi.PebBaseAddress = teb ? teb->ProcessEnvironmentBlock : 0;
            pbi.AffinityMask = 1;
            pbi.BasePriority = g_self_base_priority.load();
            pbi.UniqueProcessId = static_cast<ULONG_PTR>(getpid());
            pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(getppid());
        }
        if (!writable_user_buffer(buf, out_size)) return STATUS_ACCESS_VIOLATION;
        if (extended) {
            PROCESS_EXTENDED_BASIC_INFORMATION pebi{};
            pebi.Size = sizeof(pebi);
            pebi.BasicInfo = pbi;
            std::memcpy(buf, &pebi, sizeof(pebi));
        } else {
            std::memcpy(buf, &pbi, sizeof(pbi));
        }
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessDeviceMap) {
        struct DeviceMap {
            ULONG drive_map;
            uint8_t drive_type[32];
        };
        static_assert(sizeof(DeviceMap) == 36);
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(DeviceMap);
        if (!buf || buf_len < sizeof(DeviceMap)) return STATUS_INFO_LENGTH_MISMATCH;
        if (proc_h != NT_CURRENT_PROCESS) {
            auto proc = ObjectManager::instance().get(proc_h);
            if (!proc || proc->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
        }
        if (!writable_user_buffer(buf, sizeof(DeviceMap))) return STATUS_ACCESS_VIOLATION;
        DeviceMap map{};
        struct stat st{};
        if (::stat(NtVfs::instance().root().c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            constexpr unsigned drive = 'C' - 'A';
            constexpr uint8_t fixed = 3;
            map.drive_map = 1u << drive;
            map.drive_type[drive] = fixed;
        }
        std::memcpy(buf, &map, sizeof(map));
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessSessionInformation) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = sizeof(ULONG);
        if (!buf || buf_len < sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        ULONG session = 1;
        if (proc_h != 0 && proc_h != NT_CURRENT_PROCESS) {
            auto proc = ObjectManager::instance().get(proc_h);
            if (!proc || proc->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
            if (proc->has_process_session_id) session = proc->process_session_id;
        }
        if (!writable_user_buffer(buf, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
        std::memcpy(buf, &session, sizeof(session));
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessDebugPort || info_class == ProcessWow64Information) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 8;
        if (!buf || buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (NTSTATUS status = validate_process(); status != STATUS_SUCCESS) return status;
        if (!writable_user_buffer(buf, 8)) return STATUS_ACCESS_VIOLATION;
        uint64_t zero = 0;
        std::memcpy(buf, &zero, 8);
        return STATUS_SUCCESS;
    }
    if (info_class == 0x0C || info_class == 0x13) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        if (NTSTATUS status = validate_process(); status != STATUS_SUCCESS) return status;
        if (!writable_user_buffer(buf, 4)) return STATUS_ACCESS_VIOLATION;
        ULONG val = 0;
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessCookie) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        std::shared_ptr<NtObject> proc;
        bool is_self = false;
        NTSTATUS status = resolve_process(proc, is_self);
        if (status != STATUS_SUCCESS) return status;
        if (!is_self) return STATUS_INVALID_PARAMETER;
        if (!writable_user_buffer(buf, 4)) return STATUS_ACCESS_VIOLATION;
        ULONG cookie = 0x57494E44u;
        std::memcpy(buf, &cookie, 4);
        return STATUS_SUCCESS;
    }
    if (info_class == 37) { // ProcessImageInformation
        constexpr ULONG kImgInfoSize = 0x40;
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = kImgInfoSize;
        if (!buf || buf_len < kImgInfoSize) return STATUS_INFO_LENGTH_MISMATCH;
        if (NTSTATUS status = validate_process(); status != STATUS_SUCCESS) return status;
        if (!writable_user_buffer(buf, kImgInfoSize)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, kImgInfoSize);
        uint32_t subsys = 2;
        uint16_t maj_sub = 10;
        uint16_t machine = IMAGE_FILE_MACHINE_ARM64;
        std::memcpy(buf + 0x20, &subsys, 4);
        std::memcpy(buf + 0x26, &maj_sub, 2);
        std::memcpy(buf + 0x30, &machine, 2);
        buf[0x32] = 1;
        return STATUS_SUCCESS;
    }
    if (info_class == 27 || info_class == 43 || info_class == 60) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        std::string text;
        bool is_self = (proc_h == 0 || proc_h == NT_CURRENT_PROCESS);
        std::shared_ptr<NtObject> proc_obj;
        if (!is_self) {
            proc_obj = ObjectManager::instance().get(proc_h);
            if (!proc_obj || proc_obj->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
            if (proc_obj->name == "\\Process\\Self" || proc_obj->child_pid == getpid() ||
                proc_obj->sender_pid == static_cast<uint64_t>(getpid())) is_self = true;
        }
        const uint64_t remote_pid = !is_self && proc_obj
            ? (proc_obj->sender_pid ? proc_obj->sender_pid
                : (proc_obj->child_pid > 0 ? static_cast<uint64_t>(proc_obj->child_pid) : 0))
            : 0;
        if (info_class == 60) {
            if (!is_self) {
                text = proc_obj->child_cmdline;
                if (text.empty() && remote_pid > 0 && remote_pid <= UINT32_MAX &&
                    SessionClient::instance().is_connected()) {
                    SessionClient::instance().remote_query_process_string(
                        static_cast<uint32_t>(remote_pid), info_class, text);
                }
            } else {
                auto* teb = reinterpret_cast<const TEB*>(tf.x[18]);
                if (teb && teb->ProcessEnvironmentBlock) {
                    auto* peb = reinterpret_cast<const PEB*>(teb->ProcessEnvironmentBlock);
                    if (peb->ProcessParameters) {
                        auto* pp = reinterpret_cast<const RTL_USER_PROCESS_PARAMETERS*>(peb->ProcessParameters);
                        text = NtVfs::utf16_to_utf8(pp->CommandLine);
                    }
                }
            }
        } else {
            if (!is_self) {
                text = proc_obj->name;
                if ((text.empty() || text.rfind("\\Process\\", 0) == 0) &&
                    remote_pid > 0 && remote_pid <= UINT32_MAX &&
                    SessionClient::instance().is_connected()) {
                    std::string remote_text;
                    if (SessionClient::instance().remote_query_process_string(
                        static_cast<uint32_t>(remote_pid), info_class, remote_text) == STATUS_SUCCESS &&
                        !remote_text.empty()) {
                        text = std::move(remote_text);
                    }
                }
                if (text.rfind("\\??\\", 0) == 0) text = text.substr(4);
            } else {
                auto* teb = reinterpret_cast<const TEB*>(tf.x[18]);
                if (teb && teb->ProcessEnvironmentBlock) {
                    auto* peb = reinterpret_cast<const PEB*>(teb->ProcessEnvironmentBlock);
                    if (peb->ProcessParameters) {
                        auto* pp = reinterpret_cast<const RTL_USER_PROCESS_PARAMETERS*>(peb->ProcessParameters);
                        text = NtVfs::utf16_to_utf8(pp->ImagePathName);
                    }
                }
            }
            if (text.empty()) text = "C:\\Windows\\explorer.exe";
            if (info_class == 27 && text.size() >= 2 && text[1] == ':') {
                text = "\\Device\\HarddiskVolume1" + text.substr(2);
            }
        }
        ULONG str_bytes = static_cast<ULONG>(text.size() * 2);
        ULONG needed = static_cast<ULONG>(sizeof(UNICODE_STRING)) + str_bytes + 2;
        if (ret_len) *ret_len = needed;
        if (!buf || buf_len < needed) return STATUS_INFO_LENGTH_MISMATCH;
        if (!writable_user_buffer(buf, needed)) return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, needed);
        auto* us = reinterpret_cast<UNICODE_STRING*>(buf);
        auto* dst = reinterpret_cast<uint16_t*>(buf + sizeof(UNICODE_STRING));
        for (size_t i = 0; i < text.size(); ++i) dst[i] = static_cast<uint8_t>(text[i]);
        dst[text.size()] = 0;
        us->Length = static_cast<USHORT>(str_bytes);
        us->MaximumLength = static_cast<USHORT>(str_bytes + 2);
        us->Buffer = reinterpret_cast<uint64_t>(dst);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessMitigationPolicy) {
        constexpr ULONG kMitigationInfoSize = 8;
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (!buf || buf_len < kMitigationInfoSize) {
            if (ret_len) *ret_len = kMitigationInfoSize;
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (NTSTATUS status = validate_process(); status != STATUS_SUCCESS) {
            if (ret_len) *ret_len = kMitigationInfoSize;
            return status;
        }
        if (!writable_user_buffer(buf, kMitigationInfoSize))
            return STATUS_ACCESS_VIOLATION;
        std::memset(buf, 0, kMitigationInfoSize);
        if (ret_len) *ret_len = kMitigationInfoSize;
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessProtectionInformation) {
        if (ret_len && !writable_user_buffer(ret_len, sizeof(*ret_len)))
            return STATUS_ACCESS_VIOLATION;
        if (ret_len) *ret_len = 1;
        if (!buf || buf_len < 1) return STATUS_INFO_LENGTH_MISMATCH;
        if (proc_h != 0 && proc_h != NT_CURRENT_PROCESS) {
            auto proc = ObjectManager::instance().get(proc_h);
            if (!proc || proc->type != NtObjectType::Process) return STATUS_INVALID_HANDLE;
        }
        if (!writable_user_buffer(buf, 1)) return STATUS_ACCESS_VIOLATION;
        uint8_t protection = 0;
        std::memcpy(buf, &protection, 1);
        return STATUS_SUCCESS;
    }

    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_class < 63 ? info_class : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtQueryInformationProcess class %u not implemented\n", info_class);
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationProcess(TrapFrame& tf) {
    const HANDLE proc_h = arg_at(tf, 0);
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    std::shared_ptr<NtObject> target_proc;
    if (proc_h != NT_CURRENT_PROCESS) {
        target_proc = ObjectManager::instance().get(proc_h);
        if (!target_proc) return STATUS_INVALID_HANDLE;
        if (target_proc->type != NtObjectType::Process)
            return STATUS_OBJECT_TYPE_MISMATCH;
    }

    constexpr ULONG ProcessBasePriority = 5;
    if (info_class == ProcessBasePriority) {
        if (buf_len != sizeof(LONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, sizeof(LONG)))
            return STATUS_ACCESS_VIOLATION;
        LONG val = 0;
        std::memcpy(&val, buf, sizeof(val));
        if (val < 0 || val > 31) return STATUS_INVALID_PARAMETER;
        if (target_proc) target_proc->process_base_priority = val;
        else g_self_base_priority.store(val);
        return STATUS_SUCCESS;
    }

    constexpr ULONG ProcessBreakOnTermination = 29;
    if (info_class == ProcessBreakOnTermination) {
        if (buf_len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        uint32_t val = 0;
        std::memcpy(&val, buf, sizeof(val));
        if (target_proc) target_proc->process_break_on_termination = (val != 0);
        else g_self_break_on_termination.store(val != 0);
        return STATUS_SUCCESS;
    }

    constexpr ULONG ProcessConsoleHostProcess = 49;
    if (info_class == ProcessConsoleHostProcess) {
        if (buf_len != sizeof(uint64_t)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, sizeof(uint64_t)))
            return STATUS_ACCESS_VIOLATION;
        uint64_t val = 0;
        std::memcpy(&val, buf, sizeof(val));
        if (target_proc) target_proc->process_console_host = val;
        else g_self_console_host.store(val);
        return STATUS_SUCCESS;
    }

    constexpr ULONG ProcessHandleCheckingMode = 54;
    if (info_class == ProcessHandleCheckingMode) {
        if (buf_len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        uint32_t val = 0;
        std::memcpy(&val, buf, sizeof(val));
        if (target_proc) target_proc->process_handle_checking_mode = val;
        else g_self_handle_checking_mode.store(val);
        return STATUS_SUCCESS;
    }

    constexpr ULONG ProcessMitigationPolicy = 52;
    if (info_class == ProcessMitigationPolicy) {
        if (buf_len != 8) return STATUS_INFO_LENGTH_MISMATCH;
        if (!buf || !readable_user_buffer(buf, 8))
            return STATUS_ACCESS_VIOLATION;
        uint32_t policy = 0;
        uint32_t flags = 0;
        std::memcpy(&policy, buf, sizeof(policy));
        std::memcpy(&flags, buf + 4, sizeof(flags));
        if (policy >= 20) return STATUS_INVALID_PARAMETER;
        if (target_proc) target_proc->process_mitigation[policy] = flags;
        else {
            std::lock_guard<std::mutex> lk(g_self_mitigation_mu);
            g_self_mitigation[policy] = flags;
        }
        return STATUS_SUCCESS;
    }

    constexpr ULONG ProcessAccessToken = 9;
    if (info_class == ProcessAccessToken) {
        if (buf_len != 2 * sizeof(HANDLE)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, buf_len)) return STATUS_ACCESS_VIOLATION;
        const HANDLE target = arg_at(tf, 0);
        std::shared_ptr<NtObject> proc;
        if (target != NT_CURRENT_PROCESS) {
            proc = ObjectManager::instance().get(target);
            if (!proc) return STATUS_INVALID_HANDLE;
            if (proc->type != NtObjectType::Process) return STATUS_OBJECT_TYPE_MISMATCH;
        }
        HANDLE token;
        std::memcpy(&token, buf, sizeof(token));
        if (proc) {
            std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
            if (!proc->child_started && !proc->child_exited && proc->child_resume_fd >= 0) {
                std::shared_ptr<TokenObject> explicit_tok;
                if (NTSTATUS st = check_process_token(token, &explicit_tok); st != STATUS_SUCCESS)
                    return st;
                proc->child_token_blob = serialize_token_blob(*explicit_tok, 0x000f01ffu);
                return STATUS_SUCCESS;
            }
        }
        return check_process_token(token);
    }

    constexpr ULONG ProcessTlsInformation = 0x23;
    if (info_class == ProcessTlsInformation) {
        struct THREAD_TLS_INFORMATION {
            ULONG Flags;
            ULONG Padding;
            PVOID TlsData;
            HANDLE ThreadId;
        };
        struct PROCESS_TLS_INFORMATION {
            ULONG Reserved;
            ULONG OperationType;
            ULONG ThreadDataCount;
            ULONG TlsIndex;
            THREAD_TLS_INFORMATION ThreadData[1];
        };
        static_assert(sizeof(PROCESS_TLS_INFORMATION) == 0x28);

        if (!buf || buf_len < sizeof(PROCESS_TLS_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!readable_user_buffer(buf, sizeof(PROCESS_TLS_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        PROCESS_TLS_INFORMATION header{};
        std::memcpy(&header, buf, sizeof(PROCESS_TLS_INFORMATION));
        if (header.OperationType > 1) return STATUS_INVALID_PARAMETER;
        auto* caller_teb = reinterpret_cast<TEB*>(tf.x[18]);
        if (header.ThreadDataCount == 0) return STATUS_SUCCESS;
        if (!caller_teb) return STATUS_ACCESS_VIOLATION;

        size_t max_entries = (buf_len - 16) / sizeof(THREAD_TLS_INFORMATION);
        if (header.ThreadDataCount > max_entries) return STATUS_INFO_LENGTH_MISMATCH;
        size_t cnt = header.ThreadDataCount;
        const size_t needed = 16 + cnt * sizeof(THREAD_TLS_INFORMATION);
        if (!readable_user_buffer(buf, needed) || !writable_user_buffer(buf, needed))
            return STATUS_ACCESS_VIOLATION;
        struct TlsAction {
            TEB* teb = nullptr;
            bool missing = false;
            uint64_t old_vec = 0;
            uint64_t new_vec = 0;
            uint64_t slot_va = 0;
            uint64_t old_slot = 0;
            uint64_t sentinel = 0;
        };
        std::vector<TlsAction> actions(cnt);
        std::vector<THREAD_TLS_INFORMATION> entries(cnt);
        std::memcpy(entries.data(), buf + 16, cnt * sizeof(THREAD_TLS_INFORMATION));
        const std::vector<TEB*> all_tebs = local_guest_tebs(caller_teb);
        std::vector<TEB*> live_tebs;
        live_tebs.reserve(all_tebs.size());
        const bool require_vec = (header.OperationType == 0) || (header.TlsIndex > 0);
        for (TEB* teb : all_tebs) {
            if (!teb) continue;
            const uint64_t vec = reinterpret_cast<uint64_t>(teb->ThreadLocalStoragePointer);
            const uint64_t sentinel = reinterpret_cast<uint64_t>(&teb->ThreadLocalStoragePointer);
            if (require_vec && (vec == 0 || vec == sentinel)) continue;
            live_tebs.push_back(teb);
        }
        if (live_tebs.size() > cnt) {
            std::fprintf(stderr,
                "[TLS] WARN op=%u idx=%u cnt=%zu live_with_tls=%zu total_live=%zu\n",
                header.OperationType, header.TlsIndex, cnt, live_tebs.size(), all_tebs.size());
        }
        for (size_t idx = 0; idx < cnt; ++idx) {
            TEB* teb = (idx < live_tebs.size()) ? live_tebs[idx] : nullptr;
            auto& action = actions[idx];
            action.teb = teb;
            if (!teb) {
                action.missing = true;
                continue;
            }
            action.sentinel = reinterpret_cast<uint64_t>(&teb->ThreadLocalStoragePointer);
            action.new_vec = reinterpret_cast<uint64_t>(entries[idx].TlsData);
            action.old_vec = reinterpret_cast<uint64_t>(teb->ThreadLocalStoragePointer);
            if (header.OperationType == 1) {
                if (action.old_vec != 0 && action.old_vec != action.sentinel &&
                    action.new_vec != 0 && header.TlsIndex > 0) {
                    const size_t bytes = static_cast<size_t>(header.TlsIndex) * sizeof(PVOID);
                    if (!readable_user_buffer(reinterpret_cast<const void*>(action.old_vec), bytes) ||
                        !writable_user_buffer(reinterpret_cast<void*>(action.new_vec), bytes))
                        return STATUS_ACCESS_VIOLATION;
                }
            } else if (header.OperationType == 0) {
                if (action.old_vec != 0 && action.old_vec != action.sentinel) {
                    if (header.TlsIndex > (UINT64_MAX - action.old_vec) / sizeof(PVOID))
                        return STATUS_ACCESS_VIOLATION;
                    action.slot_va = action.old_vec +
                        static_cast<uint64_t>(header.TlsIndex) * sizeof(PVOID);
                    if (!readable_user_buffer(reinterpret_cast<const void*>(action.slot_va), sizeof(PVOID)) ||
                        !writable_user_buffer(reinterpret_cast<void*>(action.slot_va), sizeof(PVOID)))
                        return STATUS_ACCESS_VIOLATION;
                    std::memcpy(&action.old_slot, reinterpret_cast<const void*>(action.slot_va), sizeof(PVOID));
                }
            }
        }

        for (size_t idx = 0; idx < cnt; ++idx) {
            const auto& action = actions[idx];
            auto* out = reinterpret_cast<THREAD_TLS_INFORMATION*>(buf + 16) + idx;
            if (action.missing) {
                out->Flags = 0x1;
                continue;
            }
            if (header.OperationType == 1) {
                if (action.old_vec != 0 && action.old_vec != action.sentinel &&
                    action.new_vec != 0 && header.TlsIndex > 0) {
                    const size_t bytes = static_cast<size_t>(header.TlsIndex) * sizeof(PVOID);
                    std::memcpy(reinterpret_cast<void*>(action.new_vec),
                        reinterpret_cast<const void*>(action.old_vec), bytes);
                }
                action.teb->ThreadLocalStoragePointer = reinterpret_cast<PVOID>(action.new_vec);
                out->Flags = 0x2;
                out->TlsData = (action.old_vec == action.sentinel) ? PVOID{0}
                    : reinterpret_cast<PVOID>(action.old_vec);
                out->ThreadId = action.teb->ClientId.UniqueThread;
            } else if (header.OperationType == 0) {
                if (action.old_vec != 0 && action.old_vec != action.sentinel) {
                    std::memcpy(reinterpret_cast<void*>(action.slot_va),
                        &action.new_vec, sizeof(PVOID));
                    out->Flags = 0x2;
                    out->TlsData = reinterpret_cast<PVOID>(action.old_slot);
                } else {
                    out->Flags = 0x1;
                    out->TlsData = PVOID{0};
                }
                out->ThreadId = action.teb->ClientId.UniqueThread;
            }
        }
        return STATUS_SUCCESS;
    }

    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_class < 63 ? info_class : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtSetInformationProcess class %u not implemented\n", info_class);
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtQueryInformationThread(TrapFrame& tf) {
    HANDLE th_h = arg_at(tf, 0);
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

    if (info_class == 17) { // ThreadHideFromDebugger
        if (ret_len && !writable_user_buffer(ret_len, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        if (buf_len != sizeof(BOOLEAN) || !buf)
            return STATUS_INFO_LENGTH_MISMATCH;
        std::shared_ptr<NtObject> target;
        const NTSTATUS status = thread_info_target(th_h, target);
        if (status != STATUS_SUCCESS) return status;
        if (!writable_user_buffer(buf, sizeof(BOOLEAN)))
            return STATUS_ACCESS_VIOLATION;
        BOOLEAN hidden = 0;
        {
            std::lock_guard<std::mutex> lk(target->thread_info_mu);
            hidden = target->thread_hidden_from_debugger ? 1 : 0;
        }
        std::memcpy(buf, &hidden, sizeof(hidden));
        if (ret_len) *ret_len = sizeof(BOOLEAN);
        return STATUS_SUCCESS;
    }

    auto resolve_thread = [&](std::shared_ptr<NtObject>& th_obj) -> NTSTATUS {
        th_obj.reset();
        if (th_h == 0) return STATUS_INVALID_HANDLE;
        if (th_h == NT_CURRENT_THREAD) return STATUS_SUCCESS;
        th_obj = ObjectManager::instance().get(th_h);
        if (!th_obj) return STATUS_INVALID_HANDLE;
        if (th_obj->type != NtObjectType::Thread)
            return STATUS_OBJECT_TYPE_MISMATCH;
        return STATUS_SUCCESS;
    };
    auto probe_fixed_query = [&](ULONG required) -> NTSTATUS {
        if (buf_len != required) return STATUS_INFO_LENGTH_MISMATCH;
        if (buf) {
            if (reinterpret_cast<uintptr_t>(buf) & (sizeof(ULONG) - 1))
                return static_cast<NTSTATUS>(0x80000002u);
            if (!writable_user_buffer(buf, required))
                return STATUS_ACCESS_VIOLATION;
        }
        if (ret_len && !writable_user_buffer(ret_len, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        return STATUS_SUCCESS;
    };

    if (info_class == 38) { // ThreadNameInformation
        if (ret_len && !writable_user_buffer(ret_len, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        std::shared_ptr<NtObject> th_obj;
        NTSTATUS status = resolve_thread(th_obj);
        if (status != STATUS_SUCCESS) return status;
        if (th_obj && (!th_obj->thread_is_local || th_obj->thread_tid <= 0)) {
            static std::atomic<bool> reported{false};
            if (!reported.exchange(true))
                std::fprintf(stderr,
                    "[ntkernel] NtQueryInformationThread ThreadNameInformation on non-local thread unsupported\n");
            return STATUS_NOT_SUPPORTED;
        }
        std::shared_ptr<NtObject> target = th_obj ? th_obj : current_guest_thread_object();
        std::vector<uint16_t> name;
        if (target) {
            std::lock_guard<std::mutex> lk(target->thread_info_mu);
            name = target->thread_name;
        }
        const size_t name_bytes = name.size() * sizeof(uint16_t);
        const size_t needed = sizeof(THREAD_NAME_INFORMATION) + name_bytes;
        if (!buf || buf_len < needed) {
            if (ret_len) *ret_len = static_cast<ULONG>(needed);
            return STATUS_BUFFER_TOO_SMALL;
        }
        if (reinterpret_cast<uintptr_t>(buf) & (sizeof(ULONG) - 1))
            return static_cast<NTSTATUS>(0x80000002u);
        if (!writable_user_buffer(buf, needed))
            return STATUS_ACCESS_VIOLATION;
        THREAD_NAME_INFORMATION info{};
        info.ThreadName.Length = static_cast<USHORT>(name_bytes);
        info.ThreadName.MaximumLength = static_cast<USHORT>(name_bytes);
        info.ThreadName.Buffer = reinterpret_cast<PVOID>(buf + sizeof(THREAD_NAME_INFORMATION));
        std::memcpy(buf, &info, sizeof(info));
        if (name_bytes) std::memcpy(buf + sizeof(THREAD_NAME_INFORMATION), name.data(), name_bytes);
        if (ret_len) *ret_len = static_cast<ULONG>(needed);
        return STATUS_SUCCESS;
    }

    if (info_class == 44) { // ThreadWorkOnBehalfTicket
        if (ret_len && !writable_user_buffer(ret_len, sizeof(ULONG)))
            return STATUS_ACCESS_VIOLATION;
        std::shared_ptr<NtObject> th_obj;
        NTSTATUS status = resolve_thread(th_obj);
        if (status != STATUS_SUCCESS) return status;
        if (th_obj && (!th_obj->thread_is_local ||
            th_obj->thread_tid != static_cast<int>(::gettid())))
            return STATUS_INVALID_PARAMETER;
        if (buf_len < sizeof(RTL_WORK_ON_BEHALF_TICKET_EX))
            return STATUS_INFO_LENGTH_MISMATCH;
        if (buf && (reinterpret_cast<uintptr_t>(buf) & (sizeof(ULONG) - 1)))
            return static_cast<NTSTATUS>(0x80000002u);
        if (!buf) return STATUS_ACCESS_VIOLATION;
        if (!writable_user_buffer(buf, sizeof(RTL_WORK_ON_BEHALF_TICKET_EX)))
            return STATUS_ACCESS_VIOLATION;
        auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
        if (!teb) return STATUS_ACCESS_VIOLATION;
        RTL_WORK_ON_BEHALF_TICKET_EX out{};
        std::memcpy(&out.Ticket, teb->WorkingOnBehalfTicket, sizeof(out.Ticket));
        out.Flags = 1; // CurrentThread
        out.Reserved2 = 0;
        std::memcpy(buf, &out, sizeof(out));
        if (ret_len) *ret_len = sizeof(out);
        return STATUS_SUCCESS;
    }

    if (info_class == 0 || info_class == 1 || info_class == 9 || info_class == 12) {
        const ULONG required = info_class == 0 ? 48u :
            info_class == 1 ? 32u : info_class == 9 ? 8u : 4u;
        NTSTATUS status = probe_fixed_query(required);
        if (status != STATUS_SUCCESS) return status;
        std::shared_ptr<NtObject> th_obj;
        if (info_class != 12) {
            status = resolve_thread(th_obj);
            if (status != STATUS_SUCCESS) return status;
        }
        if (!buf) return STATUS_ACCESS_VIOLATION;

        if (info_class == 0) {
            struct THREAD_BASIC_INFORMATION {
                NTSTATUS ExitStatus;
                ULONG Padding0;
                PVOID TebBaseAddress;
                CLIENT_ID ClientId;
                ULONG_PTR AffinityMask;
                LONG Priority;
                LONG BasePriority;
            };
            THREAD_BASIC_INFORMATION tbi{};
            if (th_obj && th_obj->thread_is_local) {
                std::lock_guard<std::mutex> lk(global_sync_mutex());
                tbi.ExitStatus = th_obj->thread_exited ? th_obj->thread_exit_status : STATUS_PENDING;
                tbi.TebBaseAddress = th_obj->thread_teb_va;
                tbi.ClientId.UniqueProcess = static_cast<HANDLE>(getpid());
                tbi.ClientId.UniqueThread = static_cast<HANDLE>(th_obj->thread_tid);
            } else if (th_obj && th_obj->sender_pid) {
                tbi.ExitStatus = STATUS_PENDING;
                tbi.TebBaseAddress = 0;
                tbi.ClientId.UniqueProcess = static_cast<HANDLE>(th_obj->sender_pid);
                tbi.ClientId.UniqueThread = static_cast<HANDLE>(th_obj->thread_tid);
            } else if (th_obj && th_obj->owner_process && th_obj->owner_process->child_pid > 0) {
                auto& proc = th_obj->owner_process;
                std::lock_guard<std::mutex> lifecycle(g_child_lifecycle_mu);
                poll_child_process_locked(*proc);
                tbi.ExitStatus = proc->child_exited ? proc->child_exit_status : STATUS_PENDING;
                tbi.TebBaseAddress = proc->child_teb_va;
                tbi.ClientId.UniqueProcess = static_cast<HANDLE>(proc->child_pid);
                tbi.ClientId.UniqueThread = static_cast<HANDLE>(
                    proc->child_main_tid > 0 ? static_cast<uint64_t>(proc->child_main_tid)
                    : static_cast<uint64_t>(proc->child_pid));
            } else {
                tbi.ExitStatus = STATUS_PENDING;
                tbi.TebBaseAddress = tf.x[18];
                tbi.ClientId.UniqueProcess = static_cast<HANDLE>(getpid());
                tbi.ClientId.UniqueThread = static_cast<HANDLE>(gettid());
            }
            tbi.AffinityMask = 1;
            std::shared_ptr<NtObject> priority_target = th_obj ? th_obj : current_guest_thread_object();
            LONG base_priority = 0;
            if (priority_target) {
                std::lock_guard<std::mutex> lk(priority_target->thread_info_mu);
                base_priority = priority_target->thread_base_priority;
            }
            LONG effective_priority = 8 + base_priority;
            if (base_priority == -16 || base_priority == -15) effective_priority = 1;
            else if (base_priority == 15 || base_priority == 16) effective_priority = 15;
            tbi.Priority = effective_priority;
            tbi.BasePriority = base_priority;
            std::memcpy(buf, &tbi, sizeof(tbi));
        } else if (info_class == 1) {
            std::memset(buf, 0, 32);
        } else if (info_class == 9) {
            uint64_t start = (th_obj && th_obj->thread_is_local) ? th_obj->thread_start_routine : 0;
            std::memcpy(buf, &start, 8);
        } else {
            const uint32_t total = active_guest_thread_count() +
                (g_main_thread_exited.load(std::memory_order_acquire) ? 0u : 1u);
            const ULONG last = total <= 1 ? 1 : 0;
            std::memcpy(buf, &last, sizeof(last));
        }
        if (ret_len) *ret_len = required;
        return STATUS_SUCCESS;
    }

    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_class < 63 ? info_class : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtQueryInformationThread class %u not implemented\n", info_class);
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS zero_tls_cell(HANDLE thread, const void* buf, ULONG len, TEB* caller) {
    if (len != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!readable_user_buffer(buf, sizeof(ULONG))) return STATUS_ACCESS_VIOLATION;
    ULONG index;
    std::memcpy(&index, buf, sizeof(index));
    if (thread != NT_CURRENT_THREAD) {
        auto obj = ObjectManager::instance().get(thread);
        if (!obj) return STATUS_INVALID_HANDLE;
        if (obj->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;
        // only the calling thread may clear a cell
        if (!obj->thread_is_local || obj->thread_tid != static_cast<int>(::gettid()))
            return STATUS_INVALID_PARAMETER;
    }
    constexpr ULONG tls_slots = 64;
    constexpr ULONG tls_expansion_slots = 1024;
    if (index >= tls_slots + tls_expansion_slots) return STATUS_INVALID_PARAMETER;
    for (TEB* teb : local_guest_tebs(caller)) {
        auto* bytes = reinterpret_cast<uint8_t*>(teb);
        if (index < tls_slots) {
            std::memset(bytes + 0x1480 + index * 8, 0, 8);
            continue;
        }
        uint64_t expansion;
        std::memcpy(&expansion, bytes + 0x1780, sizeof(expansion));
        auto* slot = reinterpret_cast<void*>(expansion + (index - tls_slots) * 8);
        if (expansion && writable_user_buffer(slot, 8)) std::memset(slot, 0, 8);
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationThread(TrapFrame& tf) {
    const HANDLE thread = arg_at(tf, 0);
    const auto info_class = static_cast<ULONG>(arg_at(tf, 1));
    const auto* buf = reinterpret_cast<const void*>(arg_at(tf, 2));
    const auto len = static_cast<ULONG>(arg_at(tf, 3));
    constexpr ULONG ThreadBasePriority = 3;
    constexpr ULONG ThreadImpersonationToken = 5;
    constexpr ULONG ThreadZeroTlsCell = 10;
    constexpr ULONG ThreadHideFromDebugger = 17;
    constexpr ULONG ThreadNameInformation = 38;
    constexpr ULONG ThreadWorkOnBehalfTicket = 44;
    constexpr ULONG ThreadSchedulerSharedDataSlot = 57;
    if (info_class == ThreadZeroTlsCell)
        return zero_tls_cell(thread, buf, len, reinterpret_cast<TEB*>(tf.x[18]));
    if (info_class == ThreadImpersonationToken) {
        if (len != sizeof(HANDLE)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(HANDLE))) return STATUS_ACCESS_VIOLATION;
        int tid = 0;
        const NTSTATUS status = guest_thread_tid(thread, tid);
        if (status != STATUS_SUCCESS) return status;
        HANDLE token;
        std::memcpy(&token, buf, sizeof(token));
        return set_thread_impersonation(tid, token);
    }
    if (info_class == ThreadBasePriority) {
        if (len != sizeof(LONG)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(LONG))) return STATUS_ACCESS_VIOLATION;
        std::shared_ptr<NtObject> target;
        const NTSTATUS status = thread_info_target(thread, target);
        if (status != STATUS_SUCCESS) return status;
        LONG priority = 0;
        std::memcpy(&priority, buf, sizeof(priority));
        if (!(priority == -16 || priority == -15 || priority == 15 || priority == 16 ||
            (priority >= -2 && priority <= 2))) {
            if (SyscallTable::instance().trace_enabled())
                std::fprintf(stderr, "[ntkernel] ThreadBasePriority invalid value %d\n", static_cast<int>(priority));
            return STATUS_INVALID_PARAMETER;
        }
        std::lock_guard<std::mutex> lk(target->thread_info_mu);
        target->thread_base_priority = priority;
        return STATUS_SUCCESS;
    }
    if (info_class == ThreadHideFromDebugger) {
        if (len != 0) return STATUS_INFO_LENGTH_MISMATCH;
        std::shared_ptr<NtObject> target;
        const NTSTATUS status = thread_info_target(thread, target);
        if (status != STATUS_SUCCESS) return status;
        std::lock_guard<std::mutex> lk(target->thread_info_mu);
        target->thread_hidden_from_debugger = true;
        return STATUS_SUCCESS;
    }
    if (info_class == ThreadNameInformation) {
        if (len != sizeof(THREAD_NAME_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(THREAD_NAME_INFORMATION)))
            return STATUS_ACCESS_VIOLATION;
        THREAD_NAME_INFORMATION info{};
        std::memcpy(&info, buf, sizeof(info));
        if ((info.ThreadName.Length & 1) ||
            info.ThreadName.Length > info.ThreadName.MaximumLength)
            return STATUS_INVALID_PARAMETER;
        std::shared_ptr<NtObject> target;
        const NTSTATUS status = thread_info_target(thread, target);
        if (status != STATUS_SUCCESS) return status;
        std::vector<uint16_t> name;
        if (info.ThreadName.Length > 0) {
            const auto* bytes = reinterpret_cast<const void*>(info.ThreadName.Buffer);
            if (!bytes || !readable_user_buffer(bytes, info.ThreadName.Length))
                return STATUS_ACCESS_VIOLATION;
            name.resize(info.ThreadName.Length / sizeof(uint16_t));
            std::memcpy(name.data(), bytes, info.ThreadName.Length);
        }
        std::lock_guard<std::mutex> lk(target->thread_info_mu);
        target->thread_name = std::move(name);
        return STATUS_SUCCESS;
    }
    if (info_class == ThreadWorkOnBehalfTicket) {
        if (len != sizeof(ALPC_WORK_ON_BEHALF_TICKET)) return STATUS_INFO_LENGTH_MISMATCH;
        if (!readable_user_buffer(buf, sizeof(ALPC_WORK_ON_BEHALF_TICKET)))
            return STATUS_ACCESS_VIOLATION;
        if (thread != NT_CURRENT_THREAD) {
            auto obj = ObjectManager::instance().get(thread);
            if (!obj) return STATUS_INVALID_HANDLE;
            if (obj->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;
            if (!obj->thread_is_local || obj->thread_tid != static_cast<int>(::gettid()))
                return STATUS_INVALID_PARAMETER;
        }
        auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
        if (!teb) return STATUS_ACCESS_VIOLATION;
        std::memcpy(teb->WorkingOnBehalfTicket, buf,
            sizeof(ALPC_WORK_ON_BEHALF_TICKET));
        return STATUS_SUCCESS;
    }
    if (info_class == ThreadSchedulerSharedDataSlot) {
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true))
            std::fprintf(stderr, "[ntkernel] NtSetInformationThread class %u ThreadSchedulerSharedDataSlot not supported\n", info_class);
        return STATUS_NOT_IMPLEMENTED;
    }
    static std::atomic<uint64_t> reported{0};
    const uint64_t bit = uint64_t{1} << (info_class < 63 ? info_class : 63);
    if (!(reported.fetch_or(bit) & bit))
        std::fprintf(stderr, "[ntkernel] NtSetInformationThread class %u not implemented\n", info_class);
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtFlushInstructionCache(TrapFrame& tf) {
    uint64_t base = arg_at(tf, 1);
    size_t len = static_cast<size_t>(arg_at(tf, 2));
    if (base != 0 && len > 0) {
        if (!readable_user_buffer(reinterpret_cast<const void*>(base), len))
            return STATUS_ACCESS_VIOLATION;
        __builtin___clear_cache(reinterpret_cast<char*>(base),
            reinterpret_cast<char*>(base + len));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtContinue(TrapFrame& tf) {
    const auto* ctx = reinterpret_cast<const ARM64_CONTEXT*>(arg_at(tf, 0));
    if (!ctx) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(ctx, sizeof(ARM64_CONTEXT))) return STATUS_ACCESS_VIOLATION;

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr, "    [Continue] pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx\n",
            static_cast<unsigned long long>(ctx->Pc),
            static_cast<unsigned long long>(ctx->Lr),
            static_cast<unsigned long long>(ctx->Sp),
            static_cast<unsigned long long>(ctx->X[0]));
    }
    if (SyscallTable::instance().trace_enabled() &&
        (ctx->X[0] == 0x40010006ULL || ctx->X[0] == 0x4001000AULL)) {
        const auto base_va = reinterpret_cast<uint64_t>(ctx);
        for (int off = -0x200; off <= 0x600; off += 8) {
            uint64_t cand = base_va + static_cast<int64_t>(off);
            if (!readable_user_buffer(reinterpret_cast<const void*>(cand), 0x30)) continue;
            uint32_t code = *reinterpret_cast<const uint32_t*>(cand);
            uint32_t npar = *reinterpret_cast<const uint32_t*>(cand + 0x18);
            if (code == 0x40010006u && (npar == 2 || npar == 4)) {
                uint64_t len = *reinterpret_cast<const uint64_t*>(cand + 0x20);
                uint64_t ptr = *reinterpret_cast<const uint64_t*>(cand + 0x28);
                if (len > 0 && len < 4096 &&
                    readable_user_buffer(reinterpret_cast<const void*>(ptr), len)) {
                    std::fprintf(stderr, "[ntkernel][ODS] %.*s",
                        static_cast<int>(len), reinterpret_cast<const char*>(ptr));
                    break;
                }
            }
        }
    }

    for (int i = 0; i < 29; ++i) {
        if (i == 18) continue; // teb, do not touch
        tf.x[i] = ctx->X[i];
    }
    tf.x[29] = ctx->Fp;
    tf.x[30] = ctx->Lr;
    tf.sp = ctx->Sp;
    tf.pc = ctx->Pc;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRaiseException(TrapFrame& tf) {
    uint64_t exc_va = arg_at(tf, 0);
    uint64_t ctx_va = arg_at(tf, 1);
    bool first_chance = (arg_at(tf, 2) & 0xFFu) != 0;
    uint64_t dispatcher = kernel_launch_config().ki_user_exception_dispatcher;

    if (!readable_user_buffer(reinterpret_cast<const void*>(exc_va), 0x98) ||
        !readable_user_buffer(reinterpret_cast<const void*>(ctx_va), sizeof(ARM64_CONTEXT)))
        return STATUS_ACCESS_VIOLATION;

    if (!first_chance) {
        // returning error makes ntdll recurse on the same stack
        uint32_t code = 0;
        uint32_t nparams = 0;
        uint64_t params[4] = {};
        std::memcpy(&code, reinterpret_cast<const void*>(exc_va), sizeof(code));
        std::memcpy(&nparams, reinterpret_cast<const uint8_t*>(exc_va) + 0x18, sizeof(nparams));
        if (nparams > 4) nparams = 4;
        if (nparams > 0) {
            std::memcpy(params, reinterpret_cast<const uint8_t*>(exc_va) + 0x20, nparams * 8);
        }
        auto* context = reinterpret_cast<const ARM64_CONTEXT*>(ctx_va);
        std::fprintf(stderr, "[ntkernel][EXC] Unhandled second-chance exception 0x%08x "
            "pc=0x%llx lr=0x%llx fp=0x%llx sp=0x%llx tid=%d\n", code,
            static_cast<unsigned long long>(context->Pc),
            static_cast<unsigned long long>(context->Lr),
            static_cast<unsigned long long>(context->Fp),
            static_cast<unsigned long long>(context->Sp), static_cast<int>(::gettid()));
        if (code == 0xE06D7363u && nparams >= 3) {
            uint64_t obj_va = params[1];
            uint64_t ti_va = params[2];
            uint64_t mod_base = (nparams >= 4) ? params[3] : 0;
            char type_buf[128] = "?";
            const char* type_name = type_buf;
            if (mod_base &&
                readable_user_buffer(reinterpret_cast<const void*>(ti_va), 16)) {
                uint32_t cta_rva = 0;
                std::memcpy(&cta_rva, reinterpret_cast<const uint8_t*>(ti_va) + 12, 4);
                uint64_t cta_va = mod_base + cta_rva;
                if (cta_rva && readable_user_buffer(reinterpret_cast<const void*>(cta_va), 8)) {
                    uint32_t ct_rva = 0;
                    std::memcpy(&ct_rva, reinterpret_cast<const uint8_t*>(cta_va) + 4, 4);
                    uint64_t ct_va = mod_base + ct_rva;
                    if (ct_rva && readable_user_buffer(reinterpret_cast<const void*>(ct_va), 8)) {
                        uint32_t td_rva = 0;
                        std::memcpy(&td_rva, reinterpret_cast<const uint8_t*>(ct_va) + 4, 4);
                        uint64_t td_va = mod_base + td_rva;
                        if (td_rva &&
                            readable_user_buffer(reinterpret_cast<const void*>(td_va + 16), 127)) {
                            std::memcpy(type_buf, reinterpret_cast<const void*>(td_va + 16), 127);
                            type_buf[127] = '\0';
                        }
                    }
                }
            }
            uint32_t dwords[4] = {};
            if (readable_user_buffer(reinterpret_cast<const void*>(obj_va), 16)) {
                std::memcpy(dwords, reinterpret_cast<const void*>(obj_va), sizeof(dwords));
            }
            std::fprintf(stderr, "[ntkernel][EXC] C++ throw mod=0x%llx type='%s' obj=0x%llx "
                "w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x\n",
                static_cast<unsigned long long>(mod_base), type_name,
                static_cast<unsigned long long>(obj_va),
                dwords[0], dwords[1], dwords[2], dwords[3]);
        }
        uint64_t fp = context->Fp;
        for (int depth = 0; depth < 12 && fp >= 0x10000ULL && (fp & 7ULL) == 0 &&
            readable_user_buffer(reinterpret_cast<const void*>(fp), 16); ++depth) {
            uint64_t next_fp = 0, ret_lr = 0;
            std::memcpy(&next_fp, reinterpret_cast<const void*>(fp), 8);
            std::memcpy(&ret_lr, reinterpret_cast<const uint8_t*>(fp) + 8, 8);
            std::fprintf(stderr, "[ntkernel][EXC]   bt[%d] lr=0x%llx fp=0x%llx\n",
                depth, static_cast<unsigned long long>(ret_lr),
                static_cast<unsigned long long>(fp));
            if (next_fp <= fp) break;
            fp = next_fp;
        }
        _exit((code & 0xff) ? static_cast<int>(code & 0xff) : 1);
    }
    if (!dispatcher) {
        std::fprintf(stderr, "[ntkernel][EXC] No guest exception dispatcher installed\n");
        return STATUS_NOT_IMPLEMENTED;
    }

    const auto* src_ctx = reinterpret_cast<const ARM64_CONTEXT*>(ctx_va);
    uint64_t base_sp = std::min(tf.sp, src_ctx->Sp);
    if (base_sp < 0x460ULL) return STATUS_ACCESS_VIOLATION;
    uint64_t new_sp = (base_sp - 0x460ULL) & ~0xFULL;
    if (!writable_user_buffer(reinterpret_cast<const void*>(new_sp), 0x460))
        return STATUS_ACCESS_VIOLATION;
    auto* frame = reinterpret_cast<uint8_t*>(new_sp);
    std::memset(frame, 0, 0x460);
    std::memcpy(frame + 0x000, src_ctx, sizeof(ARM64_CONTEXT));
    reinterpret_cast<ARM64_CONTEXT*>(frame)->X[18] = tf.x[18];

    // CONTEXT_EX at +0x390: All, Legacy, XState chunks relative to +0x390
    int32_t ctx_ex[6] = {-0x390, 0x3B0, -0x390, 0x390, 0x20, 0};
    std::memcpy(frame + 0x390, ctx_ex, sizeof(ctx_ex));
    std::memcpy(frame + 0x3B0, reinterpret_cast<const void*>(exc_va), 0x98);

    tf.sp = new_sp;
    tf.pc = dispatcher;
    tf.preserve_x0 = true;
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtYieldExecution(TrapFrame& /*tf*/) {
    ::sched_yield();
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtRaiseHardError(TrapFrame& tf) {
    NTSTATUS err_status = static_cast<NTSTATUS>(arg_at(tf, 0));
    ULONG num_params = static_cast<ULONG>(arg_at(tf, 1));
    const auto* params = reinterpret_cast<const uint64_t*>(arg_at(tf, 3));
    if (params && num_params > 0 && num_params <= 8 &&
        !readable_user_buffer(params, static_cast<size_t>(num_params) * sizeof(*params)))
        return STATUS_ACCESS_VIOLATION;
    std::fprintf(stderr, "[ntkernel][HARD_ERROR] NtRaiseHardError status=0x%08x",
        static_cast<unsigned int>(err_status));
    if (params && num_params > 0 && num_params <= 8) {
        std::fprintf(stderr, " params=(");
        for (ULONG i = 0; i < num_params; ++i) {
            std::fprintf(stderr, "%s0x%llx", i ? ", " : "",
                static_cast<unsigned long long>(params[i]));
        }
        std::fprintf(stderr, ")");
    }
    std::fprintf(stderr, " lr=0x%llx bt=[",
        static_cast<unsigned long long>(tf.x[30] & 0x00007FFFFFFFFFFFULL));
    uint64_t fp = tf.x[29];
    for (int k = 0; k < 8 && fp > 0x10000ULL && fp < 0x00007FFFFFFF0000ULL && (fp & 7) == 0; ++k) {
        if (!readable_user_buffer(reinterpret_cast<const void*>(fp), 16)) break;
        const auto* fr = reinterpret_cast<const uint64_t*>(fp);
        std::fprintf(stderr, "%s0x%llx", k ? " <- " : "",
            static_cast<unsigned long long>(fr[1] & 0x00007FFFFFFFFFFFULL));
        if (fr[0] <= fp) break;
        fp = fr[0];
    }
    std::fprintf(stderr, "]\n");
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtSetInformationThread, 0x000D, sys_NtSetInformationThread);
REGISTER_NT_SYSCALL(NtQueryInformationProcess, 0x0019, sys_NtQueryInformationProcess);
NTSTATUS sys_NtGetContextThread(TrapFrame& tf) {
    HANDLE th_h = arg_at(tf, 0);
    auto* ctx = reinterpret_cast<ARM64_CONTEXT*>(arg_at(tf, 1));
    if (!ctx) return STATUS_INVALID_PARAMETER;
    if (!readable_user_buffer(ctx, sizeof(ARM64_CONTEXT)) ||
        !writable_user_buffer(ctx, sizeof(ARM64_CONTEXT)))
        return STATUS_ACCESS_VIOLATION;
    bool self = (th_h == NT_CURRENT_THREAD);
    if (!self) {
        auto obj = ObjectManager::instance().get(th_h);
        if (!obj) return STATUS_INVALID_HANDLE;
        if (obj->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;
        self = obj->thread_is_local && obj->thread_tid == static_cast<int>(::gettid());
    }
    if (!self) {
        static std::atomic<bool> logged{false};
        if (!logged.exchange(true))
            std::fprintf(stderr, "[ntkernel] NtGetContextThread on non-current thread not supported\n");
        return STATUS_NOT_SUPPORTED;
    }
    ULONG flags = ctx->ContextFlags;
    if ((flags & CONTEXT_ARM64) == 0) return STATUS_SUCCESS;
    if (flags & 0x1u) {
        ctx->Cpsr = static_cast<ULONG>(tf.pstate);
        ctx->Fp = tf.x[29];
        ctx->Lr = tf.x[30];
        ctx->Sp = tf.sp;
        ctx->Pc = tf.pc;
    }
    if (flags & 0x2u) {
        for (int i = 0; i < 29; ++i) ctx->X[i] = tf.x[i]; // preserves guest x18
    }
    return STATUS_SUCCESS;
}

REGISTER_NT_SYSCALL(NtGetContextThread, 0xFFFF, sys_NtGetContextThread);
REGISTER_NT_SYSCALL(NtSetInformationProcess, 0x001C, sys_NtSetInformationProcess);
REGISTER_NT_SYSCALL(NtQueryInformationThread, 0x0025, sys_NtQueryInformationThread);
REGISTER_NT_SYSCALL(NtOpenProcess, 0x0026, sys_NtOpenProcess);
REGISTER_NT_SYSCALL(NtTerminateProcess, 0x002C, sys_NtTerminateProcess);
REGISTER_NT_SYSCALL(NtContinue, 0x0043, sys_NtContinue);
REGISTER_NT_SYSCALL(NtContinueEx, 0x00A5, sys_NtContinue);
REGISTER_NT_SYSCALL(NtYieldExecution, 0x0046, sys_NtYieldExecution);
REGISTER_NT_SYSCALL(NtResumeThread, 0x0052, sys_NtResumeThread);
REGISTER_NT_SYSCALL(NtTerminateThread, 0x0053, sys_NtTerminateThread);
REGISTER_NT_SYSCALL(NtSetInformationObject, 0x005C, sys_NtSetInformationObject);
REGISTER_NT_SYSCALL(NtAlertThread, 0x0070, sys_NtAlertThread);
REGISTER_NT_SYSCALL(NtCreateThreadEx, 0x00C9, sys_NtCreateThreadEx);
REGISTER_NT_SYSCALL(NtCreateUserProcess, 0x00CE, sys_NtCreateUserProcess);
REGISTER_NT_SYSCALL(NtFlushInstructionCache, 0x00F1, sys_NtFlushInstructionCache);
REGISTER_NT_SYSCALL(NtOpenThread, 0x0139, sys_NtOpenThread);
REGISTER_NT_SYSCALL(NtRaiseHardError, 0x0169, sys_NtRaiseHardError);
REGISTER_NT_SYSCALL(NtRaiseException, 0x0174, sys_NtRaiseException);
REGISTER_NT_SYSCALL(NtSetThreadExecutionState, 0x01BF, sys_NtSetThreadExecutionState);
REGISTER_NT_SYSCALL(NtSuspendThread, 0x01CF, sys_NtSuspendThread);
REGISTER_NT_SYSCALL(NtTestAlert, 0x01D3, sys_NtTestAlert);
}

NTSTATUS guest_thread_tid(HANDLE thread, int& tid) {
    if (thread == NT_CURRENT_THREAD) {
        tid = static_cast<int>(::gettid());
        return STATUS_SUCCESS;
    }
    auto obj = ObjectManager::instance().get(thread);
    if (!obj) return STATUS_INVALID_HANDLE;
    if (obj->type != NtObjectType::Thread) return STATUS_OBJECT_TYPE_MISMATCH;
    if (!obj->thread_is_local || obj->thread_tid <= 0) {
        std::fprintf(stderr, "[ntkernel] thread token on a non-local thread not supported\n");
        return STATUS_NOT_SUPPORTED;
    }
    std::lock_guard lock(global_sync_mutex());
    if (obj->thread_exited) return static_cast<NTSTATUS>(0xC000004Bu);
    tid = obj->thread_tid;
    return STATUS_SUCCESS;
}

bool is_local_guest_thread(uint32_t tid) {
    if (tid == static_cast<uint32_t>(::getpid()))
        return !g_main_thread_exited.load(std::memory_order_acquire);
    std::lock_guard<std::mutex> lock(g_thread_map_mu);
    auto it = g_threads_by_tid.find(static_cast<int>(tid));
    return it != g_threads_by_tid.end() && !it->second.expired();
}

uint64_t* current_thread_saved_host_sp_slot() {
    return &g_tls_saved_host_sp;
}

bool main_thread_exited() {
    return g_main_thread_exited.load(std::memory_order_acquire);
}

void wait_for_remaining_guest_threads() {
    std::unique_lock<std::mutex> lk(global_sync_mutex());
    global_sync_cv().wait(lk, []() {
        return active_guest_thread_count() == 0;
    });
}

std::shared_ptr<NtObject> current_guest_thread_object() {
    const auto tid = static_cast<int>(::gettid());
    if (tid == ::getpid()) {
        static auto main_thread = [] {
            auto thread = std::make_shared<NtObject>();
            thread->type = NtObjectType::Thread;
            thread->name = "\\Thread\\Self";
            thread->thread_tid = static_cast<int>(::gettid());
            thread->thread_is_local = true;
            thread->thread_teb_va = kernel_launch_config().main_teb_addr;
            return thread;
        }();
        return main_thread;
    }
    std::lock_guard lock(g_thread_map_mu);
    auto it = g_threads_by_tid.find(tid);
    return it == g_threads_by_tid.end() ? nullptr : it->second.lock();
}

NTSTATUS spawn_worker_guest_thread(uint64_t start_routine, uint64_t start_param,
    uint64_t caller_teb_va, size_t stack_reserve, size_t stack_commit) {
    std::shared_ptr<NtObject> th;
    return create_local_guest_thread_impl(start_routine, start_param, caller_teb_va,
        stack_reserve, stack_commit, false, false, th);
}

std::mutex& child_lifecycle_mutex() {
    return g_child_lifecycle_mu;
}

bool poll_child_process(NtObject& proc) {
    std::lock_guard<std::mutex> lk(g_child_lifecycle_mu);
    return poll_child_process_locked(proc);
}

std::shared_ptr<NtObject> find_child_process_by_pid(uint64_t pid) {
    std::lock_guard<std::mutex> lk(g_child_lifecycle_mu);
    return find_child_process_locked(pid);
}

std::shared_ptr<NtObject> find_child_thread_by_ids(uint64_t pid, uint64_t tid) {
    std::lock_guard<std::mutex> lk(g_child_lifecycle_mu);
    return find_child_thread_locked(pid, tid);
}

void link_syscalls_process() {}
}
