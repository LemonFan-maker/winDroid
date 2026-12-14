#include "ntkernel/vm.hpp"
#include "ntkernel/object.hpp"
#include "ntkernel/syscall.hpp"
#include "ntkernel/win32k.hpp"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sched.h>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace ntkernel {
namespace {
bool is_mapped_va(uint64_t addr) {
    if (addr < 0x10000ULL || addr >= 0x00007FFFFFFF0000ULL) return false;
    unsigned char vec = 0;
    return ::mincore(reinterpret_cast<void*>(addr & ~0xFFFULL), 4096, &vec) == 0;
}

std::string read_param_unicode_string(const RTL_USER_PROCESS_PARAMETERS* params,
    const UNICODE_STRING& us) {
    if (!params || us.Length == 0 || us.Buffer == 0) return {};
    UNICODE_STRING resolved = us;
    bool normalized = (params->Flags & 1u) != 0;
    if (!normalized && us.Buffer < 0x100000ULL) {
        resolved.Buffer = reinterpret_cast<uint64_t>(params) + us.Buffer;
    }
    return NtVfs::utf16_to_utf8(resolved);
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

bool spawn_child_process(const std::shared_ptr<NtObject>& proc) {
    if (!proc || proc->child_started || proc->child_host_exe.empty()) return false;
    proc->child_started = true;

    const auto& cfg = kernel_launch_config();
    uint16_t subsystem = read_pe_subsystem(proc->child_host_exe);
    bool use_boot_ntdll = (!cfg.ntdll_path.empty() && subsystem != 1);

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
    if (cfg.trace) {
        args.push_back("--trace");
    }
    if (!proc->child_cmdline.empty()) {
        args.push_back("--cmdline");
        args.push_back(proc->child_cmdline);
    }
    args.push_back(proc->child_host_exe);

    std::fflush(stdout);
    std::fflush(stderr);

    pid_t pid = ::fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        sigset_t empty_mask;
        sigemptyset(&empty_mask);
        ::sigprocmask(SIG_SETMASK, &empty_mask, nullptr);

        std::vector<char*> argv_exec;
        argv_exec.reserve(args.size() + 1);
        for (auto& s : args) argv_exec.push_back(s.data());
        argv_exec.push_back(nullptr);

        ::execv(cfg.self_exe.c_str(), argv_exec.data());
        if (errno == ENOEXEC) {
            std::vector<char*> qemu_argv;
            std::string qemu_bin = "qemu-aarch64-static";
            qemu_argv.push_back(qemu_bin.data());
            for (auto& s : args) qemu_argv.push_back(s.data());
            qemu_argv.push_back(nullptr);
            ::execvp("qemu-aarch64-static", qemu_argv.data());
        }
        std::fprintf(stderr, "[ntkernel][ERROR] execv('%s') failed: errno=%d\n",
            cfg.self_exe.c_str(), errno);
        _exit(127);
    }

    proc->child_pid = static_cast<int>(pid);
    return true;
}

void poll_child_exit(const std::shared_ptr<NtObject>& proc) {
    if (!proc || proc->child_exited || proc->child_pid <= 0) return;
    int wstatus = 0;
    pid_t r = ::waitpid(static_cast<pid_t>(proc->child_pid), &wstatus, WNOHANG);
    if (r == static_cast<pid_t>(proc->child_pid)) {
        proc->child_exited = true;
        proc->signaled = true;
        if (WIFEXITED(wstatus)) {
            proc->child_exit_status = static_cast<NTSTATUS>(WEXITSTATUS(wstatus));
        } else if (WIFSIGNALED(wstatus)) {
            proc->child_exit_status = static_cast<NTSTATUS>(0xC0000005u);
        } else {
            proc->child_exit_status = STATUS_SUCCESS;
        }
    }
}

NTSTATUS sys_NtTerminateProcess(TrapFrame& tf) {
    HANDLE proc_handle = arg_at(tf, 0);
    NTSTATUS exit_status = static_cast<NTSTATUS>(arg_at(tf, 1));

    if (proc_handle == 0 || proc_handle == NT_CURRENT_PROCESS) {
        Win32kState::instance().present_outputs();
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr,
                "[ntkernel][TRACE] %-28s (SSN=0x%04x) exit_status=0x%08x -> exiting\n",
                "NtTerminateProcess", tf.ssn, static_cast<unsigned int>(exit_status));
        }
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(static_cast<int>(exit_status & 0xFF));
    }

    auto obj = ObjectManager::instance().get(proc_handle);
    if (obj && obj->type == NtObjectType::Process) {
        if (obj->child_pid > 0 && !obj->child_exited) {
            ::kill(static_cast<pid_t>(obj->child_pid), SIGKILL);
            int wstatus = 0;
            ::waitpid(static_cast<pid_t>(obj->child_pid), &wstatus, 0);
        }
        obj->child_exited = true;
        obj->signaled = true;
        obj->child_exit_status = exit_status;
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtTerminateThread(TrapFrame& tf) {
    HANDLE th_handle = arg_at(tf, 0);
    NTSTATUS exit_status = static_cast<NTSTATUS>(arg_at(tf, 1));
    if (th_handle == 0 || th_handle == NT_CURRENT_THREAD) {
        Win32kState::instance().present_outputs();
        std::fflush(stdout);
        std::fflush(stderr);
        _exit(static_cast<int>(exit_status & 0xFF));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtCreateUserProcess(TrapFrame& tf) {
    auto* out_proc_h = reinterpret_cast<HANDLE*>(arg_at(tf, 0));
    auto* out_th_h = reinterpret_cast<HANDLE*>(arg_at(tf, 1));
    ULONG thread_flags = static_cast<ULONG>(arg_at(tf, 7));
    auto* params = reinterpret_cast<const RTL_USER_PROCESS_PARAMETERS*>(arg_at(tf, 8));
    auto* create_info = reinterpret_cast<uint8_t*>(arg_at(tf, 9));
    auto* attr_list = reinterpret_cast<uint8_t*>(arg_at(tf, 10));

    if (!out_proc_h || !out_th_h) return STATUS_INVALID_PARAMETER;

    struct PS_ATTRIBUTE {
        ULONG_PTR Attribute;
        SIZE_T Size;
        ULONG_PTR Value;
        SIZE_T* ReturnLength;
    };

    constexpr ULONG_PTR PS_ATTRIBUTE_IMAGE_NAME = 0x00020005ULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_CLIENT_ID = 0x00010003ULL;
    constexpr ULONG_PTR PS_ATTRIBUTE_IMAGE_INFO = 0x00000006ULL;

    std::string image_nt_path;
    CLIENT_ID* out_client_id = nullptr;
    SIZE_T* out_cid_len = nullptr;
    uint8_t* out_img_info = nullptr;
    SIZE_T out_img_size = 0;
    SIZE_T* out_img_len = nullptr;

    if (attr_list) {
        SIZE_T total_len = 0;
        std::memcpy(&total_len, attr_list, sizeof(total_len));
        if (total_len >= sizeof(SIZE_T) + sizeof(PS_ATTRIBUTE)) {
            size_t count = (total_len - sizeof(SIZE_T)) / sizeof(PS_ATTRIBUTE);
            auto* attrs = reinterpret_cast<PS_ATTRIBUTE*>(attr_list + sizeof(SIZE_T));
            for (size_t i = 0; i < count && i < 32; ++i) {
                if (attrs[i].Attribute == PS_ATTRIBUTE_IMAGE_NAME && attrs[i].Value && attrs[i].Size > 0) {
                    UNICODE_STRING us{};
                    us.Length = static_cast<USHORT>(attrs[i].Size);
                    us.MaximumLength = static_cast<USHORT>(attrs[i].Size);
                    us.Buffer = attrs[i].Value;
                    image_nt_path = NtVfs::utf16_to_utf8(us);
                } else if (attrs[i].Attribute == PS_ATTRIBUTE_CLIENT_ID && attrs[i].Value) {
                    out_client_id = reinterpret_cast<CLIENT_ID*>(attrs[i].Value);
                    out_cid_len = attrs[i].ReturnLength;
                } else if (attrs[i].Attribute == PS_ATTRIBUTE_IMAGE_INFO && attrs[i].Value) {
                    out_img_info = reinterpret_cast<uint8_t*>(attrs[i].Value);
                    out_img_size = attrs[i].Size;
                    out_img_len = attrs[i].ReturnLength;
                }
            }
        }
    }

    if (image_nt_path.empty() && params) {
        image_nt_path = read_param_unicode_string(params, params->ImagePathName);
    }
    std::string cmdline = params ? read_param_unicode_string(params, params->CommandLine) : std::string{};

    std::string host_exe;
    if (!NtVfs::instance().resolve_nt_path(image_nt_path, host_exe)) {
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr, "[ntkernel][PROC] NtCreateUserProcess path '%s' -> NOT_FOUND\n",
                image_nt_path.c_str());
        }
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    if (::access(host_exe.c_str(), R_OK) != 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    auto proc = std::make_shared<NtObject>();
    proc->type = NtObjectType::Process;
    proc->name = image_nt_path;
    proc->child_host_exe = host_exe;
    proc->child_cmdline = cmdline;

    auto th = std::make_shared<NtObject>();
    th->type = NtObjectType::Thread;
    th->name = image_nt_path + "#main";
    th->owner_process = proc;

    bool create_suspended = (thread_flags & 1u) != 0;
    if (!create_suspended) {
        if (!spawn_child_process(proc)) {
            return STATUS_NO_MEMORY;
        }
    }

    HANDLE proc_h = ObjectManager::instance().insert(proc);
    HANDLE th_h = ObjectManager::instance().insert(th);
    *out_proc_h = proc_h;
    *out_th_h = th_h;

    uint64_t synthetic_pid = (proc->child_pid > 0)
        ? static_cast<uint64_t>(proc->child_pid)
            : (static_cast<uint64_t>(getpid()) * 100ULL + (proc_h & 0xFFFF));

    if (out_client_id) {
        out_client_id->UniqueProcess = synthetic_pid;
        out_client_id->UniqueThread = synthetic_pid + 1;
        if (out_cid_len) *out_cid_len = sizeof(CLIENT_ID);
    }

    if (out_img_info && out_img_size >= 0x40) {
        std::memset(out_img_info, 0, out_img_size);
        uint32_t subsys = read_pe_subsystem(host_exe);
        uint16_t machine = IMAGE_FILE_MACHINE_ARM64;
        uint16_t maj_sub = 10;
        std::memcpy(out_img_info + 0x20, &subsys, 4);
        std::memcpy(out_img_info + 0x26, &maj_sub, 2);
        std::memcpy(out_img_info + 0x30, &machine, 2);
        out_img_info[0x32] = 1;
        if (out_img_len) *out_img_len = 0x40;
    }

    if (create_info) {
        SIZE_T ci_size = 0;
        std::memcpy(&ci_size, create_info, sizeof(ci_size));
        if (ci_size >= 0x18) {
            uint32_t state_success = 7;
            std::memcpy(create_info + 0x08, &state_success, 4);
            size_t clear_len = (ci_size > 0x10) ? (ci_size - 0x10) : 0;
            if (clear_len > 0x80) clear_len = 0x80;
            if (clear_len > 0) std::memset(create_info + 0x10, 0, clear_len);
        }
    }

    if (SyscallTable::instance().trace_enabled()) {
        std::fprintf(stderr,
            "[ntkernel][PROC] NtCreateUserProcess exe='%s' cmd='%s' suspended=%d -> proc=0x%llx th=0x%llx\n",
            host_exe.c_str(), cmdline.c_str(), create_suspended ? 1 : 0,
            static_cast<unsigned long long>(proc_h),
            static_cast<unsigned long long>(th_h));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtResumeThread(TrapFrame& tf) {
    HANDLE th_h = arg_at(tf, 0);
    auto* prev_cnt = reinterpret_cast<ULONG*>(arg_at(tf, 1));
    if (prev_cnt) *prev_cnt = 1;

    auto th = ObjectManager::instance().get(th_h);
    if (th && th->type == NtObjectType::Thread && th->owner_process) {
        auto& proc = th->owner_process;
        if (!proc->child_started) {
            if (!spawn_child_process(proc)) {
                return STATUS_NO_MEMORY;
            }
            if (SyscallTable::instance().trace_enabled()) {
                std::fprintf(stderr, "[ntkernel][PROC] NtResumeThread spawned child pid=%d ('%s')\n",
                    proc->child_pid, proc->child_host_exe.c_str());
            }
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtSetInformationObject(TrapFrame& /*tf*/) {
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
    constexpr ULONG ProcessWow64Information = 26;
    constexpr ULONG ProcessCookie = 36;
    constexpr ULONG ProcessMitigationPolicy = 52;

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
        if (ret_len) *ret_len = sizeof(PROCESS_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(PROCESS_BASIC_INFORMATION)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        PROCESS_BASIC_INFORMATION pbi{};
        if (proc_h != 0 && proc_h != NT_CURRENT_PROCESS) {
            auto obj = ObjectManager::instance().get(proc_h);
            if (!obj || obj->type != NtObjectType::Process) {
                return STATUS_INVALID_HANDLE;
            }
            poll_child_exit(obj);
            pbi.ExitStatus = obj->child_exit_status;
            pbi.PebBaseAddress = 0;
            pbi.AffinityMask = 1;
            pbi.BasePriority = 8;
            pbi.UniqueProcessId = static_cast<ULONG_PTR>(obj->child_pid > 0 ? obj->child_pid : 0);
            pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(getpid());
        } else {
            auto* teb = reinterpret_cast<const TEB*>(tf.x[18]);
            pbi.ExitStatus = STATUS_PENDING;
            pbi.PebBaseAddress = teb ? teb->ProcessEnvironmentBlock : 0;
            pbi.AffinityMask = 1;
            pbi.BasePriority = 8;
            pbi.UniqueProcessId = static_cast<ULONG_PTR>(getpid());
            pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(getppid());
        }
        std::memcpy(buf, &pbi, sizeof(pbi));
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessDebugPort || info_class == ProcessWow64Information) {
        if (ret_len) *ret_len = 8;
        if (!buf || buf_len < 8) return STATUS_INFO_LENGTH_MISMATCH;
        uint64_t zero = 0;
        std::memcpy(buf, &zero, 8);
        return STATUS_SUCCESS;
    }
    if (info_class == 0x0C || info_class == 0x13) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        ULONG val = 0;
        std::memcpy(buf, &val, 4);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessCookie) {
        if (ret_len) *ret_len = 4;
        if (!buf || buf_len < 4) return STATUS_INFO_LENGTH_MISMATCH;
        ULONG cookie = 0x57494E44u;
        std::memcpy(buf, &cookie, 4);
        return STATUS_SUCCESS;
    }
    if (info_class == ProcessMitigationPolicy) {
        if (buf && buf_len > 0) std::memset(buf, 0, buf_len);
        if (ret_len) *ret_len = buf_len;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationProcess(TrapFrame& tf) {
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));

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
        auto* info = reinterpret_cast<PROCESS_TLS_INFORMATION*>(buf);
        auto* teb = reinterpret_cast<TEB*>(tf.x[18]);
        if (!teb || info->ThreadDataCount == 0) {
            return STATUS_SUCCESS;
        }

        uint64_t sentinel = reinterpret_cast<uint64_t>(&teb->ThreadLocalStoragePointer);
        if (info->OperationType == 1) {
            PVOID old_vec = teb->ThreadLocalStoragePointer;
            PVOID new_vec = info->ThreadData[0].TlsData;
            if (old_vec != 0 && old_vec != sentinel && new_vec != 0 && info->TlsIndex > 0) {
                std::memcpy(reinterpret_cast<void*>(new_vec),
                    reinterpret_cast<const void*>(old_vec),
                    static_cast<size_t>(info->TlsIndex) * sizeof(PVOID));
            }
            teb->ThreadLocalStoragePointer = new_vec;
            info->ThreadData[0].Flags = 0x2;
            info->ThreadData[0].TlsData = (old_vec == sentinel) ? 0 : old_vec; // never hand sentinel to RtlFreeHeap
            info->ThreadData[0].ThreadId = teb->ClientId.UniqueThread;
        } else if (info->OperationType == 0) {
            PVOID vec_addr = teb->ThreadLocalStoragePointer;
            if (vec_addr != 0 && vec_addr != sentinel) {
                auto* vec = reinterpret_cast<PVOID*>(vec_addr);
                PVOID old_slot = vec[info->TlsIndex];
                vec[info->TlsIndex] = info->ThreadData[0].TlsData;
                info->ThreadData[0].Flags = 0x2;
                info->ThreadData[0].TlsData = old_slot;
            } else {
                info->ThreadData[0].Flags = 0x1;
                info->ThreadData[0].TlsData = 0;
            }
            info->ThreadData[0].ThreadId = teb->ClientId.UniqueThread;
        }
        if (SyscallTable::instance().trace_enabled()) {
            std::fprintf(stderr,
                "    [TLS] ProcessTlsInformation op=%u idx=%u -> TEB->TlsPtr=0x%llx\n",
                info->OperationType, info->TlsIndex,
                static_cast<unsigned long long>(teb->ThreadLocalStoragePointer));
        }
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;
}

NTSTATUS sys_NtQueryInformationThread(TrapFrame& tf) {
    ULONG info_class = static_cast<ULONG>(arg_at(tf, 1));
    auto* buf = reinterpret_cast<uint8_t*>(arg_at(tf, 2));
    ULONG buf_len = static_cast<ULONG>(arg_at(tf, 3));
    auto* ret_len = reinterpret_cast<ULONG*>(arg_at(tf, 4));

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
        if (ret_len) *ret_len = sizeof(THREAD_BASIC_INFORMATION);
        if (!buf || buf_len < sizeof(THREAD_BASIC_INFORMATION)) return STATUS_INFO_LENGTH_MISMATCH;
        THREAD_BASIC_INFORMATION tbi{};
        tbi.ExitStatus = STATUS_PENDING;
        tbi.TebBaseAddress = tf.x[18];
        tbi.ClientId.UniqueProcess = static_cast<HANDLE>(getpid());
        tbi.ClientId.UniqueThread = static_cast<HANDLE>(gettid());
        tbi.AffinityMask = 1;
        tbi.Priority = 8;
        tbi.BasePriority = 8;
        std::memcpy(buf, &tbi, sizeof(tbi));
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_INFO_CLASS;
}

NTSTATUS sys_NtSetInformationThread(TrapFrame& /*tf*/) {
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtFlushInstructionCache(TrapFrame& tf) {
    uint64_t base = arg_at(tf, 1);
    size_t len = static_cast<size_t>(arg_at(tf, 2));
    if (base != 0 && len > 0) {
        __builtin___clear_cache(reinterpret_cast<char*>(base),
            reinterpret_cast<char*>(base + len));
    }
    return STATUS_SUCCESS;
}

NTSTATUS sys_NtContinue(TrapFrame& tf) {
    const auto* ctx = reinterpret_cast<const ARM64_CONTEXT*>(arg_at(tf, 0));
    if (!ctx) return STATUS_INVALID_PARAMETER;

    if (SyscallTable::instance().trace_enabled() &&
        (ctx->X[0] == 0x40010006ULL || ctx->X[0] == 0x4001000AULL)) {
        const auto base_va = reinterpret_cast<uint64_t>(ctx);
        for (int off = -0x200; off <= 0x600; off += 8) {
            uint64_t cand = base_va + static_cast<int64_t>(off);
            if (!is_mapped_va(cand) || !is_mapped_va(cand + 0x28)) continue;
            uint32_t code = *reinterpret_cast<const uint32_t*>(cand);
            uint32_t npar = *reinterpret_cast<const uint32_t*>(cand + 0x18);
            if (code == 0x40010006u && (npar == 2 || npar == 4)) {
                uint64_t len = *reinterpret_cast<const uint64_t*>(cand + 0x20);
                uint64_t ptr = *reinterpret_cast<const uint64_t*>(cand + 0x28);
                if (len > 0 && len < 4096 && is_mapped_va(ptr)) {
                    std::fprintf(stderr, "[ntkernel][ODS] %.*s",
                        static_cast<int>(len), reinterpret_cast<const char*>(ptr));
                    break;
                }
            }
        }
    }

    for (int i = 0; i < 29; ++i) {
        if (i == 18 && ctx->X[18] == 0) continue;
        tf.x[i] = ctx->X[i];
    }
    tf.x[29] = ctx->Fp;
    tf.x[30] = ctx->Lr;
    tf.sp = ctx->Sp;
    tf.pc = ctx->Pc;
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
REGISTER_NT_SYSCALL(NtSetInformationProcess, 0x001C, sys_NtSetInformationProcess);
REGISTER_NT_SYSCALL(NtQueryInformationThread, 0x0025, sys_NtQueryInformationThread);
REGISTER_NT_SYSCALL(NtTerminateProcess, 0x002C, sys_NtTerminateProcess);
REGISTER_NT_SYSCALL(NtContinue, 0x0043, sys_NtContinue);
REGISTER_NT_SYSCALL(NtYieldExecution, 0x0046, sys_NtYieldExecution);
REGISTER_NT_SYSCALL(NtResumeThread, 0x0052, sys_NtResumeThread);
REGISTER_NT_SYSCALL(NtTerminateThread, 0x0053, sys_NtTerminateThread);
REGISTER_NT_SYSCALL(NtSetInformationObject, 0x005C, sys_NtSetInformationObject);
REGISTER_NT_SYSCALL(NtCreateUserProcess, 0x00CE, sys_NtCreateUserProcess);
REGISTER_NT_SYSCALL(NtFlushInstructionCache, 0x00DF, sys_NtFlushInstructionCache);
REGISTER_NT_SYSCALL(NtRaiseHardError, 0x0169, sys_NtRaiseHardError);
}

void link_syscalls_process() {}
}
