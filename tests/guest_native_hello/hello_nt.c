#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint16_t USHORT;
typedef uint8_t BOOLEAN;
typedef uint64_t SIZE_T;
typedef uint64_t ULONG_PTR;
typedef uint64_t HANDLE;
typedef void* PVOID;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    ULONG Padding;
    uint16_t* Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    ULONG Padding0;
    HANDLE RootDirectory;
    UNICODE_STRING* ObjectName;
    ULONG Attributes;
    ULONG Padding1;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef struct __attribute__((aligned(16))) {
    ULONG ContextFlags;
    ULONG Cpsr;
    uint64_t X[29];
    uint64_t Fp;
    uint64_t Lr;
    uint64_t Sp;
    uint64_t Pc;
    uint8_t V[32 * 16];
    ULONG Fpcr;
    ULONG Fpsr;
    ULONG Bcr[8];
    uint64_t Bvr[8];
    ULONG Wcr[2];
    uint64_t Wvr[2];
} ARM64_CONTEXT;

#define DEFINE_NT_SYSCALL(name, ssn) \
    __attribute__((naked)) static NTSTATUS name( \
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, \
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, \
    uint64_t a8, uint64_t a9, uint64_t a10) { \
    __asm__ volatile( \
    "svc #" #ssn "\n" \
    "ret\n" \
    ); \
    }

DEFINE_NT_SYSCALL(NtWaitForSingleObject_raw, 0x0004)
DEFINE_NT_SYSCALL(NtReadFile_raw, 0x0006)
DEFINE_NT_SYSCALL(NtWriteFile_raw, 0x0008)
DEFINE_NT_SYSCALL(NtClose_raw, 0x000F)
DEFINE_NT_SYSCALL(NtQueryObject_raw, 0x0010)
DEFINE_NT_SYSCALL(NtOpenKey_raw, 0x0012)
DEFINE_NT_SYSCALL(NtQueryKey_raw, 0x0016)
DEFINE_NT_SYSCALL(NtQueryValueKey_raw, 0x0017)
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtSetInformationProcess_raw, 0x001C)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtQueryInformationToken_raw, 0x0021)
DEFINE_NT_SYSCALL(NtMapViewOfSection_raw, 0x0028)
DEFINE_NT_SYSCALL(NtUnmapViewOfSection_raw, 0x002A)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtOpenProcessTokenEx_raw, 0x0030)
DEFINE_NT_SYSCALL(NtQueryPerformanceCounter_raw, 0x0031)
DEFINE_NT_SYSCALL(NtOpenFile_raw, 0x0033)
DEFINE_NT_SYSCALL(NtDelayExecution_raw, 0x0034)
DEFINE_NT_SYSCALL(NtQuerySystemInformation_raw, 0x0036)
DEFINE_NT_SYSCALL(NtOpenEvent_raw, 0x0040)
DEFINE_NT_SYSCALL(NtContinue_raw, 0x0043)
DEFINE_NT_SYSCALL(NtCreateSection_raw, 0x004A)
DEFINE_NT_SYSCALL(NtTerminateThread_raw, 0x0053)
DEFINE_NT_SYSCALL(NtCreateFile_raw, 0x0055)
DEFINE_NT_SYSCALL(NtQuerySystemTime_raw, 0x005A)
DEFINE_NT_SYSCALL(NtAllocateReserveObject_raw, 0x0074)
DEFINE_NT_SYSCALL(NtAlpcConnectPortEx_raw, 0x007C)
DEFINE_NT_SYSCALL(NtAlpcCreatePort_raw, 0x007D)
DEFINE_NT_SYSCALL(NtAlpcSendWaitReceivePort_raw, 0x008A)
DEFINE_NT_SYSCALL(NtAlpcSetInformation_raw, 0x008F)
DEFINE_NT_SYSCALL(NtAreMappedFilesTheSame_raw, 0x0090)
DEFINE_NT_SYSCALL(NtCreateIoCompletion_raw, 0x00B2)
DEFINE_NT_SYSCALL(NtCreateWorkerFactory_raw, 0x00D5)
DEFINE_NT_SYSCALL(NtQuerySystemInformationEx_raw, 0x016E)
DEFINE_NT_SYSCALL(NtReleaseWorkerFactoryWorker_raw, 0x017E)
DEFINE_NT_SYSCALL(NtSetInformationVirtualMemory_raw, 0x01B0)
DEFINE_NT_SYSCALL(NtSetIoCompletion_raw, 0x01B3)
DEFINE_NT_SYSCALL(NtShutdownWorkerFactory_raw, 0x01C7)
DEFINE_NT_SYSCALL(NtWaitForWorkViaWorkerFactory_raw, 0x01E6)

static HANDLE g_h_out = 0;
static volatile HANDLE g_wf_handle = 0;
static volatile uint32_t g_wf_ready = 0;
static volatile uint32_t g_wf_tls_go = 0;
static volatile uint32_t g_wf_done = 0;
static volatile uint32_t g_wf_err = 0;
static uint64_t g_tls_vec_main[4] = {0};
static uint64_t g_tls_vec_worker[4] = {0};

typedef struct {
    uint64_t KeyContext;
    uint64_t ApcContext;
    IO_STATUS_BLOCK IoStatusBlock;
} FILE_IO_COMPLETION_INFO;

typedef struct {
    ULONG Flags;
    ULONG Padding;
    uint64_t TlsData;
    HANDLE ThreadId;
} THREAD_TLS_INFO;

typedef struct {
    ULONG Reserved;
    ULONG OperationType;
    ULONG ThreadDataCount;
    ULONG TlsIndex;
    THREAD_TLS_INFO ThreadData[2];
} PROCESS_TLS_INFO_2;

static void wf_worker_entry(uint64_t param) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (param != 0x57464F4BULL || !teb) {
        g_wf_err = 1;
        g_wf_done = 1;
        NtTerminateThread_raw(0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    if (*(volatile uint64_t*)(teb + 0x58) != 0) {
        g_wf_err = 2;
        g_wf_done = 1;
        NtTerminateThread_raw(0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    g_wf_ready = 1;
    int64_t nap = -10000; // 1ms
    for (int i = 0; i < 500 && !g_wf_tls_go; ++i) {
        NtDelayExecution_raw(0, (uint64_t)&nap, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    uint64_t tls_ptr = *(volatile uint64_t*)(teb + 0x58);
    if (tls_ptr != (uint64_t)g_tls_vec_worker) {
        g_wf_err = 3;
        g_wf_done = 1;
        NtTerminateThread_raw(0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        for (;;) {}
    }

    // Drain initial release wake and wait for IOCP packet.
    FILE_IO_COMPLETION_INFO pkts[4];
    ULONG nret = 0;
    int got_iocp = 0;
    for (int tries = 0; tries < 8 && !got_iocp; ++tries) {
        NTSTATUS st = NtWaitForWorkViaWorkerFactory_raw(
            g_wf_handle, (uint64_t)pkts, 4, (uint64_t)&nret, 0,
            0, 0, 0, 0, 0, 0);
        if (st != 0 || nret == 0) {
            g_wf_err = 4;
            break;
        }
        for (ULONG k = 0; k < nret; ++k) {
            if (pkts[k].KeyContext == 0x11223344ULL &&
                pkts[k].ApcContext == 0x55667788ULL) {
                got_iocp = 1;
            }
        }
    }
    if (!got_iocp && !g_wf_err) g_wf_err = 5;

    if (!g_wf_err) {
        g_wf_ready = 2;
        NTSTATUS st = 0;
        for (int tries = 0; tries < 8; ++tries) {
            st = NtWaitForWorkViaWorkerFactory_raw(
                g_wf_handle, (uint64_t)pkts, 4, (uint64_t)&nret, 0,
                0, 0, 0, 0, 0, 0);
            if (st != 0) break;
        }
        if (st != 0x00000080) g_wf_err = 6; // STATUS_ABANDONED_WAIT_0
    }
    g_wf_done = 1;
    NtTerminateThread_raw(0, g_wf_err, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static uint64_t str_len(const char* s) {
    uint64_t n = 0;
    while (s[n]) ++n;
    return n;
}

static int str_eq(const char* a, const char* b) {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

static void print_stdout(HANDLE h_out, const char* msg) {
    IO_STATUS_BLOCK iosb = {0};
    NtWriteFile_raw(h_out, 0, 0, 0, (uint64_t)&iosb, (uint64_t)msg,
        (ULONG)str_len(msg), 0, 0, 0, 0);
}

static void fail_and_exit(HANDLE h_out, const char* reason, int code) {
    print_stdout(h_out, "[FAIL] ");
    print_stdout(h_out, reason);
    print_stdout(h_out, "\n");
    NtTerminateProcess_raw((uint64_t)-1LL, (uint64_t)code, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

static void* find_export_in_pe(uint8_t* base, const char* target_name) {
    int32_t lfanew = *(int32_t*)(base + 0x3C);
    uint32_t exp_rva = *(uint32_t*)(base + lfanew + 0x88);
    if (!exp_rva) return 0;
    uint8_t* exp = base + exp_rva;
    uint32_t nnames = *(uint32_t*)(exp + 0x18);
    uint32_t* funcs = (uint32_t*)(base + *(uint32_t*)(exp + 0x1C));
    uint32_t* names = (uint32_t*)(base + *(uint32_t*)(exp + 0x20));
    uint16_t* ords = (uint16_t*)(base + *(uint32_t*)(exp + 0x24));
    for (uint32_t i = 0; i < nnames; ++i) {
        const char* sym = (const char*)(base + names[i]);
        if (str_eq(sym, target_name)) {
            return base + funcs[ords[i]];
        }
    }
    return 0;
}

static void after_nt_continue(uint64_t magic64) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (magic64 != 0xCAFEBABE12345678ULL || teb == 0) {
        fail_and_exit(g_h_out, "NtContinue 64-bit X0 or x18 TEB corrupted!", 20);
    }
    print_stdout(g_h_out, "[PASS] NtContinue 64-bit ARM64 CONTEXT transfer verified\n");
    print_stdout(g_h_out, "All native Windows ARM64 Milestone-1 checks PASSED! Calling NtTerminateProcess(0)...\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

void NtProcessStartup(void* peb_arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));

    uint8_t* peb = *(uint8_t**)(teb + 0x60);
    uint8_t* params = *(uint8_t**)(peb + 0x20);
    HANDLE h_out = *(HANDLE*)(params + 0x28);
    g_h_out = h_out;

    print_stdout(h_out, " Hello from a REAL Windows ARM64 PE32+ binary inside winDroid!\n");

    if (peb != (uint8_t*)peb_arg || peb == 0) {
        fail_and_exit(h_out, "TEB(x18)->PEB mismatch!", 1);
    }
    print_stdout(h_out, "[PASS] x18 TEB -> PEB -> StandardOutput handle verified\n");

    const volatile uint8_t* kusd = (const volatile uint8_t*)0x7FFE0000ULL;
    ULONG nt_build = *(const volatile ULONG*)(kusd + 0x260);
    USHORT arch = *(const volatile USHORT*)(kusd + 0x26A);
    ULONG nt_major = *(const volatile ULONG*)(kusd + 0x26C);
    if (nt_major != 10 || arch != 12 || nt_build < 22000) {
        fail_and_exit(h_out, "KUSER_SHARED_DATA @ 0x7FFE0000 invalid!", 2);
    }
    print_stdout(h_out, "[PASS] KUSER_SHARED_DATA @ 0x7FFE0000 (Win11 ARM64) verified\n");

    // CoreMessaging queries SystemRecommendedSharedDataAlignment at startup.
    ULONG alignment = 0, returned = 0;
    if ((uint32_t)NtQuerySystemInformation_raw(0x3a, (uint64_t)&alignment, 3,
            (uint64_t)&returned, 0, 0, 0, 0, 0, 0, 0) != 0xc0000004u ||
        returned != sizeof(alignment) || alignment != 0) {
        fail_and_exit(h_out, "Shared data alignment length check failed", 40);
    }
    if (NtQuerySystemInformation_raw(0x3a, (uint64_t)&alignment, sizeof(alignment),
            0, 0, 0, 0, 0, 0, 0, 0) != 0 || alignment < sizeof(uint64_t) ||
        (alignment & (alignment - 1)) != 0) {
        fail_and_exit(h_out, "Invalid shared data alignment", 41);
    }
    print_stdout(h_out, "[PASS] SystemRecommendedSharedDataAlignment verified\n");

    HANDLE token = 0;
    uint64_t label[4] = {0};
    if (NtOpenProcessTokenEx_raw((uint64_t)-1, 8, 0, (uint64_t)&token, 0, 0, 0, 0, 0, 0, 0) ||
        (uint32_t)NtQueryInformationToken_raw(token, 25, 0, 0, (uint64_t)&returned,
            0, 0, 0, 0, 0, 0) != 0xc0000023u || returned != 28 ||
        NtQueryInformationToken_raw(token, 25, (uint64_t)label, sizeof(label),
            (uint64_t)&returned, 0, 0, 0, 0, 0, 0) || label[0] != (uint64_t)&label[2] ||
        label[1] != 0x60 || label[2] != 0x1000000000000101ULL || label[3] != 0x2000)
        fail_and_exit(h_out, "TokenIntegrityLevel layout mismatch", 43);
    NtClose_raw(token, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint64_t vm_base = 0;
    SIZE_T vm_size = 65536;
    NTSTATUS st = NtAllocateVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&vm_base, 0,
        (uint64_t)&vm_size, 0x3000, 0x04, 0, 0, 0, 0, 0);
    if (st != 0 || vm_base == 0 || vm_size < 65536) {
        fail_and_exit(h_out, "NtAllocateVirtualMemory failed!", 3);
    }
    volatile uint32_t* p = (volatile uint32_t*)vm_base;
    p[0] = 0x57494E44u; p[1024] = 0x524F4944u;
    if (p[0] != 0x57494E44u || p[1024] != 0x524F4944u) {
        fail_and_exit(h_out, "Allocated virtual memory readback mismatch!", 4);
    }
    SIZE_T free_size = 0;
    if (NtFreeVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&vm_base,
        (uint64_t)&free_size, 0x8000, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtFreeVirtualMemory failed!", 5);
    }
    print_stdout(h_out, "[PASS] NtAllocateVirtualMemory / RW / NtFreeVirtualMemory verified\n");

    static uint16_t nt_file_path[] = {
        '\\','?','?','\\','C',':','\\','w','i','n','d','r','o','i','d','_','t','e','s','t','.','t','x','t', 0
    };
    UNICODE_STRING ustr = { 24 * 2, 25 * 2, 0, nt_file_path };
    OBJECT_ATTRIBUTES oa = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &ustr, 0x40, 0, 0, 0 };
    IO_STATUS_BLOCK iosb = {0};
    HANDLE h_file = 0;

    if (NtCreateFile_raw((uint64_t)&h_file, 0x40000000u, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0x80, 0, 5, 0, 0, 0) != 0 || !h_file) {
        fail_and_exit(h_out, "NtCreateFile failed!", 6);
    }
    const char payload[] = "winDroid-NT-VFS-OK";
    NtWriteFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)payload, 18, 0, 0, 0, 0);
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    static uint16_t nt_file_upper[] = {
        '\\','?','?','\\','C',':','\\','W','I','N','D','R','O','I','D','_','T','E','S','T','.','T','X','T', 0
    };
    UNICODE_STRING ustr_upper = { 24 * 2, 25 * 2, 0, nt_file_upper };
    oa.ObjectName = &ustr_upper;
    h_file = 0;
    if (NtOpenFile_raw((uint64_t)&h_file, 0x80000000u, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0, 0, 0, 0, 0, 0) != 0 || !h_file) {
        fail_and_exit(h_out, "NtOpenFile(CI) failed!", 8);
    }
    char readbuf[32] = {0};
    NtReadFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)readbuf, 18, 0, 0, 0, 0);
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 18; ++i) {
        if (readbuf[i] != payload[i]) fail_and_exit(h_out, "NtReadFile mismatch!", 10);
    }
    print_stdout(h_out, "[PASS] NtCreateFile / NtWriteFile / NtOpenFile(CI) / NtReadFile verified\n");

    uint64_t sys_time = 0, qpc = 0, qpf = 0;
    if (NtQuerySystemTime_raw((uint64_t)&sys_time, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !sys_time) {
        fail_and_exit(h_out, "NtQuerySystemTime failed!", 11);
    }
    if (NtQueryPerformanceCounter_raw((uint64_t)&qpc, (uint64_t)&qpf, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || qpf != 10000000ULL) {
        fail_and_exit(h_out, "NtQueryPerformanceCounter failed!", 12);
    }
    uint16_t cpy = *(const volatile uint16_t*)(kusd + 0x2D6);
    uint64_t kusd_qpf = *(const volatile uint64_t*)(kusd + 0x300);
    if (cpy == 0 || kusd_qpf != 10000000ULL) {
        fail_and_exit(h_out, "KUSER_SHARED_DATA CyclesPerYield/QpcFrequency mismatch!", 67);
    }
    if (NtSetInformationVirtualMemory_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtSetInformationVirtualMemory failed!", 68);
    }
    print_stdout(h_out, "[PASS] NtQuerySystemTime & NtQueryPerformanceCounter & KUSER_SHARED_DATA verified\n");

    static uint16_t dll_path[] = {
        '\\','?','?','\\','C',':','\\','t','e','s','t','_','d','l','l','.','d','l','l', 0
    };
    UNICODE_STRING ustr_dll = { 19 * 2, 20 * 2, 0, dll_path };
    oa.ObjectName = &ustr_dll;
    HANDLE h_dll_file = 0;
    if (NtOpenFile_raw((uint64_t)&h_dll_file, 0x80000000u, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0, 0, 0, 0, 0, 0) != 0 || !h_dll_file) {
        fail_and_exit(h_out, "NtOpenFile(test_dll.dll) failed!", 13);
    }
    HANDLE h_sec = 0;
    if (NtCreateSection_raw((uint64_t)&h_sec, 0x000F001Fu, 0, 0, 0x10 /*PAGE_EXECUTE*/,
        0x01000000u /*SEC_IMAGE*/, h_dll_file, 0, 0, 0, 0) != 0 || !h_sec) {
        fail_and_exit(h_out, "NtCreateSection(SEC_IMAGE) failed!", 14);
    }
    uint64_t dll_base = 0;
    SIZE_T dll_view = 0;
    if (NtMapViewOfSection_raw(h_sec, (uint64_t)-1LL, (uint64_t)&dll_base, 0, 0, 0,
        (uint64_t)&dll_view, 2, 0, 0x20, 0) != 0 || !dll_base) {
        fail_and_exit(h_out, "NtMapViewOfSection(SEC_IMAGE) failed!", 15);
    }
    uint64_t dll_base2 = 0;
    SIZE_T dll_view2 = 0;
    if (NtMapViewOfSection_raw(h_sec, (uint64_t)-1LL, (uint64_t)&dll_base2, 0, 0, 0,
        (uint64_t)&dll_view2, 2, 0, 0x20, 0) != 0 || !dll_base2) {
        fail_and_exit(h_out, "NtMapViewOfSection(second view) failed!", 44);
    }
    if (NtAreMappedFilesTheSame_raw(dll_base, dll_base2, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtAreMappedFilesTheSame(same file) failed!", 45);
    }
    if ((uint32_t)NtAreMappedFilesTheSame_raw(dll_base, (uint64_t)&NtProcessStartup,
        0, 0, 0, 0, 0, 0, 0, 0, 0) != 0xC00000D4u) {
        fail_and_exit(h_out, "NtAreMappedFilesTheSame(diff file) mismatch!", 46);
    }
    NtUnmapViewOfSection_raw((uint64_t)-1LL, dll_base2, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (NtAreMappedFilesTheSame_raw(dll_base, dll_base2, 0, 0, 0, 0, 0, 0, 0, 0, 0) == 0) {
        fail_and_exit(h_out, "NtAreMappedFilesTheSame(unmapped) unexpectedly succeeded!", 47);
    }
    print_stdout(h_out, "[PASS] NtAreMappedFilesTheSame verified\n");
    NtClose_raw(h_sec, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(h_dll_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    HANDLE h_iocp = 0, h_wf = 0;
    if (NtCreateIoCompletion_raw((uint64_t)&h_iocp, 0x1F0003u, 0, 1,
        0, 0, 0, 0, 0, 0, 0) != 0 || !h_iocp) {
        fail_and_exit(h_out, "NtCreateIoCompletion failed!", 48);
    }
    if (NtCreateWorkerFactory_raw((uint64_t)&h_wf, 0xF00FFu, 0, h_iocp, (uint64_t)-1LL,
        (uint64_t)&wf_worker_entry, 0x57464F4BULL, 1, 0x10000, 0x4000, 0) != 0 || !h_wf) {
        fail_and_exit(h_out, "NtCreateWorkerFactory failed!", 49);
    }
    g_wf_handle = h_wf;
    if (NtReleaseWorkerFactoryWorker_raw(h_wf, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtReleaseWorkerFactoryWorker failed!", 50);
    }
    int64_t wait_1ms = -10000;
    for (int i = 0; i < 500 && g_wf_ready < 1 && !g_wf_done; ++i) {
        NtDelayExecution_raw(0, (uint64_t)&wait_1ms, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if (g_wf_ready < 1 || g_wf_err) {
        fail_and_exit(h_out, "WorkerFactory thread did not start!", 51);
    }
    PROCESS_TLS_INFO_2 tls_req = {0};
    tls_req.OperationType = 1;
    tls_req.ThreadDataCount = 2;
    tls_req.TlsIndex = 0;
    tls_req.ThreadData[0].TlsData = (uint64_t)g_tls_vec_main;
    tls_req.ThreadData[1].TlsData = (uint64_t)g_tls_vec_worker;
    if (NtSetInformationProcess_raw((uint64_t)-1LL, 0x23, (uint64_t)&tls_req,
        sizeof(tls_req), 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "ProcessTlsInformation failed!", 52);
    }
    if (*(volatile uint64_t*)(teb + 0x58) != (uint64_t)g_tls_vec_main) {
        fail_and_exit(h_out, "Main TEB TLS vector not updated!", 53);
    }
    g_wf_tls_go = 1;
    if (NtSetIoCompletion_raw(h_iocp, 0x11223344ULL, 0x55667788ULL, 0, 42,
        0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtSetIoCompletion failed!", 54);
    }
    for (int i = 0; i < 500 && g_wf_ready < 2 && !g_wf_done; ++i) {
        NtDelayExecution_raw(0, (uint64_t)&wait_1ms, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    ULONG pending = 0;
    NtShutdownWorkerFactory_raw(h_wf, (uint64_t)&pending, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 500 && !g_wf_done; ++i) {
        NtDelayExecution_raw(0, (uint64_t)&wait_1ms, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if (!g_wf_done || g_wf_err) {
        fail_and_exit(h_out, "WorkerFactory IOCP / TLS / Shutdown check failed!", 55);
    }
    NtClose_raw(h_wf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(h_iocp, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(h_out, "[PASS] WorkerFactory + multi-thread ProcessTlsInformation verified\n");

    typedef uint32_t (*DllPingFn)(HANDLE);
    DllPingFn ping = (DllPingFn)find_export_in_pe((uint8_t*)dll_base, "DllTestPing");
    if (!ping || ping(h_out) != 0x1337C0DEu) {
        fail_and_exit(h_out, "Dynamic test_dll.dll!DllTestPing failed!", 16);
    }

    static uint16_t reg_key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\','S','y','s','t','e','m',
        '\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t',
        '\\','C','o','n','t','r','o','l','\\','s','e','s','s','i','o','n',' ','M','a','n','a','g','e','r', 0
    };
    UNICODE_STRING ustr_key = { 66 * 2, 67 * 2, 0, reg_key_path };
    OBJECT_ATTRIBUTES oa_key = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &ustr_key, 0x40, 0, 0, 0 };
    HANDLE h_key = 0;
    if (NtOpenKey_raw((uint64_t)&h_key, 0x20019u, (uint64_t)&oa_key, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_key) {
        fail_and_exit(h_out, "NtOpenKey(regf CurrentControlSet) failed!", 17);
    }
    uint16_t key_info[32];
    ULONG key_len = 0;
    if (NtQueryKey_raw(h_key, 0, (uint64_t)key_info, sizeof(key_info), (uint64_t)&key_len,
            0, 0, 0, 0, 0, 0) != 0 || key_len != 46 || key_info[6] != 30 ||
        key_info[8] != 'S' || key_info[16] != 'M') {
        fail_and_exit(h_out, "KeyBasicInformation lost the stored name", 42);
    }
    static uint16_t reg_val_name[] = {
        'W','i','n','D','r','o','i','d','M','a','g','i','c', 0
    };
    UNICODE_STRING ustr_val = { 13 * 2, 14 * 2, 0, reg_val_name };
    uint8_t kv_small[12];
    for (int i = 0; i < 12; ++i) kv_small[i] = 0xAAu;
    ULONG kv_small_len = 0;
    if ((uint32_t)NtQueryValueKey_raw(h_key, (uint64_t)&ustr_val, 2,
        (uint64_t)kv_small, sizeof(kv_small), (uint64_t)&kv_small_len,
        0, 0, 0, 0, 0) != 0x80000005u || kv_small_len != 16 ||
        *(uint32_t*)(kv_small + 4) != 4 || *(uint32_t*)(kv_small + 8) != 4) {
        fail_and_exit(h_out, "NtQueryValueKey overflow header mismatch!", 56);
    }
    uint8_t kv_buf[32] = {0};
    ULONG kv_len = 0;
    if (NtQueryValueKey_raw(h_key, (uint64_t)&ustr_val, 2,
        (uint64_t)kv_buf, sizeof(kv_buf), (uint64_t)&kv_len,
        0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtQueryValueKey failed!", 18);
    }
    NtClose_raw(h_key, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    uint32_t reg_type = *(uint32_t*)(kv_buf + 4);
    uint32_t reg_magic = *(uint32_t*)(kv_buf + 12);
    if (reg_type != 4 /*REG_DWORD*/ || reg_magic != 0x20261214u) {
        fail_and_exit(h_out, "NtQueryValueKey DWORD mismatch!", 19);
    }
    print_stdout(h_out, "[PASS] regf Registry Hive (CurrentControlSet -> WinDroidMagic + overflow) verified\n");

    static uint16_t ev_max_name[] = {
        '\\','K','e','r','n','e','l','O','b','j','e','c','t','s','\\',
        'M','a','x','i','m','u','m','C','o','m','m','i','t','C','o','n','d','i','t','i','o','n', 0
    };
    UNICODE_STRING us_ev_max = { 37 * 2, 38 * 2, 0, ev_max_name };
    OBJECT_ATTRIBUTES oa_ev = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &us_ev_max, 0x40, 0, 0, 0 };
    HANDLE h_ev_max = 0;
    int64_t zero_to = 0;
    if (NtOpenEvent_raw((uint64_t)&h_ev_max, 0x100001u, (uint64_t)&oa_ev,
        0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_ev_max ||
        (uint32_t)NtWaitForSingleObject_raw(h_ev_max, 0, (uint64_t)&zero_to,
            0, 0, 0, 0, 0, 0, 0, 0) != 0x00000102u) {
        fail_and_exit(h_out, "KernelObjects MaximumCommitCondition check failed!", 57);
    }
    uint8_t obj_flags[4] = {0xFF, 0xFF, 0, 0};
    ULONG obj_ret = 0;
    if (NtQueryObject_raw(h_ev_max, 4, (uint64_t)obj_flags, 2, (uint64_t)&obj_ret,
        0, 0, 0, 0, 0, 0) != 0 || obj_ret != 2 || obj_flags[0] != 0 || obj_flags[1] != 0) {
        fail_and_exit(h_out, "NtQueryObject(HandleFlag) failed!", 58);
    }
    NtClose_raw(h_ev_max, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    HANDLE h_resv = 0;
    if (NtAllocateReserveObject_raw((uint64_t)&h_resv, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_resv) {
        fail_and_exit(h_out, "NtAllocateReserveObject failed!", 59);
    }
    NtClose_raw(h_resv, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    uint8_t tok_stats[64] = {0};
    ULONG tok_ret = 0;
    if (NtQueryInformationToken_raw((uint64_t)-4LL, 10, (uint64_t)tok_stats, 56,
        (uint64_t)&tok_ret, 0, 0, 0, 0, 0, 0) != 0 || tok_ret != 56) {
        fail_and_exit(h_out, "NtQueryInformationToken(TokenStatistics) failed!", 60);
    }

    uint32_t fc_in[2] = { 0u, 42537950u };
    uint32_t fc_out[6] = {0};
    ULONG fc_ret = 0;
    if (NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0 ||
        fc_out[2] != 42537950u || ((fc_out[3] >> 4) & 3u) != 1u) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(42537950) failed!", 61);
    }
    fc_in[1] = 0x12345678u;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000225u) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(unknown) mismatch!", 62);
    }

    static uint16_t cm_name[] = {
        '\\','B','a','s','e','N','a','m','e','d','O','b','j','e','c','t','s','\\',
        'C','o','r','e','M','e','s','s','a','g','i','n','g','R','e','g','i','s','t','r','a','r', 0
    };
    UNICODE_STRING us_cm = { 40 * 2, 41 * 2, 0, cm_name };
    OBJECT_ATTRIBUTES oa_cm = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &us_cm, 0x40, 0, 0, 0 };
    HANDLE h_cm = 0;
    if (NtAlpcConnectPortEx_raw((uint64_t)&h_cm, (uint64_t)&oa_cm, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_cm) {
        fail_and_exit(h_out, "NtAlpcConnectPortEx(CoreMessagingRegistrar) failed!", 63);
    }
    uint8_t cm_req[0x60] = {0};
    uint8_t cm_rep1[0x100] = {0}, cm_rep2[0x100] = {0};
    SIZE_T rlen1 = sizeof(cm_rep1), rlen2 = sizeof(cm_rep2);
    *(uint16_t*)(cm_req + 2) = 0x58;
    *(uint16_t*)(cm_req + 0x56) = 17;
    if (NtAlpcSendWaitReceivePort_raw(h_cm, 0, (uint64_t)cm_req, 0, (uint64_t)cm_rep1,
        (uint64_t)&rlen1, 0, 0, 0, 0, 0) != 0 || rlen1 != 0x88 ||
        *(uint16_t*)(cm_rep1 + 0x56) != 4) {
        fail_and_exit(h_out, "CoreMessagingRegistrar rep_method 4 mismatch!", 64);
    }
    *(uint16_t*)(cm_req + 0x56) = 23;
    if (NtAlpcSendWaitReceivePort_raw(h_cm, 0, (uint64_t)cm_req, 0, (uint64_t)cm_rep2,
        (uint64_t)&rlen2, 0, 0, 0, 0, 0) != 0 || rlen2 != 0x8C ||
        *(uint16_t*)(cm_rep2 + 0x56) != 29 ||
        *(uint32_t*)(cm_rep1 + 0x84) == *(uint32_t*)(cm_rep2 + 0x64)) {
        fail_and_exit(h_out, "CoreMessagingRegistrar rep_method 29 / unique id mismatch!", 65);
    }
    uint8_t cm_rep3[0x100] = {0};
    SIZE_T rlen3 = sizeof(cm_rep3);
    *(uint16_t*)(cm_req + 0x56) = 20;
    if (NtAlpcSendWaitReceivePort_raw(h_cm, 0, (uint64_t)cm_req, 0, (uint64_t)cm_rep3,
        (uint64_t)&rlen3, 0, 0, 0, 0, 0) != 0 || rlen3 != 0x7C ||
        *(uint16_t*)(cm_rep3 + 0x56) != 26 ||
        *(uint32_t*)(cm_rep3 + 0x64) == 0 || *(uint32_t*)(cm_rep3 + 0x6C) == 0) {
        fail_and_exit(h_out, "CoreMessagingRegistrar rep_method 26 mismatch!", 69);
    }
    NtClose_raw(h_cm, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE h_srv_port = 0;
    if (NtAlpcCreatePort_raw((uint64_t)&h_srv_port, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_srv_port ||
        NtAlpcSetInformation_raw(h_srv_port, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "NtAlpcCreatePort / NtAlpcSetInformation failed!", 66);
    }
    NtClose_raw(h_srv_port, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(h_out, "[PASS] KernelObjects, NtQueryObject, ReserveObject, TokenStats, FeatureCfg, CoreMsg ALPC verified\n");

    static ARM64_CONTEXT next_ctx;
    uint64_t cur_sp = 0;
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
    next_ctx.ContextFlags = 0x00400003u;
    next_ctx.X[0] = 0xCAFEBABE12345678ULL;
    next_ctx.X[18] = (uint64_t)teb;
    next_ctx.Sp = (cur_sp - 128) & ~0xFULL;
    next_ctx.Pc = (uint64_t)&after_nt_continue;

    NtContinue_raw((uint64_t)&next_ctx, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    fail_and_exit(h_out, "NtContinue unexpectedly returned!", 21);
}
