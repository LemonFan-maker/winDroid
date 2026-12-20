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
DEFINE_NT_SYSCALL(NtReleaseSemaphore_raw, 0x000A)
DEFINE_NT_SYSCALL(NtSetEvent_raw, 0x000E)
DEFINE_NT_SYSCALL(NtClose_raw, 0x000F)
DEFINE_NT_SYSCALL(NtQueryObject_raw, 0x0010)
DEFINE_NT_SYSCALL(NtQueryInformationFile_raw, 0x0011)
DEFINE_NT_SYSCALL(NtOpenKey_raw, 0x0012)
DEFINE_NT_SYSCALL(NtQueryKey_raw, 0x0016)
DEFINE_NT_SYSCALL(NtQueryValueKey_raw, 0x0017)
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtQueryInformationProcess_raw, 0x0019)
DEFINE_NT_SYSCALL(NtSetInformationProcess_raw, 0x001C)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtQueryInformationToken_raw, 0x0021)
DEFINE_NT_SYSCALL(NtSetInformationFile_raw, 0x0027)
DEFINE_NT_SYSCALL(NtMapViewOfSection_raw, 0x0028)
DEFINE_NT_SYSCALL(NtUnmapViewOfSection_raw, 0x002A)
DEFINE_NT_SYSCALL(NtFlushVirtualMemory_raw, 0x00F4)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtOpenProcessTokenEx_raw, 0x0030)
DEFINE_NT_SYSCALL(NtQueryPerformanceCounter_raw, 0x0031)
DEFINE_NT_SYSCALL(NtOpenFile_raw, 0x0033)
DEFINE_NT_SYSCALL(NtDelayExecution_raw, 0x0034)
DEFINE_NT_SYSCALL(NtQuerySystemInformation_raw, 0x0036)
DEFINE_NT_SYSCALL(NtFsControlFile_raw, 0x0039)
DEFINE_NT_SYSCALL(NtDuplicateObject_raw, 0x003C)
DEFINE_NT_SYSCALL(NtOpenEvent_raw, 0x0040)
DEFINE_NT_SYSCALL(NtContinue_raw, 0x0043)
DEFINE_NT_SYSCALL(NtCreateEvent_raw, 0x0048)
DEFINE_NT_SYSCALL(NtCreateSection_raw, 0x004A)
DEFINE_NT_SYSCALL(NtTerminateThread_raw, 0x0053)
DEFINE_NT_SYSCALL(NtCreateFile_raw, 0x0055)
DEFINE_NT_SYSCALL(NtQuerySystemTime_raw, 0x005A)
DEFINE_NT_SYSCALL(NtWaitForMultipleObjects_raw, 0x005B)
DEFINE_NT_SYSCALL(NtAllocateReserveObject_raw, 0x0074)
DEFINE_NT_SYSCALL(NtAlpcConnectPortEx_raw, 0x007C)
DEFINE_NT_SYSCALL(NtAlpcCreatePort_raw, 0x007D)
DEFINE_NT_SYSCALL(NtAlpcConnectPort_raw, 0x007E)
DEFINE_NT_SYSCALL(NtAlpcSendWaitReceivePort_raw, 0x008A)
DEFINE_NT_SYSCALL(NtAlpcSetInformation_raw, 0x008F)
DEFINE_NT_SYSCALL(NtAreMappedFilesTheSame_raw, 0x0090)
DEFINE_NT_SYSCALL(NtCreateIoCompletion_raw, 0x00B2)
DEFINE_NT_SYSCALL(NtCreateSemaphore_raw, 0x00C2)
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

static void check_file_sharing(HANDLE out, OBJECT_ATTRIBUTES* oa) {
    const ULONG conflict = 0xc0000043u;
    IO_STATUS_BLOCK iosb = {0};
    HANDLE file = 0;
    HANDLE duplicate = 0;
    HANDLE other = 0;
    if (NtCreateFile_raw((uint64_t)&file, 0xc0100080u, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 0, 1, 0, 0, 0) ||
        NtDuplicateObject_raw((uint64_t)-1, file, (uint64_t)-1, (uint64_t)&duplicate,
            0, 0, 2, 0, 0, 0, 0)) {
        fail_and_exit(out, "Exclusive open or duplicate failed", 110);
    }
    NtClose_raw(file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if ((ULONG)NtOpenFile_raw((uint64_t)&other, 0x10080, (uint64_t)oa, (uint64_t)&iosb,
            7, 0, 0, 0, 0, 0, 0) != conflict || other ||
        (ULONG)NtCreateFile_raw((uint64_t)&other, 0x40000000u, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 7, 5, 0, 0, 0) != conflict || other ||
        (ULONG)NtCreateFile_raw((uint64_t)&other, 0x10000, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 7, 0, 0, 0, 0) != conflict || other ||
        (ULONG)NtOpenFile_raw((uint64_t)&other, 1, (uint64_t)oa, (uint64_t)&iosb,
            7, 0, 0, 0, 0, 0, 0) != conflict || other) {
        fail_and_exit(out, "Exclusive file allowed delete, overwrite or read", 111);
    }
    static const ULONG metadata[] = {0x80, 0x100000};
    for (int i = 0; i < 2; ++i) {
        if (NtOpenFile_raw((uint64_t)&other, metadata[i], (uint64_t)oa, (uint64_t)&iosb,
                0, 0, 0, 0, 0, 0, 0)) {
            fail_and_exit(out, "Metadata-only open was blocked", 112);
        }
        NtClose_raw(other, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    NtClose_raw(duplicate, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    static const ULONG modes[] = {1, 2, 0x10000};
    for (int i = 0; i < 3; ++i) {
        if (NtOpenFile_raw((uint64_t)&file, modes[i], (uint64_t)oa, (uint64_t)&iosb,
                7, 0, 0, 0, 0, 0, 0) ||
            (ULONG)NtCreateFile_raw((uint64_t)&other, 1, (uint64_t)oa, (uint64_t)&iosb,
                0, 0, 7 ^ (1u << i), 1, 0, 0, 0) != conflict) {
            fail_and_exit(out, "File share check ignored existing access", 113);
        }
        NtClose_raw(file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if ((ULONG)NtCreateFile_raw((uint64_t)&other, 2, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 7, 0, 0, 0, 0) != 0xc0000022u ||
        (ULONG)NtCreateFile_raw((uint64_t)&other, 0x10000, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 7, 0, 0, 0, 0) != 0xc00000bbu ||
        (ULONG)NtCreateFile_raw((uint64_t)&other, 4, (uint64_t)oa, (uint64_t)&iosb,
            0, 0, 7, 4, 0, 0, 0) != 0xc0000022u) {
        fail_and_exit(out, "Supersede or overwrite access mismatch", 114);
    }
    print_stdout(out, "[PASS] File sharing and duplicate lifetime verified\n");
}

static HANDLE rename_open(HANDLE out, uint16_t* path, ULONG access, ULONG share,
    ULONG disp, ULONG expected) {
    USHORT length = 0;
    while (path[length / 2]) length += 2;
    UNICODE_STRING name = {length, length, 0, path};
    OBJECT_ATTRIBUTES oa = {sizeof(oa), 0, 0, &name, 0x40, 0, 0, 0};
    IO_STATUS_BLOCK iosb = {0};
    HANDLE file = 0;
    ULONG st = NtCreateFile_raw((uint64_t)&file, access, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0x80, share, disp, 0, 0, 0);
    if (st != expected || (!st && !file)) fail_and_exit(out, "Rename open mismatch", 131);
    return file;
}

static void rename_check(HANDLE out, uint16_t* path, char expected) {
    HANDLE file = rename_open(out, path, 1, 7, 1, 0);
    IO_STATUS_BLOCK iosb = {0};
    char byte = 0;
    if (NtReadFile_raw(file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)&byte, 1, 0, 0, 0, 0) ||
        byte != expected) fail_and_exit(out, "Rename contents changed", 132);
    NtClose_raw(file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

static ULONG rename_to(HANDLE file, uint16_t* path, ULONG flags) {
    static struct {
        ULONG flags;
        ULONG pad;
        HANDLE root;
        ULONG length;
        uint16_t name[48];
    } info;
    info.flags = flags;
    ULONG count = 0;
    while (path[count]) {
        info.name[count] = path[count];
        ++count;
    }
    info.length = count * 2;
    IO_STATUS_BLOCK iosb = {0};
    iosb.Information = 123;
    ULONG st = NtSetInformationFile_raw(file, (uint64_t)&iosb, (uint64_t)&info,
        24 + info.length, 65, 0, 0, 0, 0, 0, 0);
    if (!st && (iosb.Status || iosb.Information)) return 1;
    return st;
}

static void check_file_rename(HANDLE out) {
    static uint16_t src[] = u"\\??\\C:\\wd-stage.tmp";
    static uint16_t dst[] = u"\\??\\C:\\wd-result.dat";
    static uint16_t tmp[] = u"\\??\\C:\\wd-next.tmp";
    static uint16_t bad[] = u"\\??\\C:\\..\\wd-bad.tmp";
    IO_STATUS_BLOCK iosb = {0};
    HANDLE file = rename_open(out, src, 0x10003, 7, 5, 0);
    HANDLE held = rename_open(out, dst, 3, 3, 5, 0);
    if (NtWriteFile_raw(file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)"a", 1, 0, 0, 0, 0) ||
        NtWriteFile_raw(held, 0, 0, 0, (uint64_t)&iosb, (uint64_t)"b", 1, 0, 0, 0, 0))
        fail_and_exit(out, "Rename setup failed", 133);
    if (rename_to(file, dst, 5) != 0xc0000043u)
        fail_and_exit(out, "Rename ignored sharing", 134);
    NtClose_raw(held, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    held = rename_open(out, dst, 0x80, 7, 1, 0);
    if (rename_to(file, dst, 5) != 0xc0000043u)
        fail_and_exit(out, "Rename replaced open target", 139);
    NtClose_raw(held, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    HANDLE limited = 0;
    if (NtDuplicateObject_raw(-1, file, -1, (uint64_t)&limited, 1, 0, 0, 0, 0, 0, 0) ||
        rename_to(limited, dst, 5) != 0xc0000022u ||
        rename_to(file, dst, 2) != 0xc00000bbu ||
        rename_to(file, dst, 0x80000001u) != 0xc00000bbu ||
        rename_to(file, dst, 0) != 0xc0000035u ||
        !rename_to(file, bad, 5))
        fail_and_exit(out, "Rename accepted invalid request", 135);
    NtClose_raw(limited, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    rename_check(out, src, 'a');
    rename_check(out, dst, 'b');
    HANDLE alias = rename_open(out, src, 0x80, 7, 1, 0);
    if (rename_to(file, tmp, 0)) fail_and_exit(out, "Rename to new file failed", 136);
    rename_open(out, src, 1, 7, 1, 0xc0000034u);
    rename_check(out, tmp, 'a');
    if (rename_to(file, src, 5)) fail_and_exit(out, "Rename publish failed", 142);
    rename_open(out, tmp, 1, 7, 1, 0xc0000034u);
    rename_check(out, src, 'a');
    if (rename_to(file, dst, 5)) fail_and_exit(out, "Rename replace failed", 137);
    rename_open(out, src, 1, 7, 1, 0xc0000034u);
    rename_check(out, dst, 'a');
    struct { ULONG size; uint16_t name[32]; } actual;
    if (NtQueryInformationFile_raw(alias, (uint64_t)&iosb, (uint64_t)&actual,
            sizeof(actual), 9, 0, 0, 0, 0, 0, 0) || actual.size != sizeof(dst) - 14)
        fail_and_exit(out, "Renamed handle name length", 140);
    for (ULONG i = 0; i < actual.size / 2; ++i) {
        if (actual.name[i] != dst[6 + i]) fail_and_exit(out, "Renamed handle name", 141);
    }
    NtClose_raw(alias, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    ULONG remove = 3;
    if (NtSetInformationFile_raw(file, (uint64_t)&iosb, (uint64_t)&remove, 4, 64,
            0, 0, 0, 0, 0, 0)) fail_and_exit(out, "Renamed handle unlink failed", 138);
    NtClose_raw(file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    rename_open(out, dst, 1, 7, 1, 0xc0000034u);
    print_stdout(out, "[PASS] FileRenameInformationEx rename and replace verified\n");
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

static NTSTATUS wait_pair(HANDLE* events, ULONG mode, int64_t timeout) {
    return NtWaitForMultipleObjects_raw(2, (uint64_t)events, mode, 0,
        (uint64_t)&timeout, 0, 0, 0, 0, 0, 0);
}

static void test_event_waits(HANDLE out) {
    HANDLE events[2] = {0};
    for (int i = 0; i < 2; ++i) {
        if (NtCreateEvent_raw((uint64_t)&events[i], 0x1f0003, 0, 1, 0, 0, 0, 0, 0, 0, 0))
            fail_and_exit(out, "Create auto-reset event", 120);
    }
    if (wait_pair(events, 1, 0) != 0x102 || wait_pair(events, 0, -20000) != 0x102)
        fail_and_exit(out, "Unsignaled event wait did not time out", 116);
    if (NtSetEvent_raw(events[1], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        || wait_pair(events, 0, 0) != 0x102 || wait_pair(events, 1, 0) != 1
        || wait_pair(events, 1, 0) != 0x102)
        fail_and_exit(out, "WaitAll consumed a partial signal", 117);
    for (int i = 0; i < 2; ++i) {
        if (NtSetEvent_raw(events[i], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
            fail_and_exit(out, "Signal auto-reset event", 118);
    }
    if (wait_pair(events, 0, 0) || wait_pair(events, 1, 0) != 0x102)
        fail_and_exit(out, "WaitAll did not reset both events", 119);
    for (int i = 0; i < 2; ++i)
        NtClose_raw(events[i], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(out, "[PASS] Event wait timeout, index and auto-reset\n");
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

    test_event_waits(h_out);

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

    struct {
        ULONG mask;
        uint8_t type[32];
    } drives = {0};
    if ((ULONG)NtQueryInformationProcess_raw((HANDLE)-1, 23, (uint64_t)&drives,
            sizeof(drives) - 1, (uint64_t)&returned, 0, 0, 0, 0, 0, 0) != 0xc0000004u ||
        returned != sizeof(drives) || drives.mask != 0 ||
        (ULONG)NtQueryInformationProcess_raw(h_out, 23, (uint64_t)&drives,
            sizeof(drives), 0, 0, 0, 0, 0, 0, 0) != 0xc0000008u) {
        fail_and_exit(h_out, "ProcessDeviceMap validation failed", 103);
    }
    returned = 0;
    if (NtQueryInformationProcess_raw((HANDLE)-1, 23, (uint64_t)&drives,
            sizeof(drives), (uint64_t)&returned, 0, 0, 0, 0, 0, 0) != 0 ||
        returned != sizeof(drives) || drives.mask != 4) {
        fail_and_exit(h_out, "ProcessDeviceMap drive mask failed", 104);
    }
    for (ULONG i = 0; i < sizeof(drives.type); ++i) {
        if (drives.type[i] != (i == 2 ? 3 : 0)) {
            fail_and_exit(h_out, "ProcessDeviceMap drive type failed", 105);
        }
    }
    print_stdout(h_out, "[PASS] ProcessDeviceMap C: verified\n");

    HANDLE token = 0;
    uint64_t label[4] = {0};
    if (NtOpenProcessTokenEx_raw((uint64_t)-1, 8, 0, (uint64_t)&token, 0, 0, 0, 0, 0, 0, 0) ||
        (uint32_t)NtQueryInformationToken_raw(token, 25, 0, 0, (uint64_t)&returned,
            0, 0, 0, 0, 0, 0) != 0xc0000023u || returned != 28 ||
        NtQueryInformationToken_raw(token, 25, (uint64_t)label, sizeof(label),
            (uint64_t)&returned, 0, 0, 0, 0, 0, 0) || label[0] != (uint64_t)&label[2] ||
        label[1] != 0x60 || label[2] != 0x1000000000000101ULL || label[3] != 0x2000)
        fail_and_exit(h_out, "TokenIntegrityLevel layout mismatch", 43);
    uint64_t token_user[4] = {0};
    if (NtQueryInformationToken_raw(token, 1, (uint64_t)token_user, sizeof(token_user),
            (uint64_t)&returned, 0, 0, 0, 0, 0, 0) || returned != 28 ||
        token_user[0] != (uint64_t)&token_user[2] ||
        token_user[2] != 0x0500000000000101ULL || token_user[3] != 18)
        fail_and_exit(h_out, "TokenUser SID mismatch", 90);
    uint64_t token_data[5] = {0};
    for (ULONG cls = 4; cls <= 6; ++cls) {
        ULONG needed = cls == 6 ? 36 : 20;
        token_data[0] = 1;
        if ((uint32_t)NtQueryInformationToken_raw(token, cls, 0, 0, (uint64_t)&returned,
                0, 0, 0, 0, 0, 0) != 0xc0000023u || returned != needed ||
            (uint32_t)NtQueryInformationToken_raw(token, cls, (uint64_t)token_data,
                needed - 1, (uint64_t)&returned, 0, 0, 0, 0, 0, 0) != 0xc0000023u ||
            returned != needed || token_data[0] != 1)
            fail_and_exit(h_out, "Token defaults size mismatch", 91);
        if (NtQueryInformationToken_raw(token, cls, (uint64_t)token_data, needed,
                (uint64_t)&returned, 0, 0, 0, 0, 0, 0) || returned != needed ||
            token_data[0] != (uint64_t)&token_data[1])
            fail_and_exit(h_out, "Token defaults pointer mismatch", 92);
        if (cls == 6 && (token_data[1] != 0x00000001001c0002ULL ||
            token_data[2] != 0x1000000000140000ULL))
            fail_and_exit(h_out, "TokenDefaultDacl ACE mismatch", 93);
        uint8_t* sid = (uint8_t*)&token_data[cls == 6 ? 3 : 1];
        for (ULONG i = 0; i < 12; ++i) {
            if (sid[i] != ((uint8_t*)&token_user[2])[i])
                fail_and_exit(h_out, "Token defaults SID mismatch", 94);
        }
    }
    if (NtQueryInformationToken_raw((HANDLE)-4, 41, (uint64_t)token_data, 8,
            (uint64_t)&returned, 0, 0, 0, 0, 0, 0) || returned != 8 || token_data[0])
        fail_and_exit(h_out, "TokenProcessTrustLevel mismatch", 95);
    NtClose_raw(token, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if ((uint32_t)NtQueryInformationToken_raw(token, 4, (uint64_t)token_data,
            sizeof(token_data), (uint64_t)&returned, 0, 0, 0, 0, 0, 0) != 0xc0000008u)
        fail_and_exit(h_out, "TokenOwner accepted closed handle", 96);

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
    check_file_sharing(h_out, &oa);
    check_file_rename(h_out);
    h_file = 0;
    if (NtOpenFile_raw((uint64_t)&h_file, 0x80000000u, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0, 0, 0, 0, 0, 0) != 0 || !h_file) {
        fail_and_exit(h_out, "NtOpenFile(CI) failed!", 8);
    }
    char readbuf[32] = {0};
    NtReadFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)readbuf, 18, 0, 0, 0, 0);
    const ULONG unsupported_fsctl = 0x00093ffcu;
    ULONG result = 0x12345678u;
    st = NtFsControlFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, unsupported_fsctl,
        0, 0, (uint64_t)&result, sizeof(result), 0);
    if ((ULONG)st != 0xc0000010u || result != 0x12345678u) {
        fail_and_exit(h_out, "NtFsControlFile unsupported request mismatch!", 70);
    }
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    st = NtFsControlFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, unsupported_fsctl,
        0, 0, 0, 0, 0);
    if ((ULONG)st != 0xc0000008u) {
        fail_and_exit(h_out, "NtFsControlFile closed handle mismatch!", 71);
    }
    print_stdout(h_out, "[PASS] NtFsControlFile unsupported request and closed handle verified\n");
    for (int i = 0; i < 18; ++i) {
        if (readbuf[i] != payload[i]) fail_and_exit(h_out, "NtReadFile mismatch!", 10);
    }
    print_stdout(h_out, "[PASS] NtCreateFile / NtWriteFile / NtOpenFile(CI) / NtReadFile verified\n");

    static uint16_t delete_path[] = {
        '\\','?','?','\\','C',':','\\','p','o','s','i','x','_','d','e','l','e','t','e','.','b','i','n',0
    };
    UNICODE_STRING delete_name = {sizeof(delete_path) - 2, sizeof(delete_path), 0, delete_path};
    oa.ObjectName = &delete_name;
    HANDLE reader = 0;
    HANDLE deleter = 0;
    for (ULONG i = 0; i < 3; ++i) {
        ULONG disp = i == 0 ? 0 : i + 3;
        if (NtCreateFile_raw((uint64_t)&reader, 0xc0010000u, (uint64_t)&oa, (uint64_t)&iosb,
                0, 0x80, 7, disp, 0, 0, 0) || iosb.Information != (i ? 3 : 2)) {
            fail_and_exit(h_out, "Created or overwritten file result mismatch", 115);
        }
        NtClose_raw(reader, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
    if (NtCreateFile_raw((uint64_t)&reader, 0xc0000000u, (uint64_t)&oa, (uint64_t)&iosb,
            0, 0x80, 7, 1, 0, 0, 0) != 0 || iosb.Information != 1 ||
        NtWriteFile_raw(reader, 0, 0, 0, (uint64_t)&iosb, (uint64_t)payload, 18, 0, 0, 0, 0) != 0 ||
        NtOpenFile_raw((uint64_t)&deleter, 0x00010000u, (uint64_t)&oa, (uint64_t)&iosb,
            7, 0, 0, 0, 0, 0, 0) != 0) {
        fail_and_exit(h_out, "FileDispositionInformationEx setup failed!", 81);
    }
    ULONG delete_flags = 3;
    if ((ULONG)NtSetInformationFile_raw(reader, (uint64_t)&iosb, (uint64_t)&delete_flags,
            sizeof(delete_flags), 64, 0, 0, 0, 0, 0, 0) != 0xc0000022u ||
        NtSetInformationFile_raw(deleter, (uint64_t)&iosb, (uint64_t)&delete_flags,
            sizeof(delete_flags), 64, 0, 0, 0, 0, 0, 0) != 0 || iosb.Status != 0) {
        fail_and_exit(h_out, "FileDispositionInformationEx access or delete mismatch!", 82);
    }
    HANDLE reopened = 0;
    if ((ULONG)NtOpenFile_raw((uint64_t)&reopened, 0x80000000u, (uint64_t)&oa, (uint64_t)&iosb,
            7, 0, 0, 0, 0, 0, 0) != 0xc0000034u) {
        fail_and_exit(h_out, "Deleted file still has a pathname!", 83);
    }
    int64_t start = 0;
    char after_delete = 0;
    if (NtReadFile_raw(reader, 0, 0, 0, (uint64_t)&iosb, (uint64_t)&after_delete,
            1, (uint64_t)&start, 0, 0, 0) != 0 || after_delete != payload[0]) {
        fail_and_exit(h_out, "POSIX deletion broke an existing handle!", 84);
    }
    NtClose_raw(deleter, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(reader, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(h_out, "[PASS] FileDispositionInformationEx POSIX deletion verified\n");

    static uint16_t section_path[] = {
        '\\','?','?','\\','C',':','\\','s','e','c','t','i','o','n','_','e','o','f','.','b','i','n',0
    };
    UNICODE_STRING section_name = {sizeof(section_path) - 2, sizeof(section_path), 0, section_path};
    oa.ObjectName = &section_name;
    h_file = 0;
    if (NtCreateFile_raw((uint64_t)&h_file, 0xc0000000u, (uint64_t)&oa, (uint64_t)&iosb,
        0, 0x80, 0, 5, 0, 0, 0) != 0 || !h_file) {
        fail_and_exit(h_out, "Section test file creation failed", 72);
    }
    HANDLE data_section = 0;
    uint64_t capacity = 65536;
    if ((ULONG)NtCreateSection_raw((uint64_t)&data_section, 7, 0, 0,
        2, 0x08000000, h_file, 0, 0, 0, 0) != 0xc000011eu || data_section ||
        (ULONG)NtCreateSection_raw((uint64_t)&data_section, 7, 0, (uint64_t)&capacity,
        2, 0x08000000, h_file, 0, 0, 0, 0) != 0xc0000040u || data_section) {
        fail_and_exit(h_out, "Empty read-only section was accepted", 73);
    }
    if (NtCreateSection_raw((uint64_t)&data_section, 7, 0, (uint64_t)&capacity,
        4, 0x08000000, h_file, 0, 0, 0, 0) != 0 || !data_section) {
        fail_and_exit(h_out, "Writable section did not extend empty file", 74);
    }
    uint64_t mapped_base = 0;
    SIZE_T mapped_size = capacity * 2;
    if ((ULONG)NtMapViewOfSection_raw(data_section, (uint64_t)-1, (uint64_t)&mapped_base,
        0, 0, 0, (uint64_t)&mapped_size, 1, 0, 2, 0) != 0xc000001fu ||
        mapped_base || mapped_size != capacity * 2) {
        fail_and_exit(h_out, "Section accepted a view past its end", 75);
    }
    mapped_size = 0;
    if (NtMapViewOfSection_raw(data_section, (uint64_t)-1, (uint64_t)&mapped_base,
        0, 0, 0, (uint64_t)&mapped_size, 1, 0, 2, 0) != 0 ||
        !mapped_base || mapped_size != capacity ||
        *(const volatile uint8_t*)mapped_base != 0 ||
        *(const volatile uint8_t*)(mapped_base + capacity - 1) != 0) {
        fail_and_exit(h_out, "Backed section view could not be read", 76);
    }
    NtUnmapViewOfSection_raw((uint64_t)-1, mapped_base, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    mapped_base = 0;
    mapped_size = 0;
    if (NtMapViewOfSection_raw(data_section, (uint64_t)-1, (uint64_t)&mapped_base,
            0, 0, 0, (uint64_t)&mapped_size, 1, 0, 4, 0) != 0 || !mapped_base) {
        fail_and_exit(h_out, "Section write mapping failed", 85);
    }
    *(volatile uint8_t*)(mapped_base + 1) = 0x5a;
    uint64_t flush_base = mapped_base + 1;
    SIZE_T flush_size = mapped_size;
    if ((ULONG)NtFlushVirtualMemory_raw((uint64_t)-1, (uint64_t)&flush_base, (uint64_t)&flush_size,
            (uint64_t)&iosb, 0, 0, 0, 0, 0, 0, 0) != 0xc000001fu) {
        fail_and_exit(h_out, "Flushed beyond file view", 86);
    }
    flush_size = 0;
    if (NtFlushVirtualMemory_raw((uint64_t)-1, (uint64_t)&flush_base, (uint64_t)&flush_size,
            (uint64_t)&iosb, 0, 0, 0, 0, 0, 0, 0) != 0 || iosb.Status != 0 ||
        flush_base != mapped_base || flush_size != mapped_size) {
        fail_and_exit(h_out, "File view flush failed", 87);
    }
    NtUnmapViewOfSection_raw((uint64_t)-1, mapped_base, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if ((ULONG)NtFlushVirtualMemory_raw((uint64_t)-1, (uint64_t)&flush_base, (uint64_t)&flush_size,
            (uint64_t)&iosb, 0, 0, 0, 0, 0, 0, 0) != 0xc0000019u) {
        fail_and_exit(h_out, "Flush accepted an unmapped address", 88);
    }
    int64_t byte_one = 1;
    uint8_t flushed_byte = 0;
    if (NtReadFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)&flushed_byte,
            1, (uint64_t)&byte_one, 0, 0, 0) != 0 || flushed_byte != 0x5a) {
        fail_and_exit(h_out, "Flushed byte not in backing file", 89);
    }
    print_stdout(h_out, "[PASS] NtFlushVirtualMemory writes back a mapped file view\n");

    NtClose_raw(data_section, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(h_out, "[PASS] Empty file sections, writable growth and view limits verified\n");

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
    uint32_t tc_mult = *(const volatile uint32_t*)(kusd + 0x004);
    uint64_t intr_ms = (((uint64_t)*(const volatile uint32_t*)(kusd + 0x00C) << 32) |
        *(const volatile uint32_t*)(kusd + 0x008)) / 10000ULL;
    uint64_t tc_raw = ((uint64_t)*(const volatile uint32_t*)(kusd + 0x324) << 32) |
        *(const volatile uint32_t*)(kusd + 0x320);
    uint64_t tc_ms = (tc_raw * (uint64_t)tc_mult) >> 24;
    if (tc_mult != 0x0FA00000u || tc_ms > intr_ms || intr_ms - tc_ms > 20ULL) {
        fail_and_exit(h_out, "KUSER_SHARED_DATA TickCount scale mismatch!", 69);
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

    HANDLE sem = 0;
    int32_t prev = -1;
    if (NtCreateSemaphore_raw((uint64_t)&sem, 0x1f0003, 0, 1, 2, 0, 0, 0, 0, 0, 0) || !sem) {
        fail_and_exit(h_out, "NtCreateSemaphore failed", 106);
    }
    if ((ULONG)NtReleaseSemaphore_raw(sem, 0, (uint64_t)&prev, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc000000du ||
        (ULONG)NtReleaseSemaphore_raw(sem, -1, (uint64_t)&prev, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc000000du ||
        (ULONG)NtReleaseSemaphore_raw(sem, INT32_MAX, (uint64_t)&prev, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc0000047u ||
        prev != -1) {
        fail_and_exit(h_out, "NtReleaseSemaphore invalid count changed output", 107);
    }
    if (NtReleaseSemaphore_raw(sem, 1, (uint64_t)&prev, 0, 0, 0, 0, 0, 0, 0, 0) || prev != 1 ||
        (ULONG)NtReleaseSemaphore_raw(sem, 1, (uint64_t)&prev, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc0000047u ||
        prev != 1) {
        fail_and_exit(h_out, "NtReleaseSemaphore limit mismatch", 108);
    }
    for (int i = 0; i < 3; ++i) {
        if (NtWaitForSingleObject_raw(sem, 0, (uint64_t)&zero_to, 0, 0, 0, 0, 0, 0, 0, 0) !=
            (i < 2 ? 0 : 0x102)) {
            fail_and_exit(h_out, "Semaphore count changed on failure", 109);
        }
    }
    NtClose_raw(sem, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    print_stdout(h_out, "[PASS] NtReleaseSemaphore preserves count and output on failure\n");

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
        fc_ret != 24 || fc_out[0] != 1u || fc_out[1] != 0 ||
        fc_out[2] != 42537950u || fc_out[3] != 0x18u ||
        fc_out[4] != 0 || fc_out[5] != 0) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(42537950) failed!", 61);
    }
    fc_in[1] = 0x12345678u;
    for (int i = 0; i < 6; ++i) fc_out[i] = 0xA5A5A5A5u;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000225u) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(unknown) mismatch!", 62);
    }
    for (int i = 0; i < 6; ++i) {
        if (fc_out[i] != 0xA5A5A5A5u) {
            fail_and_exit(h_out, "SystemFeatureConfigurationInformation(unknown) changed output", 121);
        }
    }
    fc_in[0] = 2u;
    fc_in[1] = 42537950u;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC000000Du) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(bad type) mismatch", 122);
    }
    for (int i = 0; i < 6; ++i) {
        if (fc_out[i] != 0xA5A5A5A5u) {
            fail_and_exit(h_out, "SystemFeatureConfigurationInformation(bad type) changed output", 123);
        }
    }
    fc_in[0] = 0u;
    fc_in[1] = 42537950u;
    fc_ret = 0;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        0, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000004u || fc_ret != 24) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(null out) mismatch", 124);
    }
    fc_ret = 0;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        (uint64_t)fc_out, 23, (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000004u || fc_ret != 24) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(short out) mismatch", 125);
    }
    fc_ret = 0;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, 7,
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000004u || fc_ret != 24) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(short in) mismatch", 126);
    }
    for (int i = 0; i < 6; ++i) fc_out[i] = 0xA5A5A5A5u;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, 1, 8,
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000005u) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(bad in ptr) mismatch", 127);
    }
    for (int i = 0; i < 6; ++i) {
        if (fc_out[i] != 0xA5A5A5A5u) {
            fail_and_exit(h_out, "SystemFeatureConfigurationInformation(bad in ptr) changed output", 128);
        }
    }
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, (uint64_t)fc_in, sizeof(fc_in),
        1, 24, (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000005u) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(bad out ptr) mismatch", 129);
    }
    fc_ret = 0;
    if ((uint32_t)NtQuerySystemInformationEx_raw(0xD2, 0, 8,
        (uint64_t)fc_out, sizeof(fc_out), (uint64_t)&fc_ret, 0, 0, 0, 0, 0) != 0xC0000004u || fc_ret != 24) {
        fail_and_exit(h_out, "SystemFeatureConfigurationInformation(null in) mismatch", 130);
    }

    static uint16_t rpc_path[] = u"\\RPC Control\\epmapper";
    UNICODE_STRING rpc_name = {sizeof(rpc_path) - 2, sizeof(rpc_path), 0, rpc_path};
    OBJECT_ATTRIBUTES rpc_oa = {sizeof(OBJECT_ATTRIBUTES), 0, 0, &rpc_name, 0x40, 0, 0, 0};
    HANDLE rpc = 0;
    if ((uint32_t)NtAlpcConnectPort_raw((uint64_t)&rpc, (uint64_t)&rpc_name,
            0, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc0000034u || rpc ||
        (uint32_t)NtAlpcConnectPortEx_raw((uint64_t)&rpc, (uint64_t)&rpc_oa,
            0, 0, 0, 0, 0, 0, 0, 0, 0) != 0xc0000034u || rpc) {
        fail_and_exit(h_out, "Missing RPC endpoint accepted!", 97);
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
