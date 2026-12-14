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

DEFINE_NT_SYSCALL(NtReadFile_raw, 0x0006)
DEFINE_NT_SYSCALL(NtWriteFile_raw, 0x0008)
DEFINE_NT_SYSCALL(NtClose_raw, 0x000F)
DEFINE_NT_SYSCALL(NtOpenKey_raw, 0x0012)
DEFINE_NT_SYSCALL(NtQueryValueKey_raw, 0x0017)
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtMapViewOfSection_raw, 0x0028)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtQueryPerformanceCounter_raw, 0x0031)
DEFINE_NT_SYSCALL(NtOpenFile_raw, 0x0033)
DEFINE_NT_SYSCALL(NtContinue_raw, 0x0043)
DEFINE_NT_SYSCALL(NtCreateSection_raw, 0x004A)
DEFINE_NT_SYSCALL(NtCreateFile_raw, 0x0055)
DEFINE_NT_SYSCALL(NtQuerySystemTime_raw, 0x005A)

static HANDLE g_h_out = 0;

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
    print_stdout(h_out, "[PASS] NtQuerySystemTime & NtQueryPerformanceCounter verified\n");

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
    NtClose_raw(h_sec, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    NtClose_raw(h_dll_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    typedef uint32_t (*DllPingFn)(HANDLE);
    DllPingFn ping = (DllPingFn)find_export_in_pe((uint8_t*)dll_base, "DllTestPing");
    if (!ping || ping(h_out) != 0x1337C0DEu) {
        fail_and_exit(h_out, "Dynamic test_dll.dll!DllTestPing failed!", 16);
    }

    static uint16_t reg_key_path[] = {
        '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e','\\','S','y','s','t','e','m',
        '\\','C','u','r','r','e','n','t','C','o','n','t','r','o','l','S','e','t',
        '\\','C','o','n','t','r','o','l','\\','S','e','s','s','i','o','n',' ','M','a','n','a','g','e','r', 0
    };
    UNICODE_STRING ustr_key = { 66 * 2, 67 * 2, 0, reg_key_path };
    OBJECT_ATTRIBUTES oa_key = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &ustr_key, 0x40, 0, 0, 0 };
    HANDLE h_key = 0;
    if (NtOpenKey_raw((uint64_t)&h_key, 0x20019u, (uint64_t)&oa_key, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || !h_key) {
        fail_and_exit(h_out, "NtOpenKey(regf CurrentControlSet) failed!", 17);
    }
    static uint16_t reg_val_name[] = {
        'W','i','n','D','r','o','i','d','M','a','g','i','c', 0
    };
    UNICODE_STRING ustr_val = { 13 * 2, 14 * 2, 0, reg_val_name };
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
    print_stdout(h_out, "[PASS] regf Registry Hive (CurrentControlSet -> WinDroidMagic) verified\n");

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
