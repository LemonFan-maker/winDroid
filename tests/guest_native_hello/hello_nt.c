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
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory_raw, 0x0018)
DEFINE_NT_SYSCALL(NtFreeVirtualMemory_raw, 0x001E)
DEFINE_NT_SYSCALL(NtTerminateProcess_raw, 0x002C)
DEFINE_NT_SYSCALL(NtQueryPerformanceCounter_raw, 0x0031)
DEFINE_NT_SYSCALL(NtOpenFile_raw, 0x0033)
DEFINE_NT_SYSCALL(NtCreateFile_raw, 0x0055)
DEFINE_NT_SYSCALL(NtQuerySystemTime_raw, 0x005A)

static uint64_t str_len(const char* s) {
    uint64_t n = 0;
    while (s[n]) ++n;
    return n;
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

void NtProcessStartup(void* peb_arg) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));

    uint8_t* peb = *(uint8_t**)(teb + 0x60);
    uint8_t* params = *(uint8_t**)(peb + 0x20);
    HANDLE h_out = *(HANDLE*)(params + 0x28);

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
        (uint64_t)&vm_size, 0x3000,
        0x04 /*PAGE_READWRITE*/, 0, 0, 0, 0, 0);
    if (st != 0 || vm_base == 0 || vm_size < 65536) {
        fail_and_exit(h_out, "NtAllocateVirtualMemory failed!", 3);
    }
    volatile uint32_t* p = (volatile uint32_t*)vm_base;
    p[0] = 0x57494E44u;
    p[1024] = 0x524F4944u;
    if (p[0] != 0x57494E44u || p[1024] != 0x524F4944u) {
        fail_and_exit(h_out, "Allocated virtual memory readback mismatch!", 4);
    }
    SIZE_T free_size = 0;
    st = NtFreeVirtualMemory_raw((uint64_t)-1LL, (uint64_t)&vm_base,
        (uint64_t)&free_size, 0x8000 /*MEM_RELEASE*/,
        0, 0, 0, 0, 0, 0, 0);
    if (st != 0) {
        fail_and_exit(h_out, "NtFreeVirtualMemory failed!", 5);
    }
    print_stdout(h_out, "[PASS] NtAllocateVirtualMemory / RW / NtFreeVirtualMemory verified\n");

    static uint16_t nt_file_path[] = {
        '\\','?','?','\\','C',':','\\','w','i','n','d','r','o','i','d','_','t','e','s','t','.','t','x','t', 0
    };
    UNICODE_STRING ustr = { 24 * 2, 25 * 2, 0, nt_file_path };
    OBJECT_ATTRIBUTES oa = { sizeof(OBJECT_ATTRIBUTES), 0, 0, &ustr, 0x40 /*CASE_INSENSITIVE*/, 0, 0, 0 };
    IO_STATUS_BLOCK iosb = {0};
    HANDLE h_file = 0;

    st = NtCreateFile_raw((uint64_t)&h_file, 0x40000000u /*GENERIC_WRITE*/, (uint64_t)&oa,
        (uint64_t)&iosb, 0, 0x80, 0, 5, 0, 0, 0);
    if (st != 0 || h_file == 0) {
        fail_and_exit(h_out, "NtCreateFile failed!", 6);
    }
    const char payload[] = "winDroid-NT-VFS-OK";
    st = NtWriteFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)payload, 18, 0, 0, 0, 0);
    if (st != 0 || iosb.Information != 18) {
        fail_and_exit(h_out, "NtWriteFile to file failed!", 7);
    }
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    static uint16_t nt_file_path_upper[] = {
        '\\','?','?','\\','C',':','\\','W','I','N','D','R','O','I','D','_','T','E','S','T','.','T','X','T', 0
    };
    UNICODE_STRING ustr_upper = { 24 * 2, 25 * 2, 0, nt_file_path_upper };
    oa.ObjectName = &ustr_upper;
    h_file = 0;
    st = NtOpenFile_raw((uint64_t)&h_file, 0x80000000u /*GENERIC_READ*/, (uint64_t)&oa,
        (uint64_t)&iosb, 0, 0, 0, 0, 0, 0, 0);
    if (st != 0 || h_file == 0) {
        fail_and_exit(h_out, "NtOpenFile (case-insensitive) failed!", 8);
    }
    char readbuf[32] = {0};
    st = NtReadFile_raw(h_file, 0, 0, 0, (uint64_t)&iosb, (uint64_t)readbuf, 18, 0, 0, 0, 0);
    NtClose_raw(h_file, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    if (st != 0 || iosb.Information != 18) {
        fail_and_exit(h_out, "NtReadFile failed!", 9);
    }
    for (int i = 0; i < 18; ++i) {
        if (readbuf[i] != payload[i]) {
            fail_and_exit(h_out, "NtReadFile content mismatch!", 10);
        }
    }
    print_stdout(h_out, "[PASS] NtCreateFile / NtWriteFile / NtOpenFile(CI) / NtReadFile verified\n");

    uint64_t sys_time = 0, qpc = 0, qpf = 0;
    if (NtQuerySystemTime_raw((uint64_t)&sys_time, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || sys_time == 0) {
        fail_and_exit(h_out, "NtQuerySystemTime failed!", 11);
    }
    if (NtQueryPerformanceCounter_raw((uint64_t)&qpc, (uint64_t)&qpf, 0, 0, 0, 0, 0, 0, 0, 0, 0) != 0 || qpf != 10000000ULL) {
        fail_and_exit(h_out, "NtQueryPerformanceCounter failed!", 12);
    }
    print_stdout(h_out, "[PASS] NtQuerySystemTime & NtQueryPerformanceCounter verified\n");

    print_stdout(h_out, "All native Windows ARM64 checks PASSED! Calling NtTerminateProcess(0)...\n");
    NtTerminateProcess_raw((uint64_t)-1LL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
