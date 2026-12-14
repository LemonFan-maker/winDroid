#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint64_t ULONG_PTR;
typedef uint64_t HANDLE;

typedef struct {
    union {
        NTSTATUS Status;
        void* Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

__attribute__((naked)) static NTSTATUS NtWriteFile_dll(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
    uint64_t a8) {
    __asm__ volatile(
        "svc #0x0008\n"
        "ret\n"
        );
}

__declspec(dllexport) uint32_t DllTestPing(HANDLE h_out) {
    uint8_t* teb = 0;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (!teb || *(uint8_t**)(teb + 0x60) == 0) {
        return 0xBAD00001u;
    }

    const char msg[] = "[PASS] Dynamic DLL (test_dll.dll) mapped via NtMapViewOfSection & executed svc #0x0008!\n";
    IO_STATUS_BLOCK iosb = {0};
    NtWriteFile_dll(h_out, 0, 0, 0, (uint64_t)&iosb, (uint64_t)msg,
        (ULONG)(sizeof(msg) - 1), 0, 0);
    return 0x1337C0DEu;
}
