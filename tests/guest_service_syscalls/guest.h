#pragma once

#include <stdint.h>

typedef uint32_t U;
typedef uint64_t H;
typedef struct { uint16_t length, capacity; const uint16_t *text; } Name;
typedef struct { U size; H root; const Name *name; U flags; H sd, qos; } Attr;
#define NAME(s) {sizeof(s) - 2, sizeof(s), s}

#ifdef GUEST_DYNAMIC
#define NT(name, number, ...) __declspec(dllimport) U name(__VA_ARGS__);
#else
#define NT(name, number, ...) \
    extern U name(__VA_ARGS__); \
    __asm__(".section .text.syscalls,\"xr\"\n.align 2\n.global " #name \
            "\n" #name ":\nsvc #" #number "\nret\n");
#endif
NT(NtWriteFile, 0x08, H, H, H, H, H *, const void *, U, H, H)
NT(NtClose, 0x0f, H)
NT(NtQueryInformationThread, 0x25, H, U, void *, U, U *)
NT(NtQuerySystemInformation, 0x0036, U, void *, U, U *)
NT(NtTerminateProcess, 0x2c, H, U)

#define SAY(s) do { \
    H io[2]; \
    NtWriteFile(8, 0, 0, 0, io, s "\n", sizeof(s), 0, 0); \
} while (0)
#define CHECK(expr) do { \
    if (!(expr)) { SAY("FAIL " #expr); NtTerminateProcess((H)-1, 1); } \
} while (0)
#define PASS(s) do { SAY("PASS " s); NtTerminateProcess((H)-1, 0); } while (0)
