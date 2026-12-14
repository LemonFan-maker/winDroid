winDroid (v0.1.0-poc)

User-mode Windows NT kernel (ntkernel) for ARM64 Linux and unrooted
Android. Runs unmodified Windows on ARM64 PE32+ binaries directly on
AArch64 silicon with no VM, no hypervisor, no CPU emulator, and no Wine
DLL rewrites.

HOW IT WORKS

Windows on ARM64 uses the same AArch64 ISA as Linux/Android ARM64. Only
the NT syscall ABI differs: Windows issues svc #<16-bit SSN> and keeps
TEB in register x18.

ntkernel loads the PE32+ image, maps KUSER_SHARED_DATA at 0x7FFE0000,
builds PEB/TEB, and intercepts Windows svc instructions in two modes:

--trap=seccomp: Linux seccomp SECCOMP_RET_TRAP (SIGSYS) on native ARM64.
Decodes *(uint32_t*)(pc - 4) for the SSN.

--trap=patch: Rewrites svc #imm to brk #imm (SIGTRAP) at load time. Used
automatically under qemu-user.

All ntkernel C++ code compiles with -ffixed-x18 (and
-fno-sanitize=shadow-call-stack on Clang) so guest x18 is never
clobbered across trap boundaries. When given a real ntdll.dll, ntkernel
parses its export table and binds Nt* handlers by name instead of
hardcoded build SSNs.

BUILDING

Cross-compile static ARM64 binary from x86_64 Linux:

    ./scripts/build_arm64.sh linux-gnu

Native ARM64 Linux build:

    ./scripts/build_arm64.sh native

Android NDK (arm64-v8a) build:

    ./scripts/build_arm64.sh android

TESTING

Build and run the clean-room native Windows ARM64 PE32+ test:

    ./tests/guest_native_hello/build.sh
    ./tests/run_tests.sh

On native ARM64 Linux (e.g. RK3588S), verify zero-patch seccomp mode:

    ./build-arm64/ntkernel --trap=seccomp --trace \
        ./tests/guest_native_hello/hello_nt.exe

STATUS

Milestone 0 (done): ARM64 PE32+ loader, relocations, KUSER_SHARED_DATA
at 0x7FFE0000, x18 TEB/PEB, dual-mode trap engine, dynamic ntdll SSN
resolver, basic VM/file/sync/process syscalls.

Next: inverted seccomp BPF, SEC_IMAGE sections, regf registry hives,
ApiSetMap, and ntdll!LdrInitializeThunk boot.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
