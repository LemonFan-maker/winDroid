winDroid (v0.2.0-m1)

User-mode Windows NT kernel (ntkernel) for ARM64 Linux and unrooted
Android. Runs unmodified Windows on ARM64 PE32+ binaries directly on
AArch64 silicon with no VM, no hypervisor, no CPU emulator, and no Wine
DLL rewrites.

HOW IT WORKS

Windows on ARM64 shares the AArch64 ISA with Linux/Android ARM64.
ntkernel replaces the NT syscall boundary while keeping guest TEB in
x18 (compiled with -ffixed-x18 and -fno-sanitize=shadow-call-stack) and
mapping KUSER_SHARED_DATA at 0x7FFE0000.

Syscall trapping supports two modes:

--trap=seccomp: Inverted seccomp BPF allow-listing only host executable
ranges from /proc/self/maps. Every guest PE/DLL svc traps via SIGSYS
with zero code patching.

--trap=patch: Load-time svc #imm -> brk #imm rewrite (SIGTRAP), used
automatically under qemu-user.

Dynamic SSN resolution parses ntdll.dll exports at load time and maps
each Nt* syscall by canonical name rather than build-specific numbers.

BUILDING

    ./scripts/build_arm64.sh linux-gnu
    ./scripts/build_arm64.sh native
    ./scripts/build_arm64.sh android

TESTING

    ./tests/guest_native_hello/build.sh
    ./tests/run_tests.sh

Extract minimal Windows 11 ARM64 system files from an official ISO:

    ./scripts/extract_win11_iso.sh Win11_ARM64.iso ./rootfs

Boot via real ntdll!LdrInitializeThunk:

    ./build-arm64/ntkernel --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll \
        --boot-ntdll ./rootfs/Windows/System32/cmd.exe

STATUS

Milestone 0 (done): PE32+ loader, KUSER_SHARED_DATA, x18 TEB/PEB,
dual-mode trap engine, dynamic ntdll SSN resolver.

Milestone 1A (done): inverted seccomp BPF, SEC_IMAGE sections via
memfd_create, clean-room regf registry hive parser, ApiSetMap loader,
NtContinue 64-bit ARM64 CONTEXT transfer, --boot-ntdll entrypoint,
49 built-in NT syscalls, verified on RK3588S native seccomp.

Next: 47-bit VA allocator, CSR/LPC, ConDrv, interactive cmd.exe.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
