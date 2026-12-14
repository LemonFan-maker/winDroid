winDroid (v0.3.0)

User-mode Windows NT kernel (ntkernel) for ARM64 Linux and unrooted
Android. Runs unmodified Windows on ARM64 PE32+ binaries directly on
AArch64 silicon with no VM, no hypervisor, no CPU emulator, and no Wine
DLL rewrites.

Unmodified Microsoft Windows 11 24H2 (26100.1) ARM64 cmd.exe boots and
runs interactively on RK3588S under zero-patch --trap=seccomp.

HOW IT WORKS

ntkernel maps guest PE32+ images into the Windows 47-bit user VA space
(mmap_win_va), sets KUSER_SHARED_DATA at 0x7FFE0000, keeps guest TEB in
x18 (-ffixed-x18), and traps Windows svc #<SSN> instructions:

--trap=seccomp: Inverted seccomp BPF allowing only host executable ranges
from /proc/self/maps. Traps guest svc via SIGSYS with zero code patching.

--trap=patch: Rewrites svc #imm to brk #imm (SIGTRAP) under qemu-user or
restricted kernels.

EL0 mrs Xt, CurrentEL instructions (used by unmodified ucrtbase.dll) are
emulated in the SIGILL handler.

BUILDING

    ./scripts/build_arm64.sh linux-gnu
    ./scripts/build_arm64.sh native
    ./scripts/build_arm64.sh android

TESTING

    ./tests/guest_native_hello/build.sh
    ./tests/run_tests.sh

RUNNING WINDOWS 11 CMD.EXE

Extract minimal system files from an official Windows 11 ARM64 ISO:

    ./scripts/extract_win11_iso.sh Win11_ARM64.iso ./rootfs

Run cmd.exe natively on ARM64 Linux:

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll \
        --boot-ntdll ./rootfs/Windows/System32/cmd.exe

STATUS

Milestone 0 (done): PE32+ loader, KUSER_SHARED_DATA, x18 TEB/PEB, trap
engine, dynamic ntdll SSN resolver.

Milestone 1A (done): inverted seccomp BPF, SEC_IMAGE sections, regf hive
parser, ApiSetMap, NtContinue, --boot-ntdll.

Milestone 1B (done): 47-bit Windows VA allocator with 16 MiB alignment,
EL0 mrs CurrentEL emulation, minimal CSR/LPC and ConDrv console bridge,
72 built-in NT syscalls, 489 dynamically resolved ntdll SSNs, interactive
Win11 24H2 cmd.exe on RK3588S native seccomp.

Next: NtCreateUserProcess child spawning, directory enumeration, MUI.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
