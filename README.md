winDroid (v0.4.0)

User-mode Windows NT kernel (ntkernel) for ARM64 Linux and unrooted
Android. Runs unmodified Windows on ARM64 PE32+ binaries directly on
AArch64 silicon with no VM, no hypervisor, no CPU emulator, and no Wine
DLL rewrites.

Unmodified Microsoft Windows 11 24H2 (26100.1) ARM64 cmd.exe runs ver,
dir, MUI localization, and nested child processes via NtCreateUserProcess
on RK3588S under zero-patch --trap=seccomp.

HOW IT WORKS

ntkernel maps guest PE32+ images into the Windows 47-bit user VA space,
populates KUSER_SHARED_DATA at 0x7FFE0000, preserves guest TEB in x18
(-ffixed-x18), and traps Windows svc #<SSN> instructions:

--trap=seccomp: Inverted seccomp BPF allowing host exec ranges and
upper-half vdso, trapping all guest svc via SIGSYS. Survives
fork()+execve() for child Windows processes.

--trap=patch: Load-time svc #imm -> brk #imm rewrite (SIGTRAP) for
qemu-user.

EL0 mrs Xt, CurrentEL is emulated on SIGILL. NT SSNs are harvested
dynamically from ntdll.dll exports at load time (489 SSNs on 26100.1).

BUILDING

    ./scripts/build_arm64.sh linux-gnu
    ./scripts/build_arm64.sh native
    ./scripts/build_arm64.sh android

TESTING

    ./tests/guest_native_hello/build.sh
    ./tests/run_tests.sh

RUNNING WINDOWS 11 CMD.EXE

    ./scripts/extract_win11_iso.sh Win11_ARM64.iso ./rootfs

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll \
        --boot-ntdll ./rootfs/Windows/System32/cmd.exe /c ver

STATUS

Milestone 0 (done): PE32+ loader, KUSER_SHARED_DATA, x18 TEB/PEB, trap
engine, dynamic ntdll SSN resolver.

Milestone 1A (done): inverted seccomp BPF, SEC_IMAGE sections, regf hive
parser, ApiSetMap, NtContinue, --boot-ntdll.

Milestone 1B (done): 47-bit Windows VA allocator, EL0 CurrentEL trap
emulation, CSR/LPC and ConDrv console bridge, interactive cmd.exe.

Milestone 1C (done): NtCreateUserProcess, NtResumeThread, waitpid child
waiting and exit status propagation, seccomp across fork()+execve(),
NtQueryDirectoryFile wildcards, NtQueryVolumeInformationFile, cmd.exe
MUI support, 83 built-in NT syscalls.

Next: Win32k/GDI syscall layer (win32u.dll) for unmodified winver.exe.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
