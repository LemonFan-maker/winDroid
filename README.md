winDroid (v0.6.0)

User-mode Windows NT and Win32k kernel (ntkernel) for ARM64 Linux and
unrooted Android. Runs unmodified Windows on ARM64 CLI and GUI binaries
directly on AArch64 silicon with no VM, no hypervisor, no CPU emulator,
and no Wine DLL rewrites.

Unmodified Microsoft Windows 11 24H2 (26100.1) ARM64 winver.exe, cmd.exe,
and classic Win32 GUI workloads load ntdll.dll, kernel32.dll,
KernelBase.dll, user32.dll, win32u.dll, gdi32.dll, gdi32full.dll,
shell32.dll, comctl32.dll, SHCore.dll, combase.dll, and winbrand.dll,
dispatch guest WndProc and DlgProc callbacks, run NT ThreadPool worker
factories, and render a 1280x720 desktop over HTTP remote display,
PPM/BMP, or /dev/fb0.

SCREENSHOTS (RK3588S, --trap=seccomp, Panthor Mali-G610)

![winver on RK3588S](docs/screenshots/rk3588s_winver.png)

![workbench on RK3588S](docs/screenshots/rk3588s_workbench.png)

HOW IT WORKS

ntkernel replaces only the NT and Win32k kernel boundary:

1. PE32+ loader maps guest executables and DLLs into 47-bit user VA and
harvests SSNs dynamically from ntdll.dll (489) and win32u.dll (1474)
exports.

2. KUSER_SHARED_DATA sits at 0x7FFE0000. Guest TEB stays in x18; ntkernel
builds with -ffixed-x18 (-fno-sanitize=shadow-call-stack on Clang).

3. Trap engine runs zero-patch inverted seccomp SIGSYS on native ARM64
(--trap=seccomp) or load-time svc->brk SIGTRAP under qemu-user
(--trap=patch), plus EL0 CurrentEL and pmccntr_el0 emulation on SIGILL.

4. User-mode Win32k maintains shared SERVERINFO, HANDLEENTRY (TYPE_WINDOW,
TYPE_MENU, TYPE_CURSOR), DISPLAYINFO, WND, and PEB->GdiSharedHandleTable,
dispatches guest WndProc and DlgProc callbacks via windroid_call_guest4,
and composites menus, multi-line Edit, Caret, Clipboard, ListBox,
SysTreeView32, SysListView32, StatusBar, and GDI surfaces with TrueType,
PNG/PE .rsrc, Panthor DRM GEM/DMA-BUF, fbdev, and HTTP remote display.

BUILDING

    ./scripts/build_arm64.sh linux-gnu
    ./scripts/build_arm64.sh native
    ./scripts/build_arm64.sh android

TESTING

    ./tests/guest_native_hello/build.sh
    ./tests/guest_win32k_gui/build.sh
    ./tests/guest_win32_workbench/build.sh
    ./tests/run_tests.sh

With an extracted Windows 11 ARM64 rootfs:

    WINDROID_WIN11_ROOT=./rootfs ./tests/run_tests.sh

RUNNING WINDOWS 11 BINARIES

Extract minimal system files from an official Windows 11 ARM64 ISO:

    ./scripts/extract_win11_iso.sh Win11_ARM64.iso ./rootfs

Probe mainline Linux Panthor DRM GPU (e.g. RK3588S Mali-G610):

    ./build-arm64/ntkernel --drm-info

Run winver.exe or classic Win32 GUI binaries with interactive headless
HTTP display (forward port 8080 over ssh -L 8080:127.0.0.1:8080):

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll --boot-ntdll \
        --listen 8080 ./rootfs/Windows/System32/winver.exe

Or dump a 32-bit BMP (or pass --fbdev /dev/fb0):

    ./build-arm64/ntkernel --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll --boot-ntdll \
        --dump-bmp winver.bmp ./rootfs/Windows/System32/winver.exe

Run cmd.exe:

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll --boot-ntdll \
        ./rootfs/Windows/System32/cmd.exe /c ver

STATUS

Milestone 0 (done): PE32+ loader, KUSER_SHARED_DATA, x18 TEB/PEB, trap
engine, dynamic ntdll SSN resolver.

Milestone 1A-1C (done, v0.4.0): inverted seccomp across fork()+execve(),
SEC_IMAGE sections, regf hive parser, ApiSetMap, NtContinue, 47-bit VA
allocator, CSR/LPC, ConDrv, NtCreateUserProcess, full cmd.exe MUI/dir.

Milestone 2 (done, v0.5.1): 158 built-in syscalls, 1474 dynamic win32u
SSNs, CSR BASE_STATIC_SERVER_DATA and combase init, guest callback
trampoline, zero-dep TrueType/PNG/PE .rsrc renderer, mainline Panthor
GEM/DMA-BUF backend, HTTP remote display, verified with unmodified Win11
24H2 winver.exe on RK3588S.

Milestone 3A (done, v0.6.0): 247 built-in syscalls (128 NT, 88 NtUser,
31 NtGdi), NT ThreadPool WorkerFactory and IoCompletion FIFO queue,
case-insensitive named sync objects and kernel timers, Win32 window class
registration and general WndProc lifecycle (WM_NCCREATE, WM_CREATE,
WM_SIZE, WM_PAINT, WM_COMMAND), HMENU menu bars, Caret, CF_UNICODETEXT
Clipboard, ScrollBars, multi-line Edit, ListBox, SysTreeView32,
SysListView32, StatusBar, and interactive HTTP hit-test routing.

Milestone 3B (todo): Wayland and Android ANativeWindow input/presentation,
D3DKMT/DXGI to Vulkan acceleration.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
