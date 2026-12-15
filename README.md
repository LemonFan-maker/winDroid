winDroid (v0.7.0)

User-mode Windows NT and Win32k kernel (ntkernel) for ARM64 Linux and
unrooted Android. Runs unmodified Windows on ARM64 CLI and GUI binaries
directly on AArch64 silicon with no VM, no hypervisor, no CPU emulator,
and no Wine DLL rewrites.

Unmodified Microsoft Windows 11 24H2 (26100.1) ARM64 regedit.exe,
notepad.exe, winver.exe, and cmd.exe load ntdll.dll, kernel32.dll,
KernelBase.dll, advapi32.dll, sechost.dll, rpcrt4.dll, user32.dll,
win32u.dll, gdi32.dll, gdi32full.dll, shell32.dll, windows.storage.dll,
comctl32.dll v6, uxtheme.dll, SHCore.dll, combase.dll, and winbrand.dll,
spawn preemptive pthread guest threads with per-thread x18 TEB and Linux
futex address waits, mutate a copy-on-write registry overlay, and render
individual windows onto a bare 1280x720 framebuffer (no fake desktop
shell, wallpaper, or taskbar) over HTTP remote display, PPM/BMP, or
/dev/fb0.

SCREENSHOTS (RK3588S, --trap=seccomp, bare Win32k framebuffer)

![multi-process on RK3588S](docs/screenshots/rk3588s_multiprocess.png)

![regedit on RK3588S](docs/screenshots/rk3588s_regedit.png)

![notepad on RK3588S](docs/screenshots/rk3588s_notepad.png)

![winver on RK3588S](docs/screenshots/rk3588s_winver.png)

Current rendering honesty notes:
- regedit.exe: Edit address bar, SysTreeView32, SysHeader32, and
  SysListView32 are all painted directly by Microsoft comctl32.dll v6
  and uxtheme.dll via GDI syscalls (RGN_ATTR + DC_ATTR). Recursive tree
  expansion (e.g. HKLM\Software\DefaultUserEnvironment) and right-pane
  registry values come directly from unmodified regedit.exe + regf hives.
- notepad.exe: Edit area and msctls_statusbar32 are painted directly by
  Microsoft comctl32.dll v6 via PEB ActivationContextData SxS class
  redirection (no server-side fallback controls). Opening local files,
  live UTF-8/CJK typing, and Ctrl+S saving to disk run natively inside
  notepad.exe.
- winver.exe: Static labels, blue SysLink, and centered 3D Button are
  painted directly by Microsoft comctl32.dll v6 and shell32.dll.mui
  with SortDefault.nls. Edition branding strings/logo stay blank because
  winbrand.dll queries Windows SPP kernel crypto (SystemPolicyInformation
  0x86 / clipsp.sys).
- The multi-process session daemon (--server / --session) composites
  independent regedit.exe, notepad.exe, and winver.exe processes onto
  one shared framebuffer via Unix sockets and memfd surfaces. Its HTTP
  viewer includes a taskbar and an optional application menu. Clients
  also share named sync objects, named sections, and COW registry state.
- Experimental Explorer startup reaches Progman, SHELLDLL_DefView,
  SysListView32 (FolderView) and Shell_TrayWnd. Desktop icons, wallpaper,
  Start menu and Settings remain open checks in tasks/todo.md.

HOW IT WORKS

ntkernel replaces only the NT and Win32k kernel boundary:

1. PE32+ loader maps guest executables and DLLs into 47-bit user VA and
harvests SSNs dynamically from ntdll.dll (489) and win32u.dll (1474)
exports into a lock-free dispatch table.

2. KUSER_SHARED_DATA sits at 0x7FFE0000. Guest TEB stays in x18 (8 KB per
thread); ntkernel builds with -ffixed-x18 (-fno-sanitize=shadow-call-stack
on Clang) and boots worker threads via ntdll!LdrInitializeThunk.

3. Trap engine runs zero-patch inverted seccomp SIGSYS on native ARM64
(--trap=seccomp) or load-time svc->brk SIGTRAP under qemu-user
(--trap=patch), plus EL0 CurrentEL and pmccntr_el0 emulation on SIGILL.

4. User-mode Win32k maintains shared SERVERINFO, HANDLEENTRY (TYPE_WINDOW,
TYPE_MENU, TYPE_CURSOR), DISPLAYINFO, WND, and PEB->GdiSharedHandleTable,
dispatches guest WndProc and DlgProc callbacks via windroid_call_guest4,
and composites floating HMENU dropdown popups, multi-line Edit with live
keyboard input and Caret, Clipboard, ListBox, SysTreeView32,
SysListView32, StatusBar, and GDI surfaces with TrueType, PNG/PE .rsrc,
Panthor DRM GEM/DMA-BUF, fbdev, and HTTP remote display.

BUILDING

    ./scripts/build_arm64.sh linux-gnu
    ./scripts/build_arm64.sh native
    ./scripts/build_arm64.sh android

TESTING

    ./tests/guest_native_hello/build.sh
    bash ./tests/guest_win32k_gui/build.sh
    ./tests/guest_win32_workbench/build.sh
    ./tests/guest_win32_mt_regedit/build.sh
    ./tests/run_tests.sh

With an extracted Windows 11 ARM64 rootfs:

    WINDROID_WIN11_ROOT=./rootfs ./tests/run_tests.sh

NATIVE EXPLORER SHELL EXPERIMENT

Use an ARM64 Linux host with an active local desktop and the SDL2
development package. Extract into a new directory with 7z and wimlib.
The desktop profile has been tested with Windows 11 ARM64 26100.1 zh-CN.
Keep all extracted files outside version control.

    ./scripts/extract_win11_iso.sh --desktop Win11_ARM64.iso \
        build-desktop/rootfs
    cmake -S . -B build-native -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DWINDROID_STATIC=OFF -DWINDROID_SDL2=ON
    cmake --build build-native
    ./scripts/run_explorer.sh build-desktop/rootfs

The script starts a private session and the original explorer.exe without
a folder argument. SDL2 presents the guest framebuffer and routes local
input. The server runs without an HTTP listener or host application menu.
Set WINDROID_TRACE=1 to record syscall diagnostics on stderr. Shell startup
is incomplete and may exit before presenting a usable desktop.

On a headless ARM64 test board, verify guest pixels, a double-click and
keyboard input with a clean-room guest using Xvfb, xauth and libXtst.

    bash tests/guest_session/native.sh ./build-native/ntkernel

RUNNING INDIVIDUAL WINDOWS 11 BINARIES

Extract minimal system files from an official Windows 11 ARM64 ISO:

    ./scripts/extract_win11_iso.sh Win11_ARM64.iso ./rootfs

Probe mainline Linux Panthor DRM GPU (e.g. RK3588S Mali-G610):

    ./build-arm64/ntkernel --drm-info

Run unmodified Windows 11 regedit.exe or notepad.exe:

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll --boot-ntdll \
        --listen 8080 ./rootfs/Windows/regedit.exe

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --ntdll ./rootfs/Windows/System32/ntdll.dll --boot-ntdll \
        --listen 8080 ./rootfs/Windows/System32/notepad.exe

Start a diagnostic HTTP session on an ARM64 Linux host with an extracted
Windows 11 root. The optional launcher requires an explicit root and a
loopback listener. With the launcher disabled, clients can still join
through the session socket.

    session_dir=$(mktemp -d)
    ./build-arm64/ntkernel --server "$session_dir/desktop.sock" \
        --root ./rootfs --trap=seccomp --listen 127.0.0.1:8080 --launcher

Open http://127.0.0.1:8080 on the host or forward the port over SSH.
Use the application menu to start Notepad, Registry Editor or winver.
Selecting a running launcher entry activates its window. The taskbar
also lists windows started manually. Click a task to switch to it or
click the active task to minimize it. Double-click a title bar to toggle
maximization, drag the title bar to move, or drag the bottom-right
corner to resize. Available controls depend on the window style.

The taskbar belongs to the HTTP viewer. Raw BMP and PPM captures contain
only the guest desktop. The server recomposites the bounding rectangle
of changed pixels and exposed surfaces. The viewer fetches independent
lossless full frames from /frame.rle. The /frame.bmp endpoint still
returns a complete BMP with X-WinDroid-Damage (x,y,width,height) for
the most recent composition. Rebuild both server and clients together
when upgrading to session protocol 3.

The session routes synchronous SendMessage calls through NtUserMessageCall
to published top-level windows. A waiting sender can handle a nested sent
message and receives the full 64-bit window procedure result. Private
messages carry scalar parameters. WM_SETTEXT and WM_GETTEXT copy UTF-16
buffers of up to 4096 code units including the terminator between
processes. Other supported system messages are WM_NULL, WM_GETTEXTLENGTH,
WM_CLOSE, WM_COMMAND and WM_SYSCOMMAND. ANSI text, WM_COPYDATA, broadcast
and SendMessageTimeout are outside this implementation. A receiver that
exits releases pending callers. A live receiver must pump messages.

Run the session tests separately with:

    python3 tests/guest_session/run.py build-arm64/ntkernel ./rootfs

The final argument is optional. When Notepad is present, a separate
ARM64 guest looks up its window and reads back the document title.

To start the clients manually, run the server and applications with the
same socket path:

    ./build-arm64/ntkernel --server /tmp/wd.sock --listen 8080 &
    ./build-arm64/ntkernel --trap=seccomp --session /tmp/wd.sock \
        --root ./rootfs --boot-ntdll ./rootfs/Windows/regedit.exe &
    ./build-arm64/ntkernel --trap=seccomp --session /tmp/wd.sock \
        --root ./rootfs --boot-ntdll \
        ./rootfs/Windows/System32/notepad.exe &

Run winver.exe or interactive Win32 GUI workloads over headless HTTP
display (forward port 8080 over ssh -L 8080:127.0.0.1:8080):

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --boot-ntdll --listen 8080 \
        ./tests/guest_win32_workbench/win32_workbench.exe --interactive

Run the preemptive multi-threaded COW Registry Editor test:

    ./build-arm64/ntkernel --trap=seccomp --root ./rootfs \
        --boot-ntdll --dump-bmp mt_regedit.bmp \
        ./tests/guest_win32_mt_regedit/win32_mt_regedit.exe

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

Milestone 3A (done, v0.6.0): 247 built-in syscalls, NT ThreadPool
WorkerFactory and IoCompletion FIFO queue, case-insensitive named sync
objects and kernel timers, Win32 window class registration and WndProc
lifecycle, HMENU menu bars, Caret, CF_UNICODETEXT Clipboard, ScrollBars,
multi-line Edit, ListBox, SysTreeView32, SysListView32, and StatusBar.

Milestone 3B (done, v0.7.0): 349 built-in syscalls, preemptive
NtCreateThreadEx pthread engine with per-thread 8 KB x18 TEB and Ldr TLS
init, Linux SYS_futex NtWaitForAlertByThreadId and
NtAlertThreadByThreadIdEx for RtlWaitOnAddress and SRWLOCK, mutable HKCU
and HKLM copy-on-write registry overlay (NtCreateKey, NtSetValueKey,
NtDeleteKey, NtDeleteValueKey), NtRaiseException SEH dispatch and
NtContinueEx, real Win32 accelerator tables (Ctrl+S), timers, capture,
mouse/key hit-test routing, gSharedInfo DefWindowMsgs, gpsi DPI metrics
and system colors, PEB ActivationContextData SxS redirection for
comctl32 v6, GDI DC_ATTR/RGN_ATTR sync and TrueType outline/ABC metrics,
RT_MENU resource loader, 32bpp RGBA icon blitting, \Device\CNG, and
multi-process Win32k session daemon (--server / --session) with Unix
socket IPC, SCM_RIGHTS memfd shared surfaces and named sections, cross-
process sync objects, COW registry sync, FindWindow/PostMessage, and
Clipboard. Verified with unmodified Win11 24H2 regedit.exe (recursive
tree expansion + values), notepad.exe (file open, typing, Ctrl+S save),
winver.exe, and cmd.exe natively on RK3588S --trap=seccomp.

Milestone 3C (in progress) targets the original Windows Explorer shell on
RK3588S. Double-click This PC on the guest desktop to browse a drive.
Click the Windows logo on the guest taskbar, open Settings from Start
and navigate to System > About. Both flows use native display and input.

Milestone 3D (planned) adds interactive Windows PowerShell and ARM64 Edge
on the same desktop. See tasks/plan.md and TODO for acceptance checks and
deferred platform work.

CLEAN-ROOM NOTICE

MIT licensed. Zero proprietary Microsoft binaries, DLLs, registry hives,
or leaked source code are included. Supply your own Windows ARM64 files.
See AGENTS.md for contributor rules.
