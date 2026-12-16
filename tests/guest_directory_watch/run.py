from pathlib import Path
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

def run(*args):
    subprocess.run(args, check=True)

def library(name, functions):
    Path(name + ".def").write_text(f"LIBRARY {name}.dll\nEXPORTS\n" +
        "\n".join(functions.split()) + "\n")
    run("llvm-dlltool", "-m", "arm64", "-d", name + ".def", "-l", name + ".lib")

def check(process, drive):
    root = drive / "Users/Administrator/Desktop"
    public = drive / "Users/Public/Desktop"
    initial = root / "sub/桌面🌍"
    renamed = root / "sub/renamed.txt"
    for step in "abcdefghi":
        deadline = time.monotonic() + 20
        while not (drive / f"gate-{step}").exists():
            if process.poll() is not None:
                raise RuntimeError(f"guest exited {process.returncode} before {step}")
            if time.monotonic() > deadline:
                raise TimeoutError(step)
            time.sleep(.01)
        if step == "a":
            initial.touch()
        elif step == "b":
            initial.rename(renamed)
        elif step == "c":
            with renamed.open("ab") as stream:
                stream.write(b"changed")
        elif step == "d":
            (root / "fresh").mkdir()
        elif step == "e":
            renamed.unlink()
        elif step == "f":
            (root / "revoked").touch()
        elif step == "g":
            (public / "sub/hidden").touch()
            (public / "direct").touch()
        elif step == "h":
            (public / "one-dir").mkdir()
        elif step == "i":
            (public / "too-long-for-16-bytes").touch()
    if process.wait(timeout=8):
        raise RuntimeError(f"guest exited {process.returncode}")

src = Path(__file__).resolve().parent
windows = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ["WINDROID_WIN11_ROOT"]).resolve() / "Windows"
kernel = Path(sys.argv[2] if len(sys.argv) > 2 else "build-arm64/ntkernel").resolve()
runner = [] if platform.machine() == "aarch64" else [shutil.which("qemu-aarch64-static") or "qemu-aarch64"]
with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    drive = Path(temp) / "drive"
    for name in ["Public", "Administrator"]:
        (drive / f"Users/{name}/Desktop/sub").mkdir(parents=True)
    (drive / "Windows").symlink_to(windows)
    library("KernelBase", "CreateFileW CreateEventW ReadDirectoryChangesW CancelIoEx CloseHandle "
        "GetOverlappedResult WaitForSingleObject CreateIoCompletionPort ExitProcess")
    library("ntdll", "NtCreateWaitCompletionPacket NtAssociateWaitCompletionPacket "
        "NtRemoveIoCompletion NtDuplicateObject NtNotifyChangeDirectoryFileEx "
        "NtAllocateVirtualMemory NtProtectVirtualMemory NtFreeVirtualMemory")
    run("clang", "--target=aarch64-windows-msvc", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-strict-aliasing", "-Wall", "-Wextra", "-Werror", "-O2",
        "-c", src / "watch.c", "-o", "watch.obj")
    run("lld-link", "/entry:Start", "/subsystem:console", "/machine:arm64", "/nodefaultlib",
        "/out:watch.exe", "watch.obj", "KernelBase.lib", "ntdll.lib")
    with subprocess.Popen([*runner, kernel, "--root", drive, "--trap=patch", "--boot-ntdll",
        Path(temp) / "watch.exe"]) as process:
        try:
            check(process, drive)
        finally:
            if process.poll() is None:
                process.kill()
    print("[PASS] Original ReadDirectoryChangesW, host events, cancellation, lifetime and IOCP")
