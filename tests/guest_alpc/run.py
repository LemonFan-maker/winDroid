import os
import platform
import selectors
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

source = Path(__file__).resolve().with_name("session_alpc.c")
kernel = Path(sys.argv[1]).resolve()
mode = sys.argv[2] if len(sys.argv) > 2 else "raw"
completions = {"ntdll-iocp": [], "ntdll-iocp-ex": ["-DEXTENDED"],
    "ntdll-iocp-late": ["-DLATE"], "ntdll-iocp-queue": ["-DMANUAL"]}
wait_completion = mode == "ntdll-alpc-wait"
rpc = mode == "ntdll-rpc"
assert rpc or wait_completion or mode in ("raw", "control", "ntdll", "ntdll-control") or mode in completions
native = platform.machine() == "aarch64"
run = [] if native else [shutil.which("qemu-aarch64-static") or "qemu-aarch64"]
run.append(kernel)
flags = ["-DCONTROL"] if mode.endswith("control") else []
extra = []
libs = []
if mode.startswith("ntdll"):
    root = Path(sys.argv[3]).resolve()
    flags.append("-DNT_26100")
    extra = ["--boot-ntdll"]

def build(name, *more):
    subprocess.run(["clang", "--target=aarch64-windows-msvc", "-ffreestanding",
        "-fno-stack-protector", "-fno-builtin", "-mno-stack-arg-probe", "-Wall",
        "-Wextra", "-Werror", "-O2", *flags, *more, "-c", source, "-o", name + ".obj"], check=True)
    subprocess.run(["lld-link", "/subsystem:console", "/machine:arm64", "/entry:Entry",
        "/nodefaultlib", "/fixed:no", name + ".obj", *libs, "/out:" + name + ".exe"], check=True)

def import_library(name, symbols):
    Path(name + ".def").write_text(f"LIBRARY {name}.dll\nEXPORTS\n" + "\n".join(symbols) + "\n")
    subprocess.run(["lld-link", "/lib", "/machine:arm64", "/def:" + name + ".def",
                    "/out:" + name + ".lib"], check=True)
    libs.append(name + ".lib")

with tempfile.TemporaryDirectory(prefix="wd-alpc-") as tmp:
    os.chdir(tmp)
    if extra:
        Path("Windows/System32").mkdir(parents=True)
        if os.environ.get("TRACE"):
            extra.append("--trace")
        dlls = ["ntdll.dll", "KernelBase.dll", "kernel32.dll", "apisetschema.dll",
                "C_1252.NLS", "C_437.NLS", "C_936.NLS", "l_intl.nls", "locale.nls"]
        if rpc:
            # Binding initialization reads the guest computer name and RPC settings.
            Path("Windows/System32/config").mkdir()
            dlls += ["config/SYSTEM", "config/SOFTWARE"]
            dlls += ["rpcrt4.dll", "bcrypt.dll", "bcryptprimitives.dll", "advapi32.dll",
                     "sechost.dll", "sspicli.dll", "cryptbase.dll", "msvcrt.dll", "nsi.dll",
                     "ucrtbase.dll", "ws2_32.dll", "msasn1.dll", "version.dll"]
        for dll in dlls:
            shutil.copyfile(root / "Windows/System32" / dll, Path("Windows/System32") / dll)
    if mode in completions:
        source = source.with_name("completion.c")
        flags.extend(completions[mode])
        names = re.findall(r"^NT\((\w+),", source.read_text(), re.MULTILINE)
        names += ["TpWaitForAlpcCompletion", "TpReleaseAlpcCompletion"]
        import_library("ntdll", names)
    if wait_completion:
        source = source.with_name("wait_completion.c")
        names = re.findall(r"^NT\((\w+),", source.read_text(), re.MULTILINE)
        import_library("ntdll", names)
    if rpc:
        source = source.with_name("rpc.c")
        import_library("kernel32", ["GetStdHandle", "WriteFile", "ExitProcess",
            "CreateFileW", "GetFileAttributesW", "Sleep", "CloseHandle"])
        import_library("rpcrt4", re.findall(r"^IMPORT U ((?:I_)?Rpc\w+)\(", source.read_text(), re.MULTILINE))
    build("server", "-DSERVER")
    build("client")
    sock = Path("session.sock")
    guests = [*run, "--root", tmp, "--trap=seccomp" if native else "--trap=patch",
              "--session", sock, *extra]
    broker = subprocess.Popen([*run, "--server", sock, "--timeout", "15"])
    children = [broker]
    try:
        deadline = time.monotonic() + 3
        while not sock.exists() and time.monotonic() < deadline and broker.poll() is None:
            time.sleep(.01)
        assert sock.exists(), "session startup failed"
        if rpc:
            absent = subprocess.run([*guests, "client.exe"], stdout=subprocess.PIPE, timeout=5)
            assert (absent.returncode, absent.stdout) == (27, b"RPC_S_SERVER_UNAVAILABLE\n"), absent
            print("PASS ncalrpc without listener returned RPC_S_SERVER_UNAVAILABLE")
        server = subprocess.Popen([*guests, "server.exe"], stdout=subprocess.PIPE)
        children.append(server)
        with selectors.DefaultSelector() as sel:
            sel.register(server.stdout, selectors.EVENT_READ)
            assert sel.select(4), "listener did not become ready"
        first = server.stdout.readline()
        assert first == b"READY\n", first
        client = subprocess.Popen([*guests, "client.exe"], stdout=subprocess.PIPE)
        children.append(client)
        client_out = client.communicate(timeout=8)[0]
        print("exit", client.returncode, client_out.decode().strip())
        assert client.returncode == 0 and client_out.startswith(b"PASS "), client_out
        server_out = server.communicate(timeout=8)[0]
        print("exit", server.returncode, server_out.decode().strip())
        assert server.returncode == 0 and server_out.startswith(b"PASS "), server_out
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
