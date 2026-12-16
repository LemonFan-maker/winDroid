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
assert mode in ("raw", "control", "ntdll", "ntdll-control") or mode in completions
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

with tempfile.TemporaryDirectory(prefix="wd-alpc-") as tmp:
    os.chdir(tmp)
    if extra:
        Path("Windows/System32").mkdir(parents=True)
        if os.environ.get("TRACE"):
            extra.append("--trace")
        for dll in ("ntdll.dll", "KernelBase.dll", "kernel32.dll", "apisetschema.dll",
                    "C_1252.NLS", "C_437.NLS", "C_936.NLS", "l_intl.nls", "locale.nls"):
            shutil.copyfile(root / "Windows/System32" / dll, Path("Windows/System32") / dll)
    if mode in completions:
        source = source.with_name("completion.c")
        flags.extend(completions[mode])
        names = re.findall(r"^NT\((\w+),", source.read_text(), re.MULTILINE)
        names += ["TpWaitForAlpcCompletion", "TpReleaseAlpcCompletion"]
        Path("nt.def").write_text("LIBRARY ntdll.dll\nEXPORTS\n" + "\n".join(names) + "\n")
        subprocess.run(["lld-link", "/lib", "/machine:arm64", "/def:nt.def", "/out:nt.lib"], check=True)
        libs.append("nt.lib")
    build("server", "-DSERVER")
    build("client")
    sock = Path(tmp) / "session.sock"
    guests = [*run, "--root", tmp, "--trap=seccomp" if native else "--trap=patch",
              "--session", sock, *extra]
    broker = subprocess.Popen([*run, "--server", sock, "--timeout", "15"])
    children = [broker]
    try:
        deadline = time.monotonic() + 3
        while not sock.exists() and time.monotonic() < deadline and broker.poll() is None:
            time.sleep(.01)
        assert sock.exists(), "session startup failed"
        server = subprocess.Popen([*guests, "server.exe"], stdout=subprocess.PIPE)
        children.append(server)
        with selectors.DefaultSelector() as sel:
            sel.register(server.stdout, selectors.EVENT_READ)
            assert sel.select(4), "listener did not become ready"
        first = server.stdout.readline()
        assert first == b"READY\n", first
        client = subprocess.Popen([*guests, "client.exe"], stdout=subprocess.PIPE)
        children.append(client)
        for p in (server, client):
            out = p.communicate(timeout=8)[0]
            print("exit", p.returncode, out.decode().strip())
            assert (p.returncode == 0) == out.startswith(b"PASS "), out
        assert (server.returncode, client.returncode) == (0, 0), "ALPC fixture failed"
    finally:
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
