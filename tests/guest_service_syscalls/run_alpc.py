#!/usr/bin/env python3
import platform
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
KERNEL = Path(sys.argv[1]).resolve()
WIN = Path(sys.argv[2]).resolve()
RUN = [] if platform.machine() == "aarch64" else [shutil.which("qemu-aarch64-static") or "qemu-aarch64"]
TRAP = "--trap=seccomp" if platform.machine() == "aarch64" else "--trap=patch"

NTDLL_EXPORTS = [
    "NtWriteFile", "NtClose", "NtQueryInformationThread", "NtTerminateProcess",
    "NtAlpcCreatePort", "NtAlpcSendWaitReceivePort", "NtAlpcOpenSenderThread",
    "NtAlpcAcceptConnectPort", "NtAlpcConnectPort", "NtAlpcQueryInformation",
    "NtAlpcQueryInformationMessage", "NtCreateKey", "NtQueryKey",
    "NtQueryInformationProcess", "NtOpenProcess",
    "NtAlpcCreatePortSection", "NtAlpcDeletePortSection",
    "NtAlpcCreateSectionView", "NtAlpcDeleteSectionView",
]


def build(tmp, name, *flags):
    obj = tmp / (name + ".obj")
    exe = tmp / (name + ".exe")
    subprocess.run([
        "clang", "--target=aarch64-windows-msvc", "-ffreestanding",
        "-fno-stack-protector", "-fno-builtin", "-mno-stack-arg-probe",
        "-Wall", "-Wextra", "-Werror", "-O2", "-DGUEST_DYNAMIC", *flags,
        "-c", str(SOURCE / "alpc.c"), "-o", str(obj),
    ], check=True)
    subprocess.run([
        "lld-link", "/subsystem:console", "/machine:arm64", "/entry:Entry",
        "/nodefaultlib", "/fixed:no", str(obj), str(tmp / "nt.lib"),
        "/out:" + str(exe),
    ], check=True)
    return exe


def wait_socket(server, sock):
    deadline = time.monotonic() + 3
    while not sock.exists() and time.monotonic() < deadline and server.poll() is None:
        time.sleep(.01)
    if not sock.exists():
        raise RuntimeError("session startup failed")


if not (WIN / "Windows/System32/ntdll.dll").is_file():
    raise RuntimeError("Windows root does not contain ntdll.dll")

with tempfile.TemporaryDirectory(prefix="wd-service-alpc-") as directory:
    tmp = Path(directory)
    (tmp / "drive/Windows/System32").mkdir(parents=True)
    shutil.copyfile(WIN / "Windows/System32/ntdll.dll",
                    tmp / "drive/Windows/System32/ntdll.dll")
    for file in ("kernel32.dll", "KernelBase.dll", "apisetschema.dll", "C_1252.NLS",
                 "C_437.NLS", "C_936.NLS", "l_intl.nls", "locale.nls"):
        shutil.copyfile(WIN / "Windows/System32" / file,
                        tmp / "drive/Windows/System32" / file)
    (tmp / "nt.def").write_text("LIBRARY ntdll.dll\nEXPORTS\n" +
                                "\n".join(NTDLL_EXPORTS) + "\n")
    subprocess.run([
        "llvm-dlltool", "-m", "arm64", "-d", str(tmp / "nt.def"),
        "-l", str(tmp / "nt.lib"),
    ], check=True)
    server_exe = build(tmp, "server", "-DSERVER")
    client_exe = build(tmp, "client")
    sock = tmp / "session.sock"
    broker = subprocess.Popen([*RUN, str(KERNEL), "--server", str(sock), "--timeout", "15"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    children = [broker]
    try:
        wait_socket(broker, sock)
        base = [*RUN, str(KERNEL), "--root", str(tmp / "drive"), TRAP,
                "--boot-ntdll", "--session", str(sock)]
        server = subprocess.Popen([*base, str(server_exe)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
        children.append(server)
        selector = selectors.DefaultSelector()
        selector.register(server.stdout, selectors.EVENT_READ)
        if not selector.select(4):
            raise RuntimeError("ALPC server did not become ready")
        if server.stdout.readline() != b"READY\n":
            raise RuntimeError("ALPC server did not report READY")
        client = subprocess.Popen([*base, str(client_exe)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
        children.append(client)
        client_out, client_err = client.communicate(timeout=8)
        server_out, server_err = server.communicate(timeout=8)
        if client.returncode != 0 or not client_out.startswith(b"PASS "):
            raise RuntimeError(("client", client.returncode, client_out, client_err))
        if server.returncode != 0 or not server_out.startswith(b"PASS "):
            raise RuntimeError(("server", server.returncode, server_out, server_err))
        print(client_out.decode().strip())
        print(server_out.decode().strip())
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
