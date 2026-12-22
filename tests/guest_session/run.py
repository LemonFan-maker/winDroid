"""Test the session over a private Unix socket using clean-room ARM64 guests."""
import http.client
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
KERNEL = Path(sys.argv[1]).resolve()
ROOT = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 and sys.argv[2] else None
NATIVE = platform.machine() == "aarch64"
RUN = [] if NATIVE else [shutil.which("qemu-aarch64-static") or "qemu-aarch64"]
RUN.append(str(KERNEL))
TRAP = "--trap=seccomp" if NATIVE else "--trap=patch"
STARTUP_TIMEOUT = 30


def build(name, *flags):
    subprocess.run(["clang", "--target=aarch64-windows-msvc", "-ffreestanding",
                    "-fno-stack-protector", "-fno-builtin", "-mno-stack-arg-probe",
                    "-O2", *flags, "-c", SOURCE / "window.c", "-o", name + ".obj"], check=True)
    subprocess.run(["lld-link", "/subsystem:windows", "/machine:arm64", "/entry:GuiTestEntry",
                    "/nodefaultlib", "/fixed:no", name + ".obj", "/out:" + name + ".exe"], check=True)


def wait_socket(server, sock, port=None, timeout=STARTUP_TIMEOUT):
    deadline = time.monotonic() + timeout
    detail = f"{sock} not created"
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError(f"ntserver exited {server.returncode} before ready: {detail}")
        if sock.exists():
            if port is None:
                return
            detail = f"{sock} exists; /status.json not ready"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=min(4, remaining))
                try:
                    conn.request("GET", "/status.json")
                    response = conn.getresponse()
                    body = response.read()
                finally:
                    conn.close()
                if response.status == 200 and isinstance(json.loads(body), dict):
                    return
                detail = f"/status.json HTTP {response.status}: {body[:200]!r}"
            except (OSError, http.client.HTTPException, ValueError) as exc:
                detail = f"/status.json error: {type(exc).__name__}: {exc}"
        time.sleep(.03)
    raise RuntimeError(f"ntserver not ready after {timeout:g}s: {detail}")


def frame(name):
    sock = Path(name + ".sock")
    out = Path(name + ".ppm")
    with subprocess.Popen([*RUN, "--server", sock, "--wait-clients", "1",
                           "--timeout", "8", "--dump-ppm", out]) as server:
        try:
            wait_socket(server, sock)
            subprocess.run([*RUN, "--root", ".", TRAP, "--session", sock, name + ".exe"],
                           timeout=12, check=True)
            assert server.wait(timeout=3) == 0
        finally:
            if server.poll() is None:
                server.terminate()
    pixels = out.read_bytes().split(b"\n255\n", 1)[1]
    assert len(pixels) == 1280 * 720 * 3
    i = (190 * 1280 + 250) * 3
    return pixels[i:i+3].hex()


def desktop_test():
    # The viewer serves a full BMP, even when only a small region was recomposited.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    sock = Path("desktop.sock")

    def request(path, method="GET", viewer=False):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            conn.request(method, path, headers={"X-WinDroid-Viewer": "1"} if viewer else {})
            response = conn.getresponse()
            body = response.read()
            assert response.status == 200, (response.status, body[:100])
            if path == "/frame.bmp":
                assert body[:2] == b"BM" and len(body) == 54 + 1280 * 720 * 3
                return body, response.getheader("X-WinDroid-Damage")
            if path == "/frame.rle":
                return body
            return json.loads(body)
        finally:
            conn.close()

    def wait_status(test, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status = request("/status.json")
            if test(status):
                return status
            time.sleep(.03)
        raise AssertionError(f"Unexpected session status {status}")

    def pixel(bmp, x, y):
        i = 54 + (y * 1280 + x) * 3
        return bmp[i:i+3][::-1].hex()

    if NATIVE and ROOT and (ROOT / "Windows/System32/winver.exe").is_file():
        launch_sock = Path("launch.sock")
        with subprocess.Popen([*RUN, "--server", launch_sock, "--listen", str(port), "--launcher",
                               "--root", ROOT, TRAP, "--wait-clients", "1", "--timeout", "10"]) as srv:
            try:
                wait_socket(srv, launch_sock, port)
                assert request("/status.json")["launcher"]
                assert not request("/input?op=launch&app=other", "POST", True)["ok"]
                assert not request("/input?op=launch&app=winver", "POST")["ok"]
                assert request("/input?op=launch&app=winver", "POST", True)["ok"]
                wait_status(lambda st: len(st["windows"]) == 1 and st["windows"][0]["active"])
                assert srv.wait(timeout=3) == 0
                print("[PASS] Native launcher opened winver.exe in the shared session")
            finally:
                if srv.poll() is None:
                    srv.terminate()

    server = subprocess.Popen([*RUN, "--server", sock, "--listen", str(port), "--timeout", "60"])
    clients = []
    try:
        wait_socket(server, sock, port)
        assert not request("/status.json")["launcher"]
        assert not request("/input?op=launch&app=notepad", "POST", True)["ok"]
        client = [*RUN, "--root", ".", TRAP, "--session", sock]
        clients.append(subprocess.Popen([*client, "visible.exe"]))
        st = wait_status(lambda st: st["windows"])
        rev = st["rev"]
        win = st["windows"][0]
        assert st["session"] and win["active"] and win["title"] == r'winDroid "Test"\A', st
        hwnd = win["hwnd"]
        bmp, damage = request("/frame.bmp")
        assert damage == "0,0,1280,720" and pixel(bmp, 251, 190) == "0078d4"
        request("/input?op=cmd&id=900", "POST")
        wait_status(lambda st: st["rev"] > rev)
        bmp, damage = request("/frame.bmp")
        assert damage == "251,190,1,1", damage
        assert pixel(bmp, 251, 190) == "00ff00" and pixel(bmp, 250, 190) == "0078d4"
        assert request("/frame.bmp")[1] == "0,0,0,0"
        print("[PASS] Session single-pixel damage and idle frame")
        runs = request("/frame.rle")
        assert len(runs) % 4 == 0 and len(runs) < len(bmp)
        decoded = bytearray()
        for i in range(0, len(runs), 4):
            decoded.extend(runs[i:i+3][::-1] * runs[i+3])
        assert decoded == bmp[54:]
        print("[PASS] Viewer lossless frame matches every BMP pixel")

        def action(target, name, expected=True):
            reply = request(f"/input?op=window&hwnd={target}&action={name}", "POST")
            assert reply["ok"] == expected, (target, name, reply)

        def first_when(test):
            return wait_status(lambda st: st["windows"] and test(st["windows"][0]))["windows"][0]

        action(0, "close", False)
        request("/input?op=click&x=564&y=136", "POST")
        assert not first_when(lambda w: w["minimized"])["active"]
        assert pixel(request("/frame.bmp")[0], 251, 190) == "1e1e1e"
        action(hwnd, "activate")
        first_when(lambda w: w["active"] and not w["minimized"])
        assert pixel(request("/frame.bmp")[0], 251, 190) == "00ff00"
        request("/input?op=drag&x0=245&y0=136&x1=275&y1=146", "POST")
        first_when(lambda w: w["x"] == 230 and w["y"] == 130)
        request("/input?op=dblclick&x=275&y=146", "POST")
        win = first_when(lambda w: w["maximized"])
        assert (win["x"], win["y"], win["w"], win["h"]) == (0, 0, 1280, 720)
        action(hwnd, "resize&w=200&h=100", False)
        action(hwnd, "restore")
        win = first_when(lambda w: not w["maximized"])
        assert (win["x"], win["y"], win["w"], win["h"]) == (230, 130, 480, 314)
        request("/input?op=drag&x0=706&y0=440&x1=406&y1=240", "POST")
        first_when(lambda w: w["w"] == 320 and w["h"] == 200)
        assert pixel(request("/frame.bmp")[0], 281, 200) == "00ff00"
        print("[PASS] Session caption, restore, WM_SIZE, WM_GETMINMAXINFO and resize")

        clients.append(subprocess.Popen([*client, "visible.exe"]))
        other = wait_status(lambda st: len(st["windows"]) == 2)["windows"][1]
        assert other["active"] and other["hwnd"] != hwnd
        assert pixel(request("/frame.bmp")[0], 281, 200) == "0078d4"
        action(hwnd, "activate")
        first_when(lambda w: w["active"])
        assert pixel(request("/frame.bmp")[0], 281, 200) == "00ff00"

        def change_band(command):
            before = request("/status.json")["rev"]
            request(f"/input?op=cmd&id={command}", "POST")
            wait_status(lambda st: st["rev"] > before)

        def activate_other(color):
            action(other["hwnd"], "activate")
            wait_status(lambda st: st["windows"][1]["active"])
            assert pixel(request("/frame.bmp")[0], 281, 200) == color

        change_band(901)
        activate_other("00ff00")
        request("/input?op=click&x=281&y=200", "POST")
        first_when(lambda w: w["active"])
        change_band(902)
        activate_other("0078d4")
        change_band(903)
        assert pixel(request("/frame.bmp")[0], 281, 200) == "00ff00"
        request("/input?op=click&x=281&y=200", "POST")
        first_when(lambda w: w["active"])
        activate_other("00ff00")
        change_band(904)
        assert pixel(request("/frame.bmp")[0], 281, 200) == "0078d4"
        action(hwnd, "activate")
        first_when(lambda w: w["active"])
        print("[PASS] Desktop, normal and topmost ordering and hit testing")

        action(hwnd, "minimize")
        wait_status(lambda st: st["windows"][1]["active"])
        assert pixel(request("/frame.bmp")[0], 281, 200) == "0078d4"
        action(hwnd, "activate")
        first_when(lambda w: w["active"])
        action(hwnd, "close")
        assert clients[0].wait(timeout=5) == 0
        remaining = wait_status(lambda st: len(st["windows"]) == 1)["windows"][0]
        assert remaining["active"] and remaining["hwnd"] == other["hwnd"]
        assert pixel(request("/frame.bmp")[0], 281, 200) == "0078d4"
        print("[PASS] Session cross-process stacking, occlusion and focus after close")

        clients.append(subprocess.Popen([*client, "visible.exe"]))
        wait_status(lambda st: len(st["windows"]) == 2 and st["windows"][1]["active"])
        request(f"/input?op=cmd&id={remaining['hwnd']}", "POST")
        assert clients[-1].wait(timeout=7) == 0
        wait_status(lambda st: len(st["windows"]) == 1 and st["windows"][0]["title"] == "窗口 ABC")
        print("[PASS] Nested SendMessage, 64-bit LRESULT and bounded UTF-16 round-trip")

        clients.append(subprocess.Popen([*client, "visible.exe"]))
        wait_status(lambda st: len(st["windows"]) == 2 and st["windows"][1]["active"])
        request(f"/input?op=cmd&id={remaining['hwnd'] | 0x40000000}", "POST")
        assert clients[1].wait(timeout=5) == 0
        assert clients[-1].wait(timeout=5) == 0
        wait_status(lambda st: not st["windows"])
        print("[PASS] Receiver exit releases the blocked SendMessage caller")

        build("custom_frame", "-DCUSTOM_FRAME")
        clients.append(subprocess.Popen([*client, "custom_frame.exe"]))
        wait_status(lambda st: any(w["w"] == 490 and w["h"] == 320 for w in st["windows"]))
        assert pixel(request("/frame.bmp")[0], 230, 148) == "0078d4"
        request("/input?op=click&x=230&y=148", "POST")
        request("/input?op=click&x=275&y=190", "POST")
        request("/input?op=cmd&id=907", "POST")
        assert clients[-1].wait(timeout=5) == 0
        wait_status(lambda st: not st["windows"])
        print("[PASS] WM_NCCALCSIZE sets the client paint and input origins")

        build("remote_proc", "-DREMOTE_PROC")
        peer = subprocess.Popen([*client, "visible.exe"])
        clients.append(peer)
        wait_status(lambda st: len(st["windows"]) == 1)
        reader = subprocess.Popen([*client, "remote_proc.exe"])
        clients.append(reader)
        wait_status(lambda st: len(st["windows"]) == 2 and st["windows"][1]["active"])
        request(f"/input?op=cmd&id={peer.pid | 0x20000000}", "POST")
        assert reader.wait(timeout=5) == 0
        peer_hwnd = wait_status(lambda st: len(st["windows"]) == 1)["windows"][0]["hwnd"]
        action(peer_hwnd, "close")
        assert peer.wait(timeout=5) == 0
        wait_status(lambda st: not st["windows"])
        print("[PASS] Cross-process NtQueryInformationProcess returns image and command line")

        if ROOT and (ROOT / "Windows/System32/notepad.exe").is_file():
            # Keep the test document in a private C: drive, even on live hosts.
            build("reader", "-DREAD_NOTEPAD")
            drive = Path.cwd() / "notepad"
            drive.mkdir()
            (drive / "Windows").symlink_to(ROOT / "Windows", target_is_directory=True)
            (drive / "Session.txt").write_text("winDroid\r\n", encoding="utf-8-sig")
            clients.append(subprocess.Popen([*RUN, "--root", drive, TRAP, "--session", sock,
                                             "--boot-ntdll", drive / "Windows/System32/notepad.exe",
                                             r"C:\Session.txt"]))
            wait_status(lambda st: any(w["title"].startswith("Session") for w in st["windows"]),
                        STARTUP_TIMEOUT)
            subprocess.run([*client, "reader.exe"], timeout=20, check=True)
            print("[PASS] ARM64 FindWindow and synchronous WM_GETTEXT on Windows 11 Notepad")
    finally:
        for proc in [*clients, server]:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


with tempfile.TemporaryDirectory(prefix="wd-session-") as tmp:
    os.chdir(tmp)
    # Check the option before starting any listener.
    invalid = subprocess.run([*RUN, "--launcher", "--server", "invalid.sock",
                              "--timeout", "1", "--root", "."], capture_output=True)
    assert invalid.returncode == 1 and b"--launcher requires" in invalid.stderr
    build("exception", "-DSECOND_CHANCE")
    exc = subprocess.run([*RUN, TRAP, "exception.exe"], capture_output=True, timeout=5)
    assert exc.returncode == 0x63 and b"0xe06d7363" in exc.stderr, exc
    print("[PASS] Unhandled second-chance exception terminates the guest once")
    build("visible")
    build("hidden", "-DHIDE_WINDOW")
    assert frame("visible") == "0078d4"
    hidden = frame("hidden")
    assert hidden == "1e1e1e", f"SW_HIDE left #{hidden} on the desktop"
    print("[PASS] Session compositor removed the hidden surface")
    desktop_test()
