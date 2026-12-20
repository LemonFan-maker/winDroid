import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parents[2]
source = Path(__file__).resolve().with_name("probe.c")
kernel = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else (repo / "build-arm64/ntkernel").resolve()
if len(sys.argv) > 2:
    root = Path(sys.argv[2]).resolve()
else:
    root_env = os.environ.get("WINDROID_D3D11_ROOT") or os.environ.get("WINDROID_WIN11_ROOT")
    root = Path(root_env).resolve() if root_env else (repo / "build-desktop/rootfs-26100-inspection").resolve()
assert kernel.is_file(), f"missing kernel: {kernel}"
assert (root / "Windows/System32/d3d11.dll").is_file(), f"missing rootfs d3d11.dll: {root}"

expected_hresult = 0x80070032
expected_feature_level = 0x00000000
expected_device = 0
expected_context = 0

dlls = [
    "ntdll.dll", "KernelBase.dll", "kernel32.dll", "apisetschema.dll",
    "msvcp_win.dll", "ucrtbase.dll", "msvcrt.dll", "win32u.dll",
    "gdi32.dll", "gdi32full.dll", "user32.dll", "combase.dll", "sechost.dll",
    "rpcrt4.dll", "advapi32.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "d3d11.dll", "dxgi.dll", "d3d10warp.dll", "d3d11on12.dll",
    "D3DSCache.dll", "DXCore.dll", "mfplat.dll", "userenv.dll",
    "directxdatabasehelper.dll", "ResourcePolicyClient.dll",
    "kernel.appcore.dll", "cfgmgr32.dll", "devobj.dll", "drvstore.dll",
    "D3DCompiler_47.dll",
]
resources = [
    "Windows/System32/C_1252.NLS", "Windows/System32/C_437.NLS",
    "Windows/System32/C_936.NLS", "Windows/System32/l_intl.nls",
    "Windows/System32/locale.nls", "Windows/System32/config/SYSTEM",
    "Windows/System32/config/SOFTWARE",
]
libs = []
native = platform.machine() == "aarch64"
run = [] if native else [shutil.which("qemu-aarch64-static") or "qemu-aarch64"]


def import_library(name, symbols):
    Path(name + ".def").write_text(f"LIBRARY {name}.dll\nEXPORTS\n" + "\n".join(symbols) + "\n")
    subprocess.run(["lld-link", "/lib", "/machine:arm64", "/def:" + name + ".def",
                    "/out:" + name + ".lib"], check=True)
    libs.append(name + ".lib")


def build():
    subprocess.run(["clang", "--target=aarch64-windows-msvc", "-ffixed-x18",
        "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-mno-stack-arg-probe", "-Wall", "-Wextra", "-Werror", "-O2",
        "-c", str(source), "-o", "probe.obj"], check=True)
    subprocess.run(["lld-link", "/subsystem:console", "/machine:arm64", "/entry:Entry",
        "/nodefaultlib", "/fixed:no", "probe.obj", *libs, "/out:probe.exe"], check=True)


def find_ci(directory, name):
    exact = directory / name
    if exact.exists():
        return exact
    lower = name.lower()
    for entry in directory.iterdir():
        if entry.name.lower() == lower:
            return entry
    return None


def copy_guest_inputs(sandbox):
    sysdir = sandbox / "Windows/System32"
    (sysdir / "config").mkdir(parents=True)
    for name in dlls:
        src = find_ci(root / "Windows/System32", name)
        assert src is not None and src.stat().st_size > 0, f"missing guest file: {root / 'Windows/System32' / name}"
        shutil.copyfile(src, sysdir / src.name)
    for rel in resources:
        src = root / rel
        if not src.exists():
            parent = src.parent
            found = find_ci(parent, src.name) if parent.exists() else None
            assert found is not None and found.stat().st_size > 0, f"missing guest file: {src}"
            src = found
        if "/config/" in rel:
            dst = sysdir / "config" / src.name
        else:
            dst = sandbox / rel
        shutil.copyfile(src, dst)


def collect_diags(stderr):
    diags = []
    trace_names = {}
    for raw in stderr.splitlines():
        if "[ntkernel][TRACE]" in raw:
            m = re.search(r"\[ntkernel\]\[TRACE\] (\S+)", raw)
            if m:
                trace_names[m.group(1)] = trace_names.get(m.group(1), 0) + 1
            if any(k in raw for k in ("[DXGK]", "NtUser", "NtGdiDdDDI",
                    "NtDxgk", "unsupported", "UNIMPLEMENTED")):
                diags.append(raw)
            continue
        if any(k in raw for k in ("[DXGK]", "[DisplayConfig]", "[WNF]",
                "[SYSTEM]", "[IOCTL]", "UNIMPLEMENTED", "not implemented",
                "[ERROR]", "NtUser", "nt_user", "ApiSet", "Ldr",
                "open_failed", "missing")):
            diags.append(raw)
    return list(dict.fromkeys(diags)), trace_names


with tempfile.TemporaryDirectory(prefix="wd-d3d11-") as tmp:
    os.chdir(tmp)
    sandbox = Path(tmp) / "root"
    copy_guest_inputs(sandbox)
    import_library("d3d11", ["D3D11CreateDevice"])
    import_library("dxgi", ["CreateDXGIFactory1"])
    import_library("kernel32", ["GetStdHandle", "WriteFile", "ExitProcess"])
    build()
    extra = ["--trace"] if os.environ.get("TRACE") else []
    args = [*run, str(kernel), "--root", str(sandbox),
            "--trap=seccomp" if native else "--trap=patch", "--boot-ntdll",
            *extra, "probe.exe"]
    env = os.environ.copy()
    if not native:
        env["QEMU_CPU"] = "cortex-a76"
    print("CMD " + " ".join(args))
    proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=60, env=env)
    stdout = proc.stdout.decode(errors="replace")
    stderr = proc.stderr.decode(errors="replace")
    if os.environ.get("TRACE_LOG"):
        Path(os.environ["TRACE_LOG"]).write_text(stderr)
    for line in stdout.splitlines():
        print(line)
    diags, trace_names = collect_diags(stderr)
    for diag in diags:
        print("DIAG " + diag)
    for name in sorted(trace_names):
        print(f"TRACE {name} {trace_names[name]}")
    print(f"EXIT {proc.returncode}")

    lines = stdout.splitlines()
    fields = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            fields[k] = v
    try:
        hr = int(fields["D3D11CreateDevice"], 16)
        fl = int(fields["feature_level"], 16)
        device = int(fields["device"])
        context = int(fields["context"])
        probe_exit = int(fields["exit"], 10)
    except (KeyError, ValueError) as exc:
        print(f"FAIL probe output malformed: {exc}")
        sys.exit(1)
    print(f"EXPECTED D3D11CreateDevice=0x{expected_hresult:08x} "
          f"feature_level=0x{expected_feature_level:08x} "
          f"device={expected_device} context={expected_context}")
    print(f"OBSERVED D3D11CreateDevice=0x{hr:08x} "
          f"feature_level=0x{fl:08x} device={device} context={context}")
    ok = True
    if proc.returncode != 0 or probe_exit != 0:
        print(f"FAIL probe exit process={proc.returncode} probe={probe_exit}")
        ok = False
    else:
        print("PASS probe ran to completion")
    if (hr, fl, device, context) != (expected_hresult, expected_feature_level,
            expected_device, expected_context):
        print(f"FAIL D3D11CreateDevice baseline expected=0x{expected_hresult:08x} "
              f"observed=0x{hr:08x}")
        ok = False
    else:
        print(f"PASS D3D11CreateDevice baseline 0x{hr:08x}")
    sys.exit(0 if ok else 1)
