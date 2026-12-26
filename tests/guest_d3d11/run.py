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

expected_hresult = 0x00000000
expected_feature_level = 0x0000b000
expected_device = 1
expected_context = 1
expected_null_hresult = 0x00000000
expected_null_feature_level = 0x0000b000
expected_null_device = 1
expected_null_context = 1
expected_factory = 0x00000000
expected_factory2 = 0x00000000
expected_factory4 = 0x00000000
expected_adapter_enum_hresult = 0x00000000
expected_adapter1 = 1
expected_adapter_desc_hresult = 0x00000000
expected_adapter_vendor = 0x00001414
expected_adapter_device = 0x0000008c
expected_adapter_flags = 0x00000002
expected_warp_hresult = 0x00000000
expected_warp_adapter = 1
expected_warp_desc_hresult = 0x00000000
expected_warp_vendor = 0x00001414
expected_warp_device = 0x0000008c
expected_warp_flags = 0x00000002
expected_dcomp = 0x00000000
expected_dcomp_ptr = 1 if expected_dcomp < 0x80000000 else 0
expected_swap_window = 1
expected_swap_device = 0x00000000
expected_swap_factory = 0x00000000
expected_swap_create = 0x00000000
expected_swap_chain = 1
expected_swap_getbuffer = 0x00000000
expected_swap_backbuffer = 1
expected_swap_rtv = 0x00000000
expected_swap_rtv_ptr = 1
expected_swap_clear = 0x00000000
expected_swap_present = 0x00000000
expected_readback_map = 0x00000000
expected_readback_pixel = 0xffff0000
expected_swap_for_hwnd = 0x00000000
expected_swap_chain1 = 1
expected_swap_for_comp = 0x00000000
expected_comp_chain = 1
expected_swap1_getbuffer = 0x00000000
expected_swap1_backbuffer = 1
expected_swap1_present = 0x00000000

dlls = [
    "ntdll.dll", "KernelBase.dll", "kernel32.dll", "apisetschema.dll",
    "msvcp_win.dll", "ucrtbase.dll", "msvcrt.dll", "win32u.dll",
    "gdi32.dll", "gdi32full.dll", "user32.dll", "combase.dll", "sechost.dll",
    "rpcrt4.dll", "advapi32.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "d3d11.dll", "dxgi.dll", "d3d10warp.dll", "d3d11on12.dll",
    "dcomp.dll", "Microsoft.Internal.WarpPal.dll", "OLEAUT32.dll",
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
    import_library("dxgi", ["CreateDXGIFactory1", "CreateDXGIFactory2"])
    import_library("dcomp", ["DCompositionCreateDevice"])
    import_library("kernel32", ["GetStdHandle", "WriteFile", "ExitProcess"])
    import_library("user32", ["CreateWindowExW", "ShowWindow", "DestroyWindow"])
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
        null_hr = int(fields["D3D11CreateDeviceNull"], 16)
        null_fl = int(fields["null_feature_level"], 16)
        null_device = int(fields["null_device"])
        null_context = int(fields["null_context"])
        factory_hr = int(fields["DXGIFactory"], 16)
        factory2_hr = int(fields["DXGIFactory2"], 16)
        factory4_hr = int(fields["DXGIFactory4"], 16)
        adapter_enum_hr = int(fields["DXGIEnumAdapters1"], 16)
        adapter1 = int(fields["adapter1"])
        adapter_desc_hr = int(fields["adapter_getdesc1"], 16)
        adapter_vendor = int(fields["adapter_vendor"], 16)
        adapter_device = int(fields["adapter_device"], 16)
        adapter_flags = int(fields["adapter_flags"], 16)
        warp_hr = int(fields["DXGIEnumWarpAdapter"], 16)
        warp_adapter = int(fields["warp_adapter"])
        warp_desc_hr = int(fields["warp_getdesc1"], 16)
        warp_vendor = int(fields["warp_vendor"], 16)
        warp_device = int(fields["warp_device"], 16)
        warp_flags = int(fields["warp_flags"], 16)
        dcomp_hr = int(fields["DCompositionCreateDevice"], 16)
        dcomp_ptr = int(fields["dcomp"])
        swap_window = int(fields["SwapCreateWindow"])
        swap_device_hr = int(fields["SwapDeviceHr"], 16)
        swap_factory_hr = int(fields["SwapFactoryHr"], 16)
        swap_create_hr = int(fields["SwapCreate"], 16)
        swap_chain = int(fields["SwapChain"])
        swap_getbuffer_hr = int(fields["SwapGetBuffer"], 16)
        swap_backbuffer = int(fields["SwapBackBuffer"])
        swap_rtv_hr = int(fields["SwapRtv"], 16)
        swap_rtv_ptr = int(fields["SwapRtvPtr"])
        swap_clear_hr = int(fields["SwapClear"], 16)
        swap_present_hr = int(fields["SwapPresent"], 16)
        readback_map_hr = int(fields["ReadbackMap"], 16)
        readback_pixel = int(fields["ReadbackPixel"], 16)
        swap_for_hwnd_hr = int(fields["SwapForHwnd"], 16)
        swap_chain1 = int(fields["SwapChain1"])
        swap_for_comp_hr = int(fields["SwapForComposition"], 16)
        comp_chain = int(fields["CompChain"])
        swap1_getbuffer_hr = int(fields["Swap1GetBuffer"], 16)
        swap1_backbuffer = int(fields["Swap1BackBuffer"])
        swap1_present_hr = int(fields["Swap1Present"], 16)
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
    print(f"EXPECTED D3D11CreateDeviceNull=0x{expected_null_hresult:08x} "
          f"null_feature_level=0x{expected_null_feature_level:08x} "
          f"null_device={expected_null_device} null_context={expected_null_context}")
    print(f"OBSERVED D3D11CreateDeviceNull=0x{null_hr:08x} "
          f"null_feature_level=0x{null_fl:08x} "
          f"null_device={null_device} null_context={null_context}")
    if (null_hr, null_fl, null_device, null_context) != (
            expected_null_hresult, expected_null_feature_level,
            expected_null_device, expected_null_context):
        print(f"FAIL D3D11CreateDeviceNull baseline "
              f"expected=0x{expected_null_hresult:08x} "
              f"fl=0x{expected_null_feature_level:08x} "
              f"device={expected_null_device} context={expected_null_context} "
              f"observed=0x{null_hr:08x} fl=0x{null_fl:08x} "
              f"device={null_device} context={null_context}")
        ok = False
    else:
        print(f"PASS D3D11CreateDeviceNull baseline 0x{null_hr:08x}")
    print(f"EXPECTED DXGIFactory=0x{expected_factory:08x}")
    print(f"OBSERVED DXGIFactory=0x{factory_hr:08x}")
    if factory_hr != expected_factory:
        print(f"FAIL DXGIFactory baseline expected=0x{expected_factory:08x} "
              f"observed=0x{factory_hr:08x}")
        ok = False
    else:
        print(f"PASS DXGIFactory baseline 0x{factory_hr:08x}")
    print(f"EXPECTED DXGIFactory2=0x{expected_factory2:08x}")
    print(f"OBSERVED DXGIFactory2=0x{factory2_hr:08x}")
    if factory2_hr != expected_factory2:
        print(f"FAIL DXGIFactory2 baseline expected=0x{expected_factory2:08x} "
              f"observed=0x{factory2_hr:08x}")
        ok = False
    else:
        print(f"PASS DXGIFactory2 baseline 0x{factory2_hr:08x}")
    print(f"EXPECTED DXGIFactory4=0x{expected_factory4:08x}")
    print(f"OBSERVED DXGIFactory4=0x{factory4_hr:08x}")
    if factory4_hr != expected_factory4:
        print(f"FAIL DXGIFactory4 baseline expected=0x{expected_factory4:08x} "
              f"observed=0x{factory4_hr:08x}")
        ok = False
    else:
        print(f"PASS DXGIFactory4 baseline 0x{factory4_hr:08x}")
    print(f"EXPECTED DXGIEnumAdapters1=0x{expected_adapter_enum_hresult:08x} "
          f"adapter1={expected_adapter1} "
          f"adapter_getdesc1=0x{expected_adapter_desc_hresult:08x} "
          f"adapter_vendor=0x{expected_adapter_vendor:08x} "
          f"adapter_device=0x{expected_adapter_device:08x} "
          f"adapter_flags=0x{expected_adapter_flags:08x}")
    print(f"OBSERVED DXGIEnumAdapters1=0x{adapter_enum_hr:08x} "
          f"adapter1={adapter1} "
          f"adapter_getdesc1=0x{adapter_desc_hr:08x} "
          f"adapter_vendor=0x{adapter_vendor:08x} "
          f"adapter_device=0x{adapter_device:08x} "
          f"adapter_flags=0x{adapter_flags:08x}")
    if (adapter_enum_hr, adapter1, adapter_desc_hr, adapter_vendor,
            adapter_device, adapter_flags) != (
            expected_adapter_enum_hresult, expected_adapter1,
            expected_adapter_desc_hresult, expected_adapter_vendor,
            expected_adapter_device, expected_adapter_flags):
        print(f"FAIL EnumAdapters1 descriptor mismatch")
        ok = False
    else:
        print(f"PASS EnumAdapters1 descriptor vendor=0x{adapter_vendor:08x} "
              f"device=0x{adapter_device:08x} flags=0x{adapter_flags:08x}")
    print(f"EXPECTED DXGIEnumWarpAdapter=0x{expected_warp_hresult:08x} "
          f"warp_adapter={expected_warp_adapter} "
          f"warp_getdesc1=0x{expected_warp_desc_hresult:08x} "
          f"warp_vendor=0x{expected_warp_vendor:08x} "
          f"warp_device=0x{expected_warp_device:08x} "
          f"warp_flags=0x{expected_warp_flags:08x}")
    print(f"OBSERVED DXGIEnumWarpAdapter=0x{warp_hr:08x} "
          f"warp_adapter={warp_adapter} "
          f"warp_getdesc1=0x{warp_desc_hr:08x} "
          f"warp_vendor=0x{warp_vendor:08x} "
          f"warp_device=0x{warp_device:08x} "
          f"warp_flags=0x{warp_flags:08x}")
    if (warp_hr, warp_adapter, warp_desc_hr, warp_vendor, warp_device,
            warp_flags) != (expected_warp_hresult, expected_warp_adapter,
            expected_warp_desc_hresult, expected_warp_vendor,
            expected_warp_device, expected_warp_flags):
        print(f"FAIL EnumWarpAdapter descriptor mismatch")
        ok = False
    else:
        print(f"PASS EnumWarpAdapter descriptor vendor=0x{warp_vendor:08x} "
              f"device=0x{warp_device:08x} flags=0x{warp_flags:08x}")
    print(f"EXPECTED DCompositionCreateDevice=0x{expected_dcomp:08x} "
          f"dcomp={expected_dcomp_ptr}")
    print(f"OBSERVED DCompositionCreateDevice=0x{dcomp_hr:08x} dcomp={dcomp_ptr}")
    if dcomp_hr != expected_dcomp:
        print(f"FAIL DCompositionCreateDevice baseline "
              f"expected=0x{expected_dcomp:08x} dcomp={expected_dcomp_ptr} "
              f"observed=0x{dcomp_hr:08x} dcomp={dcomp_ptr}")
        ok = False
    else:
        print(f"PASS DCompositionCreateDevice baseline 0x{dcomp_hr:08x}")
    if dcomp_ptr != expected_dcomp_ptr:
        print(f"FAIL DCompositionCreateDevice pointer expected={expected_dcomp_ptr} "
              f"observed={dcomp_ptr}")
        ok = False
    else:
        print(f"PASS DCompositionCreateDevice pointer {dcomp_ptr}")
    print(f"OBSERVED SwapWindow={swap_window} SwapDevice=0x{swap_device_hr:08x} "
          f"SwapFactory=0x{swap_factory_hr:08x} SwapCreate=0x{swap_create_hr:08x} "
          f"SwapChain={swap_chain} SwapGetBuffer=0x{swap_getbuffer_hr:08x} "
          f"SwapBackBuffer={swap_backbuffer} SwapRtv=0x{swap_rtv_hr:08x} "
          f"SwapRtvPtr={swap_rtv_ptr} SwapClear=0x{swap_clear_hr:08x} "
          f"SwapPresent=0x{swap_present_hr:08x}")
    if (swap_window, swap_device_hr, swap_factory_hr, swap_create_hr,
            swap_chain, swap_getbuffer_hr, swap_backbuffer, swap_rtv_hr,
            swap_rtv_ptr, swap_clear_hr, swap_present_hr) != (
            expected_swap_window, expected_swap_device, expected_swap_factory,
            expected_swap_create, expected_swap_chain, expected_swap_getbuffer,
            expected_swap_backbuffer, expected_swap_rtv, expected_swap_rtv_ptr,
            expected_swap_clear, expected_swap_present):
        print("FAIL swapchain windowed allocation, clear and present path")
        ok = False
    else:
        print("PASS swapchain windowed allocation, clear and present path")
    print(f"EXPECTED ReadbackMap=0x{expected_readback_map:08x} "
          f"ReadbackPixel=0x{expected_readback_pixel:08x}")
    print(f"OBSERVED ReadbackMap=0x{readback_map_hr:08x} "
          f"ReadbackPixel=0x{readback_pixel:08x}")
    if (readback_map_hr, readback_pixel) != (
            expected_readback_map, expected_readback_pixel):
        print("FAIL WARP Clear+Copy+Flush+Map pixel readback")
        ok = False
    else:
        print("PASS WARP Clear+Copy+Flush+Map pixel readback")
    print(f"EXPECTED SwapForHwnd=0x{expected_swap_for_hwnd:08x} "
          f"SwapChain1={expected_swap_chain1} "
          f"SwapForComposition=0x{expected_swap_for_comp:08x} "
          f"CompChain={expected_comp_chain}")
    print(f"OBSERVED SwapForHwnd=0x{swap_for_hwnd_hr:08x} "
          f"SwapChain1={swap_chain1} "
          f"SwapForComposition=0x{swap_for_comp_hr:08x} "
          f"CompChain={comp_chain}")
    if (swap_for_hwnd_hr, swap_chain1, swap_for_comp_hr,
            comp_chain) != (expected_swap_for_hwnd, expected_swap_chain1,
            expected_swap_for_comp, expected_comp_chain):
        print("FAIL DXGI 1.2 swapchain creation")
        ok = False
    else:
        print("PASS DXGI 1.2 swapchain creation")
    print(f"EXPECTED Swap1GetBuffer=0x{expected_swap1_getbuffer:08x} "
          f"Swap1BackBuffer={expected_swap1_backbuffer} "
          f"Swap1Present=0x{expected_swap1_present:08x}")
    print(f"OBSERVED Swap1GetBuffer=0x{swap1_getbuffer_hr:08x} "
          f"Swap1BackBuffer={swap1_backbuffer} "
          f"Swap1Present=0x{swap1_present_hr:08x}")
    if (swap1_getbuffer_hr, swap1_backbuffer, swap1_present_hr) != (
            expected_swap1_getbuffer, expected_swap1_backbuffer,
            expected_swap1_present):
        print("FAIL DXGI 1.2 swapchain buffer and present")
        ok = False
    else:
        print("PASS DXGI 1.2 swapchain buffer and present")
    sys.exit(0 if ok else 1)
