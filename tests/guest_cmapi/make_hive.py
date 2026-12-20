import runpy
import struct
import sys
from pathlib import Path

source = Path(__file__).resolve().parents[1] / "guest_native_hello" / "make_test_hive.py"
HiveBuilder = runpy.run_path(str(source))["HiveBuilder"]

hive = HiveBuilder()
name = b"HardwareID"
data = "ROOT\\WDTEST\0\0".encode("utf-16le")
value = hive.alloc_cell(data)
payload = struct.pack("<2sHIIIHH", b"vk", len(name), len(data), value, 7, 1, 0)
first = hive.make_nk("0000", vk_cells=[hive.alloc_cell(payload + name)])
volume = hive.make_nk("_??_Volume", vk_cells=[hive.alloc_cell(payload + name)])
software = hive.make_nk("NoHardwareID")
device = hive.make_nk("WDTEST", [software, first, volume])
bus = hive.make_nk("ROOT", [device])
enum = hive.make_nk("Enum", [bus])
control_set = hive.make_nk("ControlSet001", [enum])
select = hive.make_nk("Select", vk_cells=[hive.make_vk_dword("Current", 1)])
root = hive.make_nk("ROOT", [select, control_set])
Path(sys.argv[1]).write_bytes(hive.finalize(root))
