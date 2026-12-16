import runpy
from pathlib import Path

source = Path(__file__).resolve().parents[1] / "guest_native_hello" / "make_test_hive.py"
HiveBuilder = runpy.run_path(str(source))["HiveBuilder"]

parent = HiveBuilder()
legacy = parent.make_nk("LegacyOnly")
blocked = parent.make_nk("ControlSet001", [legacy], [parent.make_vk_dword("Marker", 0x11)])
sibling = parent.make_nk("ControlSet001X", vk_cells=[parent.make_vk_dword("Marker", 0x77)])
root = parent.make_nk("Root", [blocked, sibling], [parent.make_vk_dword("RootMarker", 0x22)])
Path("parent.hive").write_bytes(parent.finalize(root))

nested = HiveBuilder()
leaf = nested.make_nk("Leaf", vk_cells=[nested.make_vk_dword("LeafValue", 0x33)])
erase = nested.make_nk("EraseMe")
marker = nested.make_vk_dword("Marker", 0x44)
tombstone = nested.make_vk_dword("Tombstone", 0x55)
root = nested.make_nk("Root", [leaf, erase], [marker, tombstone])
Path("nested.hive").write_bytes(nested.finalize(root))
