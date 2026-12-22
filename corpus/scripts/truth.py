"""T12 ground truth from MSVC linker MAP files (stdlib only). Never uses pefile/lief or our
own scanner: the linker that produced the PE is the source of truth.

From a MAP file:
  preferred load address  -> image_base
  "entry point at S:O"    -> entry_rva (via the RVA of a public symbol in segment S)
  Publics by Value        -> per-segment RVA base (section RVAs), linked functions per library
                             object, imports (__imp_ symbols: DLL, name, IAT slot RVA)
Also records the sample's size and SHA-256.
"""
import hashlib
import json
import os
import re

_PUB = re.compile(r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(\S+)\s+([0-9a-fA-F]{16}|[0-9a-fA-F]{8})\s+(f\s+)?(i\s+)?(\S.*)?$")


def manifest_from_map(map_path, exe_path, x86=False):
    text = open(map_path, encoding="ascii", errors="replace").read()
    m = re.search(r"Preferred load address is ([0-9a-fA-F]+)", text)
    base = int(m.group(1), 16)
    m = re.search(r"entry point at\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{8})", text)
    entry_seg, entry_off = int(m.group(1), 16), int(m.group(2), 16)

    seg_base = {}  # segment -> section RVA (from any symbol: rva - offset)
    functions, imports = {}, {}
    in_pub = False
    for line in text.splitlines():
        if "Publics by Value" in line or line.strip() == "Static symbols":
            in_pub = True
            continue
        if line.strip().startswith("entry point at"):
            continue
        mm = _PUB.match(line) if in_pub else None
        if not mm:
            continue
        seg, off, name, rvab = int(mm.group(1), 16), int(mm.group(2), 16), mm.group(3), int(mm.group(4), 16)
        is_func = bool(mm.group(5))
        obj = (mm.group(7) or "").strip()
        if seg == 0 or rvab == 0:
            continue
        rva = rvab - base
        seg_base.setdefault(seg, rva - off)
        if name.startswith("__imp_") and obj.lower().endswith(".dll"):
            dll = obj.split(":")[-1].lower()
            sym = name[len("__imp_"):]
            if x86:  # C names are decorated: _name (cdecl), _name@N (stdcall); C++ names (?...) are not
                sym = re.sub(r"^_|@\d+$", "", sym) if not sym.startswith("?") else sym
            imports.setdefault(dll, {})[sym] = rva  # IAT slot RVA
        elif is_func and ":" in obj and not obj.lower().endswith(".dll"):  # not import thunks
            lib = obj.split(":")[0].lower()
            functions.setdefault(lib, set()).add(name)
    if entry_seg not in seg_base:
        raise ValueError(f"{map_path}: no symbol in the entry point's segment")
    data = open(exe_path, "rb").read()
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "image_base": base,
        "entry_rva": seg_base[entry_seg] + entry_off,
        "section_rvas": {str(s): r for s, r in sorted(seg_base.items())},  # MAP segment n = section n
        "imports": {d: dict(sorted(f.items())) for d, f in sorted(imports.items())},  # name -> IAT slot RVA
        "linked_functions": {lib: sorted(f) for lib, f in sorted(functions.items())},
        "truth_source": "MSVC linker MAP file (" + os.path.basename(map_path) + ")",
    }


def write_manifest(path, man):
    with open(path, "w", encoding="ascii", newline="\n") as f:
        json.dump(man, f, indent=1, sort_keys=True)
        f.write("\n")
