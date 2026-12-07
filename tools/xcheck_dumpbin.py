"""Cross-check qs-pedump against `dumpbin /headers` (independent oracle: Microsoft's own tool).

Usage: python -I xcheck_dumpbin.py --pedump PATH --dumpbin PATH FILE...
Both tools only read FILE as data. Stdlib only. Exit 0 if every file agrees, 1 otherwise.

Compared: machine, section count, optional-header size, characteristics, magic, entry point,
image base, alignments, SizeOfImage, SizeOfHeaders, subsystem, DLL characteristics,
NumberOfRvaAndSizes, every data directory, and per section: name, VirtualSize, VirtualAddress,
SizeOfRawData, PointerToRawData, Characteristics (sections only if qs-pedump reports VALID*).
Not compared: anything dumpbin derives (it applies loader rounding we deliberately do not).
"""
import argparse
import re
import subprocess
import sys

HDR = {  # dumpbin label (prefix) -> qs-pedump key
    "machine": "machine", "number of sections": "num_sections", "size of optional header": "opt_size",
    "characteristics": "characteristics", "magic #": "magic", "entry point": "entry_rva",
    "image base": "image_base", "section alignment": "section_alignment",
    "file alignment": "file_alignment", "size of image": "size_of_image",
    "size of headers": "size_of_headers", "subsystem": "subsystem",
    "DLL characteristics": "dll_characteristics", "number of directories": "num_rva_and_sizes",
}
LINE = re.compile(r"^\s*([0-9A-F]+) (.+?)\s*$")
DIR = re.compile(r"^\s*([0-9A-F]+) \[\s*([0-9A-F]+)\] RVA \[size\] of ")
SEC = {"name": None, "virtual size": 0, "virtual address": 1, "size of raw data": 2,
       "file pointer to raw data": 3, "flags": 4}


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
    return p.returncode, p.stdout


def parse_dumpbin(text):
    hdr, dirs, secs, cur, part = {}, [], [], None, None
    for raw in text.splitlines():
        s = raw.strip()
        if s == "FILE HEADER VALUES": part = "file"; continue
        if s == "OPTIONAL HEADER VALUES": part = "opt"; continue
        m = re.match(r"SECTION HEADER #([0-9A-F]+)$", s)
        if m:
            part, cur = "sec", {"vals": [None] * 5}
            secs.append(cur)
            continue
        if s.startswith("Summary"): break
        if part == "sec":
            if s.endswith(" name"):
                cur["name"] = s[: -len(" name")]
                continue
            lm = LINE.match(raw)
            if lm:
                label = re.sub(r"\s*\(.*\)$", "", lm.group(2))  # "virtual address (0000...)" -> "virtual address"
                idx = SEC.get(label)
                if idx is not None and cur["vals"][idx] is None:
                    cur["vals"][idx] = int(lm.group(1), 16)
            continue
        dm = DIR.match(raw)
        if dm:
            dirs.append((int(dm.group(1), 16), int(dm.group(2), 16)))
            continue
        lm = LINE.match(raw)
        if lm and part in ("file", "opt"):
            for label, key in HDR.items():
                if lm.group(2).startswith(label) and key not in hdr:
                    hdr[key] = int(lm.group(1), 16)
                    break
    return hdr, dirs, secs


def parse_pedump(text):
    kv = {}
    for line in text.splitlines():
        k, _, v = line.partition("=")
        kv[k] = v
    return kv


def check(path, pedump, dumpbin):
    rc, out = run([pedump, path])
    if rc != 0:
        return [f"qs-pedump exit {rc}"], None
    q = parse_pedump(out)
    rc, out = run([dumpbin, "/nologo", "/headers", path])
    if rc != 0:
        return None, q  # oracle unavailable (dumpbin failed or crashed): no claim either way
    hdr, dirs, secs = parse_dumpbin(out)
    errs = []
    for key in HDR.values():
        if key not in hdr:
            errs.append(f"dumpbin output has no {key}")
        elif key not in q:
            errs.append(f"qs-pedump has no {key}")
        elif int(q[key], 16) != hdr[key]:
            errs.append(f"{key}: qs={q[key]} dumpbin={hdr[key]:X}")
    ndir = min(hdr.get("num_rva_and_sizes", 0), 16)
    if len(dirs) != ndir:
        errs.append(f"dumpbin listed {len(dirs)} directories, expected {ndir}")
    for i, (va, size) in enumerate(dirs):
        got = q.get(f"dir.{i}")
        if got != f"{va:X},{size:X}":
            errs.append(f"dir.{i}: qs={got} dumpbin={va:X},{size:X}")
    if q.get("outcome", "").startswith("VALID"):
        if len(secs) != hdr.get("num_sections"):
            errs.append(f"dumpbin listed {len(secs)} sections")
        for i, s in enumerate(secs, 1):
            got = q.get(f"section.{i}", "").split(" ")[0]
            want = ",".join([s.get("name", "?")] + [("%X" % v) if v is not None else "?" for v in s["vals"]])
            if got != want:
                errs.append(f"section.{i}: qs={got} dumpbin={want}")
    return errs, q


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pedump", required=True)
    ap.add_argument("--dumpbin", required=True)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    bad = no_oracle = 0
    for f in a.files:
        errs, q = check(f, a.pedump, a.dumpbin)
        tag = "NO-ORACLE" if errs is None else "MISMATCH" if errs else "agree"
        info = f"{q.get('outcome')}/{q.get('reason')} sections=0x{q.get('num_sections', '-')}" if q else ""
        print(f"{tag:9} {info:34} {f}")
        for e in errs or []:
            print(f"          - {e}")
        bad += bool(errs)
        no_oracle += errs is None
    compared = len(a.files) - no_oracle
    print(f"xcheck_dumpbin: {compared - bad}/{compared} compared files agree; "
          f"{no_oracle} not compared (dumpbin failed on them)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
