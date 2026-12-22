"""T12: scan the controlled corpus and compare what QuantumScan saw with the MAP ground truth.

Usage: python -I corpus/scripts/verify.py BUILD_DIR [DOWNLOADS [x64|x86]]
  BUILD_DIR: a Debug build with quantumscan.exe, qs-pedump.exe and m1.qsdb
The samples are only read (scanned by the sandboxed worker, parsed by qs-pedump); they are
never executed. Per sample, the checks are structural (no detection metrics in M1):
  input sha256 and size == manifest
  result is COMPLETE or PARTIAL (never FAILED); exit code of the whole run is reported
  image_base, entry_rva == MAP
  every MAP segment's RVA == the report's section of the same index
  imports from qs-pedump --tables == the MAP's __imp_ symbols, matched by IAT slot (DLL and,
    for by-name imports, the name; ordinal imports carry no name in the PE)
  the driver's marker string is found by qs-pedump --strings
Findings are listed per sample as they are, with the M1 DB, for the record.
"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def main():
    build = sys.argv[1]
    dl = sys.argv[2] if len(sys.argv) > 2 else r"E:\QuantumScan-downloads"
    samples = os.path.join(dl, "corpus", "samples")
    mans = {}
    only = sys.argv[3] if len(sys.argv) > 3 else ""  # e.g. x86: only the 32-bit samples
    for f in sorted(glob.glob(os.path.join(REPO, "corpus", "manifests", "*.json"))):
        if os.path.basename(f) != "sources.json":
            m = json.load(open(f))
            if m.get("arch", "x64").startswith(only):
                mans[m["id"]] = m
    out = tempfile.mkdtemp(prefix="qs_corpus_")
    files = [os.path.join(samples, sid + ".exe") for sid in mans]
    p = subprocess.run([os.path.join(build, "quantumscan.exe"), "--db", os.path.join(build, "m1.qsdb"),
                        "--json-dir", out, "--state-dir", out] + files, capture_output=True, text=True)
    run_exit = p.returncode
    reports = {}
    for f in glob.glob(os.path.join(out, "*.json")):
        r = json.load(open(f))
        sid = re.sub(r"^\d{4}_", "", os.path.basename(f))[:-len(".exe.json")]
        reports[sid] = r
    pedump = os.path.join(build, "qs-pedump.exe")
    failures, rows, n_ordinal = 0, [], 0
    for sid, m in mans.items():
        exe = os.path.join(samples, sid + ".exe")
        problems = []
        r = reports.get(sid)
        if r is None:
            problems.append("no report")
            rows.append((sid, "-", problems, []))
            failures += 1
            continue
        c = r["canonical"]
        if c["input"]["sha256"] != m["sha256"] or c["input"]["size"] != m["size"]:
            problems.append("sha256/size differ from manifest")
        if c["result"] not in ("COMPLETE", "PARTIAL"):
            problems.append(f"result {c['result']}")
        pe = c.get("pe") or {}
        if pe.get("image_base") != m["image_base"]:
            problems.append(f"image_base {pe.get('image_base')} != {m['image_base']}")
        if pe.get("entry_rva") != m["entry_rva"]:
            problems.append(f"entry_rva {pe.get('entry_rva')} != {m['entry_rva']}")
        secs = pe.get("sections", [])
        for seg, rva in m["section_rvas"].items():
            i = int(seg) - 1
            if i >= len(secs) or secs[i]["rva"] != rva:
                problems.append(f"section {seg} rva != {rva}")
        t = subprocess.run([pedump, "--tables", exe], capture_output=True, text=True).stdout
        # imports are matched by IAT slot: the PE stores ordinal imports without a name, so
        # their names exist only in the MAP; by-name imports must also match by name
        seen, mod = {}, None  # slot -> (dll, name or None)
        for line in t.splitlines():
            mm = re.match(r'mod IMPORT \d+ .* name="([^"]*)"', line)
            if mm:
                mod = mm.group(1).lower()
                continue
            mm = re.match(r'\s+imp \d+ (?:name="([^"]*)"|ord=\d+).* slot=0x([0-9A-Fa-f]+)', line)
            if mm and mod is not None:
                seen[int(mm.group(2), 16)] = (mod, mm.group(1))
        want = {slot: (d, n) for d, fs in m["imports"].items() for n, slot in fs.items()}
        for slot, (d, n) in want.items():
            got = seen.get(slot)
            if got is None or got[0] != d or (got[1] is not None and got[1] != n):
                problems.append(f"import {d}!{n} at slot {slot:#x}: scanner saw {got}")
            elif got[1] is None:
                n_ordinal += 1
        for slot in set(seen) - set(want):
            problems.append(f"import at slot {slot:#x} {seen[slot]} not in the MAP")
        s = subprocess.run([pedump, "--strings", exe], capture_output=True, text=True).stdout
        if m["marker"] not in s:
            problems.append("marker string not found")
        finds = sorted({f"{h['outcome']} {h['asset_class']} {h['algorithm']}" for h in c.get("findings", [])})
        rows.append((sid, c["result"], problems, finds))
        failures += bool(problems)
    for sid, res, problems, finds in rows:
        print(f"{'ok  ' if not problems else 'FAIL'} {sid:40s} {res:9s} findings: {', '.join(finds) or '-'}")
        for pr in problems:
            print(f"       {pr}")
    n_imp = sum(sum(len(v) for v in m["imports"].values()) for m in mans.values())
    print(f"{len(mans) - failures}/{len(mans)} samples match their manifests "
          f"({n_imp} imports by IAT slot, {n_ordinal} of them by ordinal, "
          f"{sum(len(m['section_rvas']) for m in mans.values())} section RVAs checked); "
          f"quantumscan exit code {run_exit}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
