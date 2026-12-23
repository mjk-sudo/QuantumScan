"""Appended patterns must not hide a program's findings (SPEC D50).

usage: python -I tools/check_flood.py QUANTUMSCAN.EXE DB

A copy of a Windows program that calls key functions gets 250,000 matches of one DB pattern appended. The
copy is only read. Every finding of the original must still be there, and the report must be accepted and
say PARTIAL (exit 2). Exit 77 = none of the programs is on this PC.
"""
import json, os, subprocess, sys, tempfile

exe, db = map(os.path.abspath, sys.argv[1:3])
sys32 = os.path.join(os.environ["SystemRoot"], "System32")
OID = bytes.fromhex("06092a864886f70d010101")            # rsaEncryption, as in db/m1_db.tsv


def scan(d, name, data):
    f, out = os.path.join(d, name + ".exe"), os.path.join(d, name)
    os.mkdir(out)
    with open(f, "wb") as h: h.write(data)
    p = subprocess.run([exe, "--db", db, "--json-dir", out, f], capture_output=True, text=True, errors="replace")
    c = [json.load(open(os.path.join(out, n), encoding="utf-8"))["canonical"] for n in os.listdir(out)]
    if len(c) != 1: raise SystemExit(f"{name}: no report, exit {p.returncode}\n{p.stdout[-600:]}")
    return p.returncode, c[0]


def view(c): return {(x["algorithm"], x["asset_class"], x["param"], x["outcome"]) for x in c["findings"]}


for prog in ("BioIso.exe", "certutil.exe", "schannel.dll", "ncryptprov.dll"):
    p = os.path.join(sys32, prog)
    if not os.path.exists(p): continue
    data = open(p, "rb").read()
    with tempfile.TemporaryDirectory() as d:
        _, a = scan(d, "plain", data)
        if not any(e["kind"] == "CALL_ARGUMENT" for e in a["evidence"]): continue
        rc, b = scan(d, "flood", data + bytes(16) + OID * 250000)
    lost = view(a) - view(b)
    print(f"check_flood: {prog}: {len(view(a))} findings, lost {sorted(lost, key=str)}, exit {rc}, {b['result']}, {len(b['evidence'])} evidence items")
    sys.exit(0 if not lost and rc == 2 and b["result"] == "PARTIAL" else 1)
sys.exit(77)
