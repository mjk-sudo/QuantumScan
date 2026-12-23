"""SPEC D54: GO_FUNCTION evidence compared with a separate reader of the Go function table (tools/gotab.py).
usage: python tools/check_go.py QUANTUMSCAN DB FILE...   (0 wrong expected; every DB name in the table must be reported once)"""
import glob, json, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gotab
exe, db, files = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3:]
names = {p[5]: p[2] for p in (l.rstrip("\r\n").split("\t") for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../db/m1_db.tsv"), encoding="utf-8")) if len(p) > 5 and p[1] == "symbol" and "/" in p[5]}


def plain(n):
    while (m := re.sub(r"\[[^\[\]]*\]", "", n)) != n: n = m
    return n


bad = tot = tables = 0
with tempfile.TemporaryDirectory() as t:
    subprocess.run([exe, "--db", db, "--json-dir", t, *files], capture_output=True)
    for g in sorted(glob.glob(t + "/*.json")):
        r = json.load(open(g, encoding="utf-8")); c, f = r["canonical"], r["run_metadata"]["input_path"]
        tab = gotab.functions(f); want = {}
        for rva, n in tab[2] if tab else []:
            if plain(n) in names: want.setdefault(plain(n), rva)
        tables += bool(tab)
        got = {e["text"]: e["location"].get("rva") for e in c["evidence"] if e["kind"] == "GO_FUNCTION"}
        wrong = [n for n in want.keys() | got.keys() if n not in want or n not in got or (want[n] is not None and want[n] != got[n])]
        algs = {names[n] for n in want}
        lost = algs - {x["algorithm"] for x in c["findings"] if x["asset_class"] == "IMPLEMENTATION" and x["outcome"] == "SUPPORTED"}
        tot += len(want); bad += len(wrong) + len(lost)
        print(f"{os.path.basename(f):28} {c['result']:9} table {tab[1] if tab else '-':>4} names {len(got):3} of {len(want):3}  {' '.join(sorted(algs))}", wrong[:3] or "", lost or "")
print(f"check_go: {tables} function tables, {tot} names, {bad} wrong")
sys.exit(bool(bad))
