"""Measure the third unseen set (build3.py, SPEC D86): measure3.py QUANTUMSCAN DB OUT_DIR [-v]. -v only after the rules are final."""
import collections, glob, json, os, re, subprocess, sys
sys.argv, args = [sys.argv[0], "3"], sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build3
exe, db, out = map(os.path.abspath, args[:3]); v = "-v" in args
MAP = r"(?i)wc_rsa|mg_rsa_mod_pow|rsa_(sha256_|sign|verify|encrypt|decrypt|compute)|SymCryptRsaPkcs1|SymCryptRsaPss"
OTHER = r"(?i)ecdsa|ecc_|25519|SymCryptEcDsa|SymCryptDsa|SymCryptDh"
os.makedirs(out, exist_ok=True)
for f in glob.glob(out + "/*.json"): os.remove(f)
fs = sorted(glob.glob(build3.OUT + "/samples/*.exe"))
subprocess.run([exe, "--db", db, "--json-dir", out, "--jobs", "6", *fs], capture_output=True)
rows = collections.defaultdict(collections.Counter); n = 0
for f in sorted(glob.glob(out + "/*.json")):
    r = json.load(open(f, encoding="utf-8")); i = os.path.basename(r["run_metadata"]["input_path"])[:-4]; n += 1
    d, comp = i.split("-", 1); lib, truth, _ = build3.D[d]; c = r["canonical"]
    t = open(f"{build3.OUT}/truth/{i}.map", encoding="utf-8", errors="replace").read()
    if comp[:3] == "gcc": t = t.split("Linker script and memory map")[-1]
    if truth and not re.search(MAP, t): sys.exit(f"{i}: MAP does not show RSA")
    got = {x["algorithm"]: x["outcome"] for x in c["findings"]}; ev = {e["text"][:70] for e in c["evidence"] if e["kind"] == "CODE_PATTERN"}
    note = bool(c.get("bignum_code", {}).get("regions")); wrong = {a for a in got if a != "RSA" or not truth}
    k = rows[lib + (" RSA" if truth else " none")]; k["programs"] += 1; k["found"] += bool(truth) and "RSA" in got; k["clear"] += got.get("RSA") == "SUPPORTED"
    k["silent"] += bool(truth) and "RSA" not in got and not note; k["other"] += bool(wrong)
    if v: print(i, got, "note" if note else "", sorted(ev), "other code linked" if wrong and re.search(OTHER, t) else "")
if n != len(fs): sys.exit(f"{n} reports for {len(fs)} programs")
tot = collections.Counter()
for t, k in sorted(rows.items()):
    print(f"{t:14} programs {k['programs']:3}  found {k['found']:3}  of them clear {k['clear']:3}  silent {k['silent']:3}  other or wrong {k['other']}")
    tot.update({(t.split()[1], a): b for a, b in k.items()})
print("RSA", tot["RSA", "found"], "of", tot["RSA", "programs"], "; without public-key code", tot["none", "programs"], "wrong", tot["none", "other"])
