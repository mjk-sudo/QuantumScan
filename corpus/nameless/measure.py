"""How much crypto is found in programs that carry no names (SPEC D62)?   measure.py QUANTUMSCAN DB OUT_DIR [dev|held|all] [-v]
Per algorithm family. "-v" names the missed programs; do not use it on "held" before the rules are final."""
import collections, glob, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv, args = [sys.argv[0], "x64"], sys.argv[1:]
import build
exe, db, out = map(os.path.abspath, args[:3]); which = args[3] if len(args) > 3 else "all"; v = "-v" in args
FAM = {"RSA": "RSA", "FFDH": "DH", "DSA": "DSA", "ECDH": "EC", "ECDSA": "EC", "EC_UNSPECIFIED": "EC", "X25519": "C25519", "ED25519": "C25519", "CURVE25519_UNSPECIFIED": "C25519"}
MAP = {"RSA": r"rsa_(make|exptmod|sign|keygen|i31)|RSAFunction", "DSA": r"\bdsa_|DL_Algorithm_GDSA|DL_GroupParameters_DSA", "DH": r"\bdh_(gen|make|sh)|DH_Domain", "EC": r"\becc_|uECC|ecdsa|secp256k1_|br_ec_(p|all)|p256_|EcRecommended", "C25519": r"25519|eddsa|crypto_(sign|scalarmult)|\bge_(p3|scalar|double)"}
os.makedirs(out, exist_ok=True)
for f in glob.glob(out + "/*.json"): os.remove(f)
fs = sorted(glob.glob(build.OUT + "/samples/*.exe"))
fs = [f for f in fs if which in ("all", build.LIBS[build.D[os.path.basename(f).split("-")[0]][0]][0])]
subprocess.run([exe, "--db", db, "--jobs", "6", "--json-dir", out, *fs], capture_output=True)
rows, n = collections.defaultdict(collections.Counter), 0
for p in glob.glob(out + "/*.json"):
    r = json.load(open(p, encoding="utf-8")); f = r["run_metadata"]["input_path"].replace("\\", "/"); i = os.path.basename(f)[:-4]
    if f.replace("/", "\\") not in {x.replace("/", "\\") for x in fs}: continue
    lib, truth, _ = build.D[i.split("-")[0]]; split = build.LIBS[lib][0]; c = r["canonical"]; n += 1
    got = {FAM[x["algorithm"]] for x in c["findings"]}
    t = open(f"{build.OUT}/truth/{i}.map", encoding="utf-8", errors="replace").read()
    linked = {k for k, rx in MAP.items() if re.search(rx, t)}
    if truth and truth not in linked: sys.exit(f"{i}: MAP does not show {truth}: {linked}")
    bn = (c.get("big_number_code") or c.get("bignum_code") or {}).get("regions", 0)
    k = rows[split, truth or "none"]; k["programs"] += 1
    if truth:
        k["found"] += truth in got
        k["silent"] += not got and not bn                       # no finding and no note either
        if truth not in got and v: print("MISSED", i, sorted(got), "bignum note" if bn else "SILENT")
    wrong = got - linked - {truth}
    k["wrong family"] += bool(wrong)
    if wrong and v: print("WRONG", i, sorted(wrong))
print(f"{n} of {len(fs)} programs")
for s in ("dev", "held"):
    a = [(k[1], c) for k, c in sorted(rows.items()) if k[0] == s]
    for name, c in a: print(f"{s:5}{name:8} programs {c['programs']:3}  found {c['found'] if name != 'none' else '-':>3}  silent {c['silent'] if name != 'none' else '-':>3}  wrong family {c['wrong family']}")
    if a: print(f"{s:5}total    with crypto {sum(c['programs'] for m, c in a if m != 'none')}, found {sum(c['found'] for m, c in a)}; crypto-free {sum(c['programs'] for m, c in a if m == 'none')}, wrong {sum(c['wrong family'] for m, c in a if m == 'none')}")
sys.exit(n != len(fs))
