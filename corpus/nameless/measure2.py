"""Measure the second unseen set (build2.py, SPEC D63): measure2.py QUANTUMSCAN DB OUT_DIR [-v]

Counts per algorithm family of the driver: found / programs, and findings of a family that the linker MAP does not show.
-v names the misses: only after the rules are final."""
import collections, glob, json, os, re, subprocess, sys
sys.argv, args = [sys.argv[0], "2"], sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build2
exe, db, out = map(os.path.abspath, args[:3]); v = "-v" in args
FAM = {"RSA": "RSA", "FFDH": "DH", "DSA": "DSA", "ECDH": "EC", "ECDSA": "EC", "EC_UNSPECIFIED": "EC", "X25519": "C25519", "ED25519": "C25519", "CURVE25519_UNSPECIFIED": "C25519"}
MAP = {"RSA": r"(?i)rsa_ssh1_encrypt|RSA_(encrypt|decrypt|public|private)|crypto_rsa_exptmod|rsa_verify", "DH": r"dh_groups_get", "EC": r"\becc_|ecdsa", "C25519": r"25519"}
os.makedirs(out, exist_ok=True)
for f in glob.glob(out + "/*.json"): os.remove(f)
fs = sorted(glob.glob(build2.OUT + "/samples/*.exe"))
subprocess.run([exe, "--db", db, "--json-dir", out, *fs], capture_output=True)
rows = collections.defaultdict(collections.Counter); n = 0
for f in sorted(glob.glob(out + "/*.json")):
    r = json.load(open(f, encoding="utf-8")); i = os.path.basename(r["run_metadata"]["input_path"])[:-4]; n += 1
    d, comp = i.split("-", 1); truth = build2.D[d][1]; got = {FAM[x["algorithm"]] for x in r["canonical"]["findings"]}
    t = open(f"{build2.OUT}/truth/{i}.map", encoding="utf-8", errors="replace").read()
    if comp[:3] == "gcc": t = t.split("Linker script and memory map")[-1]
    linked = {k for k, x in MAP.items() if re.search(x, t)}
    if truth and truth not in linked: sys.exit(f"{i}: MAP does not show {truth}")
    note = bool(r["canonical"].get("bignum_code", {}).get("regions")); k = rows[truth or "none"]; k["programs"] += 1
    if truth: k["found"] += truth in got; k["silent"] += truth not in got and not note
    wrong = got - linked; k["wrong"] += bool(wrong)
    if v and (truth not in got and truth or wrong): print("MISSED" if truth and truth not in got else "WRONG", i, sorted(got), "big-number note" if note else "SILENT")
if n != len(fs): sys.exit(f"{n} reports for {len(fs)} programs")
for t, k in sorted(rows.items()): print(f"{t:6} programs {k['programs']:3}  found {k['found']:3}  silent {k['silent']:3}  wrong family {k['wrong']}")
