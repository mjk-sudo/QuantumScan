"""SPEC D66: ARM64 programs against the x64 builds of the same programs.
usage: check_arm64.py QUANTUMSCAN DB ROOT...   Pairs .../arm64/NAME with .../x64/NAME below each ROOT (read only).
Whatever the ARM64 report finds must also be in the x64 one, except in version differences; what only x64 shows must rest on machine code."""
import collections, glob, json, os, subprocess, sys, tempfile
exe, db = map(os.path.abspath, sys.argv[1:3]); pairs = []
for r in sys.argv[3:]:
    for b, _, fs in os.walk(r):
        if os.path.basename(b).lower() != "arm64": continue
        x = os.path.join(os.path.dirname(b), "x64")
        pairs += [(os.path.join(b, f), os.path.join(x, f)) for f in fs if f.lower().endswith((".exe", ".dll")) and os.path.exists(os.path.join(x, f))]
CODE = {"CODE_IMMEDIATE", "CALL_ARGUMENT", "CODE_PATTERN", "DECODED_STRING"}
with tempfile.TemporaryDirectory() as d:
    files = [x for p in pairs for x in p]
    for i in range(0, len(files), 100):
        subprocess.run([exe, "--db", db, "--json-dir", f"{d}/{i}", *files[i:i + 100]], capture_output=True)
    rep = {}
    for f in glob.glob(d + "/*/*.json"):
        r = json.load(open(f, encoding="utf-8"))
        if "canonical" in r: rep[os.path.normcase(os.path.normpath(r["run_metadata"]["input_path"]))] = r["canonical"]
n = collections.Counter()
def algs(c, code):
    ev = {e["id"]: e for e in c["evidence"]}
    return {f["algorithm"] for f in c["findings"] if code or any(ev[i]["kind"] not in CODE for i in f["evidence"])}
for a, x in pairs:
    ra, rx = (rep.get(os.path.normcase(os.path.normpath(p))) for p in (a, x))
    if not ra or not rx: n["no report"] += 1; print("NO REPORT", a); continue
    n["pairs"] += 1; n[ra["pe"]["machine"]] += 1; n["arm64 " + ra["result"]] += 1
    if ra["result"] == "UNSUPPORTED": print("UNSUPPORTED", a, ra.get("reason")); continue
    ga, gx, gn = algs(ra, True), algs(rx, True), algs(rx, False)
    n["with findings"] += bool(ga or gx); n["same"] += ga == gx
    if ga - gx or gn - ga: n["differ"] += 1; print("DIFFERS", os.path.basename(a), "only arm64:", sorted(ga - gx), "only x64, not from code:", sorted(gn - ga))
    elif ga != gx: n["x64 shows more, from machine code"] += 1
print("check_arm64:", dict(n))
