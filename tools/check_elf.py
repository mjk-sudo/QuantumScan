"""Independent check of ELF function names (SPEC D56): the DB names that "readelf" lists must be the names reported.

  python -I tools/check_elf.py QUANTUMSCAN DB db/m1_db.tsv OUT_DIR READELF LIST_OF_FILES.txt"""
import collections, concurrent.futures as cf, glob, json, os, subprocess, sys
exe, db, tsv, out, readelf, lst = sys.argv[1:]
exe, db = os.path.abspath(exe), os.path.abspath(db)
files = [x for x in open(lst, encoding="utf-8").read().split("\n") if x]
names = set()
for l in open(tsv, encoding="utf-8"):
    c = l.rstrip("\n").split("\t")
    if len(c) > 5 and c[1] == "symbol": names.add(c[5])
os.makedirs(out, exist_ok=True)
for i in range(0, len(files), 60): 
    d = os.path.join(out, f"b{i}"); os.makedirs(d, exist_ok=True)
    subprocess.run([exe, "--db", db, "--jobs", "4", "--json-dir", d, *files[i:i + 60]], capture_output=True)
def want(f):
    r = subprocess.run([readelf, "-sW", f], capture_output=True).stdout.decode("utf-8", "replace")
    s = set()
    for l in r.splitlines():
        p = l.split()
        if len(p) < 8 or not p[0].rstrip(":").isdigit(): continue
        typ, ndx, n = p[3], p[6], p[7].split("@")[0]
        if n in names and (typ in ("FUNC", "IFUNC") if ndx != "UND" else typ in ("FUNC", "IFUNC", "NOTYPE")): s.add((n, ndx == "UND"))
    return {(n, u) for n, u in s if not (u and (n, False) in s)}
cnt, bad = collections.Counter(), []
reps = {}
for p in glob.glob(os.path.join(out, "*", "*.json")):
    r = json.load(open(p, encoding="utf-8")); reps[r["run_metadata"]["input_path"]] = r["canonical"]
with cf.ThreadPoolExecutor(6) as ex: W = dict(zip(files, ex.map(want, files)))
for f in files:
    c = reps.get(f)
    if not c: bad.append((f, "no report")); continue
    if c.get("file_format") != "ELF": cnt["not read: " + str(c["result_reason"]) + (" big-endian" if open(f, "rb").read(6)[5] == 2 else "")] += 1; continue
    have = {(e["text"], e["kind"] == "IMPORT") for e in c["evidence"] if e["kind"] in ("IMPORT", "EXPORT", "SYMBOL")}
    cnt["ELF files read"] += 1; cnt["names"] += len(have); cnt["files with names"] += bool(have); cnt["machine %s" % c["elf_machine"]] += 1
    if have != W[f]: bad.append((f[-70:], sorted(have ^ W[f])[:5]))
print(len(names), "DB names;", dict(cnt)); print("differences:", len(bad)); [print("  ", x) for x in bad[:10]]
sys.exit(bool(bad))
