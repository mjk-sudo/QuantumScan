"""check_packers QUANTUMSCAN DB LIST: scans packed programs and their originals and compares (SPEC D49).

LIST: lines "packer<TAB>packed<TAB>original". Prints per packer how many files are recognised as packed or
opened, in how many every finding of the original is there again, and whether anything was reported that the
original does not have. Files are read, never run."""
import collections, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor


def scan(exe, db, paths):
    out = {}
    def one(group):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run([exe, "--db", db, "--json-dir", t, *group], capture_output=True)
            for f in sorted(os.listdir(t)):
                c = json.load(open(os.path.join(t, f), encoding="utf-8"))["canonical"]
                i = int(f.split("_")[0]) - 1
                if i < len(group): out[group[i]] = c
    with ThreadPoolExecutor(4) as ex:
        list(ex.map(one, [paths[i::8] for i in range(8) if paths[i::8]]))
    return out


def found(c):
    return {(f["algorithm"], f["asset_class"]) for f in c.get("findings", [])}


def main():
    exe, db, tsv = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
    rows = [l.rstrip("\n").split("\t") for l in open(tsv, encoding="utf-8") if l.strip()]
    r = scan(exe, db, sorted({x for p in rows for x in p[1:]}))
    s = collections.defaultdict(lambda: [0] * 6)
    miss = []
    for k, p, o in rows:
        t = s[k]
        if p not in r or o not in r: continue
        a, b = found(r[p]), found(r[o])
        t[0] += 1
        t[1] += r[p].get("unpacked") is not None
        t[2] += r[p].get("unpacked") is not None or r[p]["result"] != "COMPLETE"
        if b: t[3] += 1; t[4] += b <= a
        t[5] += bool(a - b)
        if b - a or a - b: miss.append(f"{k} {os.path.basename(p)}: missing {sorted(b - a)} extra {sorted(a - b)}")
    print(f"{'packer':20} files opened flagged | with crypto, all found | extra findings")
    for k, t in [*sorted(s.items()), ("total", [sum(x) for x in zip(*s.values())])]:
        print(f"{k:20} {t[0]:5} {t[1]:6} {t[2]:7} | {t[4]:6} of {t[3]:<3}         | {t[5]}")
    if "-v" in sys.argv: print("\n".join(miss))


main()
