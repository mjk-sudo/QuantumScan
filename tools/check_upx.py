"""Compare scans of UPX-packed files with scans of the originals (SPEC D38).

usage: python -I tools/check_upx.py QUANTUMSCAN.EXE DB PAIRS.tsv     (each line: packed <TAB> original)

For every pair the findings (algorithm, class, outcome, strength, reachability) and the RVA, kind and
rule of all evidence must be equal. Files are only read. Exit 0 if every pair matches.
"""
import json, os, subprocess, sys, tempfile


def scan(exe, db, files):
    out = {}
    with tempfile.TemporaryDirectory() as d:
        for i in range(0, len(files), 40):
            part, sub = files[i:i + 40], os.path.join(d, str(i))
            os.mkdir(sub)
            subprocess.run([exe, "--db", db, "--json-dir", sub] + part, stdout=subprocess.DEVNULL, check=False)
            for n in os.listdir(sub):
                with open(os.path.join(sub, n), encoding="utf-8") as f:
                    out[part[int(n[:4]) - 1]] = json.load(f)["canonical"]
    return out


def view(c):
    f = sorted((x["algorithm"], x["asset_class"], x["param"], x["outcome"], x["strength"], x["reachability"], len(x["evidence"]))
               for x in c["findings"])
    skip = ("PACKING_INDICATOR", "CODE_SIGNING")
    e = sorted((x["kind"], x["rule"]["id"], x["location"].get("rva", -1), x["length"]) for x in c["evidence"]
               if not x["kind"].startswith(skip) and "CODE_SIGNING_CONTEXT" not in x.get("flags", []))
    return f, e


def main():
    exe, db, tsv = sys.argv[1:4]
    pairs = [l.rstrip("\n").split("\t") for l in open(tsv, encoding="utf-8") if l.strip()]
    r = scan(exe, db, sorted({x for p in pairs for x in p}))
    bad = nf = ne = 0
    for p, o in pairs:
        a, b = r[p], r[o]
        (fa, ea), (fb, eb) = view(a), view(b)
        why = [] if a.get("unpacked") else ["not unpacked: " + str([c.get("label") for c in a["coverage"] if c["stage"] == "PACKING"])]
        if fa != fb: why.append(f"findings {set(fa) ^ set(fb)}")
        if ea != eb: why.append(f"evidence only packed {sorted(set(ea) - set(eb))[:4]} only original {sorted(set(eb) - set(ea))[:4]}")
        nf += len(fb); ne += len(eb)
        if why:
            bad += 1
            print("DIFF", os.path.basename(p), *why, sep="\n   ")
    print(f"check_upx: {len(pairs) - bad}/{len(pairs)} pairs match ({nf} findings, {ne} evidence items in the originals)")
    return 1 if bad else 0


sys.exit(main())
