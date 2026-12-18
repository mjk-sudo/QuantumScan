"""Independent re-computation of a QuantumScan dependency map (SPEC D26).

usage: python -I tools/check_depmap.py DEPMAP.json REPORT_DIR

REPORT_DIR holds the reports of the same run (quantumscan --dep-map F --json-dir DIR ...).
Recomputes, from the reports alone, every dependency count, unresolved import and crypto_reach
entry (import resolution by file name and export name or alias, forwarders "module.name" up to
4 hops, BFS over CALL/TAIL_JMP inside the target module to the functions holding a finding's
code uses) and compares with the map. Exit 1 on any difference.
"""
import collections
import glob
import json
import os
import sys


def main():
    dm = json.load(open(sys.argv[1]))
    reps = {}
    for p in glob.glob(os.path.join(sys.argv[2], "*.json")):
        r = json.load(open(p))
        reps[os.path.basename(r["run_metadata"]["input_path"].replace("/", "\\").split("\\")[-1]).lower()] = r
    mods = [reps[m["file"].lower()] for m in dm["modules"]]
    names = [m["file"].lower() for m in dm["modules"]]
    cnt = collections.Counter(names)

    def mod_named(s):
        s = s.lower()
        if cnt[s] > 1:
            return "ambiguous"
        return names.index(s) if s in names else None

    info = []
    for r in mods:
        cg = r.get("call_graph")
        if not cg or "functions" not in cg:
            info.append(None)
            continue
        ex = {}
        for f in cg["functions"]:
            for nm in f["export_names"]:
                ex[nm] = f["rva"]
        adj = collections.defaultdict(list)
        for e in cg["edges"]:
            if "callee" in e:
                adj[e["caller"]].append(e["callee"])
        sinks = [(fr, x["finding"]) for x in cg["exposure_paths"] for fr in x["sink_functions"]]
        fw = {f["name"]: f["target"] for f in cg["forwarders"]}
        info.append({"ex": ex, "adj": adj, "sinks": sinks, "fw": fw, "cg": cg,
                     "alg": [f["algorithm"] for f in r["canonical"]["findings"]]})

    def resolve(b, name):
        hops = 0
        while True:
            if info[b] is None:
                return None
            if name in info[b]["ex"]:
                return b, info[b]["ex"][name], hops
            t = info[b]["fw"].get(name)
            if hops == 4 or t is None or "." not in t:
                return None
            mod, fn = t.rsplit(".", 1)
            if fn.startswith("#") or not mod:
                return None
            nb = mod_named(mod + ".dll")
            if not isinstance(nb, int):
                return None
            b, name, hops = nb, fn, hops + 1

    deps, unres, reach = [], [], []
    for a, ia in enumerate(info):
        if ia is None:
            continue
        cg = ia["cg"]
        by_id = {im["id"]: im for im in cg["imports"]}
        sites = collections.Counter()
        callers = collections.defaultdict(list)
        for e in cg["edges"]:
            if "import" in e:
                sites[e["import"]] += e["sites"]
                callers[e["import"]].append(e["caller"])
        for b in range(len(mods)):
            ims = [im for im in cg["imports"] if im["module"] is not None and mod_named(im["module"]) == b]
            if not ims:
                continue
            res = [resolve(b, im["name"]) if im["name"] is not None else None for im in ims]
            deps.append((a, b, len(ims), sum(x is not None for x in res), sum(1 for x in res if x and x[2] > 0),
                         sum(sites[im["id"]] for im in ims)))
        for im in cg["imports"]:
            b = mod_named(im["module"]) if im["module"] is not None else None
            if not isinstance(b, int):
                continue
            rr = resolve(b, im["name"]) if im["name"] is not None else None
            if rr is None:
                unres.append((a, b, im["name"]))
                continue
            tb, rva, hops = rr
            if not info[tb]["sinks"]:
                continue
            dist = {rva: 0}
            q = collections.deque([rva])
            while q:
                x = q.popleft()
                for c in info[tb]["adj"][x]:
                    if c not in dist:
                        dist[c] = dist[x] + 1
                        q.append(c)
            best = {}
            for fr, fid in info[tb]["sinks"]:
                if fr in dist and (fid not in best or (dist[fr], fr) < best[fid]):
                    best[fid] = (dist[fr], fr)
            if best:
                reach.append((a, im["name"], tb, b, hops, rva, sorted(callers[im["id"]]),
                              sorted((fid, info[tb]["alg"][fid], v[1], v[0]) for fid, v in best.items())))
    got_deps = [(x["from"], x["to"], x["imported_functions"], x["resolved_exports"], x["resolved_through_forwarders"],
                 x["call_sites"]) for x in dm["dependencies"]]
    got_unres = [(x["from"], x["to"], x["name"]) for x in dm["unresolved_imports"]]
    got_reach = [(x["from"], x["import"], x["to"], x["imported_from"], x["forwarder_hops"], x["export_rva"],
                  sorted(x["callers"]), sorted((f["id"], f["algorithm"], f["sink_function"], f["calls_inside"])
                                               for f in x["findings"])) for x in dm["crypto_reach"]]
    bad = 0
    for label, want, got in (("dependencies", deps, got_deps), ("unresolved_imports", unres, got_unres),
                             ("crypto_reach", reach, got_reach)):
        same = sorted(map(repr, want)) == sorted(map(repr, got))
        print(f"{label:20} recomputed {len(want):5}  in map {len(got):5}  {'MATCH' if same else 'DIFFER'}")
        if not same:
            bad += 1
            for x in sorted(set(map(repr, want)) ^ set(map(repr, got)))[:5]:
                print("   ", x[:200])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
