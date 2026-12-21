"""Independent re-computation of a QuantumScan dependency map (SPEC D26).

usage: python -I tools/check_depmap.py DEPMAP.json REPORT_DIR

REPORT_DIR holds the reports of the same run (quantumscan --dep-map F --json-dir DIR ...).
Recomputes, from the reports alone, every dependency count, unresolved import and crypto_reach
entry (import resolution by file name and export name or alias, forwarders "module.name" up to
4 hops, BFS over CALL/TAIL_JMP inside the target module to the functions holding a finding's
code uses) and compares with the map. crypto_chains: recomputes, per import, the shortest chain
of imported functions (at most 6 modules) to each further module whose reached functions hold a
finding's code use, compares the set (from, import, to, length), and checks every listed chain link
by link and its algorithms. Exit 1 on any difference.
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
    # ---- crypto_chains ----
    def reached(m, rva):
        dist = {rva: 0}
        q = collections.deque([rva])
        while q:
            x = q.popleft()
            for c in info[m]["adj"][x]:
                if c not in dist:
                    dist[c] = dist[x] + 1
                    q.append(c)
        return dist
    memo = {}

    def node(m, rva):  # -> (findings ids, {(module, rva): set of import names used})
        if (m, rva) in memo:
            return memo[(m, rva)]
        dist = reached(m, rva)
        fids = {fid for fr, fid in info[m]["sinks"] if fr in dist}
        succ = collections.defaultdict(set)
        cg = info[m]["cg"]
        by_id = {im["id"]: im for im in cg["imports"]}
        for e in cg["edges"]:
            if "import" in e and e["caller"] in dist:
                im = by_id[e["import"]]
                b = mod_named(im["module"]) if im["module"] is not None else None
                if isinstance(b, int) and im["name"] is not None:
                    rr = resolve(b, im["name"])
                    if rr:
                        succ[(rr[0], rr[1])].add(im["name"])
        memo[(m, rva)] = (fids, succ)
        return memo[(m, rva)]

    chains = set()
    for a, ia in enumerate(info):
        if ia is None:
            continue
        for im in ia["cg"]["imports"]:
            b = mod_named(im["module"]) if im["module"] is not None else None
            if not isinstance(b, int) or im["name"] is None:
                continue
            rr = resolve(b, im["name"])
            if rr is None:
                continue
            start = (rr[0], rr[1])
            dep = {start: 1}
            q = collections.deque([start])
            done = set()
            while q:
                v = q.popleft()
                fids, succ = node(*v)
                if fids and v[0] not in done:
                    done.add(v[0])
                    if dep[v] >= 2:
                        chains.add((a, im["name"], v[0], dep[v]))
                if dep[v] >= 6:
                    continue
                for w in succ:
                    if w not in dep:
                        dep[w] = dep[v] + 1
                        q.append(w)
    got_chains = set()
    link_bad = 0
    for x in dm.get("crypto_chains", []):
        L = x["links"]
        got_chains.add((x["from"], x["import"], x["to"], len(L)))
        ia = info[x["from"]]
        im0 = [im for im in ia["cg"]["imports"] if im["name"] == x["import"]]
        ok = any(isinstance(mod_named(im["module"]), int) and
                 resolve(mod_named(im["module"]), im["name"])[:2] == (L[0]["module"], L[0]["export_rva"])
                 for im in im0 if resolve(mod_named(im["module"]), im["name"]) if isinstance(mod_named(im["module"]), int))
        for k in range(1, len(L)):
            _, succ = node(L[k - 1]["module"], L[k - 1]["export_rva"])
            ok = ok and L[k]["function"] in succ.get((L[k]["module"], L[k]["export_rva"]), ())
        fids, _ = node(L[-1]["module"], L[-1]["export_rva"])
        algs = sorted({info[L[-1]["module"]]["alg"][f] for f in fids})
        ok = ok and L[-1]["module"] == x["to"] and sorted(x["algorithms"]) == algs and len(set(x["algorithms"])) == len(x["algorithms"])
        if not ok:
            link_bad += 1
            if link_bad <= 5:
                print("    bad chain:", json.dumps(x)[:200])
    if dm.get("crypto_chains_total", 0) != len(dm.get("crypto_chains", [])):
        print("    crypto_chains_total", dm.get("crypto_chains_total"), "!= listed", len(dm.get("crypto_chains", [])))
        link_bad += 1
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
    same = chains == got_chains
    print(f"{'crypto_chains':20} recomputed {len(chains):5}  in map {len(got_chains):5}  {'MATCH' if same else 'DIFFER'}"
          f"; links checked: {len(dm.get('crypto_chains', [])) - link_bad} ok, {link_bad} bad")
    if not same:
        for y in sorted(map(repr, chains ^ got_chains))[:5]:
            print("   ", y[:200])
    bad += (not same) + (link_bad > 0)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
