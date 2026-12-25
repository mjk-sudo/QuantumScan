"""Independent check of quantumscan --inventory (SPEC D41): recomputes the inventory from the saved reports.

Usage: python -I check_inventory.py INVENTORY.json INVENTORY.csv FOLDER...
Shares no code with src/core/inventory.c. Exit 0 only if every number and every list agrees.
"""
import collections
import csv
import json
import os
import re
import sys

PRIVATE = {"PKCS1_PRIVATE", "PKCS8_PRIVATE", "SEC1_PRIVATE", "CAPI_PRIVATE", "CNG_PRIVATE", "DSA_PRIVATE", "OPENSSH_PRIVATE", "PUTTY_PRIVATE",
           "OPENPGP_PRIVATE", "JWK_PRIVATE", "WIREGUARD_PRIVATE"}


def main():
    inv = json.load(open(sys.argv[1], encoding="ascii"))
    reports, other = [], 0
    for root in sys.argv[3:]:
        for d, _, names in os.walk(root):
            for n in names:
                if n.lower().endswith(".json"):
                    with open(os.path.join(d, n), encoding="utf-8") as f:
                        r = json.load(f)
                    if r.get("schema") == "quantumscan-report/1":
                        c, m = r["canonical"], r["run_metadata"]
                        reports.append({"host": m["host"], "path": m["input_path"], "when": m["finished_utc"], "src": os.path.join(d, n),
                                        "sha": (c.get("input") or {}).get("sha256", ""), "size": (c.get("input") or {}).get("size", 0),
                                        "result": c["result"], "reason": c.get("result_reason"),
                                        "f": [(f["algorithm"], f["asset_class"], f["param"], f["outcome"], f["reachability"]) for f in c["findings"]],
                                        "p": {(p["protocol"], p.get("version"), p["basis"], p.get("through"), p["update"], p.get("https_only"))
                                              for p in c.get("protocols", {}).get("items", [])},
                                        "keys": {e["sha256"]: e.get("key_bits", 0) for e in c["evidence"]
                                                 if e["kind"] == "KEY_MATERIAL" and e["key_form"] in PRIVATE}})
                    else:
                        other += 1
    newest = {}
    for r in reports:
        absolute = re.match(r"[A-Za-z]:[\\/]|\\\\", r["path"])
        k = (r["host"].lower(), r["path"].lower(), "" if absolute else r["sha"])
        if k not in newest or r["when"] > newest[k]["when"]:
            newest[k] = r
    use = list(newest.values())
    bad = []

    def same(what, a, b):
        if a != b:
            bad.append(what)
            print(f"DIFFERS {what}: inventory {str(a)[:300]} recomputed {str(b)[:300]}")

    def best(r, alg=None):
        o = [f[3] for f in r["f"] if alg in (None, f[0])]
        return 2 if "SUPPORTED" in o else 1 if o else 0

    same("reports", inv["inputs"]["reports"], len(reports))
    same("other", inv["inputs"]["other_json_files"], other)
    same("superseded", inv["inputs"]["superseded"], len(reports) - len(use))
    by_host = collections.defaultdict(list)
    for r in use:
        by_host[r["host"].lower()].append(r)
    names = [h["host"].lower() for h in inv["hosts"]]
    same("host names", sorted(names), sorted(by_host))
    algs = collections.defaultdict(lambda: [0, 0, 0, 0])
    for h in inv["hosts"]:
        rs = by_host[h["host"].lower()]
        per = {}
        for a in {f[0] for r in rs for f in r["f"]}:
            b = [best(r, a) for r in rs]
            per[a] = (b.count(2), b.count(1))
            algs[a][0 if 2 in b else 1] += 1
            algs[a][2] += b.count(2)
            algs[a][3] += b.count(1)
        res = collections.Counter(r["result"] for r in rs)
        same("host " + h["host"], [h[k] for k in ("files", "complete", "partial", "unsupported", "failed", "files_with_findings", "files_supported",
                                                  "files_with_private_key", "first_scan_utc", "last_scan_utc")],
             [len(rs), res["COMPLETE"], res["PARTIAL"], res["UNSUPPORTED"], res["FAILED"], sum(bool(r["f"]) for r in rs), sum(best(r) == 2 for r in rs),
              sum(bool(r["keys"]) for r in rs), min(r["when"] for r in rs), max(r["when"] for r in rs)])
        same("algorithms of " + h["host"], {a["algorithm"]: (a["files_supported"], a["files_not_established"]) for a in h["algorithms"]}, per)
    same("algorithms", {a["algorithm"]: [a["hosts_supported"], a["hosts_not_established"], a["files_supported"], a["files_not_established"]]
                        for a in inv["algorithms"]}, dict(algs))
    pro = collections.defaultdict(list)
    for r in use:
        for p in r["p"]:
            pro[p].append(r["host"].lower())
    got = {(p["protocol"], p.get("version"), p["basis"], p.get("through"), p["update"], p.get("https_only")): (p["hosts"], p["files"]) for p in inv["protocols"]}
    same("protocols", got, {p: (len(set(h)), len(h)) for p, h in pro.items()})
    same("protocol rows", len(got), len(inv["protocols"]))
    place = lambda s: (names[s["host"]], s["path"], s["scanned_utc"])
    spot = lambda r: (r["host"].lower(), r["path"], r["when"])
    prog = collections.defaultdict(list)
    keys = collections.defaultdict(list)
    for r in use:
        if r["sha"]:
            prog[r["sha"]].append(r)
        for k, bits in r["keys"].items():
            keys[k, bits].append(r)
    prog = {s: rs for s, rs in prog.items() if any(r["f"] for r in rs)}
    same("program list", sorted(p["sha256"] for p in inv["programs"]), sorted(prog))
    for p in inv["programs"]:
        rs = prog.get(p["sha256"], [])
        last = max((r["when"] for r in rs), default="")
        f = [(x["algorithm"], x["asset_class"], x["param"], x["outcome"], x["reachability"]) for x in p["findings"]]
        if not any(r["when"] == last and r["f"] == f for r in rs):
            bad.append("findings"), print("DIFFERS findings of", p["sha256"])
        same("program " + p["sha256"], (p["size"], p["hosts"], p["scans_differ"], sorted(map(place, p["seen"]))),
             (rs[0]["size"], len({r["host"].lower() for r in rs}), any(r["f"] != f for r in rs), sorted(map(spot, rs))))
    same("private keys", sorted((k["sha256"], k["key_bits"], k["hosts"], sorted(map(place, k["seen"]))) for k in inv["private_keys"]),
         sorted((k, b, len({r["host"].lower() for r in rs}), sorted(map(spot, rs))) for (k, b), rs in keys.items()))
    same("incomplete", sorted((names[x["host"]], x["path"], x["result"], x.get("reason")) for x in inv["incomplete"]),
         sorted((r["host"].lower(), r["path"], r["result"], r["reason"]) for r in use if r["result"] != "COMPLETE"))
    with open(sys.argv[2], encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))[1:]
    plain = lambda s: s[1:] if re.match(r"'[=+@-]", s) else s  # the guard against spreadsheet formulas
    same("CSV", sorted((plain(r[0]).lower(), plain(r[1]), r[2], r[3], r[4], int(r[5] or 0), r[6], r[7], r[8], r[9]) for r in rows),
         sorted((r["host"].lower(), r["path"], r["sha"], r["result"], x[0], x[2], x[1], x[3], x[4], r["when"]) for r in use for x in r["f"]))
    print(f"{len(use)} files on {len(by_host)} computers, {len(prog)} programs, {len(keys)} private keys, {len(rows)} CSV rows: "
          + ("all agree" if not bad else f"{len(bad)} differences"))
    sys.exit(1 if bad else 0)


main()
