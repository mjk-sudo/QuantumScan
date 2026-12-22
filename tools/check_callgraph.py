"""Independent check of the call graph (SPEC D24) in QuantumScan reports.

usage: python -I tools/check_callgraph.py REPORT_DIR SAMPLES_DIR [MAP_DIR]

For every report with a "call_graph" whose input is in SAMPLES_DIR (matched by sha256):
  1. every edge's first_site is re-read from the raw file bytes:
       CALL      E8 rel32            -> target == callee
       TAIL_JMP  E9 rel32 / EB rel8  -> target == callee
       IMPORT_*  [REX] FF 15/25 disp32 -> slot == imports[id].slot_rva
  2. reachability is recomputed: breadth-first from ENTRY/EXPORT/TLS functions over
     CALL and TAIL_JMP edges; every function's "reachable" must match.
  2b. exposure paths (SPEC D25): every path starts at an ENTRY/EXPORT/TLS function, each step
     is an edge of the stated kind, the path is a shortest one (BFS distance), it ends at the
     sink's function, and that function holds the sink site (the graph's own attribution);
     IMMEDIATE sinks sit at their evidence's RVA; finding/evidence ids exist in the report.
  3. with MAP_DIR (MSVC linker MAP files, the ground truth of the corpus):
       - function precision: graph functions that start at a MAP symbol;
       - caller attribution: the MAP symbol at or before first_site is the edge's caller;
       - import names: the MAP's __imp_<name> symbol sits at the edge's IAT slot.
Prints per-file counts and exits 1 if any hard check (1, 2, import names) fails.
The samples are only read, never executed.
"""
import glob
import hashlib
import json
import os
import re
import struct
import sys

MAP_LINE = re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16}|[0-9a-fA-F]{8})\s+(.*)$")


def pe_sections(b):
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    nsec = struct.unpack_from("<H", b, pe + 6)[0]
    opt = struct.unpack_from("<H", b, pe + 20)[0]
    pe32 = struct.unpack_from("<H", b, pe + 24)[0] == 0x10B
    base = struct.unpack_from("<I" if pe32 else "<Q", b, pe + 24 + (28 if pe32 else 24))[0]
    secs = []
    for i in range(nsec):
        o = pe + 24 + opt + 40 * i
        vsz, va, rsz, raw = struct.unpack_from("<IIII", b, o + 8)
        secs.append((va, min(vsz, rsz) if vsz else rsz, raw))
    return base, secs, pe32


def rva_bytes(b, secs, rva, n):
    for va, sz, raw in secs:
        if va <= rva and rva + n <= va + sz:
            return b[raw + rva - va: raw + rva - va + n]
    return None


def read_map(path, base):
    funcs, imps = set(), {}
    for line in open(path, encoding="latin-1"):
        m = MAP_LINE.match(line)
        if not m:
            continue
        name, va, rest = m.group(1), int(m.group(2), 16), m.group(3).split()
        if va < base:
            continue
        rva = va - base
        if name.startswith("__imp_"):
            imps[rva] = name[6:]
            if len(m.group(2)) == 8 and not name[6:].startswith("?"):  # x86 C name decoration
                imps[rva] = re.sub(r"^_|@\d+$", "", name[6:])
        elif rest and rest[0] == "f":
            funcs.add(rva)
    return sorted(funcs), imps


def decode_site(code, kind):
    """(target_or_slot, length) of the branch at the start of code, per kind; None if not that shape."""
    if kind == "CALL" and code[0] == 0xE8:
        return struct.unpack_from("<i", code, 1)[0], 5
    if kind == "TAIL_JMP" and code[0] == 0xE9:
        return struct.unpack_from("<i", code, 1)[0], 5
    if kind == "TAIL_JMP" and code[0] == 0xEB:
        return struct.unpack_from("<b", code, 1)[0], 2
    if kind in ("IMPORT_CALL", "IMPORT_JMP"):
        p = 1 if 0x40 <= code[0] <= 0x4F else 0
        modrm = 0x15 if kind == "IMPORT_CALL" else 0x25
        if code[p] == 0xFF and code[p + 1] == modrm:
            return struct.unpack_from("<i", code, p + 2)[0], p + 6
    return None


def main():
    rdir, sdir = sys.argv[1], sys.argv[2]
    mdir = sys.argv[3] if len(sys.argv) > 3 else None
    by_hash = {}
    for f in glob.glob(os.path.join(sdir, "*")):
        if os.path.isfile(f):
            by_hash[hashlib.sha256(open(f, "rb").read()).hexdigest()] = f
    bad = 0
    tot = {"edges": 0, "funcs": 0, "at_map": 0, "attr_ok": 0, "attr_n": 0}
    for rp in sorted(glob.glob(os.path.join(rdir, "*.json"))):
        r = json.load(open(rp))
        cg = r.get("call_graph")
        sha = r["canonical"]["input"]["sha256"] if r["canonical"].get("input") else None
        if not cg or sha not in by_hash or cg["stats"]["lists_omitted"]:
            continue
        sample = by_hash[sha]
        b = open(sample, "rb").read()
        base, secs, pe32 = pe_sections(b)
        funcs = {f["rva"]: f for f in cg["functions"]}
        imports = cg["imports"]
        e_bad = 0
        for e in cg["edges"]:
            code = rva_bytes(b, secs, e["first_site"], 7) or rva_bytes(b, secs, e["first_site"], 5) or \
                rva_bytes(b, secs, e["first_site"], 2)
            d = decode_site(code, e["kind"]) if code else None
            if d is None:
                e_bad += 1
                continue
            disp, ilen = d
            tgt = (e["first_site"] + ilen + disp) & 0xFFFFFFFF
            if pe32 and "import" in e:  # [abs32], not RIP-relative
                tgt = (disp - base) & 0xFFFFFFFF
            want = imports[e["import"]]["slot_rva"] if "import" in e else e["callee"]
            if tgt != want or e["caller"] not in funcs or ("callee" in e and e["callee"] not in funcs):
                e_bad += 1
        # reachability
        adj = {}
        for e in cg["edges"]:
            if e["kind"] in ("CALL", "TAIL_JMP"):
                adj.setdefault(e["caller"], []).append(e["callee"])
        seen = {f["rva"] for f in cg["functions"] if set(f["roots"]) & {"ENTRY", "EXPORT", "TLS"}}
        todo = list(seen)
        while todo:
            for c in adj.get(todo.pop(), []):
                if c not in seen:
                    seen.add(c)
                    todo.append(c)
        r_bad = sum(1 for f in cg["functions"] if f["reachable"] != (f["rva"] in seen))
        # exposure paths
        dist = {}
        frontier = [f["rva"] for f in cg["functions"] if set(f["roots"]) & {"ENTRY", "EXPORT", "TLS"}]
        for a in frontier:
            dist[a] = 0
        while frontier:
            nxt = []
            for a in frontier:
                for c in adj.get(a, []):
                    if c not in dist:
                        dist[c] = dist[a] + 1
                        nxt.append(c)
            frontier = nxt
        ekind = {}
        for e in cg["edges"]:
            if "callee" in e:
                ekind.setdefault((e["caller"], e["callee"]), set()).add(e["kind"])
        roots_ok = {f["rva"] for f in cg["functions"] if set(f["roots"]) & {"ENTRY", "EXPORT", "TLS"}}
        canon = r["canonical"]
        evs = {e["id"]: e for e in canon["evidence"]}
        x_bad = n_paths = 0
        radj = {}
        for e in cg["edges"]:
            if e["kind"] in ("CALL", "TAIL_JMP"):
                radj.setdefault(e["callee"], []).append(e["caller"])
        fby = {f["rva"]: f for f in cg["functions"]}

        def root_name(f):
            ro = set(f["roots"])
            if "EXPORT" in ro and f["name"] is not None:
                return f["name"]
            if "ENTRY" in ro:
                return "<entry>"
            if "TLS" in ro:
                return "<tls>"
            return "<export by ordinal>"
        for x in cg.get("exposure_paths", []):
            if x["finding"] >= len(canon["findings"]) or canon["findings"][x["finding"]]["algorithm"] != x["algorithm"]:
                x_bad += 1
            # SPEC D28: reached_from = names of roots with a CALL/TAIL_JMP chain to a sink function
            seen_r = set(x["sink_functions"])
            todo = list(seen_r)
            while todo:
                for c in radj.get(todo.pop(), []):
                    if c not in seen_r:
                        seen_r.add(c)
                        todo.append(c)
            want = sorted({root_name(fby[a]) for a in seen_r
                           if a in fby and set(fby[a]["roots"]) & {"ENTRY", "EXPORT", "TLS"}},
                          key=lambda s: s.encode())
            if x["reached_from_total"] != len(want) or x["reached_from"] != want[:4096]:
                x_bad += 1
            for sk in x["sinks"]:
                ev = evs.get(sk["evidence"])
                if ev is None or (sk["kind"] == "IMMEDIATE" and ev["location"]["rva"] != sk["site"]):
                    x_bad += 1
                if sk["path"] is None:
                    if sk["function"] is not None and sk["function"] in dist:
                        x_bad += 1  # reachable function but no path given
                    continue
                n_paths += 1
                p = [st["rva"] for st in sk["path"]]
                ok = p[0] in roots_ok and sk["path"][0]["via"] == "ROOT" and p[-1] == sk["function"]
                ok = ok and all(sk["path"][i]["via"] in ekind.get((p[i - 1], p[i]), ()) for i in range(1, len(p)))
                ok = ok and dist.get(sk["function"]) == len(p) - 1
                x_bad += not ok
        line_x = f" paths {n_paths} path_bad {x_bad}"
        line = f"{os.path.basename(sample)[:44]:44} funcs {len(funcs):5} edges {len(cg['edges']):5} " \
               f"site_bad {e_bad} reach_bad {r_bad}" + line_x
        bad += e_bad + r_bad + x_bad
        tot["edges"] += len(cg["edges"])
        tot["funcs"] += len(funcs)
        if mdir:
            mp = os.path.join(mdir, os.path.splitext(os.path.basename(sample))[0] + ".map")
            if os.path.exists(mp):
                mfuncs, mimps = read_map(mp, base)
                mset = set(mfuncs)
                at_map = sum(1 for a in funcs if a in mset)
                import bisect
                attr_ok = attr_n = imp_bad = 0
                for e in cg["edges"]:
                    i = bisect.bisect_right(mfuncs, e["first_site"]) - 1
                    if i >= 0:
                        attr_n += 1
                        attr_ok += mfuncs[i] == e["caller"]
                    if "import" in e:
                        im = imports[e["import"]]
                        if im["name"] is not None and mimps.get(im["slot_rva"]) != im["name"]:
                            imp_bad += 1
                for x in cg.get("exposure_paths", []):
                    for sk in x["sinks"]:
                        if sk["function"] is None:
                            continue
                        i = bisect.bisect_right(mfuncs, sk["site"]) - 1
                        attr_n += 1
                        attr_ok += i >= 0 and mfuncs[i] == sk["function"]
                bad += imp_bad
                tot["at_map"] += at_map
                tot["attr_ok"] += attr_ok
                tot["attr_n"] += attr_n
                line += f" | MAP: starts {at_map}/{len(funcs)} attribution {attr_ok}/{attr_n} import_name_bad {imp_bad}"
        print(line)
    print(f"TOTAL funcs {tot['funcs']} edges {tot['edges']} hard failures {bad}" +
          (f" | starts at MAP symbols {tot['at_map']}/{tot['funcs']}, caller attribution {tot['attr_ok']}/{tot['attr_n']}"
           if mdir else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
