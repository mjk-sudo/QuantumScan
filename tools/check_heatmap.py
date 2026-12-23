"""Independent check of report heatmaps (SPEC D27).

usage: python -I tools/check_heatmap.py REPORT_DIR [REPORT_DIR ...]

For each report, re-reads the input file named in run_metadata.input_path and recomputes, with
its own PE header parser, the byte class of every bin (certificate > header > code > data >
other), and from the canonical report the evidence counts and unanalyzed bytes; it also checks
that the decoded bytes add up to the "N of M code bytes" of the INSTRUCTIONS coverage (exact
when no two executable sections share file bytes). Exit 1 on any difference.
"""
import glob
import json
import os
import re
import struct
import sys


def pe_ranges(data):
    """[(lo, hi, cls)] for cls 0 cert, 1 header, 2 code, 3 data; None if not a PE we read."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if e + 24 > len(data) or data[e:e + 4] != b"PE\0\0":
        return None
    nsec, = struct.unpack_from("<H", data, e + 6)
    optsz, = struct.unpack_from("<H", data, e + 20)
    opt = e + 24
    magic, = struct.unpack_from("<H", data, opt)
    if magic not in (0x20B, 0x10B):
        return None
    d0 = opt + (112 if magic == 0x20B else 96)  # DataDirectory; NumberOfRvaAndSizes is just before it
    soh, = struct.unpack_from("<I", data, opt + 60)
    falign, = struct.unpack_from("<I", data, opt + 36)
    ndir, = struct.unpack_from("<I", data, d0 - 4)
    r = []
    if ndir > 4:
        sva, ssz = struct.unpack_from("<II", data, d0 + 8 * 4)
        r.append((sva, sva + ssz, 0))
    r.append((0, soh, 1))
    st = opt + optsz
    for i in range(nsec):
        name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", data, st + 40 * i)
        ch, = struct.unpack_from("<I", data, st + 40 * i + 36)
        vext = vsize if vsize else rsize
        lo = rptr & ~0x1FF if falign >= 0x200 else rptr  # the loader rounds PointerToRawData down to 512
        backed = min(vext, rsize, max(0, len(data) - lo))
        if rptr == 0 or rsize == 0:
            backed = 0
        r.append((lo, lo + backed, 2 if ch & 0x20000000 else 3))
    return r


def main():
    bad = files = 0
    for d in sys.argv[1:]:
        for p in sorted(glob.glob(os.path.join(d, "*.json"))):
            rep = json.load(open(p))
            h = rep.get("heatmap")
            if h is None or rep["canonical"].get("unpacked"):  # SPEC D38: a map of the unpacked image, not of the file
                continue
            files += 1
            data = open(rep["run_metadata"]["input_path"], "rb").read()
            size, bs, nb = len(data), h["bin_size"], h["bins"]
            errs = []
            if size != h["file_size"] or bs != max(1, -(-size // 256)) or nb != -(-size // bs):
                errs.append("geometry")
            ranges = pe_ranges(data) if rep["canonical"]["result"] != "UNSUPPORTED" else None
            cls = [[0] * nb for _ in range(5)]
            un = [0] * nb
            cov = [(c["file_offset"], c["file_offset"] + c["length"]) for c in rep["canonical"]["coverage"]
                   if c["status"] != "ANALYZED" and c["length"]]
            ranges = [(lo, min(hi, size), c) for lo, hi, c in (ranges or []) if lo < size and hi > lo]
            cuts = sorted({0, size} | {min(b * bs, size) for b in range(nb + 1)} |
                          {x for lo, hi, _ in ranges for x in (lo, hi)} |
                          {min(x, size) for lo, hi in cov for x in (lo, hi)})
            for lo, hi in zip(cuts, cuts[1:]):
                c = min([k for a, b, k in ranges if a <= lo < b], default=4)
                cls[c][lo // bs] += hi - lo
                if any(a <= lo < b for a, b in cov):
                    un[lo // bs] += hi - lo
            names = ["certificate", "header", "code", "data", "other"]
            for k in range(5):
                if cls[k] != h["classes"][names[k]]:
                    errs.append(f"class {names[k]}")
            if un != h["unanalyzed"]:
                errs.append("unanalyzed")
            cited = {}
            for f in rep["canonical"]["findings"]:
                for e in f["evidence"]:
                    cited[e] = 2 if f["outcome"] == "SUPPORTED" else max(cited.get(e, 0), 1)
            ev, fev, sev = [0] * nb, [0] * nb, [0] * nb
            for e in rep["canonical"]["evidence"]:
                fo = e["location"].get("file_offset")
                if fo is None or fo >= size:
                    continue
                ev[fo // bs] += 1
                fev[fo // bs] += cited.get(e["id"], 0) >= 1
                sev[fo // bs] += cited.get(e["id"], 0) == 2
            if (ev, fev, sev) != (h["evidence"], h["finding_evidence"], h["supported_evidence"]):
                errs.append("evidence counts")
            ins = [c for c in rep["canonical"]["coverage"] if c["stage"] == "INSTRUCTIONS"]
            m = re.search(r"(\d+) of (\d+) code bytes", ins[0].get("label", "")) if ins else None
            if h["code_decoded"] != bool(m):
                errs.append("code_decoded flag")
            if m and sum(h["decoded"]) != int(m.group(1)):
                errs.append(f"decoded {sum(h['decoded'])} != {m.group(1)}")
            if errs:
                bad += 1
                print("DIFF", p, errs)
    print(f"check_heatmap: {files - bad}/{files} reports match")
    sys.exit(1 if bad or not files else 0)


if __name__ == "__main__":
    main()
