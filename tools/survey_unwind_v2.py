"""Survey: test a hypothesis for UNWIND_INFO version 2 against dumpbin /unwindinfo.

Hypothesis H (from dumpbin's printed output, nothing from documentation):
  - header bytes as in v1;
  - op 6 'EPILOG' occupies 1 slot. The FIRST EPILOG slot prints
    'flags = 0x<OpInfo>, size = 0x<CodeOffset>'; each later one prints
    'offset from end = 0x<CodeOffset | OpInfo << 8>';
  - other ops have the v1 slot counts (sources.md section 3);
  - tail at UnwindCode[(Count + 1) & ~1] as in v1.
For each v2 entry, predict dumpbin's code lines (offset + op name + EPILOG text) and
the Chained/Handler lines, and compare exactly. Reads files as data only.
Usage: python -I survey_unwind_v2.py DUMPBIN FILE...   (SPEC D8; results in docs/sources.md section 3)
"""
import re
import struct
import subprocess
import sys
from collections import Counter

OPS = {0: "PUSH_NONVOL", 1: "ALLOC_LARGE", 2: "ALLOC_SMALL", 3: "SET_FPREG", 4: "SAVE_NONVOL",
       5: "SAVE_NONVOL_FAR", 6: "EPILOG", 8: "SAVE_XMM128", 9: "SAVE_XMM128_FAR", 10: "PUSH_MACHFRAME"}


def slots(op, info):
    return {0: 1, 2: 1, 3: 1, 4: 2, 5: 3, 6: 1, 8: 2, 9: 3, 10: 1}.get(op, {0: 2, 1: 3}.get(info) if op == 1 else None)


def sections(b):
    e = struct.unpack_from("<I", b, 0x3C)[0]
    n = struct.unpack_from("<H", b, e + 6)[0]
    osz = struct.unpack_from("<H", b, e + 20)[0]
    t = e + 24 + osz
    out = []
    for i in range(n):
        vs, va, rs, rp = struct.unpack_from("<IIII", b, t + 40 * i + 8)
        out.append((va, max(vs, rs), rs, rp))
    return out


def rd(b, secs, rva, n):
    res = bytearray()
    for k in range(n):
        r = rva + k
        for va, ext, rs, rp in secs:
            if va <= r < va + ext:
                res.append(b[rp + r - va] if r - va < rs else 0)
                break
        else:
            return None
    return bytes(res)


ROW = re.compile(r"^  [0-9A-F]{8} ([0-9A-F]{8}) ([0-9A-F]{8}) ([0-9A-F]{8})\s*$")


def main(dumpbin, files):
    tot = Counter()
    for f in files:
        b = open(f, "rb").read()
        secs = sections(b)
        text = subprocess.run([dumpbin, "/nologo", "/unwindinfo", f], capture_output=True, text=True).stdout
        entries, cur = [], None
        for line in text.splitlines():
            m = ROW.match(line)
            if m:
                cur = {"u": int(m.group(3), 16), "lines": []}
                entries.append(cur)
            elif cur is not None and line.startswith("    "):
                cur["lines"].append(line.strip())
        for e in entries:
            if "Unwind version: 2" not in e["lines"]:
                continue
            tot["v2"] += 1
            h = rd(b, secs, e["u"], 4)
            flags, count = h[0] >> 3, h[2]
            codes = rd(b, secs, e["u"] + 4, 2 * count) or b""
            pred, i, first = [], 0, True
            while i < count:
                co, ob = codes[2 * i], codes[2 * i + 1]
                op, info = ob & 15, ob >> 4
                s = slots(op, info)
                tot["op%d" % op] += 1
                if s is None:
                    pred.append(f"?op{op}")
                    break
                if op == 6:
                    if first:
                        pred.append(f"{co:02X}: EPILOG, flags = 0x{info:X}, size = 0x{co:X}")
                        tot["epilog_first_info_nonzero"] += info != 0
                    else:
                        pred.append(f"{co:02X}: EPILOG, offset from end = 0x{co | info << 8:X}")
                        tot["epilog_later_info_nonzero"] += info != 0
                    first = False
                else:
                    pred.append(f"{co:02X}: {OPS[op]}")
                i += s
            got = [l for l in e["lines"] if re.match(r"^[0-9A-F]{2}: ", l)]
            ok_codes = len(got) == len(pred) and all(
                g == p if "EPILOG" in p else g.startswith(p + ",") or g.startswith(p + " ") or g == p for g, p in zip(got, pred))
            tail = e["u"] + 4 + 2 * ((count + 1) & ~1)
            ok_tail = True
            if flags & 4:
                t = rd(b, secs, tail, 12)
                want = "Chained: %08X %08X %08X" % struct.unpack("<III", t)
                ok_tail = want in e["lines"]
            elif flags & 3:
                t = rd(b, secs, tail, 4)
                want = "Handler: %08X" % struct.unpack("<I", t)
                ok_tail = want in e["lines"]
            tot["codes_ok" if ok_codes else "codes_BAD"] += 1
            tot["tail_ok" if ok_tail else "tail_BAD"] += 1
            tot["with_tail"] += bool(flags & 7)
            if not ok_codes and tot["codes_BAD"] <= 5:
                print("CODES MISMATCH", f, hex(e["u"]), "\n  pred", pred, "\n  got ", got)
            if not ok_tail and tot["tail_BAD"] <= 5:
                print("TAIL MISMATCH", f, hex(e["u"]), e["lines"])
    for k in sorted(tot):
        print(f"{k:28} {tot[k]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
