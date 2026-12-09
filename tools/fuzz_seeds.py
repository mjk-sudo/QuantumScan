"""Build T10 fuzz seed corpora from files the build already made (stdlib only, run with -I).

Usage: python -I fuzz_seeds.py DEBUG_BUILD_DIR OUT_DIR

  OUT/pe     every hand-made test PE (DEBUG/testdata/pe/*.bin)
  OUT/db     DEBUG/m1.qsdb and m1.unsigned, plus a few structural variants
  OUT/proto  worker report frames ("QSR1" len json "QEND") around the canonical part of
             every JSON report in DEBUG/test_out, plus a few broken frames

Nothing here is downloaded or executed. Seeds are build outputs; they are not committed.
"""
import glob
import json
import os
import shutil
import struct
import sys


def main():
    dbg, out = sys.argv[1], sys.argv[2]
    for sub in ("pe", "db", "proto"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)

    n_pe = 0
    for f in sorted(glob.glob(os.path.join(dbg, "testdata", "pe", "*.bin"))):
        shutil.copy(f, os.path.join(out, "pe", os.path.basename(f)))
        n_pe += 1

    n_db = 0
    for name in ("m1.qsdb", "m1.unsigned"):
        p = os.path.join(dbg, name)
        if os.path.exists(p):
            data = open(p, "rb").read()
            open(os.path.join(out, "db", name), "wb").write(data)
            n_db += 1
            # variants: last signature byte flipped, one record byte flipped, truncated
            for tag, mut in (("sigflip", lambda b: b[:-1] + bytes([b[-1] ^ 1])),
                             ("recflip", lambda b: b[:100] + bytes([b[100] ^ 0x20]) + b[101:]),
                             ("cut", lambda b: b[: len(b) // 2])):
                open(os.path.join(out, "db", f"{name}.{tag}"), "wb").write(mut(data))
                n_db += 1

    n_pr = 0
    for f in sorted(glob.glob(os.path.join(dbg, "test_out", "*.json"))):
        doc = json.load(open(f, encoding="utf-8"))
        if "canonical" not in doc:
            continue
        body = json.dumps({"schema": doc["schema"], "canonical": doc["canonical"]},
                          separators=(",", ":")).encode("ascii")
        frame = b"QSR1" + struct.pack("<I", len(body)) + body + b"QEND"
        base = os.path.splitext(os.path.basename(f))[0]
        open(os.path.join(out, "proto", base + ".frame"), "wb").write(frame)
        open(os.path.join(out, "proto", base + ".json"), "wb").write(body)
        n_pr += 2
    for name, data in (("empty", b""), ("magic_only", b"QSR1"),
                       ("len_huge", b"QSR1\xff\xff\xff\xff{}QEND"), ("no_end", b"QSR1\x02\x00\x00\x00{}")):
        open(os.path.join(out, "proto", name), "wb").write(data)
        n_pr += 1
    print(f"seeds: pe {n_pe}, db {n_db}, proto {n_pr}")


if __name__ == "__main__":
    main()
