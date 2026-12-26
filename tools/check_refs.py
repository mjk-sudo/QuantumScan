"""Independent check of CODE_REFERENCE and CODE_IMMEDIATE evidence (M3, SPEC D20, D23), without the decoder.

usage: python -I tools/check_refs.py REPORT_DIR FILE|DIR...
       python -I tools/check_refs.py --scan QUANTUMSCAN DB OUT_DIR FILE|DIR...   (scans first; ctest)
  REPORT_DIR holds the JSON reports quantumscan --json-dir wrote for FILE... (matched by sha256).

For every CODE_REFERENCE evidence item in a report, from the raw bytes of the scanned file:
  - subtype 1 (RIP-relative): the instruction is `length` bytes at the evidence's file offset; some
    4-byte field inside it, read as a signed 32-bit value, must satisfy
    rva + length + disp32 == target (the RVA in the evidence text);
  - subtype 2 (DIR64 pointer): the 8 bytes at the evidence's file offset, minus ImageBase, == target.
  32-bit images (SPEC D32): subtype 1 is an absolute operand (some 4-byte field of the instruction,
    minus ImageBase, == target) and subtype 2 a 4-byte HIGHLOW pointer.
  - the REFERENCES relation from it must point at evidence whose [rva, rva+length) holds target.
  - CODE_IMMEDIATE (SPEC D23): the instruction is `length` bytes at the evidence's file offset;
    the immediate its text names ("immediate V (S-byte operand at instruction +O)") must lie
    inside it and its S bytes, little-endian, must equal V.
  - CODE_PATTERN: the bytes of the RSA padding shapes, by regular expressions (SPEC D63, D86).
  - CALL_ARGUMENT (SPEC D42): the evidence's bytes are a CALL or JMP, direct or through memory.
  - a hypothesis is POTENTIALLY_REACHABLE only if some reference to its evidence says
    "an entry root" or one of its CODE_IMMEDIATE or CALL_ARGUMENT items is DECODED_FROM_ENTRY_ROOT, and
    NO_REFERENCE_FOUND only if none of its evidence is referenced and none is CODE_IMMEDIATE or CALL_ARGUMENT.
Exit 0 if every item checks out (and at least one was checked), else 1.
"""
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys


# SPEC D86, evidence of rule 1012 version 2: part of the text -> the instruction itself, and what must be near it
BLOCK = {
    "writes an RSA PKCS #1": (rb"[\x40-\x4F]?(\xC6.{1,6}[\x01\x02]|\x88.{1,2}\x01|\x88.{2,3}\x01\0\0\0)|\x66\x41?\xC7.{1,6}\0[\x01\x02]", rb"[\x83\x8D].{1,2}[\xFD\xF5\x03\x0B]"),
    "checks an RSA PKCS #1": (rb"[\x40-\x4F]?(\x80.{1,2}\x01[\x01\x02]|(\x38|\x3A|\x8A|\x0F\xB6).{1,2}\x01)|\x66\x41?\x81.{1,2}\0\x01", rb"[\x83\x8D].{1,2}[\x08-\x0B\xF5]"),
    "uses the RSA identifier": (rb".*\x8D\xBB\x01\x00.*", rb"\x01"),
    "an RSA-PSS block": (rb".*\xBC", rb"[\xB0-\xBF]\xFF|[\x83\x8D].{1,2}[\xEB\xDF\xCF\xBF\x15\x21\x31\x41]"),
}

def is_pe32(data):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    return struct.unpack_from("<H", data, pe + 24)[0] == 0x10B


def image_base(data):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if is_pe32(data):
        return struct.unpack_from("<I", data, pe + 24 + 28)[0]
    return struct.unpack_from("<Q", data, pe + 24 + 24)[0]


def expand(args):
    out = []
    for a in args:
        out += sorted(f for f in glob.glob(os.path.join(a, "*")) if os.path.isfile(f)) if os.path.isdir(a) else [a]
    return out


def main():
    if sys.argv[1] == "--scan":
        exe, db, rdir = sys.argv[2], sys.argv[3], sys.argv[4]
        files = expand(sys.argv[5:])
        shutil.rmtree(rdir, ignore_errors=True)
        os.makedirs(rdir)
        rc = subprocess.run([exe, "--db", db, "--json-dir", rdir] + files, capture_output=True).returncode
        if rc not in (0, 1, 2):  # 3 = some file failed / unsupported: not expected for these inputs
            print(f"scan exit {rc}")
            sys.exit(1)
    else:
        rdir, files = sys.argv[1], expand(sys.argv[2:])
    by_hash = {}
    for f in files:
        data = open(f, "rb").read()
        by_hash[hashlib.sha256(data).hexdigest()] = (f, data)
    checked = bad = 0
    for rp in sorted(glob.glob(os.path.join(rdir, "*.json"))):
        doc = json.load(open(rp, encoding="utf-8"))
        c = doc.get("canonical", {})
        h = (c.get("input") or {}).get("sha256")
        if h not in by_hash:
            continue
        name, data = by_hash[h]
        base, pe32 = image_base(data), is_pe32(data)
        ev = {e["id"]: e for e in c.get("evidence", [])}
        rel_to = {}
        for r in c.get("relations", []):
            if r["kind"] == "REFERENCES":
                rel_to.setdefault(r["from"], []).append(r["to"])

        def fail(msg):
            nonlocal bad
            bad += 1
            print(f"BAD {os.path.basename(name)}: {msg}")

        referenced = {}  # evidence id -> set of "entry"/"other"
        for e in ev.values():
            if e["kind"] != "CODE_IMMEDIATE":
                continue
            checked += 1
            m = re.fullmatch(r"immediate (\d+) \(([48])-byte operand at instruction \+(\d+)\)", e.get("text", ""))
            off, n = e["location"].get("file_offset"), e["length"]
            if not m or off is None:
                fail(f"evidence {e['id']}: immediate text or location")
                continue
            v, sz, io = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if io < 1 or io + sz > n or int.from_bytes(data[off + io:off + io + sz], "little") != v:
                fail(f"evidence {e['id']}: bytes at {off:#x}+{io} are not the {sz}-byte value {v}")
            # the instruction itself is the evidence: its decode root gives its reachability
            referenced.setdefault(e["id"], set()).add("entry" if "DECODED_FROM_ENTRY_ROOT" in e["flags"] else "other")
        for e in ev.values():
            if e["kind"] != "CALL_ARGUMENT":
                continue
            checked += 1
            off, n = e["location"].get("file_offset"), e["length"]
            insn = data[off:off + n] if off is not None else b""
            op = insn[1:] if not pe32 and insn[:1] and 0x40 <= insn[0] <= 0x4F else insn
            if not (op[:1] in (b"\xE8", b"\xE9") and len(op) == 5 or op[:1] == b"\xEB" and len(op) == 2
                    or op[:2] in (b"\xFF\x15", b"\xFF\x25") and len(op) == 6):
                fail(f"evidence {e['id']}: {insn.hex()} is not a call or jump")
            referenced.setdefault(e["id"], set()).add("entry" if "DECODED_FROM_ENTRY_ROOT" in e["flags"] else "other")
        for e in ev.values():  # SPEC D63: the fill value 0FFh, with a store of 01 or 00 01 through a pointer within 48 bytes
            if e["kind"] != "CODE_PATTERN": continue
            checked += 1
            off, n = e["location"]["file_offset"], e["length"]
            if e["rule"]["version"] == 2:  # SPEC D86: the instruction, and the numbers that RFC 8017 asks for within 176 bytes of it
                insn, near = data[off:off + n], data[max(0, off - 192):off + 200]
                want = next((v for k, v in BLOCK.items() if k in e["text"]), None)
                if not want or not re.fullmatch(want[0], insn, re.S): fail(f"evidence {e['id']}: {insn.hex()} is not: {e['text']}")
                elif not re.search(want[1], near, re.S): fail(f"evidence {e['id']}: no length or mask near it")
                referenced.setdefault(e["id"], set()).add("entry" if "DECODED_FROM_ENTRY_ROOT" in e["flags"] else "other")
                continue
            if data[off:off + n] not in (b"\xBA\xFF\0\0\0", b"\x68\xFF\0\0\0", b"\xB2\xFF"): fail(f"evidence {e['id']}: no fill value")
            if not re.search(rb"\xC6[\x00-\x03\x06\x07]\x01|\xC6[\x40-\x43\x45-\x47]\x01\x01|\x66(\x41)?\xC7([\x00-\x03\x06\x07]|[\x40-\x43\x45-\x47]\x00|\x04\x24|\x44\x24\x00)\x00\x01|\x41\xC6(\x04\x24|\x44\x24\x01)\x01", data[max(0, off - 48):off + 60], re.S): fail(f"evidence {e['id']}: no 01 near it")
            referenced.setdefault(e["id"], set()).add("entry" if "DECODED_FROM_ENTRY_ROOT" in e["flags"] else "other")
        for e in ev.values():  # SPEC D53: the evidence is a function; a location inside the image is all that can be checked here
            if e["kind"] in ("BUILT_STRING", "GO_FUNCTION"):
                checked += 1
                if e["kind"] == "BUILT_STRING" and "rva" not in e["location"]: fail(f"evidence {e['id']}: no function address")
                referenced.setdefault(e["id"], set()).add("other")
        for e in ev.values():
            if e["kind"] != "CODE_REFERENCE":
                continue
            checked += 1
            m = re.search(r"RVA 0x([0-9A-F]+)", e.get("text", ""))
            loc = e["location"]
            if not m or "file_offset" not in loc or "rva" not in loc:
                fail(f"evidence {e['id']} lacks target/location")
                continue
            tgt, off, rva, n = int(m.group(1), 16), loc["file_offset"], loc["rva"], e["length"]
            if e["subtype"] == 1:
                insn = data[off:off + n]
                ok = len(insn) == n and any(
                    struct.unpack_from("<I", insn, k)[0] - base == tgt if pe32 else
                    rva + n + struct.unpack_from("<i", insn, k)[0] == tgt for k in range(1, n - 3))
                if not ok:
                    fail(f"evidence {e['id']}: no disp32 in {insn.hex()} at RVA {rva:#x} gives {tgt:#x}")
            elif e["subtype"] == 2:
                if n != (4 if pe32 else 8) or int.from_bytes(data[off:off + n], "little") - base != tgt:
                    fail(f"evidence {e['id']}: pointer at {off:#x} is not ImageBase+{tgt:#x}")
            else:
                fail(f"evidence {e['id']}: subtype {e['subtype']}")
            tos = rel_to.get(e["id"], [])
            if not tos:
                fail(f"evidence {e['id']}: no REFERENCES relation")
            for t in (ev[k] for k in tos):  # several when patterns overlap at the target
                tr = t["location"].get("rva")
                if tr is None or not (tr <= tgt < tr + t["length"]):
                    fail(f"evidence {e['id']}: target {tgt:#x} outside evidence {t['id']}")
                referenced.setdefault(t["id"], set()).add("entry" if "an entry root" in e.get("text", "") else "other")
        for hy in c.get("findings", []):
            ids = hy.get("evidence", [])
            kinds = set().union(*[referenced.get(i, set()) for i in ids]) if ids else set()
            reach = hy.get("reachability")
            if reach == "POTENTIALLY_REACHABLE" and "entry" not in kinds:
                fail(f"finding {hy.get('id')}: POTENTIALLY_REACHABLE without an entry-root reference or immediate")
            if reach == "NO_REFERENCE_FOUND" and kinds:
                fail(f"finding {hy.get('id')}: NO_REFERENCE_FOUND but its evidence is referenced")
    print(f"check_refs: {checked} references and immediates checked, {bad} bad")
    sys.exit(0 if checked and not bad else 1)


if __name__ == "__main__":
    main()
