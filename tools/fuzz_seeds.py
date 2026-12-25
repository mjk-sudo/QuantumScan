"""Build T10 fuzz seed corpora from files the build already made (stdlib only, run with -I).

Usage: python -I fuzz_seeds.py DEBUG_BUILD_DIR OUT_DIR

  OUT/pe     every hand-made test PE (DEBUG/testdata/pe/*.bin)
  OUT/db     DEBUG/m1.qsdb and m1.unsigned, plus a few structural variants
  OUT/proto  worker report frames ("QSR1" len json "QEND") around the canonical part of
             every JSON report in DEBUG/test_out, plus a few broken frames
  OUT/der    hand-made DER elements + bCertificate (PKCS#7) blobs of the System32 copies
  OUT/cbom   full reports (schema, canonical, run_metadata) for the CBOM builder
  OUT/gate   policy NUL baseline NUL full report, for the CI gate
  OUT/upx    UPX files written by test_upx (QS_TEST_OUT_DIR) and raw decoder inputs
Nothing here is downloaded, and no sample is executed (qs-pedump only reads them). Seeds are
build outputs; they are not committed.
"""
import glob
import json
import re
import os
import shutil
import struct
import subprocess
import sys


def main():
    dbg, out = sys.argv[1], sys.argv[2]
    for sub in ("pe", "db", "proto", "der", "cbom", "x86", "upx", "emu", "gate", "inventory", "zip"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)

    number_seeds(dbg, out)
    new_format_seeds(out)
    n_pe = 0
    for f in sorted(glob.glob(os.path.join(dbg, "testdata", "pe", "*.bin"))):
        shutil.copy(f, os.path.join(out, "pe", os.path.basename(f)))
        n_pe += 1
    def der(t, *p):
        b = b"".join(p); n = len(b)
        return bytes([t]) + (bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else b"\x82" + n.to_bytes(2, "big")) + b
    for name, arc, pub, priv, seed in (("kem", b"\4\1", 800, 1632, 64), ("dsa", b"\3\x11", 1312, 2560, 32), ("slh", b"\3\x14", 32, 64, 0)):  # SPEC D61
        alg = der(0x30, b"\x06\x09\x60\x86\x48\x01\x65\x03\x04" + arc); sg = der(0x30, b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02")
        spki = der(0x30, alg, der(3, b"\0" + b"\x11" * pub)); no = der(0x30)
        both = der(4, der(0x30, der(4, b"\x11" * seed), der(4, b"\x11" * priv))) if seed else der(4, b"\x11" * priv)
        when = der(0x30, der(0x17, b"260101000000Z"), der(0x17, b"400101000000Z"))
        tbs = der(0x30, b"\xa0\3\2\1\2\2\1\7", sg, no, when, no, spki)
        for kind, b in (("spki", spki), ("p8", der(0x30, b"\2\1\0", alg, both)), ("cert", der(0x30, tbs, sg, der(3, b"\0" + b"\x11" * 70)))):
            open(os.path.join(out, "pe", f"pq_{name}_{kind}.bin"), "wb").write(b)
    for f in glob.glob(os.path.join(dbg, "test_out", "other_*.bin")):  # ELF files and a certificate (test_other_files)
        shutil.copy(f, os.path.join(out, "pe", os.path.basename(f)))
        n_pe += 1

    for f in glob.glob(os.path.join(dbg, "test_out", "other_zip.bin")):  # fuzz_zip.c: selector byte; member lists for fuzz_worker_proto
        data = open(f, "rb").read()
        open(os.path.join(out, "zip", "archive"), "wb").write(b"\0" + data)
        msi = open(os.path.join(os.path.dirname(f), "other_installer.bin"), "rb").read()
        open(os.path.join(out, "zip", "msi"), "wb").write(b"\0" + msi)
        open(os.path.join(out, "pe", "installer.msi"), "wb").write(msi)
        cabs = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "cab_data.h"), encoding="ascii").read()
        for name, body in re.findall(r"(CAB_\w+)\[\d+\] = \{([^}]*)\}", cabs):
            c = bytearray(int(x) for x in body.split(",") if x.strip())
            p = int.from_bytes(c[36:40], "little")
            while p + 8 <= len(c):  # no checksums: a changed byte reaches the decoder
                c[p:p + 4] = bytes(4); p += 8 + int.from_bytes(c[p + 4:p + 6], "little")
            open(os.path.join(out, "zip", name), "wb").write(b"\0" + c)
        import gzip, io, tarfile, zipfile, zlib
        tb = io.BytesIO()  # SPEC D64
        with tarfile.open(fileobj=tb, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for nm, x in (("a.exe", b"MZ12"), ("d/" * 60 + "k.pem", b"-----BEGIN x"), ("k\u00e9y.jks", b"\xFE\xED\xFE\xED\0\0\0\2\0\0\0\0" + bytes(20))):
                ti = tarfile.TarInfo(nm); ti.size = len(x); tf.addfile(ti, io.BytesIO(x))
        for nm, x in (("tar", tb.getvalue()), ("tgz", gzip.compress(tb.getvalue()))):
            open(os.path.join(out, "zip", nm), "wb").write(b"\0" + x); open(os.path.join(out, "pe", nm), "wb").write(x)
        jks = b"\xFE\xED\xFE\xED\0\0\0\2\0\0\0\1\0\0\0\2\0\1a" + bytes(8) + b"\0\5X.509\0\0\0\4\x30\2\5\0" + bytes(20)
        open(os.path.join(out, "pe", "jks"), "wb").write(jks); open(os.path.join(out, "pe", "jceks"), "wb").write(b"\xCE" * 4 + jks[4:])
        for i, x in enumerate(zipfile.ZipFile(f).infolist()):
            if x.compress_type == 8:
                at = x.header_offset + 30 + len(x.filename)
                open(os.path.join(out, "zip", f"deflate{i}"), "wb").write(bytes([128, 16]) + data[at:at + x.compress_size])
        h = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "java_data.h")
        java = bytes(int(x, 16) for x in re.findall(r"0x(..),", open(h, encoding="ascii").read()))
        open(os.path.join(out, "zip", "java"), "wb").write(b"\x7F" + java)
        with zipfile.ZipFile(os.path.join(out, "pe", "java.jar"), "w", 8) as z:
            z.writestr("Calls.class", java)
        rec = bytes(9) + b"".join(i.to_bytes(4, "little") + k + (5000).to_bytes(8, "little") + bytes(8) + b"\5\0" + n for i, k, n in ((3, b"\1", b"a.exe"), (4, b"\2", b"b.zip")))
        open(os.path.join(out, "proto", "members"), "wb").write(b"QSA2" + len(rec).to_bytes(4, "little") + rec + b"QEND")
        h = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "archive_data.h"), encoding="ascii").read()  # SPEC D73
        blob = {k: bytes(int(x) for x in v.split(",")) for k, v in re.findall(r"(B\d+)\[\] = \{([^}]*)\}", h)}
        for nm, b, f in re.findall(r'\{"(\w+)", (B\d+), \d+, QS_AF_(\w+)', h):
            open(os.path.join(out, "zip", "a_" + nm), "wb").write(b"\0" + blob[b])
            kind = {"GZ": 1, "XZ": 2, "ZSTD": 3, "BZIP2": 4, "LZMA": 5}.get(f)
            if kind:
                open(os.path.join(out, "zip", "s_" + nm), "wb").write(bytes([126, 0x90 + kind]) + blob[b])
        for i in (3, 4, 5, 7, 8, 9, 10):
            open(os.path.join(out, "zip", f"filter{i}"), "wb").write(bytes([126, i * 16 + 9, 1, 0, 0, 0]) + blob["B0"][:300])
        h = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "unit", "carrier_data.h"), encoding="ascii").read()  # SPEC D75
        for nm, b in zip(re.findall(r'^    \{"(\w+)","', h, re.M), re.findall(r"uint8_t Z\d+\[\] = \{([\d,]+)\}", h)):
            x = zlib.decompress(bytes(map(int, b.split(","))), -15)
            if len(x) < 60000:
                open(os.path.join(out, "zip", "c_" + nm), "wb").write(b"\0" + x)
            if len(x) < 12000 and ("stored" in nm or nm in ("managed", "dotnet_6", "script_gz")):
                open(os.path.join(out, "pe", "c_" + nm), "wb").write(x)
        open(os.path.join(out, "zip", "bcj2"), "wb").write(bytes([126, 0x48]) + blob["B0"][:800])

    for f in glob.glob(os.path.join(dbg, "test_out", "upx_*.bin")):  # selector byte, then the input (fuzz_upx.c)
        data = open(f, "rb").read()
        open(os.path.join(out, "upx", os.path.basename(f)), "wb").write(b"\0" + data)
        at = data.find(b"UPX!")
        for sel in (2, 5, 8, 12):
            open(os.path.join(out, "upx", os.path.basename(f) + f".d{sel}"), "wb").write(bytes([128 + sel, 140]) + data[at + 32:])
    for f in glob.glob(os.path.join(dbg, "test_out", "emu_*.bin")):  # packed files written by test_emu
        shutil.copy(f, os.path.join(out, "emu", os.path.basename(f)))
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "unit", "vectors")
    for f in glob.glob(os.path.join(here, "upx_lzma_*.h")):
        v = bytes(int(x, 16) for x in open(f).read().replace("\n", "").split(",") if x.strip())
        open(os.path.join(out, "upx", os.path.basename(f) + ".bin"), "wb").write(bytes([140, 22]) + v)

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
        full = json.dumps({"schema": doc["schema"], "canonical": doc["canonical"],
                           "run_metadata": {"input_path": "C:\\samples\\" + base + ".dll",
                                            "finished_utc": "2026-12-17T00:00:00Z"}},
                          separators=(",", ":")).encode("ascii")
        open(os.path.join(out, "cbom", base + ".report.json"), "wb").write(full)
        base_doc = {"schema": "quantumscan-baseline/1", "findings": [
            {"file": "a.dll", "algorithm": x["algorithm"], "asset_class": x["asset_class"], "param": x["param"],
             "outcome": x["outcome"], "keys": []} for x in doc["canonical"]["findings"]]}
        policy = b'{"schema":"quantumscan-policy/1","fail_on":["*"],"outcome":"ANY","on_partial":"fail","on_failed":"pass",' \
                 b'"allow":[{"file":"A.dll","algorithm":"RSA","reason":"x"}]}'
        open(os.path.join(out, "gate", base), "wb").write(
            policy + b"\0" + json.dumps(base_doc, separators=(",", ":")).encode("ascii") + b"\0" + full)
        saved = [json.dumps({"schema": doc["schema"], "canonical": doc["canonical"], "run_metadata": {
                     "input_path": "C:\\" + p, "host": h, "finished_utc": t}}, separators=(",", ":")).encode("ascii")
                 for p, h, t in (("a.dll", "PC1", "2026-01-01T00:00:00Z"), ("A.dll", "pc1", "2026-01-02T00:00:00Z"),
                                 ("b.dll", "=PC2", "2026-01-01T00:00:00Z"))]
        open(os.path.join(out, "inventory", base), "wb").write(b"\0".join(saved[:3 if len(saved[0]) < 20000 else 1]))
    for name, data in (("empty", b""), ("magic_only", b"QSR1"),
                       ("len_huge", b"QSR1\xff\xff\xff\xff{}QEND"), ("no_end", b"QSR1\x02\x00\x00\x00{}")):
        open(os.path.join(out, "proto", name), "wb").write(data)
        n_pr += 1
    # DER: hand-made elements, plus the bCertificate bytes (PKCS#7) of the debug build's
    # System32 copies, located by qs-pedump --security (read as data, never loaded).
    n_der = 0
    alg_rsa = bytes.fromhex("300D06092A864886F70D0101010500")  # docs/sources.md §7 (S5)
    for name, data in (("alg_rsa", alg_rsa), ("null", b"\x05\x00"), ("long", b"\x04\x81\x80" + b"\x00" * 128),
                       ("indef", b"\x30\x80\x05\x00\x00\x00"), ("hightag", b"\x1f\x81\x00\x00"),
                       ("nested", b"\x30\x08\x30\x06\x30\x04\x30\x02\x30\x00")):
        open(os.path.join(out, "der", name), "wb").write(data)
        n_der += 1
    pedump = os.path.join(dbg, "qs-pedump.exe")
    for f in sorted(glob.glob(os.path.join(dbg, "xcheck_copies", "*")))[:8]:
        r = subprocess.run([pedump, "--security", f], capture_output=True, text=True)
        for m in re.finditer(r"^cert off=0x([0-9A-F]+) len=0x([0-9A-F]+)", r.stdout, re.M):
            off, ln = int(m.group(1), 16), int(m.group(2), 16)
            blob = open(f, "rb").read()[off + 8: off + ln]  # skip the 8-byte WIN_CERTIFICATE header
            open(os.path.join(out, "der", os.path.basename(f) + ".p7"), "wb").write(blob[:65536])
            n_der += 1
    # x86: the decoder test vectors (tests/data/x86_vectors.txt: Zydis-checked instructions from real
    # code), packed 64 per seed, plus 4 KB slices of the .text of the debug build's System32 copies.
    n_x86 = 0
    vec = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "data", "x86_vectors.txt")
    if os.path.exists(vec):
        insns = [bytes.fromhex(l.split()[0]) for l in open(vec, encoding="ascii") if l.strip() and not l.startswith("#")]
        for i in range(0, len(insns), 64):
            open(os.path.join(out, "x86", f"vec{i // 64:03d}"), "wb").write(b"".join(insns[i:i + 64]))
            n_x86 += 1
    for f in sorted(glob.glob(os.path.join(dbg, "xcheck_copies", "*")))[:4]:
        r = subprocess.run([pedump, f], capture_output=True, text=True)
        m = re.search(r"^section\.\d+=\.text,([0-9A-F]+),[0-9A-F]+,[0-9A-F]+,[0-9A-F]+,[0-9A-F]+ backed=([0-9A-F]+) "
                      r"file_lo=([0-9A-F]+)", r.stdout, re.M)
        if not m:
            continue
        off, ln = int(m.group(3), 16), int(m.group(2), 16)
        blob = open(f, "rb").read()[off: off + ln]
        for k in range(0, min(len(blob), 16 * 4096), 4096):
            open(os.path.join(out, "x86", f"{os.path.basename(f)}.{k // 4096:02d}"), "wb").write(blob[k:k + 4096])
            n_x86 += 1
    print(f"seeds: pe {n_pe}, db {n_db}, proto {n_pr}, der {n_der}, cbom {len(os.listdir(os.path.join(out, 'cbom')))}, "
          f"x86 {n_x86}")


def macho(cpu, code):
    """a small macOS program: one code section, an imported and an exported function, a list of function starts"""
    q, i, base = struct.Struct("<Q").pack, struct.Struct("<I").pack, 0x100000000
    names = b"\0_SecTrustEvaluateWithError\0_RSA_sign\0"
    at = 0x400
    body = code.ljust(0x100, b"\0") + b"\x80\x08\x10\0".ljust(16, b"\0")
    sym = i(1) + b"\x01\0\0\0" + q(0) + i(28) + b"\x0f\x01\0\0" + q(base + at)
    sec = b"__text".ljust(16, b"\0") + b"__TEXT".ljust(16, b"\0") + q(base + at) + q(0x100) + i(at) + i(2) + i(0) * 2 + i(0x80000400) + i(0) * 3
    seg = i(0x19) + i(152) + b"__TEXT".ljust(16, b"\0") + q(base) + q(0x1000) + q(0) + q(0x600) + i(5) * 2 + i(1) + i(0) + sec
    s = at + len(body)
    cmds = seg + i(2) + i(24) + i(s) + i(2) + i(s + len(sym)) + i(len(names)) + i(0x26) + i(16) + i(at + 0x100) + i(8) + i(0x80000028) + i(24) + q(at) + q(0)
    head = i(0xFEEDFACF) + i(cpu) + i(0) + i(2) + i(4) + i(len(cmds)) + i(0) * 2 + cmds
    return head.ljust(at, b"\0") + body + sym + names


def new_format_seeds(out):
    """SPEC D76 to D80: macOS programs, ARM64 code, texts of protocols"""
    arm = b"".join(struct.pack("<I", w) for w in (0x529B6848, 0x72A00028, 0xB0000001, 0x91008021, 0x58000040, 0x94000002, 0xD65F03C0, 0x9BC97D0A, 0x9B097D0B, 0xBA0C016B, 0x9A1F014A, 0xF1000463, 0x54FFFF61, 0xD65F03C0))
    x64 = bytes.fromhex("B842DB0100C3")
    a, b = macho(0x1000007, x64), macho(0x100000C, arm)
    be = struct.Struct(">I").pack
    fat = be(0xCAFEBABE) + be(2) + be(0x1000007) + be(3) + be(48) + be(len(a)) + be(0) + be(0x100000C) + be(0) + be(48 + len(a)) + be(len(b)) + be(0) + a + b
    text = b"\0".join((b"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", b"ECDHE-RSA-AES128-GCM-SHA256", b"curve25519-sha256", b"tls13 ", b"key expansion", b"master secret", b"client finished", b"ssh-userauth", b"diffie-hellman-group14-sha256"))
    seeds = {"macho_x64": a, "macho_arm64": b, "macho_text": a + b"\0" + text}
    kits = sorted(glob.glob("C:/Program Files (x86)/Windows Kits/10/bin/*/arm64/*.dll"), key=os.path.getsize)
    for k, p in enumerate(kits[:2]):
        seeds[f"arm64_pe{k}"] = open(p, "rb").read()
    for n, d in seeds.items():
        open(os.path.join(out, "pe", n), "wb").write(d)
    if os.path.isdir(os.path.join(out, "zip")):
        open(os.path.join(out, "zip", "universal"), "wb").write(fat)
    return len(seeds)


def number_seeds(build, out):
    """SPEC D62: a small PE file followed by curve numbers in several layouts"""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    v = [l.split("\t")[5] for l in open(os.path.join(root, "db", "m1_db.tsv"), encoding="utf-8") if "\tnum\t" in l]
    head = open(os.path.join(build, "testdata", "pe", "clr_basic.bin"), "rb").read()
    for bits, word in ((0, 0), (8, 1), (26, 4), (28, 4), (51, 8), (52, 8)):
        b = b""
        for h in v[::5]:
            n = int(h, 16)
            b += bytes.fromhex(h) if not bits else b"".join((n >> i & (1 << bits) - 1).to_bytes(word, "little") for i in range(0, n.bit_length(), bits))
        open(os.path.join(out, "pe", f"numbers_{bits}.bin"), "wb").write(head + b)


if __name__ == "__main__":
    main()
