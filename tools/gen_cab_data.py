"""Writes tests/unit/cab_data.h: small cabinets made by Windows' own makecab.exe from generated files (the same generator is in test_cab.c).
  python -I tools/gen_cab_data.py tests/unit/cab_data.h"""
import os, subprocess, sys, tempfile
W = [b"the quick brown fox ", b"jumps over ", b"a lazy dog; ", b"RSA ", b"elliptic curve ", b"0123456789", b"\0\0\0\0\0\0", b"signature "]

class R:
    x = 1
    def __call__(s): s.x = (s.x * 1103515245 + 12345) & 0xFFFFFFFF; return s.x >> 16 & 0x7FFF

def files():
    r = R(); a = bytearray(b"MZ")
    while len(a) < 70001: a += W[r() & 7]
    c = bytes(r() & 255 for _ in range(3001))
    b = bytearray()
    while len(b) < 40000: t = 4096 * (1 + (r() & 3)); b += b"\xE8" + ((t - len(b)) & 0xFFFFFFFF).to_bytes(4, "little") + b"\x90\x8B\xC0"
    return [("a.dll", bytes(a[:70001])), ("random.bin", c), ("code.bin", bytes(b[:40000])), ("site.pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n"), ("empty.txt", b"")]

def cab(d, comp, mem):
    open(d + "/x.ddf", "w").write(".Set CabinetNameTemplate=o.cab\n.Set DiskDirectoryTemplate=.\n.Set Cabinet=on\n.Set Compress=%s\n.Set CompressionType=%s\n.Set CompressionMemory=%d\n.Set RptFileName=nul\n.Set InfFileName=nul\n" % ("off" if comp == "NONE" else "on", "MSZIP" if comp == "NONE" else comp, mem) + "".join(n + "\n" for n, _ in files()))
    r = subprocess.run([os.environ.get("SystemRoot", "C:/Windows") + "/System32/makecab.exe", "/F", "x.ddf"], cwd=d, capture_output=True, text=True)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    return open(d + "/o.cab", "rb").read()

out = ["/* Written by tools/gen_cab_data.py: cabinets made by makecab.exe. */"]
with tempfile.TemporaryDirectory() as d:
    for n, b in files(): open(d + "/" + n, "wb").write(b)
    for name, comp, mem in (("CAB_ZIP", "MSZIP", 21), ("CAB_LZX15", "LZX", 15), ("CAB_LZX21", "LZX", 21)):
        b = cab(d, comp, mem); print(name, len(b))
        out.append("static const unsigned char %s[%d] = {" % (name, len(b)))
        out += [",".join(map(str, b[i:i + 40])) + "," for i in range(0, len(b), 40)] + ["};"]
open(sys.argv[1], "w", newline="\n").write("\n".join(out) + "\n")
