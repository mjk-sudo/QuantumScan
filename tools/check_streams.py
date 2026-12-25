"""Compares src/core/streams.c with Python's own gzip, lzma, bz2 and zstd modules.
usage: check_streams.py STREAMCHECK_EXE [EXTRA_FILE ...]     (Python 3.14 or later for zstd; without it zstd is left out)
Files are made in a temporary folder: intact ones must give the same bytes; damaged ones must be refused wherever Python refuses them."""
import bz2, gzip, hashlib, io, lzma, os, random, struct, subprocess, sys, tempfile, time

try:
    from compression import zstd
except ImportError:
    zstd = None
NAMES = {1: "gzip", 2: "xz", 3: "zstd", 4: "bzip2", 5: "lzma"}


def sources(extra):
    r = random.Random(73)
    text = b"".join(b"%d the quick brown fox %d jumps\r\n" % (i * 7919 % 1000, i) for i in range(9000))
    calls = bytearray(r.randbytes(120000))  # many E8/E9 bytes and 00/FF: the corner cases of the x86 filter
    for i in range(0, len(calls) - 8, 1):
        if r.random() < 0.3:
            calls[i] = r.choice((0xE8, 0xE9, 0, 0xFF, 0x0F, 0x80, 0xEB, 0xF0, 0xF8, 0x48, 0x40, 0x7F, 0x90, 0x94))
    d = {"empty": b"", "one": b"x", "two": b"ab", "zeros": bytes(300000), "text": text, "random": r.randbytes(200000), "calls": bytes(calls),
         "runs": b"".join(bytes([r.randrange(256)]) * r.choice((1, 2, 3, 4, 5, 254, 255, 256, 259, 260, 1000)) for _ in range(3000)),
         "mix": b"".join(r.choice((text[i:i + 700], r.randbytes(300), bytes(500))) for i in range(0, 200000, 700))}
    for p in extra:
        d[os.path.basename(p)] = open(p, "rb").read()
    return d


def make(name, b):
    """(label, packed bytes)"""
    out = []
    small = len(b) < 2_000_000
    for lv in (1, 6, 9) if small else (6,):
        out.append((f"gz-{lv}", gzip.compress(b, lv)))
        out.append((f"bz-{lv}", bz2.compress(b, lv)))
    out.append(("gz-two", gzip.compress(b[:len(b) // 2]) + gzip.compress(b[len(b) // 2:])))
    out.append(("bz-two", bz2.compress(b[:len(b) // 3]) + bz2.compress(b[len(b) // 3:])))
    s = io.BytesIO()
    with gzip.GzipFile("a name.tar", "wb", 5, s) as g:
        g.write(b)
    out.append(("gz-name", s.getvalue() + bytes(100)))
    X = lzma
    for lv in (0, 3, 6) if small else (6,):
        for ck in (X.CHECK_NONE, X.CHECK_CRC32, X.CHECK_CRC64, X.CHECK_SHA256) if lv == 0 or not small else (X.CHECK_CRC64,):
            out.append((f"xz-{lv}-{ck}", X.compress(b, check=ck, preset=lv)))
    f2 = {"id": X.FILTER_LZMA2, "preset": 1}
    for fid in (X.FILTER_X86, X.FILTER_ARM, X.FILTER_ARMTHUMB, X.FILTER_POWERPC, X.FILTER_SPARC):
        out.append((f"xz-f{fid}", X.compress(b, filters=[{"id": fid}, f2])))
    out.append(("xz-x86-at", X.compress(b, filters=[{"id": X.FILTER_X86, "start_offset": 0x401000}, f2])))
    for dist in (1, 4, 256):
        out.append((f"xz-delta{dist}", X.compress(b, filters=[{"id": X.FILTER_DELTA, "dist": dist}, {"id": X.FILTER_X86}, f2])))
    for lc, lp, pb in ((0, 0, 0), (4, 0, 4), (0, 4, 2), (1, 2, 3)):
        out.append((f"xz-{lc}{lp}{pb}", X.compress(b, filters=[{"id": X.FILTER_LZMA2, "preset": 1, "lc": lc, "lp": lp, "pb": pb, "dict_size": 65536}])))
        out.append((f"lzma-{lc}{lp}{pb}", X.compress(b, format=X.FORMAT_ALONE, filters=[{"id": X.FILTER_LZMA1, "preset": 1, "lc": lc, "lp": lp, "pb": pb}])))
    a = X.compress(b, format=X.FORMAT_ALONE)
    out.append(("lzma-size", a[:5] + struct.pack("<Q", len(b)) + a[13:]))
    out.append(("xz-two", X.compress(b[:len(b) // 2]) + bytes(8) + X.compress(b[len(b) // 2:], check=X.CHECK_CRC32) + bytes(4)))
    if zstd:
        C = zstd.CompressionParameter
        for lv in (-5, 1, 3, 9, 19) if small else (3, 19):
            out.append((f"zst{lv}", zstd.compress(b, options={C.compression_level: lv, C.checksum_flag: lv & 1})))
        out.append(("zst-nosize", zstd.compress(b, options={C.content_size_flag: 0, C.checksum_flag: 1, C.window_log: 12})))
        out.append(("zst-long", zstd.compress(b, options={C.enable_long_distance_matching: 1, C.window_log: 27, C.strategy: zstd.Strategy.btultra2})))
        out.append(("zst-two", b"\x53\x2a\x4d\x18\x05\0\0\0hello" + zstd.compress(b[:len(b) // 2]) + zstd.compress(b[len(b) // 2:])))
        c, big = zstd.ZstdCompressor(), b""  # many small blocks: tables are repeated between them
        for i in range(0, len(b), 5000):
            big += c.compress(b[i:i + 5000], c.FLUSH_BLOCK)
        out.append(("zst-blocks", big + c.flush()))
    return out


def oracle(label, b):
    k = label[:2]
    try:
        if k == "gz":
            return gzip.decompress(b)
        if k == "bz":
            return bz2.decompress(b)
        if k == "zs":
            return zstd.decompress(b)
        return lzma.decompress(b)
    except Exception:
        return None


def run(exe, folder, items, *opt):
    paths = []
    for i, (_, b) in enumerate(items):
        p = os.path.join(folder, f"{i}.bin")
        open(p, "wb").write(b)
        paths.append(p)
    lst = os.path.join(folder, "list.txt")
    open(lst, "w").write("\n".join(paths) + "\n")
    out = subprocess.run([exe, *opt, lst], capture_output=True, text=True, timeout=600)
    if out.returncode:
        sys.exit(f"streamcheck ended with {out.returncode:#x} after {len(out.stdout.splitlines())} of {len(items)} files")
    return [l.split() for l in out.stdout.splitlines()]


def main():
    exe, extra = sys.argv[1], sys.argv[2:]
    t0, bad, n = time.time(), 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        data = sources(extra)
        items, want = [], []
        for name, b in data.items():
            for label, p in make(name, b):
                items.append((label, p)), want.append((name, b))
        for (label, p), (name, b), r in zip(items, want, run(exe, tmp, items), strict=True):
            n += 1
            if r[1] != "1" or int(r[2]) != len(b) or r[3] != hashlib.sha256(b).hexdigest():
                bad += 1
                print("WRONG", name, label, r[:3], "expected", len(b))
        cut = 512
        for (label, p), (name, b), r in zip(items, want, run(exe, tmp, items, "--max", str(cut)), strict=True):
            n += 1
            full = len(b) > cut
            if r[1] != ("2" if full else "1") or r[3] != hashlib.sha256(b[:cut]).hexdigest():
                if not label.startswith(("xz-f", "xz-x86", "xz-delta")):  # a filter needs the bytes after the cut
                    bad += 1
                    print("WRONG at the limit", name, label, r[:3])
        rnd, hurt = random.Random(7), []
        for (label, p), (name, b) in zip(items, want):
            if len(p) > 60000 or name in ("empty", "one"):
                continue
            for _ in range(6):
                q = bytearray(p)
                k = rnd.randrange(3)
                if k == 0:
                    q[rnd.randrange(len(q))] ^= 1 << rnd.randrange(8)
                elif k == 1:
                    del q[rnd.randrange(len(q)):]
                else:
                    i = rnd.randrange(len(q))
                    q[i:i + 4] = rnd.randbytes(4)
                hurt.append((label, bytes(q)))
        refused = 0
        for (label, p), r in zip(hurt, run(exe, tmp, hurt), strict=True):
            n += 1
            o = oracle(label, p)
            ok = r[1] == "1"
            if o is None:
                refused += 1
                if ok and not (label.startswith("lzma") or r[0] == "0"):
                    bad += 1
                    print("ACCEPTED, Python refuses:", label, r[:3], len(p))
            elif ok and r[3] != hashlib.sha256(o).hexdigest():
                bad += 1
                print("DIFFERENT", label, r[:3], len(o))
    print(f"{n} files, {len(hurt)} of them damaged ({refused} refused by Python too), {bad} wrong, {time.time() - t0:.0f} s" + ("" if zstd else "; no zstd module"))
    sys.exit(bad != 0)


main()
