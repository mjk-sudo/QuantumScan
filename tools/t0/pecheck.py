"""T0 cross-check: read PE fields at the verified offsets (stdlib only, file read as bytes, never loaded)."""
import struct, sys

def rva2off(secs, rva):
    for name, va, vsz, raw, rawsz in secs:
        if va <= rva < va + max(vsz, rawsz):
            return raw + (rva - va)
    return None

for path in sys.argv[1:]:
    b = open(path, "rb").read()
    e_lfanew = struct.unpack_from("<I", b, 0x3C)[0]
    assert b[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    coff = e_lfanew + 4
    machine, nsec = struct.unpack_from("<HH", b, coff)
    sz_opt = struct.unpack_from("<H", b, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", b, opt)[0]
    nrva = struct.unpack_from("<I", b, opt + 108)[0]
    dirs = [struct.unpack_from("<II", b, opt + 112 + 8 * i) for i in range(min(nrva, 16))]
    sec0 = opt + sz_opt
    secs = []
    for i in range(nsec):
        n, vsz, va, rawsz, raw = struct.unpack_from("<8sIIII", b, sec0 + 40 * i)
        secs.append((n.rstrip(b"\0").decode(), va, vsz, raw, rawsz))
    print(f"== {path}\n machine=0x{machine:04X} magic=0x{magic:X} nsec={nsec} NumberOfRvaAndSizes={nrva}")
    cert_off, cert_sz = dirs[4]
    last_raw_end = max(r + rs for _, _, _, r, rs in secs)
    print(f" security dir: fileoff=0x{cert_off:X} size={cert_sz} (last section raw end=0x{last_raw_end:X}, filesize=0x{len(b):X})")
    if cert_sz:
        dwlen, rev, typ = struct.unpack_from("<IHH", b, cert_off)
        print(f"  WIN_CERTIFICATE dwLength={dwlen} wRevision=0x{rev:X} wCertificateType=0x{typ:X}")
    lc_rva, lc_sz = dirs[10]
    if lc_sz:
        lo = rva2off(secs, lc_rva)
        size = struct.unpack_from("<I", b, lo)[0]
        chpe = struct.unpack_from("<Q", b, lo + 200)[0] if size >= 208 else None
        dvrt = struct.unpack_from("<Q", b, lo + 192)[0] if size >= 200 else None
        print(f" loadconfig: dir.size={lc_sz} struct.Size={size} DynamicValueRelocTable=0x{dvrt or 0:X} CHPEMetadataPointer={'n/a' if chpe is None else hex(chpe)}")
    ex_rva, ex_sz = dirs[3]
    if ex_sz:
        po = rva2off(secs, ex_rva)
        chained = 0
        n = ex_sz // 12
        for i in range(n):
            beg, end, ui = struct.unpack_from("<III", b, po + 12 * i)
            uo = rva2off(secs, ui & ~3)  # low bits are not flags on x64 per docs; mask defensively for this probe
            if uo is None:
                continue
            flags = b[uo] >> 3
            if flags & 0x4:
                chained += 1
        print(f" .pdata: {n} RUNTIME_FUNCTION entries, {chained} with UNW_FLAG_CHAININFO")
