"""Curve25519 field constants for the signature DB (SPEC D18): derive, verify, audit.

Usage:
  python -I c25519_constants.py             print the DB lines (TSV) derived below
  python -I c25519_constants.py --check DB  exit 0 only if DB (db/*.tsv) holds exactly these
                                            patterns (ids 400-405), byte for byte

Two independent sources must agree before a pattern is emitted:
  value           RFC 8032 Table 1 (also RFC 7748 §4.1): d = -121665/121666 mod p,
                  p = 2^255 - 19, d = 3709570593...0283555; 2d; sqrt(-1) = 2^((p-1)/4) mod p
                  (RFC 8032 §5.1.3).
  representation  libsodium 1.0.22 (tarball SHA-256 adbdd8f1...3349, minisign-verified in T12),
                  src/libsodium/crypto_core/ed25519/ref10/fe_25_5/constants.h lines 2, 9, 13
                  (ten signed 32-bit limbs at bit positions 0,26,51,...,230: MSVC builds) and
                  fe_51/constants.h lines 2, 9, 14 (five 51-bit limbs in uint64: compilers with
                  128-bit integers). The limbs are copied from those lines.
Each limb array is checked to encode exactly the RFC value mod p; the pattern is the array's
in-memory bytes (little-endian, as x64 stores it).
"""
import struct
import sys

P = 2**255 - 19
D_RFC = 37095705934669439343138083508754565189542113879843219016388785533085940283555
assert D_RFC == (-121665 * pow(121666, -1, P)) % P, "RFC 8032 d formula"
SQRTM1 = pow(2, (P - 1) // 4, P)
assert SQRTM1 * SQRTM1 % P == P - 1
VALUES = {"d": D_RFC, "2d": 2 * D_RFC % P, "sqrt(-1)": SQRTM1}

FE25_POS = [0, 26, 51, 77, 102, 128, 153, 179, 204, 230]
FE25 = {  # fe_25_5/constants.h
    "d": [-10913610, 13857413, -15372611, 6949391, 114729, -8787816, -6275908, -3247719, -18696448, -12055116],
    "2d": [-21827239, -5839606, -30745221, 13898782, 229458, 15978800, -12551817, -6495438, 29715968, 9444199],
    "sqrt(-1)": [-32595792, -7943725, 9377950, 3500415, 12389472, -272473, -25146209, -2005654, 326686, 11406482],
}
FE51 = {  # fe_51/constants.h
    "d": [929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575],
    "2d": [1859910466990425, 932731440258426, 1072319116312658, 1815898335770999, 633789495995903],
    "sqrt(-1)": [1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133],
}
LINES = {("fe_25_5", "d"): 2, ("fe_25_5", "2d"): 9, ("fe_25_5", "sqrt(-1)"): 13,
         ("fe_51", "d"): 2, ("fe_51", "2d"): 9, ("fe_51", "sqrt(-1)"): 14}


def entries():
    out = []
    ident = 400
    for rep, limbs, pack, val in (
        ("fe_25_5", FE25, lambda l: struct.pack("<10i", *l), lambda l: sum(x << s for x, s in zip(l, FE25_POS))),
        ("fe_51", FE51, lambda l: struct.pack("<5Q", *l), lambda l: sum(x << (51 * i) for i, x in enumerate(l))),
    ):
        for name in ("d", "2d", "sqrt(-1)"):
            if val(limbs[name]) % P != VALUES[name]:
                raise SystemExit(f"{rep} {name}: limbs do not encode the RFC value")
            src = (f"RFC 8032 Table 1 / 5.1.3: edwards25519 {name}; layout libsodium 1.0.22 "
                   f"crypto_core/ed25519/ref10/{rep}/constants.h:{LINES[(rep, name)]}")
            out.append((ident, "hex", "CURVE25519_UNSPECIFIED", "MODERATE", "-", pack(limbs[name]).hex().upper(), src))
            ident += 1
    return out


def main():
    rows = entries()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        db = {}
        with open(sys.argv[2], encoding="utf-8") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                fld = line.rstrip("\r\n").split("\t")
                if 400 <= int(fld[0]) <= 499:
                    db[int(fld[0])] = tuple(fld[1:6])
        want = {r[0]: tuple(str(x) for x in r[1:6]) for r in rows}
        if db != want:
            for k in sorted(set(db) | set(want)):
                if db.get(k) != want.get(k):
                    print(f"id {k}: DB {db.get(k)} != derived {want.get(k)}")
            sys.exit(1)
        print(f"{len(rows)} Curve25519 DB patterns match the RFC 8032 values and libsodium layouts")
        return
    for r in rows:
        print("\t".join(str(x) for x in r))


if __name__ == "__main__":
    main()
