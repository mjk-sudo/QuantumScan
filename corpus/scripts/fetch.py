"""T12: download the pinned corpus library sources, verify them, unpack them (stdlib only).

Usage: python -I corpus/scripts/fetch.py [DEST]      (default DEST: E:\\QuantumScan-downloads)

Each library goes to DEST/<name>/: the archive, its signature if any, and src/ (unpacked).
Nothing is executed. A file is kept only if it verifies:
  mbedtls    SHA-256 published in the project's GitHub release notes
  libsodium  minisign (Ed25519) signature, key from doc.libsodium.org "Integrity checking"
  wolfssl    SHA-256 published on https://www.wolfssl.com/download/
The archive SHA-256 is also printed, and recorded in corpus/manifests/sources.json.
Pins were looked up on 2026-12-09 (see docs/m1_log.md, T12).
"""
import base64
import hashlib
import json
import os
import sys
import tarfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

LIBS = [
    {
        "name": "mbedtls", "version": "3.6.8",
        "url": "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2",
        "size": 5558127,
        "sha256": "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b",
        "sha256_source": "GitHub release notes, tag mbedtls-3.6.8",
    },
    {
        "name": "libsodium", "version": "1.0.22",
        "url": "https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/libsodium-1.0.22.tar.gz",
        "size": 2008529,
        "minisig_url": "https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/"
                       "libsodium-1.0.22.tar.gz.minisig",
        "minisign_key": "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3",
        "key_source": "https://doc.libsodium.org/installation (Integrity checking)",
    },
    {
        "name": "wolfssl", "version": "5.9.4",
        "url": "https://www.wolfssl.com/wolfssl-5.9.4.zip",
        "size": 36334939,
        "sha256": "9cd0d69d208d025b16836c177658cc0deebc2a85c4b60898c9bc546bc6cbdf18",
        "sha256_source": "https://www.wolfssl.com/download/",
    },
]

# ---- Ed25519 verification (RFC 8032 section 5.1.7), pure Python -------------------------
# Curve constants are derived from their definitions, not typed in: p = 2^255 - 19,
# d = -121665/121666, base point y = 4/5 with even x, order L = 2^252 + 27742317777372353535851937790883648493.
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)  # extended coordinates


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, Gg, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, Gg * H % P, F * Gg % P, E * H % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    A = _decompress(pub)
    R = _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    return _equal(_mul(s, G), _add(R, _mul(h, A)))


def minisign_verify(key_b64, data, minisig_text):
    """Minisign: key = 'Ed' + keyid[8] + pk[32]; signature line = alg[2] + keyid[8] + sig[64]
    over data ('Ed') or BLAKE2b-512(data) ('ED'); global signature over sig + trusted comment."""
    key = base64.b64decode(key_b64)
    lines = minisig_text.splitlines()
    if len(key) != 42 or key[:2] != b"Ed" or len(lines) < 4:
        return False, "malformed key or signature file"
    sig = base64.b64decode(lines[1])
    if len(sig) != 74 or sig[2:10] != key[2:10]:
        return False, "key id mismatch"
    alg, pk = sig[:2], key[10:]
    if alg == b"ED":
        msg = hashlib.blake2b(data, digest_size=64).digest()
    elif alg == b"Ed":
        msg = data
    else:
        return False, "unknown algorithm"
    if not ed25519_verify(pk, msg, sig[10:]):
        return False, "file signature invalid"
    if not lines[2].startswith("trusted comment: "):
        return False, "no trusted comment"
    trusted = lines[2][len("trusted comment: "):].encode()
    gsig = base64.b64decode(lines[3])
    if not ed25519_verify(pk, sig[10:] + trusted, gsig):
        return False, "trusted comment signature invalid"
    return True, lines[2]


# ---- download / unpack ------------------------------------------------------------------
def fetch(url, path, max_size):
    if os.path.exists(path):
        return open(path, "rb").read()
    req = urllib.request.Request(url, headers={"User-Agent": "qs-corpus-fetch"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(max_size + 1)
    if len(data) > max_size:
        raise SystemExit(f"REFUSED {url}: larger than {max_size} bytes")
    tmp = path + ".part"
    open(tmp, "wb").write(data)
    os.replace(tmp, path)
    return data


def safe_unpack(archive, dest):
    """Unpack without letting any member escape dest (no absolute paths, '..', or links)."""
    root = os.path.realpath(dest)
    os.makedirs(dest, exist_ok=True)

    def inside(name):
        target = os.path.realpath(os.path.join(dest, name))
        return target == root or target.startswith(root + os.sep)

    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            for m in z.infolist():
                if not inside(m.filename):
                    raise SystemExit(f"REFUSED {archive}: member escapes destination: {m.filename}")
            z.extractall(dest)
    else:
        with tarfile.open(archive) as t:
            for m in t.getmembers():
                if not inside(m.name) or m.issym() or m.islnk() or m.isdev():
                    raise SystemExit(f"REFUSED {archive}: unsafe member: {m.name}")
            t.extractall(dest, filter="data")


def main():
    dest = sys.argv[1] if len(sys.argv) > 1 else r"E:\QuantumScan-downloads"
    record = []
    for lib in LIBS:
        d = os.path.join(dest, lib["name"])
        os.makedirs(d, exist_ok=True)
        arc = os.path.join(d, lib["url"].rsplit("/", 1)[1])
        data = fetch(lib["url"], arc, lib["size"])
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != lib["size"]:
            os.remove(arc)
            raise SystemExit(f"REFUSED {lib['name']}: size {len(data)} != pinned {lib['size']}")
        if "sha256" in lib:
            if sha != lib["sha256"]:
                os.remove(arc)
                raise SystemExit(f"REFUSED {lib['name']}: sha256 {sha} != published {lib['sha256']}")
            how = f"sha256 matches ({lib['sha256_source']})"
        else:
            sig_path = arc + ".minisig"
            sig = fetch(lib["minisig_url"], sig_path, 4096).decode("ascii")
            ok, why = minisign_verify(lib["minisign_key"], data, sig)
            if not ok:
                os.remove(arc)
                raise SystemExit(f"REFUSED {lib['name']}: minisign: {why}")
            # self-check of the verifier: one flipped bit must fail
            bad = bytearray(data)
            bad[len(bad) // 2] ^= 1
            if minisign_verify(lib["minisign_key"], bytes(bad), sig)[0]:
                raise SystemExit("verifier self-check failed: a modified file verified")
            how = f"minisign Ed25519 OK ({why}); modified copy refused"
        src = os.path.join(d, "src")
        if not os.path.isdir(src):
            safe_unpack(arc, src)
        print(f"{lib['name']} {lib['version']}: {len(data)} bytes, sha256 {sha}: {how}")
        record.append({k: lib[k] for k in ("name", "version", "url", "size")} |
                      {"sha256": sha, "verified_by": how})
    out = os.path.join(REPO, "corpus", "manifests")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "sources.json"), "w", encoding="ascii", newline="\n") as f:
        json.dump(record, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
