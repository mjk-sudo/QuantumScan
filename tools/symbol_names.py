"""Derive (or check) the DB's library function names (SPEC D34) from the libraries' own export lists.

usage: python -I tools/symbol_names.py generate|check DOWNLOADS_DIR [db/m1_db.tsv]
  openssl-names/libcrypto-openssl-3.0.0.num and libeay-1.0.2u.num (OpenSSL util/*.num), and the
  mbedTLS / wolfSSL / libsodium headers under DOWNLOADS_DIR. Names are never typed from memory:
  the patterns below only select from those files. check fails if the DB lists a name that the
  sources do not have, or lacks one they give.
"""
import glob
import os
import re
import sys

OPS = (r"(sign(_ex|_setup)?|verify|do_sign(_ex)?|do_verify|compute_key(_padded)?|generate_key(_ex)?|generate_multi_prime_key"
       r"|generate_parameters(_ex)?|public_encrypt|public_decrypt|private_encrypt|private_decrypt|new(_method|_by_nid)?|free|size|check_key(_ex)?"
       r"|check|SIG_(new|free|get0|set0)|(sign|verify)_ASN1_OCTET_STRING|(verify_PKCS1_PSS|padding_add_PKCS1_PSS|padding_add_PKCS1_OAEP)(_mgf1)?)")
OPENSSL = [("RSA", "RSA", "rsa"), ("DSA", "DSA", "dsa"), ("FFDH", "DH", "dh"), ("ECDSA", "ECDSA", "ecdsa"), ("ECDH", "ECDH", "ecdh")]
HEADERS = [
    ("mbedtls/**/include/mbedtls/rsa.h", "RSA", r"mbedtls_rsa_(public|private|gen_key|pkcs1_(sign|verify|encrypt|decrypt)|init|free)"),
    ("mbedtls/**/include/mbedtls/ecdsa.h", "ECDSA", r"mbedtls_ecdsa_(sign|verify|genkey|(read|write)_signature)"),
    ("mbedtls/**/include/mbedtls/ecdh.h", "ECDH", r"mbedtls_ecdh_(gen_public|compute_shared|calc_secret)"),
    ("mbedtls/**/include/mbedtls/dhm.h", "FFDH", r"mbedtls_dhm_(make_params|make_public|calc_secret)"),
    ("wolfssl/**/wolfcrypt/rsa.h", "RSA", r"wc_(RsaSSL_Sign|RsaSSL_Verify|RsaPublicEncrypt|RsaPrivateDecrypt|MakeRsaKey|InitRsaKey)"),
    ("wolfssl/**/wolfcrypt/ecc.h", "ECDSA", r"wc_ecc_(sign|verify)_hash"),
    ("wolfssl/**/wolfcrypt/ecc.h", "ECDH", r"wc_ecc_shared_secret"),
    ("wolfssl/**/wolfcrypt/dh.h", "FFDH", r"wc_Dh(Agree|GenerateKeyPair)"),
    ("wolfssl/**/wolfcrypt/curve25519.h", "X25519", r"wc_curve25519_(make_key|shared_secret)"),
    ("wolfssl/**/wolfcrypt/ed25519.h", "ED25519", r"wc_ed25519_(make_key|sign_msg|verify_msg)"),
    ("libsodium/**/sodium/crypto_scalarmult_curve25519.h", "X25519", r"crypto_scalarmult_curve25519(_base)?"),
    ("libsodium/**/sodium/crypto_sign_ed25519.h", "ED25519",
     r"crypto_sign_ed25519(_detached|_open|_verify_detached|_keypair|_seed_keypair)?"),
]


def collect(root):
    out = {}
    for num, src in (("libcrypto-openssl-3.0.0.num", "OpenSSL 3.0.0 util/libcrypto.num"), ("libeay-1.0.2u.num", "OpenSSL 1.0.2u util/libeay.num")):
        for line in open(os.path.join(root, "openssl-names", num), encoding="ascii"):
            m = re.match(r"([A-Za-z_]\w*)\s", line)
            if not m:
                continue
            for alg, up, low in OPENSSL:
                pats = (rf"{up}_{OPS}", rf"EVP_PKEY_CTX_set[01]?_{low}_\w+", rf"EVP_PKEY_(get[01]|set1)_{up}",
                        rf"(d2i|i2d)_{up}(PrivateKey|PublicKey|_PUBKEY|params)(_bio|_fp)?",
                        rf"PEM_(read|write)(_bio)?_{up}(PrivateKey|PublicKey|_PUBKEY|params)")
                if any(re.fullmatch(p, m[1]) for p in pats):
                    out.setdefault(m[1], (alg, src))
    for pat, alg, rx in HEADERS:
        files = glob.glob(os.path.join(root, pat), recursive=True)
        if not files:
            sys.exit(f"missing: {pat}")
        names = sorted({n for f in files for n in re.findall(r"\b\w+(?=\s*\()", open(f, encoding="latin-1").read()) if re.fullmatch(rx, n)})
        if not names:
            sys.exit(f"no names for {rx} in {pat}")
        rel = os.path.relpath(files[0], root).replace("\\", "/")
        for n in names:
            out.setdefault(n, (alg, f"declared in {rel}"))
    return out


def main():
    want = collect(sys.argv[2])
    if sys.argv[1] == "generate":
        for i, n in enumerate(sorted(want)):
            print("\t".join([str(600 + i), "symbol", want[n][0], "MODERATE", "-", n, want[n][1]]))
        return
    have = {}
    for line in open(sys.argv[3], encoding="utf-8"):
        p = line.rstrip("\r\n").split("\t")
        if len(p) > 5 and p[1] == "symbol" and "/" not in p[5]:  # names with "/": tools/go_names.py
            have[p[5]] = p[2]
    bad = [n for n in set(have) | set(want) if have.get(n) != (want[n][0] if n in want else None)]
    print(f"symbol_names: {len(have)} names in the DB, {len(bad)} differ from the sources", *bad[:10])
    sys.exit(1 if bad or not have else 0)


if __name__ == "__main__":
    main()
