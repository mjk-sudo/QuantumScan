"""Derive (or check) the DB's library function names (SPEC D34) from the libraries' own export lists.

usage: python -I tools/symbol_names.py generate|add|check DOWNLOADS_DIR [db/m1_db.tsv]
  openssl-names/libcrypto-openssl-3.0.0.num and libeay-1.0.2u.num (OpenSSL util/*.num), and the
  mbedTLS / wolfSSL / libsodium headers under DOWNLOADS_DIR. Names are never typed from memory:
  the patterns below only select from those files. check fails if the DB lists a name that the
  sources do not have, or lacks one they give.
"""
import glob
import os
import re
import subprocess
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
    ("wolfssl/**/wolfcrypt/curve448.h", "X448", r"wc_curve448_(make_key|shared_secret)"),
    ("wolfssl/**/wolfcrypt/ed448.h", "ED448", r"wc_ed448_(make_key|sign_msg|verify_msg)"),
    ("libsodium/**/sodium/crypto_scalarmult_curve25519.h", "X25519", r"crypto_scalarmult_curve25519(_base)?"),
    ("libsodium/**/sodium/crypto_sign_ed25519.h", "ED25519",
     r"crypto_sign_ed25519(_detached|_open|_verify_detached|_keypair|_seed_keypair)?"),
]


# SPEC D65: names that the shared libraries of Debian 13 export (S76), read from their dynamic symbol tables
RSAOPS = r"(sign|verify|encrypt|decrypt)"
EXPORTS = [
    ("libtomcrypt1", "RSA", r"rsa_(make_key|exptmod|sign_hash_ex|verify_hash_ex|encrypt_key_ex|decrypt_key_ex)"),
    ("libtomcrypt1", "DSA", r"dsa_(make_key|generate_key|generate_pqg|sign_hash|verify_hash|shared_secret)"),
    ("libtomcrypt1", "FFDH", r"dh_(generate_key|shared_secret|set_pg)"),
    ("libtomcrypt1", "ECDSA", r"ecc_(sign|verify)_hash(_rfc7518)?"),
    ("libtomcrypt1", "ECDH", r"ecc_shared_secret"),
    ("libhogweed6t64", "RSA", r"nettle_rsa_(generate_keypair|compute_root(_tr)?|encrypt|decrypt(_tr)?|sec_decrypt|pkcs1_(sign|verify)(_tr)?|(md5|sha1|sha256|sha512)_(sign|verify)(_digest)?(_tr)?|oaep_sha\d+_(en|de)crypt|pss_sha\d+_(sign_digest_tr|verify_digest))"),
    ("libhogweed6t64", "DSA", r"nettle_dsa_(generate_keypair|sign|verify|sha1_sign|sha1_verify|sha256_sign|sha256_verify)"),
    ("libhogweed6t64", "ECDSA", r"nettle_(ecc_)?ecdsa_(sign|verify|generate_keypair)"),
    ("libhogweed6t64", "X25519", r"nettle_curve25519_mul(_g)?"),
    ("libhogweed6t64", "ED25519", r"nettle_ed25519_sha512_(sign|verify|public_key)"),
    ("libhogweed6t64", "X448", r"nettle_curve448_mul(_g)?"),
    ("libhogweed6t64", "ED448", r"nettle_ed448_shake256_(sign|verify|public_key)"),
    ("libgnutls30t64", "RSA", r"gnutls_(privkey|pubkey|x509_privkey)_(import|export)_rsa_raw2?"),
    ("libgnutls30t64", "DSA", r"gnutls_(privkey|pubkey|x509_privkey)_(import|export)_dsa_raw2?"),
    ("libgnutls30t64", "EC_UNSPECIFIED", r"gnutls_(privkey|pubkey|x509_privkey)_(import|export)_ecc_(raw2?|x962)"),
    ("libgnutls30t64", "FFDH", r"gnutls_(dh_params_(generate2|import_raw[23]?|import_pkcs3)|(anon_set_server|certificate_set|psk_set_server)_(known_)?dh_params|(privkey|pubkey|x509_privkey)_(import|export)_dh_raw)"),
    ("libnss3", "RSA", r"SECKEY_CreateRSAPrivateKey"),
    ("libnss3", "FFDH", r"SECKEY_CreateDHPrivateKey"),
    ("libnss3", "EC_UNSPECIFIED", r"SECKEY_CreateECPrivateKey"),
    ("libsecp256k1-2", "ECDSA", r"secp256k1_ecdsa_(sign|verify|sign_recoverable|recover)"),
    ("libsecp256k1-2", "ECDH", r"secp256k1_(ecdh|ellswift_xdh)"),
    ("libsecp256k1-2", "EC_UNSPECIFIED", r"secp256k1_(schnorrsig_(sign32|sign_custom|verify)|ec_pubkey_create)"),
]
# C++ classes that stand for one algorithm: (algorithm, namespace, class, parameter type). Their type names stay in every program with
# run-time type information: ".?AVname@ns@@" (cl), "N<n>ns<n>nameE" (Itanium C++ ABI). Each form must occur in a real binary (below).
CLASSES = [
    ("RSA", "CryptoPP", "RSAFunction", None), ("RSA", "CryptoPP", "InvertibleRSAFunction", None), ("DSA", "CryptoPP", "DL_GroupParameters_DSA", None),
    ("EC_UNSPECIFIED", "CryptoPP", "ECP", None), ("ECDSA", "CryptoPP", "DL_Algorithm_ECDSA", ("V", "ECP")),
    ("ECDH", "CryptoPP", "DL_SimpleKeyAgreementDomainBase", ("U", "ECPPoint")), ("FFDH", "CryptoPP", "DL_SimpleKeyAgreementDomainBase", ("V", "Integer")),
    ("X25519", "CryptoPP", "x25519", None), ("ED25519", "CryptoPP", "ed25519PrivateKey", None), ("ED25519", "CryptoPP", "ed25519PublicKey", None),
] + [(a, "Botan", f"{c}_{k}Key", None) for a, c in (("RSA", "RSA"), ("DSA", "DSA"), ("FFDH", "DH"), ("ECDH", "ECDH"), ("ECDSA", "ECDSA"),
                                                     ("X25519", "X25519"), ("ED25519", "Ed25519"), ("X448", "X448"), ("ED448", "Ed448")) for k in ("Public", "Private")]


# SPEC D79: constants of Apple's Security framework (S101); a macOS program imports them by name
APPLE = [
    ("SecItem.h", "RSA", r"kSecAttrKeyTypeRSA"), ("SecItem.h", "DSA", r"kSecAttrKeyTypeDSA"), ("SecItem.h", "ECDSA", r"kSecAttrKeyTypeECDSA"),
    ("SecItem.h", "EC_UNSPECIFIED", r"kSecAttrKeyTypeEC(SECPrimeRandom|SecPrimeRandom)?"), ("SecKey.h", "RSA", r"kSecKeyAlgorithmRSA(Encryption|Signature)\w+"),
    ("SecKey.h", "ECDSA", r"kSecKeyAlgorithmECDSASignature\w+"), ("SecKey.h", "ECDH", r"kSecKeyAlgorithm(ECDHKeyExchange|ECIESEncryption)\w+"),
]


def exports(root, pkg):
    names = set()
    for f in sorted(glob.glob(os.path.join(root, "debian-trixie/elf", pkg, "*.so*"))):
        o = subprocess.run(["nm", "-D", "--defined-only", f], capture_output=True, text=True, check=True).stdout
        names |= {x.split()[-1].split("@")[0] for x in o.splitlines() if x.strip()}
    if not names:
        sys.exit(f"no exports: {pkg}")
    return names


def class_names(root):
    """-> {(kind, value): (algorithm, source)}"""
    out = {}
    so = {n: b"".join(open(f, "rb").read() for f in glob.glob(os.path.join(root, "debian-trixie/elf", p, "*.so*"))) for n, p in (("CryptoPP", "libcrypto++8t64"), ("Botan", "libbotan-3-7"))}
    cl = b"".join(open(f, "rb").read() for f in glob.glob(os.path.join(root, "nameless/samples/cpp_*O2-x64.exe")))
    hdr = "".join(open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(root, "botan-3.7.1/*.h")))
    for alg, ns, c, par in CLASSES:
        l = lambda x: f"{len(x)}{x}"
        it = f"N{l(ns)}{l(c)}" + (f"INS_{l(par[1])}EE" if par else "") + "E"
        if ("_ZTI" + it).encode() in so[ns]:
            out["symbol", "_ZTI" + it] = (alg, f"type information of {ns}::{c} in Debian 13's library")
            out["ansi", it] = (alg, f"type name of {ns}::{c} (Itanium C++ ABI)")
        for k in "VU":  # class, struct
            ms = f".?A{k}?${c}@{par[0]}{par[1]}@{ns}@@@{ns}@@" if par else f".?A{k}{c}@{ns}@@"
            seen = ms.encode() + b"\0" in cl if ns == "CryptoPP" else k == "V" and re.search(rf"^class BOTAN_PUBLIC_API\([\d, ]+\) {c}\b", hdr, re.M)
            if seen:
                out["ansi", ms] = (alg, f"type name of {ns}::{c} (cl)" + ("" if ns == "CryptoPP" else ", from its declaration in Botan 3.7.1"))
        if not any(k[0] == "ansi" and c in k[1] and v[0] == alg for k, v in out.items()):
            sys.exit(f"class not found: {ns}::{c}")
    return out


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
    for h, alg, rx in APPLE:
        # declared as "extern const CFStringRef NAME" or "extern const SecKeyAlgorithm NAME"
        names = sorted({n for n in re.findall(r"^\s*extern const (?:CFStringRef|SecKeyAlgorithm)\s+(\w+)", open(os.path.join(root, "apple-security", h), encoding="utf-8").read(), re.M) if re.fullmatch(rx, n)})
        if not names:
            sys.exit(f"no names for {rx} in {h}")
        for n in names:
            out.setdefault(n, (alg, f"declared in Apple's {h}"))
    cache = {}
    for pkg, alg, rx in EXPORTS:
        names = sorted(n for n in cache.setdefault(pkg, exports(root, pkg)) if re.fullmatch(rx, n))
        if not names:
            sys.exit(f"no names for {rx} in {pkg}")
        for n in names:
            out.setdefault(n, (alg, f"exported by {pkg} of Debian 13"))
    return out


def main():
    want = collect(sys.argv[2])
    cls = class_names(sys.argv[2])
    want.update({v: w for (k, v), w in cls.items() if k == "symbol"})
    types = {v: w for (k, v), w in cls.items() if k == "ansi"}
    if sys.argv[1] == "add":  # what the DB lacks, with free ids
        have = {p[5] for p in (l.rstrip("\r\n").split("\t") for l in open(sys.argv[3], encoding="utf-8")) if len(p) > 5}
        i = 1 + max(int(l.split("\t")[0]) for l in open(sys.argv[3], encoding="utf-8") if re.match(r"3\d\d\d\t", l))
        for kind, d in (("symbol", want), ("ansi", types)):
            for n in sorted(set(d) - have):
                print("\t".join([str(i), kind, d[n][0], "MODERATE", "-" if kind == "symbol" else "whole", n, d[n][1]])); i += 1
        return
    if sys.argv[1] == "generate":
        for i, n in enumerate(sorted(want)):
            print("\t".join([str(600 + i), "symbol", want[n][0], "MODERATE", "-", n, want[n][1]]))
        return
    have = {}
    for line in open(sys.argv[3], encoding="utf-8"):
        p = line.rstrip("\r\n").split("\t")
        if len(p) > 5 and p[1] == "symbol" and "/" not in p[5]:  # names with "/": tools/go_names.py
            have[p[5]] = p[2]
    have_t = {p[5]: p[2] for p in (l.rstrip("\r\n").split("\t") for l in open(sys.argv[3], encoding="utf-8")) if len(p) > 5 and "type name of" in p[6]}
    if have_t != {n: w[0] for n, w in types.items()}:
        sys.exit("type names differ from the sources")
    bad = [n for n in set(have) | set(want) if have.get(n) != (want[n][0] if n in want else None)]
    print(f"symbol_names: {len(have)} names in the DB, {len(bad)} differ from the sources", *bad[:10])
    sys.exit(1 if bad or not have else 0)


if __name__ == "__main__":
    main()
