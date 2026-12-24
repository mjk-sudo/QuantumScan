"""Programs whose crypto carries no names, built from libraries that no rule was made from (SPEC D62).

  corpus\\nameless\\build.cmd x64|x86 [LIBRARY...]     nothing built here is ever run

DOWNLOADS/nameless/samples/ID.exe is scanned; DOWNLOADS/nameless/truth/ID.map (linker MAP) says what was linked.
Split: "dev" libraries may be looked at to improve rules. "held" libraries are only measured: why one of them
is missed is not looked at before the rules are final. The driver below fixes the truth: the families it calls."""
import concurrent.futures as cf, glob, os, re, subprocess, sys
DL = "E:/QuantumScan-downloads"; OUT = DL + "/nameless"; ARCH = sys.argv[1]; ONLY = sys.argv[2:]
G = lambda *p: [f.replace("\\", "/") for x in p for f in sorted(glob.glob(DL + "/" + x, recursive=True))]
LTC = ["/DLTC_SOURCE", "/DLTM_DESC", "/DUSE_LTM", "/DLTC_NO_TEST", "/DLTC_NO_ASM"]
def cryptopp():
    s = open(DL + "/nm-cryptopp/cryptlib.vcxproj", encoding="utf-8").read()
    return [DL + "/nm-cryptopp/" + f for f in re.findall(r'ClCompile Include="([^"]+\.cpp)"', s)]
LIBS = {  # name: (split, sources, include folders, flags)
    "tomcrypt": ("dev", G("nm-libtomcrypt/src/**/*.c", "nm-libtommath/*.c"), ["nm-libtomcrypt/src/headers", "nm-libtommath"], LTC),
    "microecc": ("dev", G("nm-micro-ecc/uECC.c"), ["nm-micro-ecc"], ["/DuECC_SUPPORTS_secp384r1=1"]),
    "tweetnacl": ("dev", G("nm-tweetnacl/tweetnacl.c"), ["nm-tweetnacl"], []),
    "zlib": ("dev", G("nm-zlib/*.c"), ["nm-zlib"], []),
    "tinyaes": ("dev", G("nm-tiny-aes/aes.c"), ["nm-tiny-aes"], []),
    "bearssl": ("held", G("nm-bearssl/src/**/*.c"), ["nm-bearssl/inc", "nm-bearssl/src"], []),
    "secp256k1": ("held", G("nm-secp256k1/src/secp256k1.c", "nm-secp256k1/src/precomputed_*.c"), ["nm-secp256k1/include", "nm-secp256k1/src"], ["/DENABLE_MODULE_ECDH=1", "/DSECP256K1_STATIC"]),
    "monocypher": ("held", G("nm-monocypher/src/monocypher.c"), ["nm-monocypher/src"], []),
    "cryptopp": ("held", cryptopp(), ["nm-cryptopp"], ["/EHsc"] + (["/DCRYPTOPP_DISABLE_ASM"] if ARCH == "x86" else [])),
    "orlp": ("held", G("nm-orlp-ed25519/src/*.c"), ["nm-orlp-ed25519/src"], []),
    "donna": ("held", G("nm-donna/curve25519-donna.c"), ["nm-donna"], []),
    "p256m": ("held", G("nm-p256-m/p256-m.c"), ["nm-p256-m"], []),
    "lz4": ("held", G("nm-lz4/lib/*.c"), ["nm-lz4/lib"], []),
    "blake2": ("held", G("nm-blake2/ref/blake2*-ref.c"), ["nm-blake2/ref"], []),
    "cjson": ("held", G("nm-cjson/cJSON.c"), ["nm-cjson"], []),
}
P = """#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned char in[4096], a[4096], b[4096], c[4096], d[4096];
#define LOAD if (n < 2) return 2; { size_t z = strlen(v[1]); memcpy(in, v[1], z > 4000 ? 4000 : z); }
#define SHOW { int i; for (i = 0; i < 64; i++) printf("%02x", a[i]); return 0; }
"""
T = P + "#include <tomcrypt.h>\nint main(int n, char **v) { prng_state g; int w, h; unsigned long l = sizeof a; LOAD ltc_mp = ltm_desc; w = register_prng(&fortuna_desc); h = register_hash(&sha256_desc); rng_make_prng(128, w, &g, NULL); (void)h;"
MP = "#include <tommath.h>\n"
B = P + '#include "bearssl.h"\nint main(int n, char **v) { LOAD '
X = '#include <cstdio>\n#include <cstring>\n#include <osrng.h>\n%s\nusing namespace CryptoPP;\nint main(int n, char **v) { if (n < 2) return 2; try { AutoSeededRandomPool r; std::string o; const byte *m = (const byte *)v[1]; size_t z = strlen(v[1]); %s for (size_t i = 0; i < o.size(); i++) printf("%%02x", (unsigned char)o[i]); } catch (...) { return 1; } return 0; }\n'
SIG = "SecByteBlock s(k.MaxSignatureLength()); size_t q = k.SignMessage(r, m, z, s); o.assign((char *)s.data(), q);"
KA = "SecByteBlock x(k.PrivateKeyLength()), y(k.PublicKeyLength()), s(k.AgreedValueLength()); k.GenerateKeyPair(r, x, y); if (k.Agree(s, x, y)) o.assign((char *)s.data(), s.size());"
D = {  # driver: (library, truth families, source)
    "tom_rsa": ("tomcrypt", "RSA", T + "{ rsa_key k; rsa_make_key(&g, w, 256, 65537, &k); rsa_sign_hash_ex(in, 32, a, &l, LTC_PKCS_1_V1_5, &g, w, h, 0, &k); } SHOW }"),
    "tom_dsa": ("tomcrypt", "DSA", T + "{ dsa_key k; dsa_make_key(&g, w, 32, 256, &k); dsa_sign_hash(in, 32, a, &l, &g, w, &k); } SHOW }"),
    "tom_dh": ("tomcrypt", "DH", T + "{ dh_key k; dh_set_pg_groupsize(256, &k); dh_generate_key(&g, w, &k); dh_shared_secret(&k, &k, a, &l); } SHOW }"),
    "tom_ecdsa": ("tomcrypt", "EC", T + "{ ecc_key k; ecc_make_key(&g, w, 32, &k); ecc_sign_hash(in, 32, a, &l, &g, w, &k); } SHOW }"),
    "tom_ecdh": ("tomcrypt", "EC", T + "{ ecc_key k; ecc_make_key(&g, w, 48, &k); ecc_shared_secret(&k, &k, a, &l); } SHOW }"),
    "tom_neg_aes": ("tomcrypt", "", T.replace("ltc_mp = ltm_desc; ", "") + "{ symmetric_CTR k; ctr_start(register_cipher(&aes_desc), in, in + 16, 32, 0, CTR_COUNTER_LITTLE_ENDIAN, &k); ctr_encrypt(in, a, 256, &k); } SHOW }"),
    "tom_neg_bignum": ("tomcrypt", "", P + MP + "int main(int n, char **v) { mp_int x, y; LOAD mp_init(&x); mp_init(&y); mp_read_radix(&x, v[1], 10); mp_expt_d(&x, 77, &y); mp_mod(&y, &x, &x); mp_toradix(&y, (char *)a, 10); puts((char *)a); return 0; }"),
    "uecc_p256_sign": ("microecc", "EC", P + '#include "uECC.h"\nint main(int n, char **v) { LOAD uECC_make_key(b, c, uECC_secp256r1()); uECC_sign(c, in, 32, a, uECC_secp256r1()); SHOW }'),
    "uecc_k1_dh": ("microecc", "EC", P + '#include "uECC.h"\nint main(int n, char **v) { LOAD uECC_make_key(b, c, uECC_secp256k1()); uECC_shared_secret(b, c, a, uECC_secp256k1()); SHOW }'),
    "uecc_p384_sign": ("microecc", "EC", P + '#include "uECC.h"\nint main(int n, char **v) { LOAD uECC_make_key(b, c, uECC_secp384r1()); uECC_sign(c, in, 48, a, uECC_secp384r1()); SHOW }'),
    "nacl_x": ("tweetnacl", "C25519", P + '#include "tweetnacl.h"\nvoid randombytes(unsigned char *p, unsigned long long z) { memset(p, in[0], (size_t)z); }\nint main(int n, char **v) { LOAD crypto_scalarmult_base(b, in); crypto_scalarmult(a, in, b); SHOW }'),
    "nacl_sign": ("tweetnacl", "C25519", P + '#include "tweetnacl.h"\nvoid randombytes(unsigned char *p, unsigned long long z) { memset(p, in[0], (size_t)z); }\nint main(int n, char **v) { unsigned long long l; LOAD crypto_sign_keypair(b, c); crypto_sign(a, &l, in, 64, c); SHOW }'),
    "nacl_neg_hash": ("tweetnacl", "", P + '#include "tweetnacl.h"\nvoid randombytes(unsigned char *p, unsigned long long z) { memset(p, in[0], (size_t)z); }\nint main(int n, char **v) { LOAD crypto_hash(a, in, 200); crypto_secretbox(b, in, 128, a, a + 32); memcpy(a, b, 64); SHOW }'),
    "zlib_neg": ("zlib", "", P + '#include "zlib.h"\nint main(int n, char **v) { uLongf l = sizeof a; LOAD compress(a, &l, in, 4000); SHOW }'),
    "aes_neg": ("tinyaes", "", P + '#include "aes.h"\nint main(int n, char **v) { struct AES_ctx k; LOAD AES_init_ctx_iv(&k, in, in + 32); memcpy(a, in, 256); AES_CTR_xcrypt_buffer(&k, a, 256); SHOW }'),
    "bear_rsa": ("bearssl", "RSA", B + "{ br_rsa_private_key k; memset(&k, 0, sizeof k); k.n_bitlen = 2048; k.p = in; k.q = in + 128; k.dp = in + 256; k.dq = in + 384; k.iq = in + 512; k.plen = k.qlen = k.dplen = k.dqlen = k.iqlen = 128; br_rsa_i31_pkcs1_sign(BR_HASH_OID_SHA256, in, 32, &k, a); } SHOW }"),
    "bear_ecdsa": ("bearssl", "EC", B + "{ br_ec_private_key k; k.curve = BR_EC_secp256r1; k.x = in; k.xlen = 32; br_ecdsa_i31_sign_raw(&br_ec_p256_m31, &br_sha256_vtable, in, &k, a); } SHOW }"),
    "bear_ecdh": ("bearssl", "EC", B + "br_ec_prime_i31.mulgen(b, in, 48, BR_EC_secp384r1); br_ec_prime_i31.mul(b, 97, in, 48, BR_EC_secp384r1); memcpy(a, b, 97); SHOW }"),
    "bear_x25519": ("bearssl", "C25519", B + "br_ec_c25519_m31.mulgen(a, in, 32, BR_EC_curve25519); br_ec_c25519_m31.mul(a, 32, in, 32, BR_EC_curve25519); SHOW }"),
    "bear_neg": ("bearssl", "", B + "{ br_aes_ct_ctr_keys k; br_sha256_context s; br_aes_ct_ctr_init(&k, in, 32); br_aes_ct_ctr_run(&k, in, 0, a, 256); br_sha256_init(&s); br_sha256_update(&s, in, 256); br_sha256_out(&s, a + 16); br_poly1305_ctmul_run(in, in, a, 64, in, 16, b, &br_chacha20_ct_run, 1); a[0] ^= b[0]; } SHOW }"),
    "k1_sign": ("secp256k1", "EC", P + '#include "secp256k1.h"\nint main(int n, char **v) { secp256k1_context *x = secp256k1_context_create(SECP256K1_CONTEXT_NONE); LOAD secp256k1_ecdsa_sign(x, (secp256k1_ecdsa_signature *)a, in, in + 32, NULL, NULL); SHOW }'),
    "k1_dh": ("secp256k1", "EC", P + '#include "secp256k1.h"\n#include "secp256k1_ecdh.h"\nint main(int n, char **v) { secp256k1_pubkey k; secp256k1_context *x = secp256k1_context_create(SECP256K1_CONTEXT_NONE); LOAD secp256k1_ec_pubkey_create(x, &k, in); secp256k1_ecdh(x, a, &k, in, NULL, NULL); SHOW }'),
    "mono_x": ("monocypher", "C25519", P + '#include "monocypher.h"\nint main(int n, char **v) { LOAD crypto_x25519_public_key(b, in); crypto_x25519(a, in, b); SHOW }'),
    "mono_sign": ("monocypher", "C25519", P + '#include "monocypher.h"\nint main(int n, char **v) { LOAD crypto_eddsa_key_pair(b, c, in); crypto_eddsa_sign(a, b, in, 64); SHOW }'),
    "mono_neg": ("monocypher", "", P + '#include "monocypher.h"\nint main(int n, char **v) { LOAD crypto_aead_lock(a, b, in, in + 32, NULL, 0, in, 256); crypto_blake2b(a, 64, b, 200); SHOW }'),
    "cpp_rsa": ("cryptopp", "RSA", X % ("#include <rsa.h>\n#include <pkcspad.h>\n#include <sha.h>", "InvertibleRSAFunction f; f.GenerateRandomWithKeySize(r, 2048); RSASS<PKCS1v15, SHA256>::Signer k(f); " + SIG)),
    "cpp_dsa": ("cryptopp", "DSA", X % ("#include <dsa.h>\n#include <sha.h>", "DSA::PrivateKey f; f.GenerateRandomWithKeySize(r, 1024); DSA::Signer k(f); " + SIG)),
    "cpp_dh": ("cryptopp", "DH", X % ("#include <dh.h>\n#include <nbtheory.h>", "DH k; k.AccessGroupParameters().GenerateRandomWithKeySize(r, 512); " + KA)),
    "cpp_ecdsa": ("cryptopp", "EC", X % ("#include <eccrypto.h>\n#include <oids.h>\n#include <sha.h>", "ECDSA<ECP, SHA256>::PrivateKey f; f.Initialize(r, ASN1::secp256r1()); ECDSA<ECP, SHA256>::Signer k(f); " + SIG)),
    "cpp_ecdh": ("cryptopp", "EC", X % ("#include <eccrypto.h>\n#include <oids.h>", "ECDH<ECP>::Domain k(ASN1::brainpoolP384r1()); " + KA)),
    "cpp_x25519": ("cryptopp", "C25519", X % ("#include <xed25519.h>", "x25519 k(r); " + KA)),
    "cpp_ed25519": ("cryptopp", "C25519", X % ("#include <xed25519.h>", "ed25519Signer k(r); " + SIG)),
    "cpp_neg": ("cryptopp", "", X % ("#include <aes.h>\n#include <gcm.h>\n#include <sha3.h>", "byte y[32], t[4096]; r.GenerateBlock(y, 32); GCM<AES>::Encryption k; k.SetKeyWithIV(y, 32, y, 12); if (z > 4096) z = 4096; k.ProcessData(t, m, z); SHA3_256 h; h.CalculateDigest(y, t, z); o.assign((char *)y, 32);")),
    "orlp_sign": ("orlp", "C25519", P + '#define ED25519_NO_SEED\n#include "ed25519.h"\nint main(int n, char **v) { LOAD ed25519_create_keypair(b, c, in); ed25519_sign(a, in, 64, b, c); SHOW }'),
    "orlp_x": ("orlp", "C25519", P + '#include "ed25519.h"\nint main(int n, char **v) { LOAD ed25519_key_exchange(a, in, in + 32); SHOW }'),
    "donna_x": ("donna", "C25519", P + 'int curve25519_donna(unsigned char *, const unsigned char *, const unsigned char *);\nint main(int n, char **v) { LOAD b[0] = 9; curve25519_donna(a, in, b); SHOW }'),
    "p256m_sign": ("p256m", "EC", P + '#include "p256-m.h"\nint p256_generate_random(uint8_t *o, unsigned z) { memcpy(o, in, z); return 0; }\nint main(int n, char **v) { LOAD p256_ecdsa_sign(a, in, in + 32, 32); SHOW }'),
    "p256m_dh": ("p256m", "EC", P + '#include "p256-m.h"\nint p256_generate_random(uint8_t *o, unsigned z) { memcpy(o, in, z); return 0; }\nint main(int n, char **v) { LOAD p256_gen_keypair(c, b); p256_ecdh_shared_secret(a, c, b); SHOW }'),
    "lz4_neg": ("lz4", "", P + '#include "lz4.h"\n#include "lz4hc.h"\n#include "xxhash.h"\nint main(int n, char **v) { LOAD LZ4_compress_HC((char *)in, (char *)a, 4000, 4096, 9); a[0] ^= (unsigned char)XXH64(in, 4000, 0); SHOW }'),
    "blake2_neg": ("blake2", "", P + '#include "blake2.h"\nint main(int n, char **v) { LOAD blake2b(a, 64, in, 4000, in, 32); blake2s(b, 32, in, 4000, in, 32); a[0] ^= b[0]; SHOW }'),
    "cjson_neg": ("cjson", "", P + '#include "cJSON.h"\nint main(int n, char **v) { cJSON *j; char *s; LOAD j = cJSON_Parse((char *)in); s = cJSON_Print(j); if (s) puts(s); return 0; }'),
}
def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace")
    if p.returncode: raise SystemExit("FAILED " + " ".join(cmd)[:200] + "\n" + "\n".join(l for l in p.stdout.split("\n") if "error" in l)[:1500] + p.stderr[:300])
def one(job):
    lib, opt = job; split, src, inc, fl = LIBS[lib]; tag = f"{opt}-{ARCH}"
    obj = f"{OUT}/obj/{lib}/{tag}"; os.makedirs(obj, exist_ok=True)
    com = ["cl", "/nologo", "/c", "/w", "/MT", "/Gy", "/Gw", "/" + opt, "/D_CRT_SECURE_NO_WARNINGS", *fl, *(f"/I{DL}/{i}" for i in inc)]
    assert src, lib
    if not os.path.exists(obj + "/l.lib"):
        names = {}                          # equal file names in different folders must not overwrite each other
        for s in src: names.setdefault(os.path.basename(s).lower(), []).append(s)
        for k in range(max(map(len, names.values()))):
            os.makedirs(f"{obj}/{k}", exist_ok=True)
            open(f"{obj}/{k}.rsp", "w").write("\n".join(f'"{v[k]}"' for v in names.values() if len(v) > k))
            run([*com, "/MP4", f"/Fo{obj}/{k}/", f"@{obj}/{k}.rsp"], obj)
        for a in ("x64dll", "x64masm", "rdrand", "rdseed") if lib == "cryptopp" and ARCH == "x64" else ():
            run(["ml64", "/nologo", "/c", "/D_M_X64", f"/Fo{obj}/0/{a}_asm.obj", f"{DL}/nm-cryptopp/{a}.asm"], obj)
        open(obj + "/l.rsp", "w").write("\n".join(f'"{o}"' for o in glob.glob(obj + "/*/*.obj")))
        run(["lib", "/nologo", f"/OUT:{obj}/l.lib", f"@{obj}/l.rsp"], obj)
    for d, (l, truth, text) in D.items():
        if l != lib: continue
        i = f"{d}-{tag}"; ext = ".cpp" if lib == "cryptopp" else ".c"; c = f"{obj}/{d}{ext}"
        open(c, "w").write(text)
        run([*com, f"/Fo{obj}/{d}.o", c], obj)
        run(["link", "/nologo", "/OPT:REF", "/OPT:ICF", f"/OUT:{OUT}/samples/{i}.exe", f"/MAP:{OUT}/truth/{i}.map", f"{obj}/{d}.o", f"{obj}/l.lib", "advapi32.lib", "bcrypt.lib"], obj)
    return lib, tag
if __name__ == "__main__":
    for x in ("samples", "truth", "obj"): os.makedirs(f"{OUT}/{x}", exist_ok=True)
    jobs = [(l, o) for l in (ONLY or LIBS) for o in (("O2",) if ARCH == "x86" else ("O2", "O1"))]
    with cf.ThreadPoolExecutor(3) as ex:
        for f in [ex.submit(one, j) for j in jobs]:
            try: print(*f.result(), flush=True)
            except SystemExit as e: print(e, flush=True)
