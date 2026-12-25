/* Public keys, private keys and certificates stored in a file, and their size (RSA: SPEC D36; EC P-256, P-384,
 * P-521, Ed25519, X25519, DSA and DH: SPEC D43).
 *
 * Every form is accepted only when all of its length fields agree with each other, the modulus is
 * odd and its bit length is QS_RSA_MIN_BITS..QS_RSA_MAX_BITS, and the exponent is odd and >= 3.
 * Sources (docs/sources.md S24-S27):
 *   PKCS#1 RSAPublicKey / RSAPrivateKey  RFC 8017 App. A.1.1, A.1.2
 *   SubjectPublicKeyInfo, Certificate    RFC 5280 Sec. 4.1 (only rsaEncryption keys)
 *   PKCS#8 PrivateKeyInfo                RFC 5958 Sec. 2
 *   PEM labels                           RFC 7468 Sec. 5, 10, 13; "RSA ..." labels: OpenSSL PEM names
 *   CryptoAPI and CNG blobs              wincrypt.h (PUBLICKEYSTRUC, RSAPUBKEY), bcrypt.h (BCRYPT_RSAKEY_BLOB)
 *   strong-name PublicKeyBlob            StrongName.h
 * EC, DSA, DH (docs/sources.md S34): RFC 5480, 5915, 8410, 3279; bcrypt.h key blobs; SP 800-186 curves.
 *   An uncompressed point must lie on its curve and DH/DSA numbers must be below the modulus. Ed25519/X25519
 *   keys, compressed points and EC private keys without their public key are read from PEM only: as raw bytes
 *   nothing but a fixed prefix, which programs also carry as a constant, would be checked.
 * secp256k1: SEC 2 v2; Brainpool P256 to P512, r1 and t1: RFC 5639 (SPEC D48, S38-S42). Encrypted private keys
 *   (RFC 5958 Sec. 3, OpenSSL's "Proc-Type: 4,ENCRYPTED" PEM) and PKCS#12 stores (RFC 7292) are reported as such:
 *   bits = 0, and alg = 0 unless the PEM label names the algorithm.
 * P-224: SP 800-186 Sec. 3.2.1.2. OpenSSH private keys (PEM label OPENSSH PRIVATE KEY): OpenSSH PROTOCOL.key,
 *   RFC 4253, 5656, 8709 (SPEC D51, docs/sources.md S45-S47). A passphrase hides only the private half there.
 * ML-KEM, ML-DSA, SLH-DSA keys and certificates (SPEC D61, S65-S67): RFC 9935, 9881, 9909. They are safe against quantum
 *   computers: bits = 0, alg = 0, pq names the parameter set. Outside PEM, certificates and whole-file objects only ML-KEM
 *   keys are read, whose numbers must be below q: of the others nothing but a prefix, a constant in libraries, could be checked.
 * The caller gets offsets, sizes and a SHA-256 of the decoded object; never key bytes. */
#ifndef QS_RSAKEY_H
#define QS_RSAKEY_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_RSA_MIN_BITS 512u
#define QS_RSA_MAX_BITS 16384u

typedef enum qs_key_form {
    QS_KEY_X509_CERTIFICATE = 1,
    QS_KEY_SPKI,
    QS_KEY_PKCS1_PUBLIC,
    QS_KEY_PKCS1_PRIVATE,
    QS_KEY_PKCS8_PRIVATE,
    QS_KEY_CAPI_PUBLIC,
    QS_KEY_CAPI_PRIVATE,
    QS_KEY_CNG_PUBLIC,
    QS_KEY_CNG_PRIVATE,
    QS_KEY_SEC1_PRIVATE, /* RFC 5915 */
    QS_KEY_PKCS8_ENCRYPTED, QS_KEY_PEM_ENCRYPTED, QS_KEY_PKCS12, /* SPEC D48: bits = 0 */
    QS_KEY_OPENSSH_PRIVATE, QS_KEY_OPENSSH_ENCRYPTED,          /* SPEC D51: the public half is readable in both */
    /* SPEC D71 */
    QS_KEY_PKCS10_REQUEST, QS_KEY_DH_PARAMETERS,               /* RFC 2986; PEM only, no key yet: the group of a server */
    QS_KEY_DSA_PRIVATE,                                        /* SPEC D72: { 0, p, q, g, y, x }, older than PKCS #8 */
    QS_KEY_SSH_PUBLIC, QS_KEY_SSH_CERTIFICATE,                 /* text: "type base64", RFC 4716; from here on not DER */
    QS_KEY_PUTTY_PRIVATE, QS_KEY_PUTTY_ENCRYPTED,
    QS_KEY_OPENPGP_PUBLIC, QS_KEY_OPENPGP_PRIVATE, QS_KEY_OPENPGP_ENCRYPTED, /* these and the next ones: keytext.h */
    QS_KEY_JWK_PUBLIC, QS_KEY_JWK_PRIVATE,
    QS_KEY_WIREGUARD_PUBLIC, QS_KEY_WIREGUARD_PRIVATE,
    QS_KEY_FORM_COUNT_
} qs_key_form;

#define QS_KEY_PEM 0x100u /* or-ed into the evidence subtype: the object was PEM or other text */
#define QS_KEY_FORM_MASK 0xFFu
#define QS_KEY_ALG_SHIFT 9    /* evidence subtype: qs_algorithm - 1 (0 = RSA) above the PEM bit */
#define QS_KEY_CURVE_SHIFT 16 /* evidence param: size, and above it the curve */
#define QS_KEY_PQ_SHIFT 24    /* evidence param: above the curve, the post-quantum parameter set (qs_rsa_key.pq) */
#define QS_KEY_PQ_SETS 18u    /* in the order of the OID items of qs/pqscan.h */
#define QS_KEY_MAX_POINTS 65536u /* curve checks per file; bounds the time a hostile file can take */

typedef struct qs_rsa_key {
    uint64_t off, len;  /* the bytes in the file (PEM: the whole text block) */
    uint32_t bits;      /* bit length of the modulus or of the curve's field; 0 = encrypted */
    uint8_t alg;        /* qs_algorithm: RSA, EC_UNSPECIFIED, ECDSA, ECDH, X25519, ED25519, DSA, FFDH; 0 = not known */
    uint8_t form;       /* qs_key_form */
    uint8_t pem;
    uint8_t signing;    /* inside an Authenticode SignedData, or a .NET strong-name key */
    uint8_t curve;      /* EC keys: for qs_key_curve_name; else 0 */
    uint8_t pq;         /* 1..QS_KEY_PQ_SETS: a post-quantum key; else 0 */
    uint8_t sig;        /* certificates: what signed it, for qs_cert_sig_name; 0 = not a certificate */
    uint64_t not_before, not_after; /* certificates: UTC as the number YYYYMMDDhhmmss; 0 = not readable (SPEC D56) */
    uint8_t sha256[32]; /* of the DER object or the blob */
} qs_rsa_key;

#define QS_KEY_MAX_SIGNED 64u
typedef struct qs_rsa_cursor {
    uint64_t pos, auth_end;
    uint64_t auth[QS_KEY_MAX_SIGNED][2]; /* the Authenticode signatures seen so far, start and end; more are not listed (SPEC D82) */
    uint32_t n_auth;
    uint32_t points, limited; /* limited: QS_KEY_MAX_POINTS was reached, EC keys may be missing */
} qs_rsa_cursor;

/* Next key at or after c->pos (start with a zeroed cursor). QS_RC_OK and *found = 1 with a key, or
 * *found = 0 at the end. Linear in f.len: accepted objects never overlap,
 * except that the readable objects inside a PKCS#12 store follow the store (SPEC D64). */
qs_rc qs_rsa_next(qs_buf f, int use_asm, qs_rsa_cursor *c, qs_rsa_key *k, int *found);

int qs_key_is_private(uint32_t form); /* readable private key: not the encrypted forms */
const char *qs_key_curve_name(uint32_t curve); /* "P-256", "secp256k1", ...; "?" when unknown */
const char *qs_key_form_name(uint32_t form); /* "?" when unknown */
uint32_t qs_key_curve_find(const uint8_t *oid, uint32_t n, uint32_t *bits); /* the value bytes of an OID; 0: not in the list */
uint32_t qs_key_curve_bytes(uint32_t curve);
uint32_t qs_key_modulus_bits(const uint8_t *v, uint64_t n); /* big-endian, no leading zero byte; 0: not a modulus */
/* base64 from *pos up to the first other character. spaces: white space in between is skipped, also written out as \n.
 * The number of bytes in out, or QS_B64_BAD (more than cap, wrong padding) */
#define QS_B64_BAD 0xFFFFFFFFu
uint32_t qs_b64_text(qs_buf f, uint64_t *pos, uint8_t *out, uint32_t cap, int spaces);
uint32_t qs_cert_sig_algorithm(uint32_t sig); /* qs_algorithm of a quantum-vulnerable signature; 0: post-quantum or not known */
uint32_t qs_cert_sig_find(const uint8_t *oid, uint64_t n); /* 0: not one of them */
const char *qs_cert_sig_name(uint32_t sig); /* "sha256WithRSAEncryption", ...; "OTHER" when not in the list */

#ifdef __cplusplus
}
#endif
#endif
