/* RSA keys and certificates stored in a file, and their modulus size (SPEC D36).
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
    QS_KEY_FORM_COUNT_
} qs_key_form;

#define QS_KEY_PEM 0x100u /* or-ed into the evidence subtype: the object was PEM text */

typedef struct qs_rsa_key {
    uint64_t off, len;  /* the bytes in the file (PEM: the whole text block) */
    uint32_t bits;      /* bit length of the modulus */
    uint8_t form;       /* qs_key_form */
    uint8_t pem;
    uint8_t signing;    /* inside an Authenticode SignedData, or a .NET strong-name key */
    uint8_t sha256[32]; /* of the DER object or the blob */
} qs_rsa_key;

typedef struct qs_rsa_cursor {
    uint64_t pos, auth_end;
} qs_rsa_cursor;

/* Next key at or after c->pos (start with a zeroed cursor). QS_RC_OK and *found = 1 with a key, or
 * *found = 0 at the end. Linear in f.len: accepted objects never overlap. */
qs_rc qs_rsa_next(qs_buf f, int use_asm, qs_rsa_cursor *c, qs_rsa_key *k, int *found);

int qs_key_is_private(uint32_t form);
const char *qs_key_form_name(uint32_t form); /* "?" when unknown */

#ifdef __cplusplus
}
#endif
#endif
