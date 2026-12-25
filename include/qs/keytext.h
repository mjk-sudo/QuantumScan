/* Keys in files and text blocks that hold several of them (SPEC D71); single objects are read by qs/rsakey.h.
 *  - OpenPGP (RFC 9580): binary key files, ASCII armor, GnuPG keyrings (pubring.kbx: gnupg kbx/keybox-blob.c);
 *    post-quantum keys: draft-ietf-openpgp-pqc-17, approved for publication
 *  - PEM "PKCS7" and "CMS" bundles of certificates (RFC 5652, RFC 2315)
 *  - JSON web keys (RFC 7517, 7518, 8037, 8812; ML-DSA: draft-ietf-cose-dilithium-11, approved)
 *  - WireGuard settings (wg(8))
 * Everything is untrusted input: all reads are bounds checked, the work is linear in the file. */
#ifndef QS_KEYTEXT_H
#define QS_KEYTEXT_H

#include "qs/rsakey.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_KEYTEXT_MAX 4097u /* keys; more: limited */

typedef struct qs_keyspan { uint64_t off, end; } qs_keyspan;

typedef struct qs_keytext {
    qs_rsa_key *k;       /* pem = 1: text. OpenPGP: sha256 of the public part, the same for the private and the public key */
    uint32_t n, cap;
    qs_keyspan *span;    /* parts of the file that were understood, in file order; keys lie in them */
    uint32_t n_span, cap_span;
    uint32_t unread;     /* keys of other algorithms (Elgamal, X448, ...) and damaged parts */
    uint32_t no_key;     /* blocks that hold no public key: revocation lists, OpenPGP signatures and messages, curve names */
    uint32_t symmetric;  /* JSON web keys and WireGuard preshared keys that are not public-key cryptography */
    uint32_t certs;      /* bundle: certificates it says it holds */
    char crl[96];        /* the text of what, for a revocation list */
    const char *what;    /* the format of the whole file, or NULL */
    int bundle;          /* the file is one DER SignedData: certs counts, 2 = it also holds content that is not read */
    int limited;
} qs_keytext;

/* whole: the file is neither a program nor an archive, so formats that are recognised by their whole content are tried.
 * QS_RC_OK, or QS_RC_NO_MEMORY; free *t in both cases. */
qs_rc qs_keytext_scan(qs_buf f, int use_asm, int whole, qs_keytext *t);
void qs_keytext_free(qs_keytext *t);

#ifdef __cplusplus
}
#endif
#endif
