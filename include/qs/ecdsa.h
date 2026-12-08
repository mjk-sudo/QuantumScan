/* ECDSA P-384 with SHA-384 through Windows CNG (BCrypt). Used only to sign / verify the
 * signature DB (SPEC §7). No third-party crypto.
 *
 * Key blobs are CNG's own formats (docs/sources.md §8):
 *   public  = BCRYPT_ECCKEY_BLOB {magic "ECS3", cbKey 48} || X[48] || Y[48]          (104 bytes)
 *   private = BCRYPT_ECCKEY_BLOB {magic "ECS4", cbKey 48} || X[48] || Y[48] || d[48] (152 bytes)
 * The signature encoding (raw r||s, 96 bytes) was settled by experiment in T9 (sources.md §8).
 */
#ifndef QS_ECDSA_H
#define QS_ECDSA_H

#include <stddef.h>
#include <stdint.h>

#include "qs/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_P384_COORD 48u
#define QS_P384_PUB_BLOB 104u
#define QS_P384_PRIV_BLOB 152u
#define QS_P384_SIG 96u

/* Generates a key pair. Private blob: caller must wipe it (SecureZeroMemory) after use. */
qs_rc qs_p384_generate(uint8_t priv[QS_P384_PRIV_BLOB], uint8_t pub[QS_P384_PUB_BLOB]);

/* SHA-384 of msg, then ECDSA sign. *sig_len receives the length CNG produced. */
qs_rc qs_p384_sign(const uint8_t priv[QS_P384_PRIV_BLOB], const uint8_t *msg, uint64_t len, uint8_t *sig,
                   size_t sig_cap, size_t *sig_len);

/* QS_RC_OK if the signature verifies, QS_RC_CRYPTO if it does not (or the key is unusable),
 * QS_RC_BAD_ARG for malformed blobs. */
qs_rc qs_p384_verify(const uint8_t pub[QS_P384_PUB_BLOB], const uint8_t *msg, uint64_t len, const uint8_t *sig,
                     size_t sig_len);

/* 1 if the blob header is a P-384 public (or private) blob with cbKey 48. */
int qs_p384_pub_blob_ok(const uint8_t pub[QS_P384_PUB_BLOB]);
int qs_p384_priv_blob_ok(const uint8_t priv[QS_P384_PRIV_BLOB]);

#ifdef __cplusplus
}
#endif

#endif /* QS_ECDSA_H */
