#ifndef QS_HASH_H
#define QS_HASH_H

/* Hashing through Windows CNG (BCrypt). No third-party crypto (SPEC §7).
 * Known-answer vectors: docs/sources.md §8 (NIST example values). */

#include <stddef.h>
#include <stdint.h>

#include "qs/status.h"

#define QS_SHA256_LEN 32u
#define QS_SHA384_LEN 48u

typedef enum qs_hash_alg {
    QS_HASH_SHA256 = 1,
    QS_HASH_SHA384 = 2,
    QS_HASH_SHA1 = 3    /* only to check files that an installer lists with it (SPEC D75) */
} qs_hash_alg;

#ifdef __cplusplus
extern "C" {
#endif

/* Digest length for alg, or 0 if alg is unknown. */
size_t qs_hash_len(qs_hash_alg alg);

/* One-shot hash of data[0..len). out_len must equal qs_hash_len(alg).
 * data may be NULL only when len == 0. Inputs of any size are hashed in chunks. */
qs_rc qs_hash(qs_hash_alg alg, const uint8_t *data, uint64_t len, uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* QS_HASH_H */
