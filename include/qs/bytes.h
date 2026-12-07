#ifndef QS_BYTES_H
#define QS_BYTES_H

/* Bounds-checked access to untrusted byte buffers (SPEC §9).
 * Every read goes through a range check that cannot overflow; readers never
 * touch memory outside [ptr, ptr+len) and never dereference unaligned words. */

#include <intrin.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "qs/status.h"

/* An immutable view. Invariant: ptr != NULL || len == 0. */
typedef struct qs_buf {
    const uint8_t *ptr;
    uint64_t len;
} qs_buf;

/* true on overflow; then *out = 0. */
static inline bool qs_add_ovf(uint64_t a, uint64_t b, uint64_t *out) {
    uint64_t r = a + b;
    if (r < a) { *out = 0; return true; }
    *out = r;
    return false;
}

/* true on overflow; then *out = 0. */
static inline bool qs_mul_ovf(uint64_t a, uint64_t b, uint64_t *out) {
    uint64_t hi = 0;
    uint64_t lo = _umul128(a, b, &hi);
    if (hi != 0) { *out = 0; return true; }
    *out = lo;
    return false;
}

/* [off, off+n) lies inside [0, len). Written so that off+n is never computed. */
static inline bool qs_range_ok(uint64_t len, uint64_t off, uint64_t n) {
    return off <= len && n <= len - off;
}

#ifdef __cplusplus
extern "C" {
#endif

/* Build a view; NULL with len > 0 is QS_RC_BAD_ARG. */
qs_rc qs_buf_make(const uint8_t *ptr, uint64_t len, qs_buf *out);

/* Sub-view [off, off+n). An empty result has ptr == NULL. On error *out is empty. */
qs_rc qs_buf_sub(qs_buf b, uint64_t off, uint64_t n, qs_buf *out);

/* Little-endian readers. On error *v = 0 and nothing is read. */
qs_rc qs_rd_u8(qs_buf b, uint64_t off, uint8_t *v);
qs_rc qs_rd_u16le(qs_buf b, uint64_t off, uint16_t *v);
qs_rc qs_rd_u32le(qs_buf b, uint64_t off, uint32_t *v);
qs_rc qs_rd_u64le(qs_buf b, uint64_t off, uint64_t *v);

/* Copy n bytes at off into dst (dst must hold n bytes). On error dst is untouched. */
qs_rc qs_rd_bytes(qs_buf b, uint64_t off, uint64_t n, uint8_t *dst);

#ifdef __cplusplus
}
#endif

#endif /* QS_BYTES_H */
