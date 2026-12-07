#include "qs/bytes.h"

#include <string.h>

static bool buf_valid(qs_buf b) { return b.ptr != NULL || b.len == 0; }

qs_rc qs_buf_make(const uint8_t *ptr, uint64_t len, qs_buf *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    out->ptr = NULL;
    out->len = 0;
    if (ptr == NULL && len != 0) return QS_RC_BAD_ARG;
    out->ptr = len ? ptr : NULL;
    out->len = len;
    return QS_RC_OK;
}

qs_rc qs_buf_sub(qs_buf b, uint64_t off, uint64_t n, qs_buf *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    out->ptr = NULL;
    out->len = 0;
    if (!buf_valid(b)) return QS_RC_BAD_ARG;
    if (!qs_range_ok(b.len, off, n)) return QS_RC_RANGE;
    out->ptr = n ? b.ptr + off : NULL;
    out->len = n;
    return QS_RC_OK;
}

/* Assemble n (<= 8) little-endian bytes one at a time: no unaligned loads. */
static qs_rc rd_le(qs_buf b, uint64_t off, unsigned n, uint64_t *v) {
    *v = 0;
    if (!buf_valid(b)) return QS_RC_BAD_ARG;
    if (!qs_range_ok(b.len, off, n)) return QS_RC_RANGE;
    const uint8_t *p = b.ptr + off;
    uint64_t r = 0;
    for (unsigned i = 0; i < n; i++) r |= (uint64_t)p[i] << (8u * i);
    *v = r;
    return QS_RC_OK;
}

qs_rc qs_rd_u8(qs_buf b, uint64_t off, uint8_t *v) {
    if (v == NULL) return QS_RC_BAD_ARG;
    uint64_t t;
    qs_rc rc = rd_le(b, off, 1, &t);
    *v = (uint8_t)t;
    return rc;
}

qs_rc qs_rd_u16le(qs_buf b, uint64_t off, uint16_t *v) {
    if (v == NULL) return QS_RC_BAD_ARG;
    uint64_t t;
    qs_rc rc = rd_le(b, off, 2, &t);
    *v = (uint16_t)t;
    return rc;
}

qs_rc qs_rd_u32le(qs_buf b, uint64_t off, uint32_t *v) {
    if (v == NULL) return QS_RC_BAD_ARG;
    uint64_t t;
    qs_rc rc = rd_le(b, off, 4, &t);
    *v = (uint32_t)t;
    return rc;
}

qs_rc qs_rd_u64le(qs_buf b, uint64_t off, uint64_t *v) {
    if (v == NULL) return QS_RC_BAD_ARG;
    return rd_le(b, off, 8, v);
}

qs_rc qs_rd_bytes(qs_buf b, uint64_t off, uint64_t n, uint8_t *dst) {
    if (dst == NULL && n != 0) return QS_RC_BAD_ARG;
    if (!buf_valid(b)) return QS_RC_BAD_ARG;
    if (!qs_range_ok(b.len, off, n)) return QS_RC_RANGE;
    if (n) memcpy(dst, b.ptr + off, (size_t)n);
    return QS_RC_OK;
}
