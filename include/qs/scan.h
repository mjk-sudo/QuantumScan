/* Byte-pattern scanner, ABI v0 (SPEC §6).
 *
 * Two implementations of the same per-segment kernel:
 *   QS_IMPL_SCALAR_ASM  src/scan/scan_seg.asm  (MASM x64, the product path; AUTO picks it)
 *   QS_IMPL_SCALAR_C    src/scan/scan.c        (C twin, used as the test oracle)
 * The driver (qs_scan, in C) owns the cursor, output capacity, budget and status precedence,
 * so both kernels only have to answer one question: "which patterns start at which offsets
 * in [seg_lo, seg_hi)?". SSE4.2 / AVX2 are M2 items: requesting them => QS_ERR_UNSUPPORTED.
 */
#ifndef QS_SCAN_H
#define QS_SCAN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QS_SCAN_SEGMENT 4096u          /* logical work unit (SPEC §6) */
#define QS_SCAN_MAX_PATTERN_LEN 4096u  /* policy: longer patterns are refused at db init */
#define QS_SCAN_MAX_PATTERNS 65536u    /* policy: keeps a segment's match count < 2^32 */

typedef enum qs_status {
    QS_DONE = 0,
    QS_OUTPUT_FULL = 1,
    QS_BUDGET_EXHAUSTED = 2,
    QS_ERR_BAD_ARG = 16,
    QS_ERR_STATE_MISMATCH = 17,
    QS_ERR_UNSUPPORTED = 18,
    QS_ERR_OUT_CAP = 19
} qs_status;

typedef enum qs_impl_request {
    QS_IMPL_AUTO = 0,
    QS_IMPL_SCALAR_C = 1,
    QS_IMPL_SCALAR_ASM = 2,
    QS_IMPL_SSE42 = 3, /* M2 */
    QS_IMPL_AVX2 = 4   /* M2 */
} qs_impl_request;

/* One pattern. Layout is shared with MASM (STRUCTs in src/scan/scan_seg.asm): 16 bytes,
 * checked by static_assert in scan.c. */
typedef struct qs_pattern {
    const uint8_t *bytes;
    uint32_t len; /* 1..QS_SCAN_MAX_PATTERN_LEN */
    uint32_t id;  /* signature id; strictly increasing within a db */
} qs_pattern;

/* One match: 16 bytes, shared with MASM. */
typedef struct qs_match {
    uint64_t offset; /* file offset of the first byte */
    uint32_t id;
    uint32_t len;
} qs_match;

/* Read-only pattern set. `identity` is the SHA-256 of the signed DB it came from (T9), so a
 * cursor can detect being resumed against a different DB. */
typedef struct qs_db {
    const qs_pattern *pats;
    uint32_t n;
    uint8_t identity[32];
} qs_db;

typedef struct qs_cursor {
    uint64_t pos;  /* next segment start; always a multiple of QS_SCAN_SEGMENT or == len */
    uint64_t len;
    uint32_t db_n;
    uint32_t magic;
    uint8_t db_identity[32];
} qs_cursor;

/* Kernel job: one segment. Shared with MASM; field offsets checked by static_assert. */
typedef struct qs_seg_job {
    const uint8_t *input; /* +0  */
    uint64_t len;         /* +8  whole input length (patterns may read past seg_hi, never past len) */
    uint64_t seg_lo;      /* +16 */
    uint64_t seg_hi;      /* +24 */
    const qs_pattern *pats; /* +32 */
    qs_match *out;        /* +40 */
    uint32_t npats;       /* +48 */
    uint32_t cap;         /* +52 slots available in out */
    uint32_t total;       /* +56 result: matches found in the segment (may exceed cap) */
    uint32_t pad;         /* +60 */
    const uint64_t *pairs; /* +64 65536 bits, or NULL: bit (first | second << 8) set <=> a pattern can start with these two bytes */
} qs_seg_job;

typedef struct qs_scan_impl qs_scan_impl;

/* Validates the pattern set (non-NULL bytes, len in range, ids strictly increasing). */
qs_status qs_db_init(qs_db *db, const qs_pattern *pats, uint32_t n, const uint8_t identity[32]);

void qs_cursor_init(qs_cursor *cur, uint64_t len, const qs_db *db);

qs_status qs_select_impl(qs_impl_request req, const qs_scan_impl **chosen);
const char *qs_impl_name(const qs_scan_impl *impl);

qs_status qs_scan(const qs_scan_impl *impl, const uint8_t *input, uint64_t len, const qs_db *db,
                  qs_cursor *cur, qs_match *out, uint32_t out_cap, uint32_t *out_count,
                  uint64_t budget, uint32_t *required_out_cap);

const char *qs_status_name(qs_status s);

/* The two kernels, exposed for tests. Both return job->total. */
uint32_t qs_scan_seg_c(qs_seg_job *job);
uint32_t qs_scan_seg_asm(qs_seg_job *job);

#ifdef __cplusplus
}
#endif

#endif /* QS_SCAN_H */
