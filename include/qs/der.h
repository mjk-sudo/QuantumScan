/* DER TLV walker (D9). The header decoder is a MASM x64 kernel (src/core/der_header.asm) with a
 * C twin (qs_der_header_c, the test oracle). The tree walker (src/core/der.c) is C on top of it.
 *
 * What the decoder relies on, and where it comes from (docs/sources.md §7a, §9):
 *   - Tag byte: bits 7-6 class, bit 5 constructed, bits 4-0 tag number           [S13, VERIFIED]
 *   - Length: bit 7 clear => short form, the byte is the length (0..127)         [S13, VERIFIED]
 *             bit 7 set   => bits 6-0 give the number of length bytes that follow  [S13, VERIFIED]
 *   - Our policies (not sourced facts):
 *       tag number bits 11111 are not decoded (QS_DER_HIGH_TAG): S13 permits multi-byte tags
 *         but does not define them, so they are refused rather than guessed;
 *       first length byte 0x80 (zero length bytes) is refused (QS_DER_NO_LEN_BYTES);
 *       more than 4 length bytes is refused (QS_DER_LEN_TOO_LONG): inputs are < 4 GiB;
 *       a long form that a short form or fewer bytes could have written is FLAGGED
 *         (QS_DER_F_NONMINIMAL), not refused: the DER minimal-length rule is X.690, TODO-VERIFY.
 */
#ifndef QS_DER_H
#define QS_DER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result codes of the header decoder. */
enum {
    QS_DER_OK = 0,
    QS_DER_END = 1,            /* pos == len: nothing left */
    QS_DER_TRUNCATED = 2,      /* the header itself runs past len */
    QS_DER_HIGH_TAG = 3,       /* tag number bits are 11111 (multi-byte tag): not decoded */
    QS_DER_NO_LEN_BYTES = 4,   /* length byte 0x80 */
    QS_DER_LEN_TOO_LONG = 5,   /* more than 4 length bytes */
    QS_DER_VALUE_PAST_END = 6, /* header fine, value runs past len */
    QS_DER_BAD_POS = 7,        /* pos > len */
    QS_DER_RESULT_COUNT_
};

/* flags */
#define QS_DER_F_CONSTRUCTED 0x1u /* tag bit 5 */
#define QS_DER_F_LONG_FORM 0x2u   /* length in long form */
#define QS_DER_F_NONMINIMAL 0x4u  /* long form with value_len < 128, or a leading 0x00 length byte */

/* Layout shared with der_header.asm (QS_DER_JOB); checked by static_assert in der.c. */
typedef struct qs_der_job {
    const uint8_t *p;   /* +0  buffer */
    uint64_t len;       /* +8  bytes readable at p (the walker passes the parent's end) */
    uint64_t pos;       /* +16 in: offset of the tag byte */
    uint64_t value_off; /* +24 out: offset of the first value byte */
    uint64_t value_len; /* +32 out */
    uint32_t tag;       /* +40 out: the tag byte */
    uint32_t flags;     /* +44 out: QS_DER_F_* */
} qs_der_job;

/* Decode the TLV header at job->pos. On QS_DER_OK, value_off/value_len/tag/flags are set and
 * value_off + value_len <= len. On any other result the out fields are unspecified.
 * Reads only p[pos .. len-1]. */
uint32_t qs_der_header_asm(qs_der_job *job);
uint32_t qs_der_header_c(qs_der_job *job);

/* ---- tree walker ---- */

typedef struct qs_der_node {
    uint64_t offset;    /* tag byte */
    uint64_t value_off;
    uint64_t value_len;
    uint32_t tag;
    uint32_t flags;
    uint32_t depth;     /* 0 = top level */
    uint32_t parent;    /* index of the parent node, UINT32_MAX at top level */
} qs_der_node;

typedef enum qs_der_walk_status {
    QS_DER_WALK_COMPLETE = 0,   /* every element decoded and children exactly fill parents */
    QS_DER_WALK_ERROR = 1,      /* a header failed: see error / error_offset */
    QS_DER_WALK_DEPTH = 2,      /* nesting deeper than max_depth: stopped there */
    QS_DER_WALK_NODES = 3,      /* more than max_nodes elements: stopped there */
} qs_der_walk_status;

typedef struct qs_der_walk_result {
    qs_der_walk_status status;
    uint32_t error;        /* QS_DER_* result when status == QS_DER_WALK_ERROR */
    uint64_t error_offset; /* where it stopped (tag byte offset) */
    uint32_t count;        /* nodes written */
} qs_der_walk_result;

enum { QS_DER_IMPL_ASM = 0, QS_DER_IMPL_C = 1 };

/* Walk ONE top-level element at p[pos] (it must fit inside p[0..len)) and all elements nested
 * in its constructed values, depth first, pre-order. Constructed values are walked as a list of
 * elements that must exactly fill the parent's value. Primitive values are not interpreted.
 * nodes[] receives up to max_nodes entries. max_depth: deepest depth walked (0 = top only). */
qs_der_walk_result qs_der_walk(const uint8_t *p, uint64_t len, uint64_t pos, qs_der_node *nodes,
                               uint32_t max_nodes, uint32_t max_depth, int impl);

/* Name of a universal tag byte from S13's table, or NULL. */
const char *qs_der_tag_name(uint32_t tag);
const char *qs_der_result_name(uint32_t r);

#ifdef __cplusplus
}
#endif

#endif /* QS_DER_H */
