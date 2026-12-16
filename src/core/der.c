/* DER TLV walker: C twin of the header kernel (der_header.asm) and the tree walker.
 * Rules and their sources: include/qs/der.h, docs/sources.md §7a and §9. */
#include "qs/der.h"

#include <stddef.h>

_Static_assert(sizeof(qs_der_job) == 48, "qs_der_job layout");
_Static_assert(offsetof(qs_der_job, p) == 0 && offsetof(qs_der_job, len) == 8 &&
                   offsetof(qs_der_job, pos) == 16 && offsetof(qs_der_job, value_off) == 24 &&
                   offsetof(qs_der_job, value_len) == 32 && offsetof(qs_der_job, tag) == 40 &&
                   offsetof(qs_der_job, flags) == 44,
               "qs_der_job offsets (der_header.asm QS_DER_JOB)");

uint32_t qs_der_header_c(qs_der_job *j) {
    const uint8_t *p = j->p;
    uint64_t len = j->len, i = j->pos;
    if (i > len) return QS_DER_BAD_POS;
    if (i == len) return QS_DER_END;

    uint32_t tag = p[i++];
    if ((tag & 0x1Fu) == 0x1Fu) return QS_DER_HIGH_TAG; /* tag number bits 4-0 all set */
    uint32_t flags = (tag & 0x20u) ? QS_DER_F_CONSTRUCTED : 0;

    if (i >= len) return QS_DER_TRUNCATED; /* no length byte */
    uint32_t first = p[i++];
    uint64_t vlen;
    if ((first & 0x80u) == 0) {
        vlen = first; /* short form */
    } else {
        uint32_t n = first & 0x7Fu; /* number of length bytes that follow */
        flags |= QS_DER_F_LONG_FORM;
        if (n == 0) return QS_DER_NO_LEN_BYTES;
        if (n > 4) return QS_DER_LEN_TOO_LONG;
        if (len - i < n) return QS_DER_TRUNCATED;
        if (p[i] == 0) flags |= QS_DER_F_NONMINIMAL;
        vlen = 0;
        for (uint32_t k = 0; k < n; k++) vlen = (vlen << 8) | p[i++];
        if (vlen < 0x80) flags |= QS_DER_F_NONMINIMAL;
    }
    if (vlen > len - i) return QS_DER_VALUE_PAST_END;
    j->value_off = i;
    j->value_len = vlen;
    j->tag = tag;
    j->flags = flags;
    return QS_DER_OK;
}

/* ---- walker ---- */

#define QS_DER_DEPTH_CAP 64u /* recursion bound, whatever the caller asks for */

typedef struct walk_ctx {
    const uint8_t *p;
    qs_der_node *nodes;
    uint32_t max_nodes, max_depth;
    uint32_t (*hdr)(qs_der_job *);
    qs_der_walk_result res;
} walk_ctx;

static int stop(walk_ctx *c, qs_der_walk_status s, uint32_t err, uint64_t off) {
    c->res.status = s;
    c->res.error = err;
    c->res.error_offset = off;
    return -1;
}

static int walk_list(walk_ctx *c, uint64_t start, uint64_t end, uint32_t depth, uint32_t parent);

/* Decode the element at pos (limit: end), record it, walk its children. *next = end of it. */
static int walk_one(walk_ctx *c, uint64_t pos, uint64_t end, uint32_t depth, uint32_t parent,
                    uint64_t *next) {
    if (depth > c->max_depth) return stop(c, QS_DER_WALK_DEPTH, 0, pos);
    if (c->res.count >= c->max_nodes) return stop(c, QS_DER_WALK_NODES, 0, pos);
    qs_der_job j = {c->p, end, pos, 0, 0, 0, 0};
    uint32_t r = c->hdr(&j);
    if (r != QS_DER_OK) return stop(c, QS_DER_WALK_ERROR, r, pos);

    uint32_t idx = c->res.count++;
    qs_der_node *n = &c->nodes[idx];
    n->offset = pos;
    n->value_off = j.value_off;
    n->value_len = j.value_len;
    n->tag = j.tag;
    n->flags = j.flags;
    n->depth = depth;
    n->parent = parent;

    uint64_t vend = j.value_off + j.value_len; /* <= end, guaranteed by the decoder */
    if ((j.flags & QS_DER_F_CONSTRUCTED) && walk_list(c, j.value_off, vend, depth + 1, idx) != 0)
        return -1;
    *next = vend;
    return 0;
}

/* A constructed value: elements one after another that must end exactly at `end`. Each child is
 * decoded with `end` as its limit, so it cannot reach past its parent. */
static int walk_list(walk_ctx *c, uint64_t start, uint64_t end, uint32_t depth, uint32_t parent) {
    uint64_t pos = start;
    while (pos < end)
        if (walk_one(c, pos, end, depth, parent, &pos) != 0) return -1;
    return 0;
}

qs_der_walk_result qs_der_walk(const uint8_t *p, uint64_t len, uint64_t pos, qs_der_node *nodes,
                               uint32_t max_nodes, uint32_t max_depth, int impl) {
    walk_ctx c = {p, nodes, max_nodes, max_depth < QS_DER_DEPTH_CAP ? max_depth : QS_DER_DEPTH_CAP,
                  impl == QS_DER_IMPL_C ? qs_der_header_c : qs_der_header_asm,
                  {QS_DER_WALK_COMPLETE, 0, 0, 0}};
    uint64_t next;
    if (p == NULL || (nodes == NULL && max_nodes != 0)) {
        stop(&c, QS_DER_WALK_ERROR, QS_DER_BAD_POS, pos);
        return c.res;
    }
    (void)walk_one(&c, pos, len, 0, UINT32_MAX, &next);
    return c.res;
}

/* Universal tag bytes as listed in S13 ("About Encoded Tag Bytes", updated 2025-03-12). */
const char *qs_der_tag_name(uint32_t tag) {
    switch (tag) {
    case 0x01: return "BOOLEAN";
    case 0x02: return "INTEGER";
    case 0x03: return "BIT STRING";
    case 0x04: return "OCTET STRING";
    case 0x05: return "NULL";
    case 0x06: return "OBJECT IDENTIFIER";
    case 0x0C: return "UTF8String";
    case 0x13: return "PrintableString";
    case 0x14: return "TeletexString";
    case 0x16: return "IA5String";
    case 0x1E: return "BMPString";
    case 0x30: return "SEQUENCE";
    case 0x31: return "SET";
    default: return NULL;
    }
}

const char *qs_der_result_name(uint32_t r) {
    static const char *const N[QS_DER_RESULT_COUNT_] = {
        "OK", "END", "TRUNCATED", "HIGH_TAG", "NO_LEN_BYTES", "LEN_TOO_LONG", "VALUE_PAST_END",
        "BAD_POS"};
    return r < QS_DER_RESULT_COUNT_ ? N[r] : "?";
}
