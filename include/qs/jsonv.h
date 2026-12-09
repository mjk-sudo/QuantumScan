/* Strict, bounded JSON reader for UNTRUSTED text (the worker's report, SPEC §3.1).
 *
 * Accepts only what our own writer (json.c) can produce, so anything else is a protocol
 * violation: printable ASCII outside strings is whitespace or structure; strings are ASCII
 * (escapes checked, control bytes rejected, \u00XX allowed); numbers are integers that fit
 * in int64/uint64 (no fraction, no exponent); depth <= 64; at most 256 keys per object, no
 * duplicate keys; node count bounded. Builds a flat node array with first-child / next-sibling
 * links; values are referenced by span (offsets into the caller's text).
 */
#ifndef QS_JSONV_H
#define QS_JSONV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum qs_jv_type { QS_JV_NULL = 1, QS_JV_FALSE, QS_JV_TRUE, QS_JV_INT, QS_JV_STR, QS_JV_ARR, QS_JV_OBJ } qs_jv_type;

typedef struct qs_jv_node {
    uint8_t type;
    uint8_t neg;          /* INT: negative */
    uint32_t key_off, key_len; /* member name inside the quotes (raw), when the parent is an object */
    uint32_t off, len;    /* span of the value in the text (strings: inside the quotes, raw) */
    uint32_t first, next; /* child / sibling node index, 0 = none (node 0 is the root) */
    uint32_t count;       /* ARR / OBJ: number of children */
    uint64_t u;           /* INT: magnitude */
} qs_jv_node;

typedef struct qs_jv {
    const char *text;
    size_t len;
    qs_jv_node *v;
    uint32_t n, cap;
    size_t err_off;       /* where parsing failed */
} qs_jv;

/* 0 on success. max_nodes 0 => 4M. text need not be NUL-terminated. */
int qs_jv_parse(qs_jv *d, const char *text, size_t len, uint32_t max_nodes);
void qs_jv_free(qs_jv *d);

/* Member of object node `obj` named `key` (raw compare, no escapes), or 0 if absent / not an object. */
uint32_t qs_jv_get(const qs_jv *d, uint32_t obj, const char *key);
/* 1 if node is a string whose raw content equals s. */
int qs_jv_str_is(const qs_jv *d, uint32_t node, const char *s);
/* Copies a string's raw content (no unescaping), truncated, NUL-terminated. */
void qs_jv_str_copy(const qs_jv *d, uint32_t node, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* QS_JSONV_H */
