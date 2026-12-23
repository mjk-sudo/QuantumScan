#ifndef QS_JSON_H
#define QS_JSON_H

/* T6: minimal deterministic JSON writer.
 * - Integers only (no floating point anywhere in reports: values that need fractions are
 *   written as fixed-point integers, e.g. entropy_milli).
 * - Strings: '"' '\\' and bytes < 0x20 or >= 0x7F are escaped as \u00XX. Hostile bytes are
 *   therefore shown, never reinterpreted, and the output is always valid ASCII JSON.
 * - Commas are inserted automatically; nesting depth is bounded.
 * Errors are sticky: after the first failure every call is a no-op and qs_json_finish()
 * reports it. */

#include <stddef.h>
#include <stdint.h>

#include "qs/status.h"

#define QS_JSON_MAX_DEPTH 32

typedef struct qs_json {
    char *buf;
    size_t len, cap, max;
    qs_rc err;
    int depth;
    uint8_t need_comma[QS_JSON_MAX_DEPTH + 1];
    char open_char[QS_JSON_MAX_DEPTH + 1]; /* '{' or '[' per level: closers must match */
    uint8_t after_key;
    int pretty;
} qs_json;

#ifdef __cplusplus
extern "C" {
#endif

void qs_json_init(qs_json *j, size_t max_bytes, int pretty); /* max 0 => 256 MiB */
void qs_json_free(qs_json *j);

void qs_json_obj_begin(qs_json *j);
void qs_json_obj_end(qs_json *j);
void qs_json_arr_begin(qs_json *j);
void qs_json_arr_end(qs_json *j);
void qs_json_key(qs_json *j, const char *k);
void qs_json_str(qs_json *j, const char *s);              /* NULL => null */
/* A UTF-8 string of ours (path, computer name): characters become \uXXXX. Text that is not valid UTF-8 is
   written byte by byte, as qs_json_str does for bytes taken from a scanned file. */
void qs_json_utf8(qs_json *j, const char *s);
/* Length (1..4) of the UTF-8 character at s and its code point, or 0 if it is malformed. */
uint32_t qs_utf8_next(const uint8_t *s, size_t n, uint32_t *cp);
/* \uXXXX, or a surrogate pair, without a terminator; returns 6 or 12. */
size_t qs_utf16_escape(uint32_t cp, char out[12]);
void qs_json_strn(qs_json *j, const char *s, size_t n);
void qs_json_u64(qs_json *j, uint64_t v);
void qs_json_i64(qs_json *j, int64_t v);
void qs_json_bool(qs_json *j, int v);
void qs_json_null(qs_json *j);
void qs_json_hex(qs_json *j, const uint8_t *p, size_t n); /* lower-case hex string */
void qs_json_raw(qs_json *j, const char *s, size_t n);    /* pre-validated JSON value */

/* convenience: key + value */
void qs_json_kstr(qs_json *j, const char *k, const char *s);
void qs_json_ku64(qs_json *j, const char *k, uint64_t v);
void qs_json_kbool(qs_json *j, const char *k, int v);
void qs_json_khex(qs_json *j, const char *k, const uint8_t *p, size_t n);

/* On success returns QS_RC_OK and the NUL-terminated text in j->buf (length j->len). */
qs_rc qs_json_finish(qs_json *j);

#ifdef __cplusplus
}
#endif

#endif /* QS_JSON_H */
