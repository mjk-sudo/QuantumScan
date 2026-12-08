#ifndef QS_STRINGS_H
#define QS_STRINGS_H

/* T5: string extraction from a byte buffer (no PE knowledge; callers map offsets).
 *
 * POLICY (ours, docs/sources.md §9): a "character" is
 *   ANSI:     one byte 0x09 or 0x20..0x7E
 *   UTF-16LE: one 16-bit unit 0x0009 or 0x0020..0x007E, at either byte parity
 * A hit is a MAXIMAL run of at least min_chars characters. Non-ASCII text is not
 * extracted in M1 (a stated coverage limit, never "no strings").
 *
 * Whole-string flags support SPEC 5.2: short algorithm names match only NUL-terminated
 * whole strings, i.e. hits with both QS_STRF_TERMINATED and QS_STRF_STARTS_AFTER_NUL. */

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/status.h"

typedef enum qs_str_kind { QS_STRK_ANSI = 0, QS_STRK_UTF16LE = 1 } qs_str_kind;

#define QS_STRF_TERMINATED       0x01u /* the next character position holds 0 (byte / unit) */
#define QS_STRF_STARTS_AFTER_NUL 0x02u /* preceded by a 0 byte / whole 0 unit, or at offset 0 */

typedef struct qs_string_hit {
    uint64_t off;     /* byte offset of the first character */
    uint32_t nchars;  /* characters (bytes for ANSI, units for UTF-16LE); capped at UINT32_MAX */
    uint8_t kind;     /* qs_str_kind */
    uint8_t flags;    /* QS_STRF_* */
} qs_string_hit;

typedef struct qs_strings_opts {
    uint32_t min_chars;  /* >= 1; default 4 */
    uint32_t max_hits;   /* default 1 << 20 */
} qs_strings_opts;

typedef struct qs_strings {
    qs_string_hit *v;   /* sorted by (off, kind) */
    uint32_t n;
    int partial;        /* 1 if max_hits stopped extraction (BUDGET_EXHAUSTED) */
} qs_strings;

#ifdef __cplusplus
extern "C" {
#endif

qs_strings_opts qs_strings_opts_default(void);
qs_rc qs_strings_extract(qs_buf b, const qs_strings_opts *opts, qs_strings *out);
void qs_strings_free(qs_strings *s);

static inline int qs_string_is_whole(const qs_string_hit *h) {
    return (h->flags & (QS_STRF_TERMINATED | QS_STRF_STARTS_AFTER_NUL)) == (QS_STRF_TERMINATED | QS_STRF_STARTS_AFTER_NUL);
}

#ifdef __cplusplus
}
#endif

#endif /* QS_STRINGS_H */
