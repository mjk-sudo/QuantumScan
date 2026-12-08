/* T5: ANSI / UTF-16LE string extraction. Character classes are a POLICY (see strings.h). */
#include "qs/strings.h"

#include <stdlib.h>
#include <string.h>

qs_strings_opts qs_strings_opts_default(void) {
    qs_strings_opts o;
    o.min_chars = 4;
    o.max_hits = 1u << 20;
    return o;
}

void qs_strings_free(qs_strings *s) {
    if (s == NULL) return;
    free(s->v);
    memset(s, 0, sizeof *s);
}

static int is_char(uint32_t c) { return c == 0x09 || (c >= 0x20 && c <= 0x7E); }

typedef struct acc {
    qs_strings *s;
    uint32_t cap, max;
    int oom;
} acc;

/* returns 0 to continue, 1 to stop (budget or OOM) */
static int push(acc *a, uint64_t off, uint64_t nchars, uint8_t kind, uint8_t flags) {
    qs_strings *s = a->s;
    if (s->n >= a->max) {
        s->partial = 1;
        return 1;
    }
    if (s->n == a->cap) {
        uint64_t nc = a->cap ? (uint64_t)a->cap * 2 : 256;
        if (nc > a->max) nc = a->max;
        void *q = realloc(s->v, (size_t)nc * sizeof *s->v);
        if (q == NULL) { a->oom = 1; return 1; }
        s->v = (qs_string_hit *)q;
        a->cap = (uint32_t)nc;
    }
    qs_string_hit *h = &s->v[s->n++];
    h->off = off;
    h->nchars = nchars > UINT32_MAX ? UINT32_MAX : (uint32_t)nchars;
    h->kind = kind;
    h->flags = flags;
    return 0;
}

static int cmp_hit(const void *x, const void *y) {
    const qs_string_hit *a = (const qs_string_hit *)x, *b = (const qs_string_hit *)y;
    if (a->off != b->off) return a->off < b->off ? -1 : 1;
    return (int)a->kind - (int)b->kind;
}

qs_rc qs_strings_extract(qs_buf b, const qs_strings_opts *op, qs_strings *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    if (b.ptr == NULL && b.len != 0) return QS_RC_BAD_ARG;
    qs_strings_opts o = op ? *op : qs_strings_opts_default();
    if (o.min_chars == 0) return QS_RC_BAD_ARG;
    acc a = {out, 0, o.max_hits, 0};
    const uint8_t *p = b.ptr;
    int stop = 0;

    /* ANSI */
    for (uint64_t i = 0; i < b.len && !stop;) {
        if (!is_char(p[i])) { i++; continue; }
        uint64_t j = i;
        while (j < b.len && is_char(p[j])) j++;
        if (j - i >= o.min_chars) {
            uint8_t fl = 0;
            if (j < b.len && p[j] == 0) fl |= QS_STRF_TERMINATED;
            if (i == 0 || p[i - 1] == 0) fl |= QS_STRF_STARTS_AFTER_NUL;
            stop = push(&a, i, j - i, QS_STRK_ANSI, fl);
        }
        i = j;
    }
    /* UTF-16LE, both parities */
    for (uint64_t par = 0; par < 2 && !stop; par++) {
        for (uint64_t i = par; i + 1 < b.len && !stop;) {
            uint32_t u = (uint32_t)p[i] | (uint32_t)p[i + 1] << 8;
            if (!is_char(u)) { i += 2; continue; }
            uint64_t j = i;
            while (j + 1 < b.len && is_char((uint32_t)p[j] | (uint32_t)p[j + 1] << 8)) j += 2;
            uint64_t n = (j - i) / 2;
            if (n >= o.min_chars) {
                uint8_t fl = 0;
                if (j + 1 < b.len && p[j] == 0 && p[j + 1] == 0) fl |= QS_STRF_TERMINATED;
                /* at odd parity, offset 1 has one stray byte before it: not a boundary */
                if (i == 0 || (i >= 2 && p[i - 2] == 0 && p[i - 1] == 0)) fl |= QS_STRF_STARTS_AFTER_NUL;
                stop = push(&a, i, n, QS_STRK_UTF16LE, fl);
            }
            i = j;
        }
    }
    if (a.oom) {
        qs_strings_free(out);
        return QS_RC_NO_MEMORY;
    }
    if (out->n > 1) qsort(out->v, out->n, sizeof *out->v, cmp_hit);
    return QS_RC_OK;
}
