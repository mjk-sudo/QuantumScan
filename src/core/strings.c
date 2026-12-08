/* T5: ANSI / UTF-16LE string extraction. Character classes are a POLICY (see strings.h). */
#include "qs/strings.h"
#include "qs/kernels.h"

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

    /* Runs are found by the MASM kernel qs_next_run_asm (textrun.asm); its C twin
     * qs_next_run_c is the test oracle. Flags and limits are applied here. */
    qs_run_job job = {p, b.len, 0, 0, 0, 1, 0};

    /* ANSI */
    while (!stop && qs_next_run_asm(&job)) {
        uint64_t i = job.lo, j = job.hi;
        job.pos = j;
        if (j - i >= o.min_chars) {
            uint8_t fl = 0;
            if (j < b.len && p[j] == 0) fl |= QS_STRF_TERMINATED;
            if (i == 0 || p[i - 1] == 0) fl |= QS_STRF_STARTS_AFTER_NUL;
            stop = push(&a, i, j - i, QS_STRK_ANSI, fl);
        }
    }
    /* UTF-16LE, both parities */
    for (uint64_t par = 0; par < 2 && !stop; par++) {
        job.pos = par;
        job.step = 2;
        while (!stop && qs_next_run_asm(&job)) {
            uint64_t i = job.lo, j = job.hi;
            job.pos = j;
            uint64_t n = (j - i) / 2;
            if (n >= o.min_chars) {
                uint8_t fl = 0;
                if (j + 1 < b.len && p[j] == 0 && p[j + 1] == 0) fl |= QS_STRF_TERMINATED;
                /* at odd parity, offset 1 has one stray byte before it: not a boundary */
                if (i == 0 || (i >= 2 && p[i - 2] == 0 && p[i - 1] == 0)) fl |= QS_STRF_STARTS_AFTER_NUL;
                stop = push(&a, i, n, QS_STRK_UTF16LE, fl);
            }
        }
    }
    if (a.oom) {
        qs_strings_free(out);
        return QS_RC_NO_MEMORY;
    }
    if (out->n > 1) qsort(out->v, out->n, sizeof *out->v, cmp_hit);
    return QS_RC_OK;
}
