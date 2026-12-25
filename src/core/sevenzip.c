/* 7z reader (SPEC D73); contract and sources: include/qs/sevenzip.h. */
#include "qs/carrier.h"
#include "qs/sevenzip.h"
#include "qs/streams.h"

#include <stdlib.h>
#include <string.h>

#ifdef QS_FUZZING /* see streams.c */
#define DIFFER(a, b) ((void)(a), (void)(b), 0)
#else
#define DIFFER(a, b) ((a) != (b))
#endif

#define CODERS 4        /* the reference decoder for embedded use allows as many: BCJ2 with three LZMA streams */
#define MAX_HEADER (UINT64_C(256) << 20)

typedef enum { M_OTHER = 0, M_COPY, M_LZMA, M_LZMA2, M_BCJ2, M_FILTER, M_DEFLATE, M_BZIP2, M_ZSTD, M_AES } method;
typedef struct coder { uint8_t method, filter, n_in, props_len, props[5]; } coder;
typedef struct folder {
    coder c[CODERS];
    uint64_t size[CODERS];             /* of what each coder writes */
    uint32_t first_pack, crc;
    uint8_t n, n_bind, n_pack, main, has_crc, no, aes; /* no: cannot be read */
    uint8_t bind_in[CODERS], bind_out[CODERS], packed[CODERS];
    uint32_t n_files;
} folder;
typedef struct z7 {
    uint64_t *pack;                    /* offsets of the packed streams in the file, n_pack + 1 */
    folder *d;
    uint64_t *size;                    /* of the files in the folders, one after the other */
    uint32_t *crc;
    uint8_t *has_crc;
    uint32_t n_pack, n_folders, n_files;
} z7;

typedef struct rd { const uint8_t *p; uint64_t n, at; int bad; } rd;
static uint8_t byte(rd *r) {
    if (r->at < r->n) return r->p[r->at++];
    r->bad = 1;
    return 0;
}
static uint64_t num(rd *r) {
    uint8_t b = byte(r), mask = 0x80;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++, mask >>= 1) {
        if (!(b & mask)) return v | (uint64_t)(b & (mask - 1u)) << (8 * i);
        v |= (uint64_t)byte(r) << (8 * i);
    }
    return v;
}
static uint32_t le32(rd *r) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= (uint32_t)byte(r) << (8 * i);
    return v;
}
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t r64(const uint8_t *p) { return r32(p) | (uint64_t)r32(p + 4) << 32; }

/* a vector of n bits, most significant first; all != NULL: a byte in front says that all are set. Bytes of the result: 0 or 1 */
static uint8_t *bitvec(rd *r, uint64_t n, int with_all) {
    uint8_t *v = (uint8_t *)calloc((size_t)n + 1, 1);
    int all = with_all && byte(r);
    if (!v) return NULL;
    if (!all && (n + 7) / 8 > r->n - r->at) r->bad = 1;
    for (uint64_t i = 0, b = 0; i < n && !r->bad; i++) {
        if (!all && i % 8 == 0) b = byte(r);
        v[i] = all || (b >> (7 - i % 8) & 1);
    }
    return v;
}

static void z7_free(void *p) {
    z7 *a = (z7 *)p;
    if (!a) return;
    free(a->pack), free(a->d), free(a->size), free(a->crc), free(a->has_crc), free(a);
}

static uint8_t method_of(uint64_t id, uint8_t *filter) {
    static const struct { uint32_t id; uint8_t m, filter; } M[] = {
        {0, M_COPY, 0}, {0x030101, M_LZMA, 0}, {0x21, M_LZMA2, 0}, {0x0303011B, M_BCJ2, 0}, {0x040108, M_DEFLATE, 0}, {0x040202, M_BZIP2, 0}, {0x04F71101, M_ZSTD, 0},
        {3, M_FILTER, 3}, {4, M_FILTER, 4}, {5, M_FILTER, 5}, {7, M_FILTER, 7}, {8, M_FILTER, 8}, {9, M_FILTER, 9}, {10, M_FILTER, 10},
        {0x03030103, M_FILTER, 4}, {0x03030205, M_FILTER, 5}, {0x03030501, M_FILTER, 7}, {0x03030701, M_FILTER, 8}, {0x03030805, M_FILTER, 9}, {0x06F10701, M_AES, 0}};
    for (size_t i = 0; i < sizeof M / sizeof *M; i++)
        if (M[i].id == id) return *filter = M[i].filter, M[i].m;
    return M_OTHER;
}

static void read_folder(rd *r, folder *d) {
    uint64_t n = num(r), in = 0;
    memset(d, 0, sizeof *d);
    if (n == 0 || n > 32) { r->bad = 1; return; }
    if (n > CODERS) d->no = 1;
    for (uint64_t i = 0; i < n && !r->bad; i++) {
        coder tmp, *c = i < CODERS ? &d->c[i] : &tmp;
        uint8_t b = byte(r), ids = b & 15;
        uint64_t id = 0, ni = 1, no = 1, pl = 0;
        if (ids > 8 || (b & 0xC0)) { r->bad = 1; return; }
        for (int k = 0; k < ids; k++) id = id << 8 | byte(r);
        if (b & 0x10) ni = num(r), no = num(r);
        if (b & 0x20) pl = num(r);
        if (ni > 32 || no != 1 || pl > r->n - r->at) { r->bad = 1; return; } /* several outputs: only in very old archives */
        memset(c, 0, sizeof *c);
        c->method = method_of(id, &c->filter), c->n_in = (uint8_t)ni, c->props_len = (uint8_t)(pl > 255 ? 255 : pl);
        memcpy(c->props, r->p + r->at, pl < 5 ? (size_t)pl : 5);
        r->at += pl, in += ni;
        if (c->method == M_AES) d->aes = 1;
        if (c->method == M_OTHER || c->method == M_AES || ni != (c->method == M_BCJ2 ? 4u : 1u)) d->no = 1;
    }
    if (in > 32 || in < n - 1) { r->bad = 1; return; }
    uint64_t nb = n - 1, np = in - nb, bound = 0, used = 0;
    if (np > CODERS || nb > CODERS) d->no = 1;
    for (uint64_t i = 0; i < nb; i++) {
        uint64_t a = num(r), b = num(r);
        if (a >= in || b >= n || (bound >> a & 1) || (used >> b & 1)) { r->bad = 1; return; }
        bound |= UINT64_C(1) << a, used |= UINT64_C(1) << b;
        if (i < CODERS) d->bind_in[i] = (uint8_t)a, d->bind_out[i] = (uint8_t)b;
    }
    for (uint64_t i = 0, a = 0; i < np; i++) {
        if (np > 1) a = num(r);
        else while (bound >> a & 1) a++;
        if (a >= in || (bound >> a & 1)) { r->bad = 1; return; }
        bound |= UINT64_C(1) << a;
        if (i < CODERS) d->packed[i] = (uint8_t)a;
    }
    for (d->main = 0; used >> d->main & 1; d->main++) {}
    d->n = (uint8_t)n, d->n_bind = (uint8_t)nb, d->n_pack = (uint8_t)np;
}

/* StreamsInfo. 0: not valid; -1: no memory */
static int streams(rd *r, uint64_t file_len, z7 *a) {
    uint64_t id = num(r), total = 0;
    if (id == 6) {
        uint64_t pos = num(r), n = num(r);
        if (r->bad || n > r->n - r->at || n > QS_ZIP_MAX_ENTRIES * 4u || pos > file_len) return 0;
        if ((a->pack = (uint64_t *)calloc((size_t)n + 1, sizeof *a->pack)) == NULL) return -1;
        a->n_pack = (uint32_t)n, a->pack[0] = 32 + pos;
        for (id = num(r); id && !r->bad; id = num(r)) {
            if (id == 9) {
                for (uint64_t i = 0; i < n; i++) {
                    uint64_t s = num(r);
                    if (a->pack[i] > file_len || s > file_len - a->pack[i]) return 0;
                    a->pack[i + 1] = a->pack[i] + s;
                }
            } else if (id == 10) {
                uint8_t *v = bitvec(r, n, 1);
                if (!v) return -1;
                for (uint64_t i = 0; i < n; i++) if (v[i]) le32(r);
                free(v);
            } else return 0;
        }
        id = num(r);
    }
    if (id == 7) {
        if (num(r) != 11) return 0;
        uint64_t n = num(r), pk = 0;
        if (byte(r) || r->bad || n > (r->n - r->at) / 2 || n > QS_ZIP_MAX_ENTRIES) return 0;
        if ((a->d = (folder *)calloc((size_t)n + 1, sizeof *a->d)) == NULL) return -1;
        a->n_folders = (uint32_t)n;
        for (uint64_t i = 0; i < n; i++) {
            read_folder(r, &a->d[i]);
            if (r->bad || a->d[i].n_pack > a->n_pack - pk) return 0;
            a->d[i].first_pack = (uint32_t)pk, pk += a->d[i].n_pack, a->d[i].n_files = 1;
        }
        if (num(r) != 12) return 0;
        for (uint64_t i = 0; i < n; i++)
            for (uint32_t k = 0; k < a->d[i].n; k++) {
                uint64_t s = num(r);
                if (k < CODERS) a->d[i].size[k] = s;
            }
        for (id = num(r); id && !r->bad; id = num(r)) {
            if (id != 10) return 0;
            uint8_t *v = bitvec(r, n, 1);
            if (!v) return -1;
            for (uint64_t i = 0; i < n; i++) if (v[i]) a->d[i].has_crc = 1, a->d[i].crc = le32(r);
            free(v);
        }
        id = num(r);
    }
    if (r->bad) return 0;
    int sub = id == 8;
    if (sub) id = num(r);
    else if (id) return 0;
    if (id == 13) {
        for (uint32_t i = 0; i < a->n_folders; i++) {
            uint64_t n = num(r);
            if (r->bad || n > QS_ZIP_MAX_ENTRIES) return 0;
            a->d[i].n_files = (uint32_t)n;
        }
        id = num(r);
    }
    for (uint32_t i = 0; i < a->n_folders; i++) total += a->d[i].n_files;
    if (total > QS_ZIP_MAX_ENTRIES) return 0;
    a->n_files = (uint32_t)total;
    a->size = (uint64_t *)calloc((size_t)total + 1, sizeof *a->size), a->crc = (uint32_t *)calloc((size_t)total + 1, 4), a->has_crc = (uint8_t *)calloc((size_t)total + 1, 1);
    if (!a->size || !a->crc || !a->has_crc) return -1;
    uint64_t k = 0;
    for (uint32_t i = 0; i < a->n_folders; i++) { /* all sizes but the last of a folder are given */
        const folder *d = &a->d[i];
        uint64_t left = d->main < CODERS ? d->size[d->main] : 0;
        for (uint32_t j = 0; j < d->n_files; j++, k++) {
            uint64_t s = left;
            if (j + 1 < d->n_files) {
                if (id != 9) return 0;
                s = num(r);
            }
            if (s > left) return 0;
            a->size[k] = s, left -= s;
        }
    }
    if (id == 9) id = num(r);
    uint64_t unknown = 0;
    k = 0;
    for (uint32_t i = 0; i < a->n_folders; i++) {
        const folder *d = &a->d[i];
        if (d->n_files == 1 && d->has_crc) a->has_crc[k] = 1, a->crc[k] = d->crc;
        else unknown += d->n_files;
        k += d->n_files;
    }
    while (id && !r->bad) {
        if (id != 10) return 0;
        uint8_t *v = bitvec(r, unknown, 1);
        if (!v) return -1;
        uint64_t q = 0;
        for (uint64_t i = 0; i < total && !r->bad; i++)
            if (!a->has_crc[i] && v[q++]) a->has_crc[i] = 2, a->crc[i] = le32(r); /* 2: not to be counted again */
        free(v);
        id = num(r);
    }
    if (sub && num(r) != 0) return 0;
    return !r->bad;
}

/* ---- unpacking a folder ---- */
/* Writes the first want bytes that coder c of the folder makes (all of them when there are fewer). */
static qs_up run_coder(qs_buf f, const z7 *a, const folder *d, uint32_t c, uint64_t want, qs_sink *o, int depth) {
    const coder *k = &d->c[c];
    uint32_t first_in = 0;
    qs_buf in[4] = {0};
    qs_sink tmp[4] = {0};
    qs_up rc = QS_UP_DONE;
    if (depth > CODERS) return QS_UP_BAD; /* coders that feed each other */
    if (want > d->size[c]) want = d->size[c];
    for (uint32_t i = 0; i < c; i++) first_in += d->c[i].n_in;
    /* a filter looks a few bytes ahead */
    uint64_t from = k->method == M_FILTER || k->method == M_COPY ? want + (k->method == M_FILTER ? 8 : 0) : QS_7Z_MAX_BLOCK;
    for (uint32_t j = 0; j < k->n_in && rc == QS_UP_DONE; j++) {
        uint32_t at = first_in + j, i = 0;
        for (i = 0; i < d->n_bind && d->bind_in[i] != at; i++) {}
        if (i < d->n_bind) {
            tmp[j].max = from;
            rc = run_coder(f, a, d, d->bind_out[i], from, &tmp[j], depth + 1);
            if (rc == QS_UP_FULL && from < QS_7Z_MAX_BLOCK) rc = QS_UP_DONE;
            in[j] = (qs_buf){tmp[j].p, tmp[j].n};
            continue;
        }
        for (i = 0; i < d->n_pack && d->packed[i] != at; i++) {}
        if (i == d->n_pack) { rc = QS_UP_BAD; break; }
        uint64_t s = a->pack[d->first_pack + i], e = a->pack[d->first_pack + i + 1];
        if (!qs_range_ok(f.len, s, e - s)) { rc = QS_UP_BAD; break; }
        in[j] = (qs_buf){f.ptr + s, e - s};
    }
    if (rc == QS_UP_DONE) {
        uint64_t start = o->n;
        o->max = start + want;
        switch (k->method) {
        case M_COPY:
        case M_FILTER: {
            if (in[0].len < want) { rc = QS_UP_BAD; break; }
            uint64_t n = k->method == M_FILTER && in[0].len > want ? (in[0].len - want > 8 ? want + 8 : in[0].len) : want;
            o->max = start + n;
            if (!qs_sink_room(o, n)) { rc = QS_UP_NO_MEMORY; break; }
            if (n) memcpy(o->p + start, in[0].ptr, (size_t)n);
            uint32_t arg = k->filter == 3 ? k->props[0] : k->props_len >= 4 ? r32(k->props) : 0;
            if (k->method == M_FILTER && !qs_unfilter(k->filter, arg, o->p + start, n)) rc = QS_UP_METHOD;
            o->n = start + want, o->max = o->n;
            break;
        }
        case M_LZMA:
            if (k->props_len < 5 || k->props[0] >= 9 * 5 * 5) rc = QS_UP_BAD;
            else rc = qs_lzma1(in[0].ptr, in[0].len, k->props[0] % 9u, k->props[0] / 9u % 5, k->props[0] / 45u, d->size[c], o);
            break;
        case M_LZMA2: rc = qs_lzma2(in[0].ptr, in[0].len, o, NULL); break;
        case M_BCJ2: rc = qs_unbcj2(in, d->size[c], o); break;
        case M_DEFLATE: rc = qs_inflate_to(in[0].ptr, in[0].len, o, NULL); break;
        case M_BZIP2: rc = qs_unstream(QS_ST_BZIP2, in[0], o); break;
        case M_ZSTD: rc = qs_unstream(QS_ST_ZSTD, in[0], o); break;
        default: rc = QS_UP_METHOD;
        }
        if (rc == QS_UP_DONE || rc == QS_UP_FULL) rc = o->n - start == want ? QS_UP_DONE : QS_UP_BAD;
    }
    for (int j = 0; j < 4; j++) free(tmp[j].p);
    return rc;
}
static qs_up unpack_folder(qs_buf f, const z7 *a, const folder *d, uint64_t want, qs_sink *o) {
    memset(o, 0, sizeof *o);
    if (d->no) return QS_UP_METHOD;
    if (want > QS_7Z_MAX_BLOCK) want = QS_7Z_MAX_BLOCK;
    qs_up rc = run_coder(f, a, d, d->main, want, o, 0);
    if (rc != QS_UP_DONE) free(o->p), memset(o, 0, sizeof *o);
    return rc;
}

/* ---- the directory ---- */
int qs_7z_is(qs_buf f) { return f.len >= 32 && memcmp(f.ptr, "7z\xBC\xAF\x27\x1C", 6) == 0; }

static uint32_t utf8(uint32_t c, uint8_t *w) {
    if (c < 0x80) return w[0] = (uint8_t)c, 1;
    if (c < 0x800) return w[0] = (uint8_t)(0xC0 | c >> 6), w[1] = (uint8_t)(0x80 | (c & 63)), 2;
    if (c < 0x10000) return w[0] = (uint8_t)(0xE0 | c >> 12), w[1] = (uint8_t)(0x80 | (c >> 6 & 63)), w[2] = (uint8_t)(0x80 | (c & 63)), 3;
    return w[0] = (uint8_t)(0xF0 | c >> 18), w[1] = (uint8_t)(0x80 | (c >> 12 & 63)), w[2] = (uint8_t)(0x80 | (c >> 6 & 63)), w[3] = (uint8_t)(0x80 | (c & 63)), 4;
}

/* FilesInfo: names and what has no data. 0: not valid; -1: no memory */
static int files(rd *r, qs_zip *z, uint8_t **empty, uint8_t **empty_file) {
    uint64_t n = num(r), ne = 0;
    if (r->bad || n > QS_ZIP_MAX_ENTRIES) return 0;
    if ((z->e = (qs_zip_entry *)calloc((size_t)n + 1, sizeof *z->e)) == NULL) return -1;
    z->n = (uint32_t)n;
    for (uint64_t id = num(r); id; id = num(r)) {
        uint64_t size = num(r);
        if (r->bad || size > r->n - r->at) return 0;
        rd q = {r->p + r->at, size, 0, 0};
        r->at += size;
        if (id == 14 && !*empty) {
            if ((*empty = bitvec(&q, n, 0)) == NULL) return -1;
            for (uint64_t i = 0; i < n; i++) ne += (*empty)[i];
        } else if (id == 15 && !*empty_file) {
            if ((*empty_file = bitvec(&q, ne, 0)) == NULL) return -1;
        } else if (id == 17 && !z->names) {
            if (byte(&q)) return 0; /* names in another stream: never written */
            if ((z->names = (uint8_t *)malloc((size_t)size * 2 + 4)) == NULL) return -1; /* 2 bytes make at most 3, 4 make 4 */
            uint64_t w = 0;
            for (uint64_t i = 0; i < n; i++) {
                z->e[i].name_off = w;
                for (;;) {
                    uint32_t c = byte(&q);
                    c |= (uint32_t)byte(&q) << 8;
                    if (q.bad) return 0;
                    if (c == 0) break;
                    if (c >= 0xD800 && c < 0xDC00 && q.n - q.at >= 2) {
                        uint32_t lo = (uint32_t)q.p[q.at] | (uint32_t)q.p[q.at + 1] << 8;
                        if (lo >= 0xDC00 && lo < 0xE000) c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00), q.at += 2;
                    }
                    if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
                    w += utf8(c, z->names + w);
                }
                uint64_t len = w - z->e[i].name_off;
                z->e[i].name_len = (uint16_t)(len > 65535 ? 65535 : len);
            }
        }
        if (q.bad) return 0;
    }
    if (!z->names && (z->names = (uint8_t *)calloc(1, 1)) == NULL) return -1;
    return !r->bad;
}

qs_rc qs_7z_open(qs_buf f, int full, qs_zip *z) {
    memset(z, 0, sizeof *z);
    z->format = QS_AF_7Z, z->damaged = 1;
    if (!qs_7z_is(f) || DIFFER(qs_crc32(f.ptr + 12, 20), r32(f.ptr + 8))) return QS_RC_OK;
    uint64_t off = r64(f.ptr + 12), size = r64(f.ptr + 20);
    if (off > f.len - 32 || size > f.len - 32 - off || size > MAX_HEADER) return QS_RC_OK; /* cut off, or the first of several volumes */
    if (size == 0) { z->damaged = 0; return QS_RC_OK; } /* empty archive */
    if (DIFFER(qs_crc32(f.ptr + 32 + off, size), r32(f.ptr + 28))) return QS_RC_OK;
    qs_sink head = {0};
    rd r = {f.ptr + 32 + off, size, 0, 0};
    uint8_t *empty = NULL, *empty_file = NULL;
    z7 *a = NULL;
    qs_rc rc = QS_RC_OK;
    int ok = 0;
    for (int depth = 0; depth < 4 && !ok; depth++) {
        uint64_t id = num(&r);
        if ((a = (z7 *)calloc(1, sizeof *a)) == NULL) { rc = QS_RC_NO_MEMORY; goto out; }
        if (id == 0x17) { /* the header itself is packed */
            int s = streams(&r, f.len, a);
            qs_sink next = {0};
            if (s < 0) { rc = QS_RC_NO_MEMORY; goto out; }
            if (!s || a->n_folders != 1 || a->d[0].no || a->d[0].size[a->d[0].main] > MAX_HEADER) {
                z->encrypted = a->n_folders == 1 && a->d[0].aes; /* the names are encrypted, too */
                goto out;
            }
            qs_up u = unpack_folder(f, a, &a->d[0], UINT64_MAX, &next);
            if (u == QS_UP_NO_MEMORY) rc = QS_RC_NO_MEMORY;
            if (u != QS_UP_DONE || (a->has_crc[0] && DIFFER(qs_crc32(next.p, next.n), a->crc[0]))) { free(next.p); goto out; }
            free(head.p), head = next;
            r = (rd){head.p, head.n, 0, 0};
            z7_free(a), a = NULL;
            continue;
        }
        if (id != 1) goto out;
        id = num(&r);
        if (id == 2) {
            while (num(&r) && !r.bad) {
                uint64_t s = num(&r);
                if (s > r.n - r.at) goto out;
                r.at += s;
            }
            id = num(&r);
        }
        if (id == 4) {
            int s = streams(&r, f.len, a);
            if (s < 0) rc = QS_RC_NO_MEMORY;
            if (s <= 0) goto out;
            id = num(&r);
        }
        if (id == 5) {
            int s = files(&r, z, &empty, &empty_file);
            if (s < 0) rc = QS_RC_NO_MEMORY;
            if (s <= 0) goto out;
            id = num(&r);
        }
        if (id != 0 || r.bad) goto out;
        ok = 1;
    }
    if (!ok) goto out;
    /* which bytes of which folder belong to which file */
    uint32_t d = 0, in_d = 0, k = 0, ne = 0;
    uint64_t at = 0;
    z->damaged = 0;
    for (uint32_t i = 0; i < z->n; i++) {
        qs_zip_entry *t = &z->e[i];
        if (empty && empty[i]) {
            t->kind = empty_file && empty_file[ne] ? QS_ZK_OTHER : QS_ZK_FOLDER, ne++;
            continue;
        }
        while (d < a->n_folders && in_d == a->d[d].n_files) d++, in_d = 0, at = 0;
        if (d == a->n_folders) { z->damaged = 1, t->kind = QS_ZK_UNREADABLE, z->unreadable++; continue; }
        t->data_off = d, t->csize = at, t->usize = a->size[k], t->crc = a->crc[k], t->method = a->has_crc[k] != 0;
        at += t->usize, in_d++, k++;
        t->kind = a->d[d].no ? QS_ZK_UNREADABLE : t->usize == 0 ? QS_ZK_OTHER : QS_ZK_FILE;
        z->encrypted += a->d[d].aes;
        if (t->kind == QS_ZK_UNREADABLE) z->unreadable++;
        else if (t->kind == QS_ZK_FILE && (t->usize > QS_ZIP_MAX_MEMBER || at > QS_7Z_MAX_BLOCK)) t->kind = QS_ZK_UNREADABLE, z->unreadable++;
        else z->files += t->kind == QS_ZK_FILE;
    }
    z->more = a, z->drop = z7_free, a = NULL;
    if (!full) goto out;
    z->files = 0;
    const z7 *q = (const z7 *)z->more;
    for (uint32_t i = 0; i < z->n;) { /* members of one folder follow each other */
        if (z->e[i].kind != QS_ZK_FILE) { i++; continue; }
        uint64_t fo = z->e[i].data_off;
        qs_sink o;
        qs_up u = unpack_folder(f, q, &q->d[fo], UINT64_MAX, &o);
        if (u == QS_UP_NO_MEMORY) { rc = QS_RC_NO_MEMORY; goto out; }
        for (; i < z->n; i++) {
            qs_zip_entry *t = &z->e[i];
            if (t->kind != QS_ZK_FILE) continue;
            if (t->data_off != fo) break;
            if (u != QS_UP_DONE || !qs_range_ok(o.n, t->csize, t->usize)) t->kind = QS_ZK_UNREADABLE;
            else t->kind = (uint8_t)qs_zip_kind_of(o.p + t->csize, t->usize, t->usize, z->names + t->name_off, t->name_len), t->carries = (uint8_t)qs_carrier_may(o.p + t->csize, t->usize, t->usize);
            if ((t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE) && z->files + z->archives == QS_ZIP_MAX_SCANNED) t->kind = QS_ZK_UNREADABLE;
            if (t->kind == QS_ZK_JAVA && t->usize > QS_ZIP_MAX_CLASS) t->kind = QS_ZK_UNREADABLE;
            z->files += t->kind == QS_ZK_FILE, z->archives += t->kind == QS_ZK_ARCHIVE;
            z->java += t->kind == QS_ZK_JAVA, z->dex += t->kind == QS_ZK_DEX, z->unreadable += t->kind == QS_ZK_UNREADABLE;
        }
        if (u == QS_UP_DONE && o.p) free(z->block.p), z->block.p = o.p, z->block.n = o.n, z->block.id = fo + 1; /* likely wanted next */
        else free(o.p);
    }
out:
    if (!ok) z->n = 0; /* a list that ends in the middle: its entries are not complete */
    free(head.p), free(empty), free(empty_file), z7_free(a);
    if (rc != QS_RC_OK) qs_zip_free(z);
    return rc;
}

qs_rc qs_7z_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t *out) {
    const z7 *a = (const z7 *)z->more;
    const qs_zip_entry *t = &z->e[i];
    uint64_t end = t->csize + t->usize;
    if (!a || t->data_off >= a->n_folders) return QS_RC_BAD_ARG;
    if (z->block.id != t->data_off + 1 || z->block.n < end) {
        qs_sink o;
        free(z->block.p), memset(&z->block, 0, sizeof z->block);
        qs_up u = unpack_folder(f, a, &a->d[t->data_off], z->keep ? UINT64_MAX : end, &o);
        if (u != QS_UP_DONE || o.n < end) {
            free(o.p);
            return u == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : QS_RC_BAD_ARG;
        }
        z->block.p = o.p, z->block.n = o.n, z->block.id = t->data_off + 1;
    }
    memcpy(out, z->block.p + t->csize, (size_t)t->usize);
    int ok = !t->method || qs_crc32(out, t->usize) == t->crc;
    if (!z->keep) free(z->block.p), memset(&z->block, 0, sizeof z->block);
    return ok ? QS_RC_OK : QS_RC_BAD_ARG;
}
