/* Cabinets and LZX (SPEC D60); contract: include/qs/cab.h. Written from the specifications named there. */
#include "qs/carrier.h"
#include "qs/cab.h"

#include <stdlib.h>
#include <string.h>

static uint32_t r16(qs_buf f, uint64_t o) { return qs_range_ok(f.len, o, 2) ? (uint32_t)(f.ptr[o] | f.ptr[o + 1] << 8) : 0; }
static uint32_t r32(qs_buf f, uint64_t o) { return r16(f, o) | r16(f, o + 2) << 16; }

/* ---- LZX ---- */
#define CHARS 256u
#define LENGTHS 249u
#define MAX_MAIN (CHARS + 8u * 50u)
#define FAST 11u
typedef struct tree { uint16_t fast[1u << FAST], count[17], sym[MAX_MAIN]; } tree;

struct qs_lzx {
    uint8_t *win;
    uint32_t size, pos, slots, main_n;
    uint64_t done;                      /* bytes written so far */
    uint32_t r[3], type, left;          /* left: bytes of the current block still to come */
    int started, odd;                   /* odd: an uncompressed block of odd length is followed by one byte */
    uint32_t e8;                        /* file translation size, 0: none */
    uint8_t main_len[MAX_MAIN], len_len[LENGTHS];
    tree main, len, aligned;
    uint8_t out[QS_CAB_FRAME];
};

typedef struct bits { const uint8_t *p, *end; uint64_t v; uint32_t n; int bad; } bits; /* v: next bit on top; n: bits in v */
static void fill(bits *b) {
    while (b->n <= 48 && b->end - b->p >= 2) {
        b->v |= (uint64_t)(b->p[0] | (uint32_t)b->p[1] << 8) << (48 - b->n);
        b->p += 2, b->n += 16;
    }
}
static uint32_t take(bits *b, uint32_t k) { /* k <= 24 */
    if (k == 0) return 0;
    if (b->n < k) fill(b);
    if (b->n < k) { b->bad = 1; return 0; }
    uint32_t r = (uint32_t)(b->v >> (64 - k));
    b->v <<= k, b->n -= k;
    return r;
}

/* canonical codes, first code all zeros; more codes than fit are refused, an unused code fails when met */
static int build(tree *t, const uint8_t *len, uint32_t n) {
    uint32_t next[17], at[17], left = 1;
    memset(t->count, 0, sizeof t->count), memset(t->fast, 0, sizeof t->fast);
    for (uint32_t i = 0; i < n; i++) t->count[len[i]]++;
    t->count[0] = 0;
    next[0] = at[0] = at[1] = 0;
    for (uint32_t l = 1; l <= 16; l++) {
        left <<= 1;
        if (t->count[l] > left) return 0;
        left -= t->count[l];
        next[l] = (next[l - 1] + t->count[l - 1]) << 1;
        if (l < 16) at[l + 1] = at[l] + t->count[l];
    }
    for (uint32_t i = 0; i < n; i++) {
        uint32_t l = len[i];
        if (!l) continue;
        t->sym[at[l]++] = (uint16_t)i;
        uint32_t c = next[l]++;
        if (l > FAST) continue;
        for (uint32_t k = c << (FAST - l), e = (c + 1) << (FAST - l); k < e; k++) t->fast[k] = (uint16_t)(i << 4 | l);
    }
    return 1;
}
static uint32_t decode(bits *b, const tree *t) {
    if (b->n < 16) fill(b);
    uint32_t e = t->fast[b->v >> (64 - FAST)];
    if (e && (e & 15) <= b->n) {
        b->v <<= e & 15, b->n -= e & 15;
        return e >> 4;
    }
    uint32_t code = 0, first = 0, index = 0;
    for (uint32_t l = 1; l <= 16 && l <= b->n; l++) {
        code = code << 1 | (uint32_t)(b->v >> (64 - l) & 1);
        uint32_t c = t->count[l];
        if (code - first < c) {
            b->v <<= l, b->n -= l;
            return t->sym[index + code - first];
        }
        index += c, first = (first + c) << 1;
    }
    b->bad = 1;
    return 0;
}

static int lengths(bits *b, uint8_t *len, uint32_t from, uint32_t to) { /* "Encoding the Trees and Pre-Trees" */
    uint8_t pl[20];
    tree pre;
    for (int i = 0; i < 20; i++) pl[i] = (uint8_t)take(b, 4);
    if (b->bad || !build(&pre, pl, 20)) return 0;
    while (from < to) {
        uint32_t c = decode(b, &pre), run = 1, v = 0;
        if (c == 17) run = 4 + take(b, 4);
        else if (c == 18) run = 20 + take(b, 5);
        else {
            if (c == 19) run = 4 + take(b, 1), c = decode(b, &pre);
            if (c > 16) return 0;
            v = (len[from] + 17u - c) % 17u;
        }
        if (b->bad || run > to - from) return 0;
        while (run--) len[from++] = (uint8_t)v;
    }
    return 1;
}

qs_lzx *qs_lzx_new(uint32_t wb) {
    if (wb < 15 || wb > 21) return NULL;
    qs_lzx *x = (qs_lzx *)calloc(1, sizeof *x);
    if (!x) return NULL;
    x->size = 1u << wb;
    x->slots = wb == 21 ? 50 : wb == 20 ? 42 : 2 * wb;
    x->main_n = CHARS + 8 * x->slots;
    x->r[0] = x->r[1] = x->r[2] = 1;
    if (!(x->win = (uint8_t *)calloc(x->size, 1))) { free(x); return NULL; }
    return x;
}
void qs_lzx_free(qs_lzx *x) {
    if (x) free(x->win), free(x);
}

static void header(qs_lzx *x, bits *b) { /* of a block */
    x->type = take(b, 3), x->left = take(b, 24);
    if (x->type < 1 || x->type > 3 || x->left == 0) { b->bad = 1; return; }
    if (x->type == 3) {
        /* 1 to 16 bits up to the next 16-bit boundary; what follows are bytes */
        take(b, b->n % 16 ? b->n % 16 : 16);
        if (b->bad) return;
        b->p -= b->n / 8, b->n = 0, b->v = 0;
        if (b->end - b->p < 12) { b->bad = 1; return; }
        for (int i = 0; i < 3; i++, b->p += 4) x->r[i] = b->p[0] | (uint32_t)b->p[1] << 8 | (uint32_t)b->p[2] << 16 | (uint32_t)b->p[3] << 24;
        x->odd = (int)(x->left & 1);
        return;
    }
    if (x->type == 2) {
        uint8_t al[8];
        for (int i = 0; i < 8; i++) al[i] = (uint8_t)take(b, 3);
        if (!build(&x->aligned, al, 8)) b->bad = 1;
    }
    if (b->bad || !lengths(b, x->main_len, 0, CHARS) || !lengths(b, x->main_len, CHARS, x->main_n) || !lengths(b, x->len_len, 0, LENGTHS) ||
        !build(&x->main, x->main_len, x->main_n) || !build(&x->len, x->len_len, LENGTHS))
        b->bad = 1;
}

int qs_lzx_frame(qs_lzx *x, const uint8_t *in, uint32_t len, uint32_t n, const uint8_t **frame) {
    bits b = {in, in + len, 0, 0, 0};
    uint32_t start = x->pos, end = start + n;
    *frame = x->out;
    if (n == 0 || n > QS_CAB_FRAME || start % QS_CAB_FRAME) return 0; /* a short frame is the last one */
    if (!x->started) {
        x->started = 1;
        if (take(&b, 1)) x->e8 = take(&b, 16), x->e8 = x->e8 << 16 | take(&b, 16);
    }
    while (x->pos < end && !b.bad) {
        if (x->left == 0) {
            if (x->odd) { /* the bit stream starts again behind the padding byte */
                if (b.n || b.p == b.end) return 0;
                b.p++, x->odd = 0;
            }
            header(x, &b);
            if (b.bad) return 0;
        }
        uint32_t room = end - x->pos < x->left ? end - x->pos : x->left, stop = x->pos + room;
        if (x->type == 3) {
            if (b.n || (uint64_t)(b.end - b.p) < room) return 0;
            memcpy(x->win + x->pos, b.p, room);
            b.p += room, x->pos = stop, x->done += room, x->left -= room;
            continue;
        }
        while (x->pos < stop) {
            uint32_t s = decode(&b, &x->main);
            if (b.bad) return 0;
            if (s < CHARS) { x->win[x->pos++] = (uint8_t)s, x->done++; continue; }
            s -= CHARS;
            uint32_t ml = (s & 7) + 2, slot = s >> 3, off;
            if (ml == 9) ml += decode(&b, &x->len);
            if (slot < 3) {
                off = x->r[slot], x->r[slot] = x->r[0], x->r[0] = off;
            } else {
                uint32_t eb = slot < 4 ? 0 : slot < 36 ? slot / 2 - 1 : 17;
                uint32_t base = slot < 4 ? slot : slot < 36 ? (2 + (slot & 1)) << eb : (slot - 34) << 17;
                uint32_t v;
                if (x->type == 2 && eb >= 3) v = take(&b, eb - 3) << 3, v += decode(&b, &x->aligned);
                else v = take(&b, eb);
                off = base + v - 2;
                x->r[2] = x->r[1], x->r[1] = x->r[0], x->r[0] = off;
            }
            if (b.bad || off == 0 || off > x->done || off > x->size || ml > stop - x->pos) return 0;
            uint32_t from = (x->pos - off) & (x->size - 1);
            for (uint32_t i = 0; i < ml; i++) x->win[x->pos + i] = x->win[(from + i) & (x->size - 1)];
            x->pos += ml, x->done += ml;
        }
        x->left -= room;
    }
    if (b.bad) return 0;
    memcpy(x->out, x->win + start, n);
    x->pos &= x->size - 1;
    uint64_t at = x->done - n;
    if (x->e8 && at < 0x40000000u && n > 10) { /* [MS-PATCH] 2.2.2; arithmetic modulo 2^32 */
        uint8_t *o = x->out;
        int32_t size = (int32_t)x->e8;
        for (uint32_t i = 0; i < n - 10; i++) {
            if (o[i] != 0xE8) continue;
            int32_t cur = (int32_t)(at + i), v = (int32_t)(o[i + 1] | (uint32_t)o[i + 2] << 8 | (uint32_t)o[i + 3] << 16 | (uint32_t)o[i + 4] << 24);
            if (v >= -cur && v < size) {
                uint32_t d = v >= 0 ? (uint32_t)v - (uint32_t)cur : (uint32_t)v + (uint32_t)size;
                for (int k = 0; k < 4; k++) o[i + 1 + k] = (uint8_t)(d >> (8 * k));
            }
            i += 4;
        }
    }
    return 1;
}

/* ---- cabinet ---- */
int qs_cab_is(qs_buf f) { return f.len >= 36 && memcmp(f.ptr, "MSCF\0\0\0\0", 8) == 0; }

static uint32_t checksum(const uint8_t *p, uint32_t n, uint32_t c) { /* [MS-CAB] 3.1 */
    for (; n >= 4; n -= 4, p += 4) c ^= p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
    uint32_t v = 0;
    while (n--) v = v << 8 | *p++;
    return c ^ v;
}

typedef int (*sink)(void *ctx, uint64_t at, const uint8_t *p, uint32_t n); /* 0: enough */
/* Unpacks the folder whose record is at rec. 1: everything, or as much as the sink wanted; 0: damaged; -1: no memory.
 * *used: compressed bytes read. */
static int folder(qs_buf f, uint64_t rec, sink fn, void *ctx, uint64_t *used) {
    uint32_t reserve = r16(f, 30) & 4 ? f.ptr[39] : 0, blocks = r16(f, rec + 4), type = r16(f, rec + 6), m = type & 15;
    uint64_t p = r32(f, rec), at = 0;
    qs_lzx *x = NULL;
    uint8_t *win = NULL;
    uint32_t have = 0;
    int ok = 1;
    if (m == 3) {
        uint32_t wb = type >> 8 & 31;
        if (wb < 15 || wb > 21) return 0;
        if (!(x = qs_lzx_new(wb))) return -1;
    } else if (m == 1 && !(win = (uint8_t *)malloc(2 * QS_CAB_FRAME))) return -1;
    else if (m == 2 || m > 3) return 0;
    for (uint32_t i = 0; i < blocks; i++) {
        ok = 0;
        if (!qs_range_ok(f.len, p, 8ull + reserve)) break;
        uint32_t sum = r32(f, p), cb = r16(f, p + 4), un = r16(f, p + 6);
        const uint8_t *d = f.ptr + p + 8 + reserve, *o = d;
        if (!qs_range_ok(f.len, p + 8 + reserve, cb) || un == 0 || un > QS_CAB_FRAME) break; /* 0: goes on in the next cabinet */
        if (sum && checksum(f.ptr + p + 4, 4 + reserve, checksum(d, cb, 0)) != sum) break;
        if (m == 0 && cb != un) break;
        if (m == 1) {
            uint64_t got;
            if (cb < 2 || d[0] != 'C' || d[1] != 'K' || qs_inflate_after(d + 2, cb - 2, win, have, have + un, &got) != 1 || got != have + un) break;
            o = win + have;
        }
        if (m == 3 && !qs_lzx_frame(x, d, cb, un, &o)) break;
        ok = 1;
        *used += 8ull + reserve + cb;
        if (!fn(ctx, at, o, un)) break;
        if (m == 1) {
            have += un;
            if (have > QS_CAB_FRAME) memmove(win, win + have - QS_CAB_FRAME, QS_CAB_FRAME), have = QS_CAB_FRAME;
        }
        at += un, p += 8ull + reserve + cb;
    }
    qs_lzx_free(x), free(win);
    return ok;
}

#define HEAD QS_CARRIER_HEAD
typedef struct look { qs_zip *z; uint32_t *ord, n, i; uint8_t (*head)[HEAD]; uint16_t *got; uint64_t budget, end; } look;
static int look_at(void *ctx, uint64_t at, const uint8_t *p, uint32_t n) { /* the first bytes of every file */
    look *l = (look *)ctx;
    l->end = at + n;
    for (uint32_t i = l->i; i < l->n; i++) {
        const qs_zip_entry *t = &l->z->e[l->ord[i]];
        if (t->csize >= at + n) break;
        uint32_t want = t->usize < HEAD ? (uint32_t)t->usize : HEAD;
        while (l->got[i] < want && t->csize + l->got[i] >= at && t->csize + l->got[i] < at + n) l->head[i][l->got[i]] = p[t->csize + l->got[i] - at], l->got[i]++;
        if (l->got[i] == want && i == l->i) l->i++;
    }
    return l->end < l->budget;
}

static const qs_zip_entry *g_sort; /* one thread per worker process, one use at a time */
static int by_place(const void *a, const void *b) {
    const qs_zip_entry *x = &g_sort[*(const uint32_t *)a], *y = &g_sort[*(const uint32_t *)b];
    if (x->data_off != y->data_off) return x->data_off < y->data_off ? -1 : 1;
    return x->csize < y->csize ? -1 : x->csize > y->csize ? 1 : *(const uint32_t *)a < *(const uint32_t *)b ? -1 : 1;
}

qs_rc qs_cab_open(qs_buf f, int full, qs_zip *z) {
    memset(z, 0, sizeof *z);
    z->format = QS_AF_CAB, z->damaged = 1;
    if (!qs_cab_is(f)) return QS_RC_OK;
    uint32_t nf = r16(f, 26), n = r16(f, 28), flags = r16(f, 30), fr = 0;
    uint64_t p = 36, q = r32(f, 16);
    if (flags & 4) {
        if (f.len < 40) return QS_RC_OK;
        fr = f.ptr[38], p = 40ull + r16(f, 36);
    }
    for (uint32_t i = 0; i < ((flags & 1) + (flags >> 1 & 1)) * 2; i++) { /* names of the cabinets before and after */
        while (p < f.len && f.ptr[p]) p++;
        p++;
    }
    if (p > f.len || (uint64_t)nf * (8 + fr) > f.len - p) return QS_RC_OK;
    if (n && !(z->e = (qs_zip_entry *)calloc(n, sizeof *z->e))) return QS_RC_NO_MEMORY;
    z->damaged = 0;
    uint64_t total = 0, work = 0;
    for (; z->n < n; z->n++) {
        uint64_t e = q + 16;
        while (e < f.len && f.ptr[e] && e - q < 16 + 256) e++;
        if (e >= f.len || f.ptr[e]) { z->damaged = 1; break; }
        qs_zip_entry *t = &z->e[z->n];
        uint32_t k = r16(f, q + 8);
        t->usize = r32(f, q), t->csize = r32(f, q + 4), t->name_off = q + 16, t->name_len = (uint16_t)(e - q - 16);
        t->data_off = p + (uint64_t)k * (8 + fr);
        t->kind = k >= nf ? QS_ZK_UNREADABLE : t->usize == 0 ? QS_ZK_OTHER : QS_ZK_FILE; /* k >= 0xFFFD: parts in other cabinets */
        if (t->kind == QS_ZK_FILE && t->usize > QS_ZIP_MAX_MEMBER) t->kind = QS_ZK_UNREADABLE;
        q = e + 1;
    }
    if (!full || !z->n) return QS_RC_OK;
    look l = {z, (uint32_t *)malloc(z->n * sizeof(uint32_t)), 0, 0, calloc(z->n, HEAD), calloc(z->n, sizeof(uint16_t)), 0, 0};
    qs_rc rc = l.ord && l.head && l.got ? QS_RC_OK : QS_RC_NO_MEMORY;
    if (rc == QS_RC_OK) {
        uint32_t *all = l.ord, m = 0;
        uint64_t used = 0;
        for (uint32_t i = 0; i < z->n; i++)
            if (z->e[i].kind == QS_ZK_FILE) all[m++] = i;
        g_sort = z->e;
        if (m) qsort(all, m, sizeof *all, by_place);
        uint8_t (*head)[HEAD] = l.head;
        uint16_t *got = l.got;
        for (uint32_t a = 0, b; a < m && rc == QS_RC_OK; a = b) {
            for (b = a; b < m && z->e[all[b]].data_off == z->e[all[a]].data_off; b++) {}
            l.ord = all + a, l.n = b - a, l.i = 0, l.head = head + a, l.got = got + a, l.end = 0;
            l.budget = QS_ZIP_MAX_TOTAL - total;
            /* folders that share data add up to more than the file holds */
            int ok = used <= f.len && l.budget ? folder(f, z->e[all[a]].data_off, look_at, &l, &used) : 0;
            if (ok < 0) { rc = QS_RC_NO_MEMORY; break; }
            total += l.end;
            for (uint32_t i = a; i < b; i++) {
                qs_zip_entry *t = &z->e[all[i]];
                uint64_t last = t->csize + t->usize;
                t->kind = (uint8_t)(last > l.end ? QS_ZK_UNREADABLE : qs_zip_kind_of(head[i], got[i], t->usize, f.ptr + t->name_off, t->name_len));
                t->carries = (uint8_t)qs_carrier_may(head[i], got[i], t->usize);
                if (t->kind == QS_ZK_JAVA) t->kind = QS_ZK_UNREADABLE;
                if (t->kind != QS_ZK_FILE && t->kind != QS_ZK_ARCHIVE) continue;
                if (last > QS_CAB_MAX_WORK - work) t->kind = QS_ZK_UNREADABLE;
                else work += last;
            }
        }
        l.ord = all, l.head = head, l.got = got;
    }
    free(l.ord), free(l.head), free(l.got);
    for (uint32_t i = 0; i < z->n; i++) {
        qs_zip_entry *t = &z->e[i];
        if ((t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE) && z->files + z->archives == QS_ZIP_MAX_SCANNED) t->kind = QS_ZK_UNREADABLE;
        z->files += t->kind == QS_ZK_FILE, z->archives += t->kind == QS_ZK_ARCHIVE, z->dex += t->kind == QS_ZK_DEX, z->unreadable += t->kind == QS_ZK_UNREADABLE;
    }
    return rc;
}

typedef struct copy { uint8_t *out; uint64_t from, len, got; } copy;
static int copy_to(void *ctx, uint64_t at, const uint8_t *p, uint32_t n) {
    copy *c = (copy *)ctx;
    uint64_t want = c->from + c->got;
    if (want < at + n && c->got < c->len) {
        uint64_t k = at + n - want < c->len - c->got ? at + n - want : c->len - c->got;
        memcpy(c->out + c->got, p + (want - at), (size_t)k);
        c->got += k;
    }
    return c->got < c->len;
}
qs_rc qs_cab_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t *out) {
    const qs_zip_entry *t = &z->e[i];
    uint64_t used = 0;
    if (z->keep && z->block.id != t->data_off + 1) { /* the whole folder: the other members follow */
        copy a = {0};
        for (uint32_t k = 0; k < z->n; k++)
            if (z->e[k].data_off == t->data_off && z->e[k].kind != QS_ZK_UNREADABLE && z->e[k].csize + z->e[k].usize > a.len) a.len = z->e[k].csize + z->e[k].usize;
        free(z->block.p), memset(&z->block, 0, sizeof z->block);
        if (a.len <= QS_CAB_MAX_KEEP && (a.out = (uint8_t *)malloc((size_t)a.len + 1)) != NULL) {
            folder(f, t->data_off, copy_to, &a, &used); /* what comes before damaged data is good */
            z->block.p = a.out, z->block.n = a.got, z->block.id = t->data_off + 1;
        }
        used = 0;
    }
    if (z->block.id == t->data_off + 1 && qs_range_ok(z->block.n, t->csize, t->usize)) {
        memcpy(out, z->block.p + t->csize, (size_t)t->usize);
        return QS_RC_OK;
    }
    copy c = {out, t->csize, t->usize, 0};
    int ok = folder(f, t->data_off, copy_to, &c, &used);
    return ok < 0 ? QS_RC_NO_MEMORY : ok && c.got == c.len ? QS_RC_OK : QS_RC_BAD_ARG;
}
