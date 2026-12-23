/* Static UPX unpacking (SPEC D38): see upx.h. Every offset that comes from the file, or from the
 * decompressed data, is checked before use. */
#include "qs/upx.h"

#include <stdlib.h>
#include <string.h>

#define PACK_HEADER 32u
#define UPX_MAGIC 0x21585055u /* "UPX!" */
#define FMT_W32PE_I386 9u
#define FMT_W64PE_AMD64 36u
#define VERSION_EXACT 14u
#define SECT 40u

static uint32_t rd16(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t rd32be(const uint8_t *p) { return p[3] | (uint32_t)p[2] << 8 | (uint32_t)p[1] << 16 | (uint32_t)p[0] << 24; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static uint64_t rd64be(const uint8_t *p) { return (uint64_t)rd32be(p) << 32 | rd32be(p + 4); }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v), wr32(p + 4, (uint32_t)(v >> 32)); }

static uint32_t adler32(const uint8_t *p, uint32_t n) {
    uint32_t a = 1, b = 0;
    while (n) {
        uint32_t k = n < 5552u ? n : 5552u; /* largest run before a 32-bit sum can wrap */
        n -= k;
        while (k--) a += *p++, b += a;
        a %= 65521u, b %= 65521u;
    }
    return b << 16 | a;
}

/* ---- NRV2B / NRV2D / NRV2E, bit buffer of 32 (LE), 8 or 16 (LE) bits ---- */
typedef struct bits {
    const uint8_t *in;
    uint32_t len, pos, word, left, unit; /* unit: bytes per refill */
    int bad;
} bits;

static uint32_t bit(bits *b) {
    if (b->left == 0) {
        if (b->len - b->pos < b->unit) {
            b->bad = 1;
            return 1; /* 1 ends every code below, so the callers' loops stop */
        }
        b->word = 0;
        for (uint32_t i = 0; i < b->unit; i++) b->word |= (uint32_t)b->in[b->pos++] << (8 * i);
        b->left = b->unit * 8;
    }
    return b->word >> --b->left & 1u;
}

int qs_nrv_decode(uint32_t method, const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len) {
    if (method < 2 || method > 10) return -1;
    static const uint8_t units[3] = {4, 1, 2};
    uint32_t kind = (method - 2) / 3; /* 0 = 2B, 1 = 2D, 2 = 2E */
    bits b = {in, in_len, 0, 0, 0, units[(method - 2) % 3], 0};
    uint32_t n = 0, last = 1;
    for (;;) {
        while (bit(&b)) { /* literals */
            if (b.bad || b.pos >= in_len || n >= out_len) return -1;
            out[n++] = in[b.pos++];
        }
        uint32_t off = 1, len;
        for (;;) {
            off = off * 2 + bit(&b);
            if (b.bad || off > 0xFFFFFFu + 3u) return -1;
            if (bit(&b)) break;
            if (kind) off = (off - 1) * 2 + bit(&b);
        }
        if (off == 2) {
            off = last;
            len = bit(&b);
        } else {
            if (b.bad || b.pos >= in_len) return -1;
            off = (off - 3) * 256 + in[b.pos++];
            if (off == 0xFFFFFFFFu) break; /* end marker */
            if (kind) {
                len = ~off & 1u;
                off >>= 1;
            } else {
                len = bit(&b);
            }
            last = ++off;
        }
        if (kind == 2) {
            if (len) len = 1 + bit(&b);
            else if (bit(&b)) len = 3 + bit(&b);
            else {
                len = 1;
                do {
                    len = len * 2 + bit(&b);
                    if (b.bad || len >= out_len) return -1;
                } while (!bit(&b));
                len += 3;
            }
        } else {
            len = len * 2 + bit(&b);
            if (len == 0) {
                len = 1;
                do {
                    len = len * 2 + bit(&b);
                    if (b.bad || len >= out_len) return -1;
                } while (!bit(&b));
                len += 2;
            }
        }
        len += (off > (kind ? 0x500u : 0xD00u)) + 1u;
        if (b.bad || off > n || len > out_len - n) return -1;
        for (; len; len--, n++) out[n] = out[n - off]; /* may overlap: byte by byte */
    }
    return n == out_len && b.pos == in_len ? 0 : -1;
}

/* ---- LZMA (one block, no header beyond UPX's two property bytes) ---- */
typedef struct rc_dec {
    const uint8_t *in;
    uint32_t len, pos, range, code;
    int bad;
} rc_dec;

static void rc_norm(rc_dec *r) {
    if (r->range < 1u << 24) {
        uint32_t c = 0;
        if (r->pos < r->len) c = r->in[r->pos++];
        else r->bad = 1;
        r->range <<= 8;
        r->code = r->code << 8 | c;
    }
}

static uint32_t rc_bit(rc_dec *r, uint16_t *p) {
    rc_norm(r);
    uint32_t bound = (r->range >> 11) * *p;
    if (r->code < bound) {
        r->range = bound;
        *p = (uint16_t)(*p + ((2048 - *p) >> 5));
        return 0;
    }
    r->range -= bound;
    r->code -= bound;
    *p = (uint16_t)(*p - (*p >> 5));
    return 1;
}

static uint32_t rc_tree(rc_dec *r, uint16_t *p, uint32_t nbits) {
    uint32_t m = 1;
    for (uint32_t i = 0; i < nbits; i++) m = m * 2 + rc_bit(r, p + m);
    return m - (1u << nbits);
}

static uint32_t rc_rtree(rc_dec *r, uint16_t *p, uint32_t nbits) { /* least significant bit first */
    uint32_t m = 1, v = 0;
    for (uint32_t i = 0; i < nbits; i++) {
        uint32_t x = rc_bit(r, p + m);
        m = m * 2 + x;
        v |= x << i;
    }
    return v;
}

typedef struct len_dec {
    uint16_t choice[2], low[16][8], mid[16][8], high[256];
} len_dec;

typedef struct lzma_probs {
    uint16_t match[12][16], rep[12], rep0[12], rep1[12], rep2[12], rep0long[12][16];
    uint16_t slot[4][64], spec[10][64], align[16];
    len_dec len, replen;
} lzma_probs; /* only uint16_t members */

static uint32_t len_get(rc_dec *r, len_dec *l, uint32_t ps) {
    if (!rc_bit(r, &l->choice[0])) return rc_tree(r, l->low[ps], 3);
    if (!rc_bit(r, &l->choice[1])) return 8 + rc_tree(r, l->mid[ps], 3);
    return 16 + rc_tree(r, l->high, 8);
}

int qs_upx_lzma_decode(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len) {
    if (in_len < 7) return -1;
    uint32_t pb = in[0] & 7u, lp = in[1] >> 4, lc = in[1] & 15u;
    if (pb > 4 || lp > 4 || lc > 8 || (uint32_t)(in[0] >> 3) != lc + lp) return -1;
    uint32_t nlit = 0x300u << (lc + lp);
    lzma_probs *p = (lzma_probs *)malloc(sizeof *p);
    uint16_t *lit = (uint16_t *)malloc(nlit * sizeof *lit);
    if (!p || !lit) {
        free(p), free(lit);
        return -2;
    }
    for (size_t i = 0; i < sizeof *p / 2; i++) ((uint16_t *)p)[i] = 1024;
    for (uint32_t i = 0; i < nlit; i++) lit[i] = 1024;
    rc_dec r = {in, in_len, 7, 0xFFFFFFFFu, rd32be(in + 3), in[2] != 0};
    uint32_t n = 0, state = 0, rep[4] = {1, 1, 1, 1};
    while (n < out_len && !r.bad) {
        uint32_t ps = n & ((1u << pb) - 1), len;
        if (!rc_bit(&r, &p->match[state][ps])) {
            uint32_t prev = n ? out[n - 1] : 0, m = 1;
            uint16_t *q = lit + 0x300u * (((n & ((1u << lp) - 1)) << lc) + (prev >> (8 - lc)));
            if (state >= 7) { /* after a match: rep[0] <= n holds */
                uint32_t mb = out[n - rep[0]];
                while (m < 0x100) {
                    uint32_t want = mb >> 7 & 1u;
                    mb <<= 1;
                    uint32_t x = rc_bit(&r, q + ((1 + want) << 8) + m);
                    m = m * 2 + x;
                    if (x != want) break;
                }
            }
            while (m < 0x100) m = m * 2 + rc_bit(&r, q + m);
            out[n++] = (uint8_t)m;
            state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
            continue;
        }
        if (!rc_bit(&r, &p->rep[state])) {
            rep[3] = rep[2], rep[2] = rep[1], rep[1] = rep[0];
            len = len_get(&r, &p->len, ps);
            state = state < 7 ? 7 : 10;
            uint32_t d = rc_tree(&r, p->slot[len < 4 ? len : 3], 6);
            if (d >= 4) {
                uint32_t slot = d, nb = (slot >> 1) - 1;
                d = (2 | (slot & 1)) << nb;
                if (slot < 14) {
                    d += rc_rtree(&r, p->spec[slot - 4], nb);
                } else {
                    uint32_t v = 0;
                    for (uint32_t i = 0; i < nb - 4; i++) {
                        rc_norm(&r);
                        r.range >>= 1;
                        uint32_t x = r.code >= r.range;
                        if (x) r.code -= r.range;
                        v = v * 2 + x;
                    }
                    d += v << 4;
                    d += rc_rtree(&r, p->align, 4);
                }
            }
            if (d == 0xFFFFFFFFu) break; /* end marker */
            rep[0] = d + 1;
        } else {
            if (n == 0) { r.bad = 1; break; }
            if (!rc_bit(&r, &p->rep0[state])) {
                if (!rc_bit(&r, &p->rep0long[state][ps])) {
                    if (rep[0] > n) { r.bad = 1; break; }
                    out[n] = out[n - rep[0]];
                    n++;
                    state = state < 7 ? 9 : 11;
                    continue;
                }
            } else {
                uint32_t d;
                if (!rc_bit(&r, &p->rep1[state])) d = rep[1];
                else {
                    if (!rc_bit(&r, &p->rep2[state])) d = rep[2];
                    else d = rep[3], rep[3] = rep[2];
                    rep[2] = rep[1];
                }
                rep[1] = rep[0];
                rep[0] = d;
            }
            len = len_get(&r, &p->replen, ps);
            state = state < 7 ? 8 : 11;
        }
        len += 2;
        if (rep[0] > n || len > out_len - n) { r.bad = 1; break; }
        for (; len; len--, n++) out[n] = out[n - rep[0]];
    }
    free(p), free(lit);
    return !r.bad && n == out_len ? 0 : -1;
}

/* ---- call/jump filters: UPX stores branch targets instead of distances ---- */
static int filter_known(uint32_t f) {
    return f == 0 || (f >= 0x11 && f <= 0x16) || (f >= 0x24 && f <= 0x26) || f == 0x36 || f == 0x46 || f == 0x49;
}

void qs_upx_unfilter(uint32_t filter, uint8_t cto, uint32_t add, uint8_t *b, uint32_t len) {
    if (filter == 0 || !filter_known(filter) || len < 6) return;
    uint32_t low = filter & 15u;
    int marked = filter >= 0x24, swapped = filter >= 0x14, jcc = filter == 0x49;
    int e8 = filter >= 0x36 || low == 1 || low == 3 || low == 4 || low == 6;
    int e9 = filter >= 0x36 || low == 2 || low == 3 || low == 5 || low == 6;
    uint32_t after = 0; /* first byte after the last operand changed */
    for (uint32_t i = 0; i < len - 5; i++) {
        int hit = (e8 && b[i] == 0xE8) || (e9 && b[i] == 0xE9) ||
                  (jcc && i && i != after && b[i - 1] == 0x0F && (b[i] & 0xF0) == 0x80);
        if (!hit || (marked && b[i + 1] != cto)) continue;
        uint32_t v = swapped ? rd32be(b + i + 1) : rd32(b + i + 1);
        wr32(b + i + 1, v - (i + 1) - add - (marked ? (uint32_t)cto << 24 : 0));
        i += 4;
        after = i + 1;
    }
}

/* ---- rebuilding the original file ---- */
typedef struct ctx {
    qs_buf f;
    const qs_pe *pe;
    qs_upx *u;
    uint8_t *o;      /* decompressed data: the original image from RVA rvamin */
    uint32_t n;      /* its length (u_len) */
    uint32_t rvamin;
    uint32_t x;      /* cursor in the stored extra information */
    uint8_t *oh;     /* original "PE\0\0" header, in our own copy */
    uint32_t oh_len; /* 248 (PE32) or 264 (PE32+) */
    int is64;
} ctx;

static int in_o(const ctx *c, uint64_t off, uint64_t n) { return off <= c->n && n <= c->n - off; }
static uint8_t *dir(const ctx *c, uint32_t i) { return c->oh + c->oh_len - 128 + 8 * i; }

/* The original image's bytes at an RVA, or NULL. */
static uint8_t *at_rva(const ctx *c, uint32_t rva, uint64_t n) {
    return rva >= c->rvamin && in_o(c, rva - c->rvamin, n) ? c->o + (rva - c->rvamin) : NULL;
}

/* NUL-terminated string in [p, end): its length, or UINT32_MAX. */
static uint32_t zlen(const uint8_t *p, const uint8_t *end) {
    const uint8_t *z = p < end ? (const uint8_t *)memchr(p, 0, (size_t)(end - p)) : NULL;
    return z ? (uint32_t)(z - p) : UINT32_MAX;
}

static int imports(ctx *c) {
    uint32_t drva = rd32(dir(c, QS_PE_DIR_IMPORT)), dsz = rd32(dir(c, QS_PE_DIR_IMPORT) + 4);
    if (drva == 0 || dsz <= 20) return 0;
    if (!in_o(c, c->x, 8)) return -1;
    uint32_t p = rd32(c->o + c->x), names = rd32(c->o + c->x + 4), w = c->is64 ? 8 : 4;
    c->x += 8;
    uint64_t foff;
    uint32_t avail;
    int zf;
    /* DLL names and by-ordinal thunks are kept in the packed file's own import section */
    if (qs_pe_rva_avail(c->pe, c->pe->dirs[QS_PE_DIR_IMPORT].va, &foff, &avail, &zf) != QS_RC_OK) return -1;
    const uint8_t *imp = c->f.ptr + foff, *end = c->o + c->n;
    if (!in_o(c, p, 4)) return -1;

    uint32_t dll_bytes = 0;
    for (uint32_t q = p; in_o(c, q, 4) && rd32(c->o + q) && names;) { /* size of all DLL names */
        uint32_t s = rd32(c->o + q), l = s < avail ? zlen(imp + s, imp + avail) : UINT32_MAX;
        if (l == UINT32_MAX || l > c->n - dll_bytes - 1) return -1;
        dll_bytes += l + 1;
        q += 8;
        for (;;) {
            if (!in_o(c, q, 1)) return -1;
            uint8_t k = c->o[q];
            if (k == 0) break;
            if (k == 1) {
                uint32_t m = zlen(c->o + q + 1, end);
                if (m == UINT32_MAX) return -1;
                q += m + 2;
            } else {
                q += k == 0xFF ? 3 : 5;
            }
        }
        q++;
    }
    dll_bytes = (dll_bytes + 1) & ~1u;
    /* write cursors as offsets into o; the compact table is read from a copy, because the names
       written back may overlap it only in a hostile file */
    uint64_t dn = names, fn = (uint64_t)names + dll_bytes, fn0 = fn;
    if (names) {
        if (names < c->rvamin) return -1;
        dn -= c->rvamin, fn -= c->rvamin, fn0 -= c->rvamin;
    }
    uint32_t tl = c->n - p;
    uint8_t *t = (uint8_t *)malloc(tl);
    if (!t) return -2;
    memcpy(t, c->o + p, tl);
    int rc = -1;
    uint32_t q = 0, desc = drva;
    for (;;) {
        if (tl - q < 4) goto out;
        uint32_t s = rd32(t + q);
        if (s == 0) break;
        uint32_t l = s < avail ? zlen(imp + s, imp + avail) : UINT32_MAX;
        uint8_t *d = at_rva(c, desc, 20);
        if (l == UINT32_MAX || !d || tl - q < 9) goto out;
        uint32_t iat = rd32(t + q + 4) + c->rvamin;
        if (names) {
            if (!in_o(c, dn, (uint64_t)l + 1)) goto out;
            memcpy(c->o + dn, imp + s, l + 1);
            wr32(d + 12, (uint32_t)dn + c->rvamin);
            dn += l + 1;
        } else {
            uint8_t *nm = at_rva(c, rd32(d + 12), (uint64_t)l + 1);
            if (!nm) goto out;
            memcpy(nm, imp + s, l + 1);
        }
        wr32(d + 16, iat);
        for (q += 8;; iat += w) {
            uint8_t *th = at_rva(c, iat, w);
            if (q >= tl || !th) goto out;
            uint8_t k = t[q];
            uint64_t v;
            if (k == 0) {
                memset(th, 0, w);
                q++;
                break;
            }
            if (k == 1) {
                uint32_t m = zlen(t + q + 1, t + tl);
                if (m == UINT32_MAX) goto out;
                if (names) {
                    if ((fn - fn0) & 1) fn--;
                    if (!in_o(c, fn, (uint64_t)m + 3)) goto out;
                    memcpy(c->o + fn + 2, t + q + 1, m + 1);
                    v = fn + c->rvamin;
                    if (c->is64) wr64(th, v);
                    else wr32(th, (uint32_t)v);
                    fn += (uint64_t)m + 3;
                } else {
                    uint8_t *nm = at_rva(c, rd32(th), (uint64_t)m + 3);
                    if (!nm) goto out;
                    memcpy(nm + 2, t + q + 1, m + 1);
                }
                q += m + 2;
                continue;
            }
            if (k == 0xFF) {
                if (tl - q < 3) goto out;
                v = rd16(t + q + 1) + (c->is64 ? UINT64_C(1) << 63 : UINT64_C(1) << 31);
                q += 3;
            } else {
                if (tl - q < 5) goto out;
                uint32_t s2 = rd32(t + q + 1);
                if (s2 >= avail || avail - s2 < w) goto out;
                v = c->is64 ? rd64(imp + s2) : rd32(imp + s2);
                q += 5;
            }
            if (c->is64) wr64(th, v);
            else wr32(th, (uint32_t)v);
        }
        desc += 20;
    }
    rc = 0;
out:
    free(t);
    return rc;
}

/* Relocations: a list of distances; each target was stored big-endian and relative to rvamin. */
static int relocs(ctx *c, int exact) {
    uint8_t *d = dir(c, 5);
    uint32_t rva = rd32(d), sz = rd32(d + 4);
    if (!rva || !sz || (rd16(c->oh + 22) & 1u)) return 0; /* IMAGE_FILE_RELOCS_STRIPPED */
    if (sz == 8) {
        uint8_t *p = at_rva(c, rva, 8);
        if (!p) return -1;
        wr32(p, 0), wr32(p + 4, 8);
        return 0;
    }
    if (!in_o(c, c->x, 5)) return -1;
    uint32_t p = rd32(c->o + c->x), pc = (uint32_t)-4, w = c->is64 ? 8 : 4;
    uint8_t big = c->o[c->x + 4];
    c->x += 5;
    if (big & 6) return -3; /* 16-bit relocations: not found in x86/x64 programs */
    if (p >= c->n) return -1;
    uint32_t tl = c->n - p, q = 0;
    uint8_t *t = (uint8_t *)malloc(tl);
    if (!t) return -2;
    memcpy(t, c->o + p, tl);
    uint64_t base = (c->is64 ? rd64(c->oh + 48) : rd32(c->oh + 52)) + c->rvamin;
    uint32_t cap = sz, used = 0, block = 0, page = 0; /* new table: never longer than the space it had */
    uint8_t *nt = at_rva(c, rva, sz), *tab = nt && !exact ? (uint8_t *)calloc(1, (size_t)cap + 4) : NULL;
    int rc = -1;
    if (!exact && !tab) {
        rc = nt ? -2 : -1;
        goto out;
    }
    for (;;) {
        if (q >= tl) goto out;
        uint32_t k = t[q++];
        if (k == 0) break;
        if (k >= 0xF0) {
            if (tl - q < 2) goto out;
            k = (k & 15u) << 16 | rd16(t + q);
            q += 2;
            if (k == 0) {
                if (tl - q < 4) goto out;
                k = rd32(t + q);
                q += 4;
            }
        }
        if (k < 4 || k > 0x7FFFFFFFu) goto out;
        uint64_t np = (uint64_t)(uint32_t)(pc + 4) + (k - 4);
        if (!in_o(c, np, w)) goto out;
        pc = (uint32_t)np;
        if (c->is64) wr64(c->o + pc, rd64be(c->o + pc) + base);
        else wr32(c->o + pc, rd32be(c->o + pc) + (uint32_t)base);
        if (exact) continue;
        uint32_t r = pc + c->rvamin;
        if (used == 0 || (r & ~0xFFFu) != page) {
            used = (used + 3) & ~3u;
            if (cap < 8 || used > cap - 8) goto out;
            block = used, page = r & ~0xFFFu;
            wr32(tab + block, page);
            used += 8;
        }
        if (cap - used < 2) goto out;
        uint32_t e = (c->is64 ? 10u : 3u) << 12 | (r & 0xFFFu); /* DIR64 : HIGHLOW */
        tab[used] = (uint8_t)e, tab[used + 1] = (uint8_t)(e >> 8);
        used += 2;
        wr32(tab + block + 4, ((used + 3) & ~3u) - block);
    }
    if (!exact) {
        used = (used + 3) & ~3u;
        if (used > cap) goto out;
        memcpy(nt, tab, used);
        wr32(d + 4, used);
    }
    rc = 0;
out:
    free(tab);
    free(t);
    return rc;
}

/* A DLL's export directory is kept uncompressed in the packed file: write it back at its RVA. */
static int exports(ctx *c) {
    uint32_t rva = rd32(dir(c, 0)), sz = rd32(dir(c, 0) + 4), prva = c->pe->dirs[0].va, psz = c->pe->dirs[0].size;
    if (sz == 0 || rva == prva) return 0;
    uint64_t foff;
    if (psz < 40 || qs_pe_rva_span(c->pe, prva, psz, &foff) != QS_RC_OK) return -1;
    const uint8_t *s = c->f.ptr + foff, *end = s + psz;
    uint32_t nf = rd32(s + 20), nn = rd32(s + 24);
    uint8_t *d = at_rva(c, rva, sz);
    if (!d || nf > psz / 4 || nn > psz / 4) return -1;
    uint32_t src[3] = {rd32(s + 28), rd32(s + 32), rd32(s + 36)}, bytes[3] = {nf * 4, nn * 4, nn * 2}, at = 40, dst[3];
    if (sz < 40) return -1;
    memcpy(d, s, 40);
    for (int i = 0; i < 3; i++) {
        uint32_t o = src[i] - prva;
        if (bytes[i] && (o > psz || bytes[i] > psz - o)) return -1;
        if (bytes[i] > sz - at) return -1;
        if (bytes[i]) memcpy(d + at, s + o, bytes[i]);
        dst[i] = at;
        wr32(d + 28 + 4 * i, rva + at);
        at += bytes[i];
    }
    for (uint32_t i = 0; i < 1 + nn + nf; i++) { /* the DLL's name, the export names, the forwarders */
        uint8_t *slot = i == 0 ? d + 12 : i <= nn ? d + dst[1] + 4 * (i - 1) : d + dst[0] + 4 * (i - 1 - nn);
        uint32_t o = rd32(slot) - prva;
        if (o >= psz) {
            if (i > nn) continue; /* an ordinary function address */
            return -1;
        }
        uint32_t l = zlen(s + o, end);
        if (l == UINT32_MAX || l >= sz - at) return -1;
        memcpy(d + at, s + o, l + 1);
        wr32(slot, rva + at);
        at += l + 1;
    }
    return 0;
}

/* Icons, version and manifest resources stay uncompressed in the packed file's last section, each
 * preceded by its original RVA. Their bytes go back; the resource directory is not rebuilt. */
static int resources(ctx *c) {
    uint32_t prva = c->pe->dirs[2].va;
    if (rd32(dir(c, 2) + 4) == 0 || c->pe->dirs[2].size == 0) return 0;
    uint64_t foff;
    uint32_t avail;
    int zf;
    if (qs_pe_rva_avail(c->pe, prva, &foff, &avail, &zf) != QS_RC_OK) return -1;
    const uint8_t *r = c->f.ptr + foff;
    uint32_t stack[3], idx[3], depth = 0, budget = 200000;
    stack[0] = 0, idx[0] = 0;
    for (;;) {
        uint32_t t = stack[depth], i = idx[depth]++;
        if (budget-- == 0 || t > avail || avail - t < 16) return -1;
        uint32_t cnt = rd16(r + t + 12) + rd16(r + t + 14);
        if (i >= cnt) {
            if (depth-- == 0) return 0;
            continue;
        }
        if ((avail - t - 16) / 8 <= i) return -1;
        uint32_t child = rd32(r + t + 16 + 8 * i + 4) & 0x7FFFFFFFu;
        if (depth < 2) {
            stack[++depth] = child, idx[depth] = 0;
            continue;
        }
        if (child > avail || avail - child < 16) return -1;
        uint32_t rva = rd32(r + child), len = rd32(r + child + 4);
        if (rva <= prva) continue; /* compressed with the rest: already in place */
        if (rva - prva > avail || rva - prva < 4 || len > avail - (rva - prva)) return -1;
        uint8_t *d = at_rva(c, rd32(r + (rva - prva) - 4), len);
        if (!d) return -1;
        memcpy(d, r + (rva - prva), len);
    }
}

static qs_upx_status map_rc(int rc) { return rc == -3 ? QS_UPX_UNSUPPORTED : QS_UPX_BAD_LAYOUT; }

static uint64_t align_up(uint64_t v, uint32_t a) { return a ? (v + a - 1) / a * a : v; }

/* The bytes are WIN_CERTIFICATE entries (PKCS#7, 8-byte aligned; docs/sources.md section 4) to the end,
 * apart from zero padding. */
static int only_certificates(const uint8_t *p, uint64_t n) {
    uint64_t at = 0, found = 0;
    while (n - at >= 9 && rd32(p + at) != 0) {
        uint32_t len = rd32(p + at), rev = rd16(p + at + 4);
        if (len < 9 || len > n - at || (rev != 0x200 && rev != 0x100) || rd16(p + at + 6) != 2 || p[at + 8] != 0x30) return 0;
        uint64_t next = at + (((uint64_t)len + 7) & ~UINT64_C(7));
        for (uint64_t i = at + len; i < next && i < n; i++)
            if (p[i]) return 0;
        at = next < n ? next : n;
        found = 1;
    }
    for (; at < n; at++)
        if (p[at]) return 0;
    return found != 0;
}

static qs_rc rebuild(ctx *c, uint64_t max_image) {
    qs_upx *u = c->u;
    const qs_pe *pe = c->pe;
    int exact = u->version == VERSION_EXACT;
    uint32_t gap = 0, flags = 0, tail = exact ? 12 : 4;
    u->status = QS_UPX_BAD_LAYOUT;
    if (c->n < tail) return QS_RC_OK;
    if (exact) {
        flags = rd32(c->o + c->n - 12), gap = rd32(c->o + c->n - 8);
        if (flags & ~3u) {
            u->status = QS_UPX_UNSUPPORTED;
            return QS_RC_OK;
        }
        if (gap > c->n - tail) return QS_RC_OK;
    }
    c->x = rd32(c->o + c->n - 4);
    c->oh_len = c->is64 ? 264 : 248;
    if (!in_o(c, c->x, c->oh_len)) return QS_RC_OK;
    uint8_t hdr[264 + SECT * QS_PE_MAX_SECTIONS];
    memcpy(hdr, c->o + c->x, c->oh_len);
    c->oh = hdr;
    c->x += c->oh_len;
    uint32_t ns = rd16(hdr + 6), opt = rd16(hdr + 20), falign = rd32(hdr + 60);
    if (memcmp(hdr, "PE\0\0", 4) != 0 || rd16(hdr + 4) != pe->machine || rd16(hdr + 24) != pe->magic ||
        opt != c->oh_len - 24 || ns == 0 || ns > QS_PE_MAX_SECTIONS || !in_o(c, c->x, (uint64_t)ns * SECT))
        return QS_RC_OK;
    uint8_t *sh = hdr + c->oh_len;
    memcpy(sh, c->o + c->x, (size_t)ns * SECT);
    c->x += ns * SECT;
    c->rvamin = rd32(sh + 12);

    if (u->filter) {
        uint32_t cb = rd32(hdr + 44), cs = rd32(hdr + 28);
        if (exact && cb == 0) cb = c->rvamin;
        if (!at_rva(c, cb, cs)) return QS_RC_OK;
        qs_upx_unfilter(u->filter, (uint8_t)c->f.ptr[u->header_off + 29], cb - c->rvamin, c->o + (cb - c->rvamin), cs);
    }
    int rc = 0;
    if (!exact && (pe->characteristics & 1u)) { /* relocations stripped while packing */
        hdr[22] |= 1;
        memset(dir(c, 5), 0, 8);
    }
    if (!exact) rc = imports(c);
    else if (flags & 2u) c->x += 8;
    if (rc == 0 && (!exact || (flags & 1u))) rc = relocs(c, exact);
    if (rc == 0 && !exact) rc = exports(c);
    if (rc == 0 && !exact) rc = resources(c);
    if (rc == -2) return QS_RC_NO_MEMORY;
    if (rc != 0) {
        u->status = map_rc(rc);
        return QS_RC_OK;
    }
    if (!exact) {
        memset(dir(c, 11), 0, 16); /* bound imports, IAT */
        wr32(hdr + 84, (uint32_t)align_up((uint64_t)pe->e_lfanew + c->oh_len + ns * SECT, falign));
        wr32(hdr + 88, 0); /* CheckSum */
    }

    /* layout of the rebuilt file */
    uint64_t hend = (uint64_t)pe->e_lfanew + c->oh_len + (uint64_t)ns * SECT, end = hend, first = UINT64_MAX;
    for (uint32_t i = 0; i < ns; i++) {
        uint32_t raw = rd32(sh + SECT * i + 20), size = rd32(sh + SECT * i + 16), va = rd32(sh + SECT * i + 12);
        if (raw == 0) continue;
        if (raw < hend || !at_rva(c, va, size)) return QS_RC_OK;
        uint64_t e = exact ? (uint64_t)raw + size : raw + align_up(size, falign);
        if (e > end) end = e;
        if (raw < first) first = raw;
    }
    const qs_pe_section *ls = &pe->sections[pe->num_sections - 1];
    uint64_t ov = align_up((uint64_t)ls->raw_ptr + ls->raw_size, pe->file_alignment), flen = c->f.len;
    if (ov > flen) ov = flen;
    /* The packed file's own signature signs the packed file: it is neither copied (it would look like
       program data) nor referenced. */
    uint64_t s0 = pe->dirs[QS_PE_DIR_SECURITY].va, s1 = s0 + pe->dirs[QS_PE_DIR_SECURITY].size;
    if (s0 == s1 || s0 < ov || s1 > flen) s0 = s1 = flen;
    else u->dropped_signature = 1;
    if (!exact || u->dropped_signature) memset(dir(c, QS_PE_DIR_SECURITY), 0, 8);
    if (!exact && !u->dropped_signature && only_certificates(c->f.ptr + ov, flen - ov) && end <= UINT32_MAX) {
        /* a signed program packed with --force: UPX clears the directory but keeps the table as an
           overlay. Point the directory at it again, or signing data would be read as program data. */
        wr32(dir(c, QS_PE_DIR_SECURITY), (uint32_t)end);
        wr32(dir(c, QS_PE_DIR_SECURITY) + 4, (uint32_t)(flen - ov));
    }
    uint64_t total = end + (s0 - ov) + (flen - s1);
    if (first == UINT64_MAX || end > max_image || total > max_image) {
        if (first != UINT64_MAX) u->status = QS_UPX_TOO_LARGE;
        return QS_RC_OK;
    }
    uint8_t *im = (uint8_t *)calloc(1, (size_t)total);
    if (!im) return QS_RC_NO_MEMORY;
    memcpy(im, c->f.ptr, pe->e_lfanew); /* the DOS header and stub stay in the packed file */
    memcpy(im + pe->e_lfanew, hdr, c->oh_len + (size_t)ns * SECT);
    if (exact) { /* bytes between sections, stored in file order */
        uint64_t at = hend, g = c->n - tail - gap;
        for (uint32_t k = 0; k < ns; k++) {
            uint64_t next = UINT64_MAX, nend = 0;
            for (uint32_t i = 0; i < ns; i++) {
                uint64_t raw = rd32(sh + SECT * i + 20);
                if (raw >= at && raw < next && rd32(sh + SECT * i + 16)) next = raw, nend = raw + rd32(sh + SECT * i + 16);
            }
            if (next == UINT64_MAX) break;
            uint64_t len = next - at;
            if (len > c->n - tail - g) {
                free(im);
                return QS_RC_OK;
            }
            memcpy(im + at, c->o + g, (size_t)len);
            g += len, at = nend;
        }
    }
    for (uint32_t i = 0; i < ns; i++) {
        uint32_t raw = rd32(sh + SECT * i + 20), size = rd32(sh + SECT * i + 16);
        if (raw && size) memcpy(im + raw, at_rva(c, rd32(sh + SECT * i + 12), size), size);
    }
    memcpy(im + end, c->f.ptr + ov, (size_t)(s0 - ov));
    memcpy(im + end + (s0 - ov), c->f.ptr + s1, (size_t)(flen - s1));
    u->image = im;
    u->image_len = total;
    u->status = QS_UPX_OK;
    return QS_RC_OK;
}

static qs_rc unpack(qs_buf f, const qs_pe *pe, uint64_t max_image, int verify, qs_upx *u) {
    if (u == NULL) return QS_RC_BAD_ARG;
    memset(u, 0, sizeof *u);
    if (pe == NULL || f.ptr == NULL) return QS_RC_BAD_ARG;
    if (max_image == 0 || max_image > QS_UPX_MAX_IMAGE) max_image = QS_UPX_MAX_IMAGE;
    if (pe->outcome != QS_PE_VALID || pe->num_sections < 2) return QS_RC_OK;

    /* the pack header lies near the start of the second section's data; section names are not
       required, so a file whose sections were renamed is still recognised */
    uint64_t at = pe->sections[1].raw_ptr, end;
    if (at < 64 || at > f.len) return QS_RC_OK;
    at -= 64;
    end = f.len - at < 1024 ? f.len : at + 1024;
    const uint8_t *h = NULL;
    for (; end - at >= PACK_HEADER; at++) {
        if (rd32(f.ptr + at) != UPX_MAGIC) continue;
        uint32_t sum = 0;
        for (uint32_t i = 4; i < 31; i++) sum += f.ptr[at + i];
        if (sum % 251 == f.ptr[at + 31]) {
            h = f.ptr + at;
            break;
        }
    }
    if (h == NULL) return QS_RC_OK;
    u->header_off = at;
    u->version = h[4], u->format = h[5], u->method = h[6], u->filter = h[28];
    u->u_len = rd32(h + 16), u->c_len = rd32(h + 20);
    int is64 = !qs_pe_is32(pe);
    u->status = QS_UPX_UNSUPPORTED;
    if (u->version < 12 || u->version > VERSION_EXACT || u->format != (is64 ? FMT_W64PE_AMD64 : FMT_W32PE_I386) ||
        !filter_known(u->filter) || !((u->method >= 2 && u->method <= 10) || u->method == 14))
        return QS_RC_OK;
    u->status = QS_UPX_BAD_DATA;
    const uint8_t *in = h + PACK_HEADER;
    if (u->c_len == 0 || u->c_len > f.len - at - PACK_HEADER || u->u_len < u->c_len) return QS_RC_OK;
    if (u->u_len > max_image) {
        u->status = QS_UPX_TOO_LARGE;
        return QS_RC_OK;
    }
    if (verify && adler32(in, u->c_len) != rd32(h + 12)) {
        u->status = QS_UPX_BAD_CHECKSUM;
        return QS_RC_OK;
    }
    ctx c;
    memset(&c, 0, sizeof c);
    c.f = f, c.pe = pe, c.u = u, c.n = u->u_len, c.is64 = is64;
    c.o = (uint8_t *)calloc(1, u->u_len);
    if (c.o == NULL) return QS_RC_NO_MEMORY;
    int d = u->method == 14 ? qs_upx_lzma_decode(in, u->c_len, c.o, c.n) : qs_nrv_decode(u->method, in, u->c_len, c.o, c.n);
    qs_rc rc = d == -2 ? QS_RC_NO_MEMORY : QS_RC_OK;
    if (d == 0) {
        if (verify && adler32(c.o, c.n) != rd32(h + 8)) u->status = QS_UPX_BAD_CHECKSUM;
        else rc = rebuild(&c, max_image);
    }
    free(c.o);
    return rc;
}

qs_rc qs_upx_unpack(qs_buf file, const qs_pe *pe, uint64_t max_image, qs_upx *out) {
    return unpack(file, pe, max_image, 1, out);
}
qs_rc qs_upx_unpack_unverified(qs_buf file, const qs_pe *pe, uint64_t max_image, qs_upx *out) {
    return unpack(file, pe, max_image, 0, out);
}

void qs_upx_free(qs_upx *u) {
    if (u == NULL) return;
    free(u->image);
    memset(u, 0, sizeof *u);
}

const char *qs_upx_status_name(uint32_t s) {
    static const char *const n[] = {"NOT_UPX",    "OK",          "BAD_CHECKSUM", "BAD_DATA",
                                    "BAD_LAYOUT", "UNSUPPORTED", "TOO_LARGE"};
    return s < QS_UPX_STATUS_COUNT_ ? n[s] : "?";
}

const char *qs_upx_method_name(uint32_t m) {
    static const char *const n[] = {"NRV2B", "NRV2D", "NRV2E"};
    return m >= 2 && m <= 10 ? n[(m - 2) / 3] : m == 14 ? "LZMA" : "?";
}
