/* Decompressors (SPEC D73); contract and sources: include/qs/streams.h. */
#include "qs/streams.h"
#include "qs/hash.h"
#include "qs/zip.h"

#include <stdlib.h>
#include <string.h>

#ifdef QS_FUZZING /* a fuzzer cannot make checksums right: it gets past them to the code behind */
#define DIFFER(a, b) ((void)(a), (void)(b), 0)
#else
#define DIFFER(a, b) ((a) != (b))
#endif

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24); }
static uint32_t high_bit(uint32_t v) { /* v > 0 */
    uint32_t r = 0;
    while (v >>= 1) r++;
    return r;
}

int qs_sink_room(qs_sink *o, uint64_t k) {
    uint64_t left = o->max - o->n;
    if (k > left) k = left;
    if (o->cap - o->n >= k) return 1;
    uint64_t c = o->cap < 65536 ? 65536 : o->cap * 2;
    if (c < o->n + k) c = o->n + k;
    if (c > o->max) c = o->max;
    uint8_t *q = (uint8_t *)realloc(o->p, (size_t)c);
    if (q == NULL) return 0;
    o->p = q, o->cap = c;
    return 1;
}

/* ---- checksums ---- */
uint64_t qs_crc64(const uint8_t *p, uint64_t n) { /* xz format 6; bit-reversed polynomial */
    uint64_t t[256], c = ~UINT64_C(0);
    for (uint32_t i = 0; i < 256; i++) {
        uint64_t v = i;
        for (int k = 0; k < 8; k++) v = v >> 1 ^ (v & 1 ? UINT64_C(0xC96C5795D7870F42) : 0);
        t[i] = v;
    }
    for (uint64_t i = 0; i < n; i++) c = c >> 8 ^ t[(c ^ p[i]) & 255];
    return ~c;
}

#define XP1 UINT64_C(0x9E3779B185EBCA87)
#define XP2 UINT64_C(0xC2B2AE3D27D4EB4F)
#define XP3 UINT64_C(0x165667B19E3779F9)
#define XP4 UINT64_C(0x85EBCA77C2B2AE63)
#define XP5 UINT64_C(0x27D4EB2F165667C5)
static uint64_t rol(uint64_t v, int k) { return v << k | v >> (64 - k); }
static uint64_t xround(uint64_t a, uint64_t lane) { return rol(a + lane * XP2, 31) * XP1; }
uint64_t qs_xxh64(const uint8_t *p, uint64_t n) {
    uint64_t left = n, a = XP5;
    if (n >= 32) {
        uint64_t v[4] = {XP1 + XP2, XP2, 0, 0 - XP1};
        for (; left >= 32; left -= 32, p += 32)
            for (int i = 0; i < 4; i++) v[i] = xround(v[i], rd64(p + 8 * i));
        a = rol(v[0], 1) + rol(v[1], 7) + rol(v[2], 12) + rol(v[3], 18);
        for (int i = 0; i < 4; i++) a = (a ^ xround(0, v[i])) * XP1 + XP4;
    }
    a += n;
    for (; left >= 8; left -= 8, p += 8) a = rol(a ^ xround(0, rd64(p)), 27) * XP1 + XP4;
    if (left >= 4) a = rol(a ^ rd32(p) * XP1, 23) * XP2 + XP3, left -= 4, p += 4;
    for (; left; left--, p++) a = rol(a ^ *p * XP5, 11) * XP1;
    a = (a ^ a >> 33) * XP2;
    a = (a ^ a >> 29) * XP3;
    return a ^ a >> 32;
}

/* ---- LZMA ---- */
typedef struct lz_len { uint16_t choice[2], low[16][8], mid[16][8], high[256]; } lz_len;
typedef struct lz_probs {
    uint16_t match[12][16], rep[12], rep0[12], rep1[12], rep2[12], rep0long[12][16];
    uint16_t slot[4][64], spec[10][64], align[16];
    lz_len len, replen;
} lz_probs; /* only uint16_t members */
typedef struct lz {
    uint32_t range, code, state, rep[4], lc, lp, pb, nlit;
    uint16_t *lit;
    lz_probs p;
} lz;

static void lz_reset(lz *z) {
    for (size_t i = 0; i < sizeof z->p / 2; i++) ((uint16_t *)&z->p)[i] = 1024;
    for (uint32_t i = 0; i < 0x300u << (z->lc + z->lp); i++) z->lit[i] = 1024;
    z->state = 0;
    for (int i = 0; i < 4; i++) z->rep[i] = 1;
}

/* the range decoder starts with five bytes, the first of them 0 */
static int lz_start(lz *z, const uint8_t **in, const uint8_t *ie) {
    const uint8_t *p = *in;
    if (ie - p < 5 || p[0] != 0) return 0;
    z->range = 0xFFFFFFFFu;
    z->code = (uint32_t)p[1] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 8 | p[4];
    *in = p + 5;
    return 1;
}

#define NORM { if (range < 1u << 24) { if (ip == ie) goto bad; range <<= 8, code = code << 8 | *ip++; } }
#define BIT(prob, out_) { uint16_t *q_ = (prob); uint32_t v_ = *q_, b_; NORM b_ = (range >> 11) * v_; \
    if (code < b_) range = b_, *q_ = (uint16_t)(v_ + ((2048 - v_) >> 5)), out_ = 0; \
    else range -= b_, code -= b_, *q_ = (uint16_t)(v_ - (v_ >> 5)), out_ = 1; }
#define TREE(tab, nbits, val) { uint16_t *t_ = (tab); uint32_t m_ = 1; for (uint32_t i_ = 0; i_ < (nbits); i_++) { uint32_t x_; BIT(t_ + m_, x_) m_ = m_ * 2 + x_; } val = m_ - (1u << (nbits)); }
#define RTREE(tab, nbits, val) { uint16_t *t_ = (tab); uint32_t m_ = 1; val = 0; for (uint32_t i_ = 0; i_ < (nbits); i_++) { uint32_t x_; BIT(t_ + m_, x_) m_ = m_ * 2 + x_; val |= x_ << i_; } }
#define LENGTH(l, val) { uint32_t c_; BIT(&(l)->choice[0], c_) if (!c_) TREE((l)->low[ps], 3, val) else { BIT(&(l)->choice[1], c_) if (!c_) { TREE((l)->mid[ps], 3, val) val += 8; } else { TREE((l)->high, 8, val) val += 16; } } }

/* Writes until the sink holds stop bytes. base: where the dictionary begins in it. DONE: at stop, or (*marker) at the end marker. */
static qs_up lz_run(lz *z, const uint8_t **in, const uint8_t *ie, qs_sink *o, uint64_t base, uint64_t stop, int *marker) {
    const uint8_t *ip = *in;
    uint32_t range = z->range, code = z->code, state = z->state, lc = z->lc, lpm = (1u << z->lp) - 1, pbm = (1u << z->pb) - 1;
    uint32_t r0 = z->rep[0], r1 = z->rep[1], r2 = z->rep[2], r3 = z->rep[3];
    uint64_t n = o->n, lim = stop < o->max ? stop : o->max;
    uint8_t *b = o->p;
    lz_probs *p = &z->p;
    qs_up rc = QS_UP_DONE;
    while (n < lim) {
        if (o->cap - n < 288 && o->cap < o->max) {
            o->n = n;
            if (!qs_sink_room(o, 288)) return QS_UP_NO_MEMORY;
            b = o->p;
        }
        uint32_t ps = (uint32_t)(n - base) & pbm, x, len;
        BIT(&p->match[state][ps], x)
        if (!x) {
            uint32_t prev = n > base ? b[n - 1] : 0, m = 1;
            uint16_t *q = z->lit + (size_t)0x300 * ((((uint32_t)(n - base) & lpm) << lc) + (prev >> (8 - lc)));
            if (state >= 7) { /* after a match: r0 is inside the dictionary */
                uint32_t mb = b[n - r0];
                while (m < 0x100) {
                    uint32_t want = mb >> 7 & 1u;
                    mb <<= 1;
                    BIT(q + ((1 + want) << 8) + m, x)
                    m = m * 2 + x;
                    if (x != want) break;
                }
            }
            while (m < 0x100) { BIT(q + m, x) m = m * 2 + x; }
            b[n++] = (uint8_t)m;
            state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
            continue;
        }
        BIT(&p->rep[state], x)
        if (!x) {
            r3 = r2, r2 = r1, r1 = r0;
            LENGTH(&p->len, len)
            state = state < 7 ? 7 : 10;
            uint32_t slot, d;
            TREE(p->slot[len < 4 ? len : 3], 6, slot)
            d = slot;
            if (slot >= 4) {
                uint32_t nb = (slot >> 1) - 1, v;
                d = (2 | (slot & 1)) << nb;
                if (slot < 14) { RTREE(p->spec[slot - 4], nb, v) }
                else {
                    uint32_t w = 0;
                    for (uint32_t i = 0; i < nb - 4; i++) {
                        NORM
                        range >>= 1;
                        x = code >= range;
                        if (x) code -= range;
                        w = w * 2 + x;
                    }
                    RTREE(p->align, 4, v)
                    v += w << 4;
                }
                d += v;
            }
            if (d == 0xFFFFFFFFu) {
                *marker = 1;
                break;
            }
            r0 = d + 1;
        } else {
            if (n == base) goto bad;
            BIT(&p->rep0[state], x)
            if (!x) {
                BIT(&p->rep0long[state][ps], x)
                if (!x) {
                    if (r0 > n - base) goto bad;
                    b[n] = b[n - r0], n++;
                    state = state < 7 ? 9 : 11;
                    continue;
                }
            } else {
                uint32_t d;
                BIT(&p->rep1[state], x)
                if (!x) d = r1;
                else {
                    BIT(&p->rep2[state], x)
                    if (!x) d = r2;
                    else d = r3, r3 = r2;
                    r2 = r1;
                }
                r1 = r0, r0 = d;
            }
            LENGTH(&p->replen, len)
            state = state < 7 ? 8 : 11;
        }
        len += 2;
        if (r0 > n - base) goto bad;
        if (len > lim - n) {
            if (lim == stop) goto bad; /* the match runs past the end of the data */
            len = (uint32_t)(lim - n);
        }
        if (r0 >= len) memcpy(b + n, b + n - r0, len), n += len;
        else for (; len; len--, n++) b[n] = b[n - r0];
    }
    if (!*marker && n == lim && lim != stop) rc = QS_UP_FULL;
    z->range = range, z->code = code, z->state = state;
    z->rep[0] = r0, z->rep[1] = r1, z->rep[2] = r2, z->rep[3] = r3;
    o->n = n, *in = ip;
    return rc;
bad:
    o->n = n;
    return QS_UP_BAD;
}

/* the last byte of a range-coded block may still have to be read; the code is 0 at its end */
static int lz_end(lz *z, const uint8_t **in, const uint8_t *ie) {
    if (z->range < 1u << 24) {
        if (*in == ie) return 0;
        z->code = z->code << 8 | *(*in)++;
    }
    return z->code == 0;
}

static lz *lz_new(uint32_t lclp) {
    lz *z = (lz *)calloc(1, sizeof *z);
    if (z && (z->lit = (uint16_t *)malloc(((size_t)0x300 << lclp) * 2)) == NULL) free(z), z = NULL;
    return z;
}
static void lz_free(lz *z) { if (z) free(z->lit), free(z); }

qs_up qs_lzma1(const uint8_t *in, uint64_t n, uint32_t lc, uint32_t lp, uint32_t pb, uint64_t size, qs_sink *o) {
    if (lc > 8 || lp > 4 || pb > 4) return QS_UP_BAD;
    lz *z = lz_new(lc + lp);
    if (z == NULL) return QS_UP_NO_MEMORY;
    const uint8_t *ip = in, *ie = in + n;
    int marker = 0;
    uint64_t base = o->n, stop = size > UINT64_MAX - base ? UINT64_MAX : base + size;
    z->lc = lc, z->lp = lp, z->pb = pb;
    lz_reset(z);
    qs_up rc = lz_start(z, &ip, ie) ? lz_run(z, &ip, ie, o, base, stop, &marker) : QS_UP_BAD;
    if (rc == QS_UP_DONE && marker && size != UINT64_MAX && o->n != stop) rc = QS_UP_BAD; /* shorter than announced */
    lz_free(z);
    return rc;
}

qs_up qs_lzma2(const uint8_t *in, uint64_t n, qs_sink *o, uint64_t *used) {
    lz *z = lz_new(4);
    if (z == NULL) return QS_UP_NO_MEMORY;
    const uint8_t *p = in, *e = in + n;
    uint64_t base = o->n;
    int need_dict = 1, need_props = 1, need_state = 1;
    qs_up rc = QS_UP_BAD;
    for (;;) {
        if (p == e) break;
        uint32_t c = *p++;
        if (c == 0) { rc = QS_UP_DONE; break; }
        if (c >= 0xE0 || c == 1) need_dict = 0, base = o->n;
        else if (need_dict) break;
        if (c < 0x80) { /* stored */
            if (c > 2 || e - p < 2) break;
            uint32_t len = ((uint32_t)p[0] << 8 | p[1]) + 1;
            p += 2;
            if ((uint64_t)(e - p) < len) break;
            if (c == 1) need_state = 1; /* the next LZMA chunk must at least reset the state */
            if (!qs_sink_room(o, len)) { rc = QS_UP_NO_MEMORY; break; }
            uint64_t w = o->max - o->n < len ? o->max - o->n : len;
            memcpy(o->p + o->n, p, (size_t)w), o->n += w;
            if (w < len) { rc = QS_UP_FULL; break; }
            p += len;
            continue;
        }
        if (e - p < 4) break;
        uint32_t size = ((c & 31) << 16 | (uint32_t)p[0] << 8 | p[1]) + 1, pack = ((uint32_t)p[2] << 8 | p[3]) + 1;
        p += 4;
        if (c >= 0xC0) {
            if (p == e || *p >= 9 * 5 * 5) break;
            uint32_t d = *p++;
            z->lc = d % 9, d /= 9, z->lp = d % 5, z->pb = d / 5;
            if (z->lc + z->lp > 4) break;
            need_props = 0;
        } else if (need_props) break;
        if (c >= 0xA0) lz_reset(z), need_state = 0;
        else if (need_state) break;
        if ((uint64_t)(e - p) < pack) break;
        const uint8_t *q = p;
        int marker = 0;
        p += pack;
        if (!lz_start(z, &q, p)) break;
        qs_up r = lz_run(z, &q, p, o, base, o->n + size, &marker);
        if (r != QS_UP_DONE) { rc = r; break; }
        if (marker || !lz_end(z, &q, p) || q != p) break;
    }
    if (used) *used = (uint64_t)(p - in);
    lz_free(z);
    return rc;
}

/* ---- filters ---- */
static int ms_byte(uint32_t b) { return b == 0 || b == 0xFF; }
static void unfilter_x86(uint32_t pos, uint8_t *b, uint64_t n) {
    static const uint8_t BITNO[5] = {0, 1, 2, 2, 3};
    uint32_t mask = 0, prev = pos - 5;
    if (n < 5) return;
    for (uint64_t i = 0; i <= n - 5;) {
        if ((b[i] & 0xFE) != 0xE8) { i++; continue; }
        uint32_t at = pos + (uint32_t)i, off = at - prev;
        prev = at;
        if (off > 5) mask = 0;
        else for (uint32_t k = 0; k < off; k++) mask = (mask & 0x77) << 1;
        uint32_t m = b[i + 4], h = mask >> 1;
        if (ms_byte(m) && h <= 4 && h != 3) {
            uint32_t src = rd32(b + i + 1), dst;
            for (;;) {
                dst = src - (at + 5);
                if (mask == 0) break;
                uint32_t k = BITNO[h] * 8u;
                if (!ms_byte(dst >> (24 - k) & 0xFF)) break;
                src = dst ^ ((1u << (32 - k)) - 1);
            }
            wr32(b + i + 1, (dst & 0x00FFFFFF) | (dst & 1u << 24 ? 0xFF000000u : 0));
            i += 5, mask = 0;
        } else {
            i++, mask |= ms_byte(m) ? 0x11 : 1;
        }
    }
}
int qs_unfilter(uint64_t id, uint32_t arg, uint8_t *b, uint64_t n) {
    switch (id) {
    case 3:
        for (uint64_t i = (uint64_t)arg + 1; i < n; i++) b[i] = (uint8_t)(b[i] + b[i - arg - 1]);
        return arg < 256;
    case 4: unfilter_x86(arg, b, n); return 1;
    case 5: /* PowerPC, big-endian */
        for (uint64_t i = 0; i + 4 <= n; i += 4) {
            if (b[i] >> 2 != 0x12 || (b[i + 3] & 3) != 1) continue;
            uint32_t src = (b[i] & 3u) << 24 | (uint32_t)b[i + 1] << 16 | (uint32_t)b[i + 2] << 8 | (b[i + 3] & ~3u), d = src - (arg + (uint32_t)i);
            b[i] = (uint8_t)(0x48 | (d >> 24 & 3)), b[i + 1] = (uint8_t)(d >> 16), b[i + 2] = (uint8_t)(d >> 8), b[i + 3] = (uint8_t)((b[i + 3] & 3) | d);
        }
        return 1;
    case 7: /* Arm */
        for (uint64_t i = 0; i + 4 <= n; i += 4) {
            if (b[i + 3] != 0xEB) continue;
            uint32_t d = (((uint32_t)b[i + 2] << 16 | (uint32_t)b[i + 1] << 8 | b[i]) << 2) - (arg + (uint32_t)i + 8);
            d >>= 2, b[i] = (uint8_t)d, b[i + 1] = (uint8_t)(d >> 8), b[i + 2] = (uint8_t)(d >> 16);
        }
        return 1;
    case 8: /* Thumb */
        for (uint64_t i = 0; i + 4 <= n; i += 2) {
            if ((b[i + 1] & 0xF8) != 0xF0 || (b[i + 3] & 0xF8) != 0xF8) continue;
            uint32_t src = (b[i + 1] & 7u) << 19 | (uint32_t)b[i] << 11 | (b[i + 3] & 7u) << 8 | b[i + 2], d = (src << 1) - (arg + (uint32_t)i + 4);
            d >>= 1;
            b[i + 1] = (uint8_t)(0xF0 | (d >> 19 & 7)), b[i] = (uint8_t)(d >> 11), b[i + 3] = (uint8_t)(0xF8 | (d >> 8 & 7)), b[i + 2] = (uint8_t)d;
            i += 2;
        }
        return 1;
    case 9: /* SPARC */
        for (uint64_t i = 0; i + 4 <= n; i += 4) {
            if (!((b[i] == 0x40 && (b[i + 1] & 0xC0) == 0) || (b[i] == 0x7F && (b[i + 1] & 0xC0) == 0xC0))) continue;
            uint32_t src = ((uint32_t)b[i] << 24 | (uint32_t)b[i + 1] << 16 | (uint32_t)b[i + 2] << 8 | b[i + 3]) << 2, d = (src - (arg + (uint32_t)i)) >> 2;
            d = ((0u - (d >> 22 & 1)) << 22 & 0x3FFFFFFFu) | (d & 0x3FFFFF) | 0x40000000u;
            b[i] = (uint8_t)(d >> 24), b[i + 1] = (uint8_t)(d >> 16), b[i + 2] = (uint8_t)(d >> 8), b[i + 3] = (uint8_t)d;
        }
        return 1;
    case 10: /* Arm64: BL and ADRP */
        for (uint64_t i = 0; i + 4 <= n; i += 4) {
            uint32_t v = rd32(b + i), pc = arg + (uint32_t)i;
            if (v >> 26 == 0x25) wr32(b + i, 0x94000000u | ((v - (pc >> 2)) & 0x03FFFFFF));
            else if ((v & 0x9F000000u) == 0x90000000u) {
                uint32_t src = (v >> 29 & 3) | (v >> 3 & 0x001FFFFC);
                if ((src + 0x00020000) & 0x001C0000) continue;
                uint32_t d = src - (pc >> 12);
                wr32(b + i, (v & 0x9000001Fu) | (d & 3) << 29 | (d & 0x0003FFFC) << 3 | ((0u - (d & 0x00020000)) & 0x00E00000));
            }
        }
        return 1;
    default: return 0;
    }
}

qs_up qs_unbcj2(const qs_buf in[4], uint64_t size, qs_sink *o) {
    uint16_t prob[258];
    const uint8_t *ip = in[3].ptr, *ie = in[3].ptr + in[3].len;
    uint64_t at[3] = {0, 0, 0}, start = o->n;
    uint32_t range = 0xFFFFFFFFu, code = 0, prev = 0;
    for (int i = 0; i < 258; i++) prob[i] = 1024;
    if (in[3].len < 5) return QS_UP_BAD;
    for (int i = 0; i < 5; i++) code = code << 8 | *ip++;
    while (o->n - start < size) {
        if (o->n == o->max) return QS_UP_FULL;
        if (o->cap == o->n && !qs_sink_room(o, 1)) return QS_UP_NO_MEMORY;
        if (at[0] == in[0].len) return QS_UP_BAD;
        uint32_t c = in[0].ptr[at[0]++], x;
        o->p[o->n++] = (uint8_t)c;
        if ((c & 0xFE) != 0xE8 && !(prev == 0x0F && (c & 0xF0) == 0x80)) { prev = c; continue; }
        uint32_t which = c == 0xE8 ? prev : c == 0xE9 ? 256u : 257u;
        prev = c;
        if (o->n - start == size) break;
        BIT(&prob[which], x)
        if (!x) continue;
        int s = c == 0xE8 ? 1 : 2;
        if (in[s].len - at[s] < 4) return QS_UP_BAD;
        const uint8_t *q = in[s].ptr + at[s];
        uint32_t d = ((uint32_t)q[0] << 24 | (uint32_t)q[1] << 16 | (uint32_t)q[2] << 8 | q[3]) - (uint32_t)(o->n - start + 4);
        at[s] += 4;
        for (int i = 0; i < 4 && o->n - start < size; i++, d >>= 8) {
            if (o->n == o->max) return QS_UP_FULL;
            if (o->cap == o->n && !qs_sink_room(o, 1)) return QS_UP_NO_MEMORY;
            o->p[o->n++] = (uint8_t)(prev = d & 0xFF);
        }
    }
    return QS_UP_DONE;
bad:
    return QS_UP_BAD;
}

/* ---- xz ---- */
static int vli(qs_buf f, uint64_t *at, uint64_t end, uint64_t *v) { /* xz format 1.2 */
    *v = 0;
    for (uint32_t k = 0; k < 9; k++) {
        if (*at >= end) return 0;
        uint8_t c = f.ptr[(*at)++];
        *v |= (uint64_t)(c & 0x7F) << (7 * k);
        if (!(c & 0x80)) return k == 0 || c != 0;
    }
    return 0;
}

static qs_up xz_block(qs_buf f, uint64_t *at, uint32_t check, qs_sink *o) {
    static const uint8_t SIZE[16] = {0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64};
    uint64_t h = *at, hs = ((uint64_t)f.ptr[h] + 1) * 4, p = h + 2, end = h + hs - 4, csize = 0, usize = 0, id[4], used = 0;
    uint32_t arg[4] = {0, 0, 0, 0};
    if (!qs_range_ok(f.len, h, hs) || DIFFER(qs_crc32(f.ptr + h, hs - 4), rd32(f.ptr + end))) return QS_UP_BAD;
    uint8_t fl = f.ptr[h + 1];
    int nf = (fl & 3) + 1, known = 1;
    if (fl & 0x3C) return QS_UP_METHOD;
    if ((fl & 0x40) && (!vli(f, &p, end, &csize) || csize == 0)) return QS_UP_BAD;
    if ((fl & 0x80) && !vli(f, &p, end, &usize)) return QS_UP_BAD;
    for (int i = 0; i < nf; i++) {
        uint64_t ps;
        if (!vli(f, &p, end, &id[i]) || !vli(f, &p, end, &ps) || ps > end - p) return QS_UP_BAD;
        if (i == nf - 1) known &= id[i] == 0x21 && ps == 1 && f.ptr[p] <= 40;
        else if (id[i] == 3 && ps == 1) arg[i] = f.ptr[p];
        else if (ps == 4) arg[i] = rd32(f.ptr + p);
        else known &= ps == 0 && id[i] != 3;
        p += ps;
    }
    for (; p < end; p++) if (f.ptr[p]) return QS_UP_BAD;
    if (!known) return QS_UP_METHOD;
    uint64_t data = h + hs, start = o->n;
    qs_up rc = qs_lzma2(f.ptr + data, f.len - data, o, &used);
    if (rc != QS_UP_DONE && rc != QS_UP_FULL) return rc;
    for (int i = nf - 2; i >= 0; i--)
        if (!qs_unfilter(id[i], arg[i], o->p + start, o->n - start)) return QS_UP_METHOD;
    if (rc == QS_UP_FULL) return rc;
    if (((fl & 0x40) && used != csize) || ((fl & 0x80) && o->n - start != usize)) return QS_UP_BAD;
    p = data + used;
    for (; (p - h) & 3; p++) if (p >= f.len || f.ptr[p]) return QS_UP_BAD;
    if (!qs_range_ok(f.len, p, SIZE[check])) return QS_UP_BAD;
    const uint8_t *b = o->p + start;
    uint64_t n = o->n - start;
    if (check == 1 && DIFFER(qs_crc32(b, n), rd32(f.ptr + p))) return QS_UP_BAD;
    if (check == 4 && DIFFER(qs_crc64(b, n), rd64(f.ptr + p))) return QS_UP_BAD;
    if (check == 10) {
        uint8_t d[32];
        if (qs_hash(QS_HASH_SHA256, b, (size_t)n, d, sizeof d) != QS_RC_OK) return QS_UP_NO_MEMORY;
        if (memcmp(d, f.ptr + p, 32) != 0) return QS_UP_BAD;
    }
    *at = p + SIZE[check];
    return QS_UP_DONE;
}

static qs_up unxz(qs_buf f, qs_sink *o) {
    uint64_t at = 0;
    if (f.len % 4) return QS_UP_BAD;
    do {
        if (!qs_range_ok(f.len, at, 12) || memcmp(f.ptr + at, "\xFD" "7zXZ\0", 6) != 0 || DIFFER(qs_crc32(f.ptr + at + 6, 2), rd32(f.ptr + at + 8))) return QS_UP_BAD;
        uint8_t check = f.ptr[at + 7];
        if (f.ptr[at + 6] || check > 15) return QS_UP_METHOD;
        const uint8_t *flags = f.ptr + at + 6;
        uint64_t blocks = 0, n, x, y;
        at += 12;
        for (;; blocks++) {
            if (at >= f.len) return QS_UP_BAD;
            if (f.ptr[at] == 0) break;
            qs_up r = xz_block(f, &at, check, o);
            if (r != QS_UP_DONE) return r;
        }
        uint64_t p = at + 1;
        if (!vli(f, &p, f.len, &n) || n != blocks) return QS_UP_BAD;
        for (; n; n--) if (!vli(f, &p, f.len, &x) || !vli(f, &p, f.len, &y)) return QS_UP_BAD;
        for (; (p - at) & 3; p++) if (p >= f.len || f.ptr[p]) return QS_UP_BAD;
        if (!qs_range_ok(f.len, p, 16) || DIFFER(qs_crc32(f.ptr + at, p - at), rd32(f.ptr + p))) return QS_UP_BAD;
        uint64_t foot = p + 4;
        if (DIFFER(qs_crc32(f.ptr + foot + 4, 6), rd32(f.ptr + foot)) || ((uint64_t)rd32(f.ptr + foot + 4) + 1) * 4 != foot - at ||
            memcmp(f.ptr + foot + 8, flags, 2) != 0 || memcmp(f.ptr + foot + 10, "YZ", 2) != 0) return QS_UP_BAD;
        at = foot + 12;
        while (at < f.len && rd32(f.ptr + at) == 0) at += 4; /* stream padding */
    } while (at < f.len);
    return QS_UP_DONE;
}

/* the older .lzma format: properties, dictionary size, size (or -1), one LZMA stream */
static int lzma_header(qs_buf f, uint64_t *size) {
    if (f.len < 18 || f.ptr[0] >= 9 * 5 * 5 || f.ptr[13] != 0) return 0;
    uint32_t dict = rd32(f.ptr + 1);
    *size = rd64(f.ptr + 5);
    /* what every encoder writes: a dictionary of 2^n or 2^n + 2^(n-1) bytes, a size below 256 GB (the test file(1) and xz use) */
    uint32_t d = dict - 1;
    d |= d >> 2, d |= d >> 3, d |= d >> 4, d |= d >> 8, d |= d >> 16, d++;
    return dict && (d == dict || dict == 0xFFFFFFFFu) && (*size == UINT64_MAX || *size < UINT64_C(1) << 38);
}
static qs_up unlzma(qs_buf f, qs_sink *o) {
    uint64_t size;
    if (!lzma_header(f, &size)) return QS_UP_BAD;
    uint32_t d = f.ptr[0];
    return qs_lzma1(f.ptr + 13, f.len - 13, d % 9, d / 9 % 5, d / 45, size, o);
}

/* ---- Zstandard (RFC 8878) ---- */
typedef struct fse { uint16_t base[512]; uint8_t sym[512], bits[512]; uint32_t log; int set; } fse;
typedef struct zs {
    fse t[3]; /* literals length, offset, match length */
    uint16_t huf[2048]; /* symbol << 8 | length */
    uint32_t huf_log, rep[3];
    uint8_t lit[131072];
} zs;

/* bits read from the end of a stream towards its beginning; what lies before the beginning reads as 0 and makes left negative */
typedef struct tail { const uint8_t *b; int64_t left; } tail;
static int tail_open(tail *t, const uint8_t *b, uint64_t n) {
    if (n == 0 || b[n - 1] == 0) return 0;
    t->b = b, t->left = (int64_t)(n - 1) * 8 + high_bit(b[n - 1]);
    return 1;
}
static uint32_t tail_peek(const tail *t, uint32_t k) { /* k <= 32 */
    int64_t from = t->left - k;
    if (k == 0 || t->left <= 0) return 0;
    uint32_t shift = 0;
    if (from < 0) shift = (uint32_t)-from, k -= shift, from = 0;
    uint64_t v = 0;
    const uint8_t *q = t->b + (from >> 3);
    uint32_t need = ((uint32_t)(from & 7) + k + 7) / 8; /* never past the last byte that holds one of the bits */
    for (uint32_t i = 0; i < need; i++) v |= (uint64_t)q[i] << (8 * i);
    v = v >> (from & 7) & ((UINT64_C(1) << k) - 1);
    return (uint32_t)(v << shift);
}
static uint32_t tail_read(tail *t, uint32_t k) {
    uint32_t v = tail_peek(t, k);
    t->left -= k;
    return v;
}

static int fse_build(fse *t, const int16_t *norm, uint32_t ns, uint32_t log) {
    uint32_t size = 1u << log, high = size, pos = 0, step = (size >> 1) + (size >> 3) + 3;
    uint16_t next[256];
    for (uint32_t s = 0; s < ns; s++) {
        next[s] = (uint16_t)(norm[s] < 0 ? 1 : norm[s]);
        if (norm[s] < 0) t->sym[--high] = (uint8_t)s;
    }
    for (uint32_t s = 0; s < ns; s++)
        for (int i = 0; i < norm[s]; i++) {
            t->sym[pos] = (uint8_t)s;
            do pos = (pos + step) & (size - 1); while (pos >= high);
        }
    if (pos != 0) return 0;
    for (uint32_t i = 0; i < size; i++) {
        uint32_t x = next[t->sym[i]]++;
        t->bits[i] = (uint8_t)(log - high_bit(x));
        t->base[i] = (uint16_t)((x << t->bits[i]) - size);
    }
    t->log = log, t->set = 1;
    return 1;
}

/* a table description (4.1.1). Returns the bytes it takes, 0 when not valid */
static uint32_t fse_read(fse *t, const uint8_t *b, uint64_t n, uint32_t max_syms, uint32_t max_log) {
    int16_t norm[256];
    uint32_t at = 4, ns = 0;
    if (n == 0) return 0;
    uint32_t log = (b[0] & 15u) + 5;
    if (log > max_log) return 0;
    int32_t left = (1 << log) + 1;
    while (left > 1) {
        if (ns == max_syms) return 0;
        uint32_t w = 0, nb = high_bit((uint32_t)left) + 1, low = (1u << nb) - 1 - (uint32_t)left;
        for (uint32_t i = 0; i < 4 && (at >> 3) + i < n; i++) w |= (uint32_t)b[(at >> 3) + i] << (8 * i);
        w >>= at & 7;
        uint32_t v = w & ((1u << (nb - 1)) - 1);
        if (v < low) at += nb - 1;
        else {
            v = w & ((1u << nb) - 1);
            if (v >= 1u << (nb - 1)) v -= low;
            at += nb;
        }
        int32_t p = (int32_t)v - 1;
        left -= p < 0 ? 1 : p;
        norm[ns++] = (int16_t)p;
        if (p != 0) continue;
        for (uint32_t r = 3; r == 3;) {
            if ((at >> 3) >= n) return 0;
            r = b[at >> 3] >> (at & 7);
            if ((at & 7) == 7 && (at >> 3) + 1 < n) r |= (uint32_t)b[(at >> 3) + 1] << 1;
            r &= 3, at += 2;
            if (ns + r > max_syms) return 0;
            for (uint32_t i = 0; i < r; i++) norm[ns++] = 0;
        }
    }
    uint32_t used = (at + 7) / 8;
    return left == 1 && used <= n && fse_build(t, norm, ns, log) ? used : 0;
}

/* a Huffman tree description (4.2.1). Returns the bytes it takes, 0 when not valid */
static uint32_t huf_read(zs *z, const uint8_t *b, uint64_t n) {
    uint8_t w[256];
    uint32_t nw = 0, used, sum = 0, idx = 0;
    if (n == 0) return 0;
    if (b[0] >= 128) {
        nw = b[0] - 127u, used = 1 + (nw + 1) / 2;
        if (used > n) return 0;
        for (uint32_t i = 0; i < nw; i++) w[i] = i & 1 ? b[1 + i / 2] & 15 : b[1 + i / 2] >> 4;
    } else {
        fse *t = (fse *)malloc(sizeof *t); /* 4.2.1.2: two states take turns */
        used = 1u + b[0];
        uint32_t h = t && used <= n ? fse_read(t, b + 1, b[0], 256, 6) : 0;
        tail r;
        if (h && tail_open(&r, b + 1 + h, b[0] - h)) {
            uint32_t s[2];
            s[0] = tail_read(&r, t->log), s[1] = tail_read(&r, t->log);
            for (int k = 0; r.left >= 0 && nw < 255; k ^= 1) {
                w[nw++] = t->sym[s[k]];
                if (r.left < t->bits[s[k]]) {
                    w[nw++] = t->sym[s[k ^ 1]];
                    r.left = -1;
                    break;
                }
                s[k] = t->base[s[k]] + tail_read(&r, t->bits[s[k]]);
            }
            if (r.left >= 0) nw = 0; /* more than 255 weights */
        }
        free(t);
        if (nw == 0) return 0;
    }
    if (nw > 255) return 0;
    for (uint32_t i = 0; i < nw; i++) {
        if (w[i] > 11) return 0;
        sum += w[i] ? 1u << (w[i] - 1) : 0;
    }
    if (sum == 0) return 0;
    uint32_t log = high_bit(sum) + 1, left = (1u << log) - sum;
    if (log > 11 || (left & (left - 1))) return 0;
    w[nw++] = (uint8_t)(high_bit(left) + 1);
    for (uint32_t k = 1; k <= log; k++)
        for (uint32_t s = 0; s < nw; s++)
            if (w[s] == k)
                for (uint32_t i = 0; i < 1u << (k - 1); i++) z->huf[idx++] = (uint16_t)(s << 8 | (log + 1 - k));
    z->huf_log = log;
    return used;
}

static int huf_stream(const zs *z, const uint8_t *b, uint64_t n, uint8_t *out, uint32_t m) {
    tail r;
    if (!tail_open(&r, b, n)) return 0;
    for (uint32_t i = 0; i < m; i++) {
        uint16_t e = z->huf[tail_peek(&r, z->huf_log)];
        r.left -= e & 255;
        if (r.left < 0) return 0;
        out[i] = (uint8_t)(e >> 8);
    }
    return r.left == 0;
}

/* literals of a compressed block (3.1.1.3.1): *lits of them in z->lit. Returns the bytes used, 0 when not valid */
static uint64_t zs_literals(zs *z, const uint8_t *b, uint64_t n, uint32_t *lits) {
    if (n == 0) return 0;
    uint32_t type = b[0] & 3, sf = b[0] >> 2 & 3, size, pack, hs;
    if (type < 2) {
        hs = sf == 1 ? 2 : sf == 3 ? 3 : 1;
        if (n < hs) return 0;
        size = hs == 1 ? b[0] >> 3 : (uint32_t)b[0] >> 4 | (uint32_t)b[1] << 4 | (hs == 3 ? (uint32_t)b[2] << 12 : 0);
        if (size > sizeof z->lit || n - hs < (type ? 1 : size)) return 0;
        if (type) memset(z->lit, b[hs], size);
        else memcpy(z->lit, b + hs, size);
        *lits = size;
        return hs + (type ? 1 : size);
    }
    hs = sf < 2 ? 3 : sf + 2;
    if (n < hs) return 0;
    uint64_t v = 0;
    for (uint32_t i = 0; i < hs; i++) v |= (uint64_t)b[i] << (8 * i);
    uint32_t w = sf < 2 ? 10 : sf == 2 ? 14 : 18;
    size = (uint32_t)(v >> 4) & ((1u << w) - 1), pack = (uint32_t)(v >> (4 + w)) & ((1u << w) - 1);
    if (size > sizeof z->lit || n - hs < pack) return 0;
    const uint8_t *q = b + hs;
    uint64_t left = pack;
    if (type == 2) {
        uint32_t t = huf_read(z, q, left);
        if (t == 0) return 0;
        q += t, left -= t;
    } else if (z->huf_log == 0) return 0;
    if (sf == 0) {
        if (!huf_stream(z, q, left, z->lit, size)) return 0;
    } else {
        if (left < 6) return 0;
        uint32_t s[4], part = (size + 3) / 4;
        for (int i = 0; i < 3; i++) s[i] = (uint32_t)q[2 * i] | (uint32_t)q[2 * i + 1] << 8;
        q += 6, left -= 6;
        if ((uint64_t)s[0] + s[1] + s[2] > left || part * 3 > size) return 0;
        s[3] = (uint32_t)left - s[0] - s[1] - s[2];
        for (int i = 0; i < 4; q += s[i], i++)
            if (!huf_stream(z, q, s[i], z->lit + (size_t)part * (uint32_t)i, i < 3 ? part : size - 3 * part)) return 0;
    }
    *lits = size;
    return hs + (uint64_t)pack;
}

static const int16_t DEF_LL[36] = {4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1};
static const int16_t DEF_ML[53] = {1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                                   1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1};
static const int16_t DEF_OF[29] = {1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1};
static const uint32_t LL_BASE[36] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536};
static const uint8_t LL_BITS[36] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
static const uint32_t ML_BASE[53] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
                                     35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539};
static const uint8_t ML_BITS[53] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static qs_up zs_block(zs *z, const uint8_t *b, uint64_t n, qs_sink *o, uint64_t frame) {
    uint32_t lits = 0, used_lits = 0;
    uint64_t at = zs_literals(z, b, n, &lits), before = o->n;
    if (at == 0 || at >= n) return QS_UP_BAD;
    uint32_t ns = b[at++];
    if (ns >= 128) {
        if (n - at < (ns == 255 ? 2u : 1u)) return QS_UP_BAD;
        if (ns == 255) ns = ((uint32_t)b[at] | (uint32_t)b[at + 1] << 8) + 0x7F00, at += 2;
        else ns = ((ns - 128) << 8) + b[at++];
    }
    if (!qs_sink_room(o, 131072)) return QS_UP_NO_MEMORY;
    if (ns) {
        static const struct { const int16_t *d; uint8_t syms, log, max_syms, max_log; } K[3] = {{DEF_LL, 36, 6, 36, 9}, {DEF_OF, 29, 5, 32, 8}, {DEF_ML, 53, 6, 53, 9}};
        if (at >= n) return QS_UP_BAD;
        uint32_t modes = b[at++];
        if (modes & 3) return QS_UP_BAD;
        for (int i = 0; i < 3; i++) {
            fse *t = &z->t[i];
            uint32_t m = modes >> (6 - 2 * i) & 3;
            if (m == 0) fse_build(t, K[i].d, K[i].syms, K[i].log);
            else if (m == 1) {
                if (at >= n || b[at] >= K[i].max_syms) return QS_UP_BAD;
                t->sym[0] = b[at++], t->bits[0] = 0, t->base[0] = 0, t->log = 0, t->set = 1;
            } else if (m == 2) {
                uint32_t u = fse_read(t, b + at, n - at, K[i].max_syms, K[i].max_log);
                if (u == 0) { t->set = 0; return QS_UP_BAD; }
                at += u;
            } else if (!t->set) return QS_UP_BAD;
        }
        tail r;
        if (!tail_open(&r, b + at, n - at)) return QS_UP_BAD;
        uint32_t s[3];
        for (int i = 0; i < 3; i++) s[i] = tail_read(&r, z->t[i].log);
        for (uint32_t k = 0; k < ns; k++) {
            uint32_t oc = z->t[1].sym[s[1]], mc = z->t[2].sym[s[2]], lc = z->t[0].sym[s[0]];
            uint64_t ov = (UINT64_C(1) << oc) + tail_read(&r, oc);
            uint32_t ml = ML_BASE[mc] + tail_read(&r, ML_BITS[mc]), ll = LL_BASE[lc] + tail_read(&r, LL_BITS[lc]);
            uint64_t off;
            if (ov > 3) off = ov - 3, z->rep[2] = z->rep[1], z->rep[1] = z->rep[0];
            else { /* 3.1.1.5 */
                uint32_t i = (uint32_t)ov - 1 + (ll == 0);
                off = i < 3 ? z->rep[i] : (uint64_t)z->rep[0] - 1;
                if (i > 1) z->rep[2] = z->rep[1];
                if (i > 0) z->rep[1] = z->rep[0];
            }
            if (r.left < 0 || off == 0 || off > 0xFFFFFFFFu) return QS_UP_BAD;
            z->rep[0] = (uint32_t)off;
            if (k + 1 < ns) {
                s[0] = z->t[0].base[s[0]] + tail_read(&r, z->t[0].bits[s[0]]);
                s[2] = z->t[2].base[s[2]] + tail_read(&r, z->t[2].bits[s[2]]);
                s[1] = z->t[1].base[s[1]] + tail_read(&r, z->t[1].bits[s[1]]);
            }
            if (ll > lits - used_lits || o->n - before + ll + ml > 131072) return QS_UP_BAD;
            uint32_t part = ll > o->max - o->n ? (uint32_t)(o->max - o->n) : ll;
            memcpy(o->p + o->n, z->lit + used_lits, part), o->n += part, used_lits += part;
            if (part < ll) return QS_UP_FULL;
            if (off > o->n - frame) return QS_UP_BAD;
            int full = ml > o->max - o->n;
            if (full) ml = (uint32_t)(o->max - o->n);
            uint8_t *w = o->p + o->n;
            if (off >= ml) memcpy(w, w - off, ml);
            else for (uint32_t i = 0; i < ml; i++) w[i] = *(w + i - off);
            o->n += ml;
            if (full) return QS_UP_FULL;
        }
        if (r.left != 0) return QS_UP_BAD;
    } else if (at != n) return QS_UP_BAD;
    uint32_t rest = lits - used_lits;
    if (o->n - before + rest > 131072) return QS_UP_BAD;
    int full = rest > o->max - o->n;
    if (full) rest = (uint32_t)(o->max - o->n);
    memcpy(o->p + o->n, z->lit + used_lits, rest), o->n += rest;
    return full ? QS_UP_FULL : QS_UP_DONE;
}

static qs_up unzstd(qs_buf f, qs_sink *o) {
    zs *z = (zs *)malloc(sizeof *z);
    uint64_t at = 0;
    qs_up rc = z ? QS_UP_DONE : QS_UP_NO_MEMORY;
    while (rc == QS_UP_DONE && at < f.len) {
        rc = QS_UP_BAD;
        if (f.len - at < 8) break;
        uint32_t magic = rd32(f.ptr + at);
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) { /* 3.1.2 skippable */
            uint64_t n = rd32(f.ptr + at + 4);
            if (!qs_range_ok(f.len, at + 8, n)) break;
            at += 8 + n, rc = QS_UP_DONE;
            continue;
        }
        if (magic != 0xFD2FB528u) break;
        uint8_t d = f.ptr[at + 4];
        uint32_t single = d >> 5 & 1, fs = d >> 6 ? 1u << (d >> 6) : single, ds = (1u << (d & 3)) >> 1, last = 0;
        uint64_t size = UINT64_MAX, p = at + 5 + !single, start = o->n;
        if (d & 8) { rc = QS_UP_METHOD; break; } /* reserved */
        if (!qs_range_ok(f.len, p, ds + fs)) break;
        for (uint32_t i = 0; i < ds; i++) if (f.ptr[p + i]) rc = QS_UP_METHOD; /* a dictionary is needed */
        if (rc == QS_UP_METHOD) break;
        p += ds;
        if (fs) {
            size = 0;
            for (uint32_t i = 0; i < fs; i++) size |= (uint64_t)f.ptr[p + i] << (8 * i);
            if (fs == 2) size += 256;
        }
        p += fs;
        for (int i = 0; i < 3; i++) z->t[i].set = 0;
        z->huf_log = 0, z->rep[0] = 1, z->rep[1] = 4, z->rep[2] = 8;
        while (!last) {
            if (!qs_range_ok(f.len, p, 3)) goto out;
            uint32_t h = (uint32_t)f.ptr[p] | (uint32_t)f.ptr[p + 1] << 8 | (uint32_t)f.ptr[p + 2] << 16, type = h >> 1 & 3, n = h >> 3;
            last = h & 1, p += 3;
            if (type == 3 || n > 131072 || !qs_range_ok(f.len, p, type == 1 ? 1 : n)) goto out;
            if (type == 2) {
                qs_up r = zs_block(z, f.ptr + p, n, o, start);
                if (r != QS_UP_DONE) { rc = r; goto out; }
            } else {
                if (!qs_sink_room(o, n)) { rc = QS_UP_NO_MEMORY; goto out; }
                uint32_t w = o->max - o->n < n ? (uint32_t)(o->max - o->n) : n;
                if (type) memset(o->p + o->n, f.ptr[p], w);
                else memcpy(o->p + o->n, f.ptr + p, w);
                o->n += w;
                if (w < n) { rc = QS_UP_FULL; goto out; }
            }
            p += type == 1 ? 1 : n;
        }
        if (size != UINT64_MAX && o->n - start != size) break;
        if (d & 4) {
            if (!qs_range_ok(f.len, p, 4) || DIFFER((uint32_t)qs_xxh64(o->p + start, o->n - start), rd32(f.ptr + p))) break;
            p += 4;
        }
        at = p, rc = QS_UP_DONE;
    }
out:
    free(z);
    return rc;
}

/* ---- bzip2 ---- */
typedef struct bz { const uint8_t *p; uint64_t n, at; uint64_t v; uint32_t have; int bad; } bz; /* most significant bit first */
static uint32_t bz_bits(bz *b, uint32_t k) { /* k <= 32 */
    while (b->have < k) {
        uint32_t c = 0;
        if (b->at < b->n) c = b->p[b->at++];
        else b->bad = 1;
        b->v = b->v << 8 | c, b->have += 8;
    }
    b->have -= k;
    return (uint32_t)(b->v >> b->have & ((UINT64_C(1) << k) - 1));
}

typedef struct bz_code { int32_t limit[22], base[22]; uint16_t perm[258]; uint32_t min, max; } bz_code;
static int bz_table(bz_code *c, const uint8_t *len, uint32_t n) {
    uint32_t count[22] = {0}, k = 0;
    int32_t code = 0;
    c->min = 32, c->max = 0;
    for (uint32_t i = 0; i < n; i++) {
        count[len[i]]++;
        if (len[i] < c->min) c->min = len[i];
        if (len[i] > c->max) c->max = len[i];
    }
    for (uint32_t l = c->min; l <= c->max; l++)
        for (uint32_t i = 0; i < n; i++)
            if (len[i] == l) c->perm[k++] = (uint16_t)i;
    k = 0;
    for (uint32_t l = c->min; l <= c->max; l++) {
        c->base[l] = (int32_t)k - code; /* index of a code in perm: base + code */
        code += (int32_t)count[l], k += count[l];
        if (code > 1 << l) return 0; /* more codes than fit */
        c->limit[l] = code - 1;
        code <<= 1;
    }
    return 1;
}

static qs_up bz_block(bz *b, uint32_t level, uint32_t *tt, uint32_t crc, uint32_t *combined, const uint32_t *ct, qs_sink *o) { /* ct == NULL: as in NSIS */
    uint8_t seq[256], len[258], sel[18002], mtf[256], order[6];
    bz_code c[6];
    uint32_t count[257] = {0}, ns = 0, max = level * 100000, n = 0;
    if (ct && bz_bits(b, 1)) return QS_UP_METHOD; /* randomised: not written since 1997 */
    uint32_t orig = bz_bits(b, 24), used = bz_bits(b, 16);
    for (uint32_t i = 0; i < 16; i++) {
        if (!(used >> (15 - i) & 1)) continue;
        uint32_t m = bz_bits(b, 16);
        for (uint32_t k = 0; k < 16; k++) if (m >> (15 - k) & 1) seq[ns++] = (uint8_t)(i * 16 + k);
    }
    uint32_t groups = bz_bits(b, 3), nsel = bz_bits(b, 15), alpha = ns + 2;
    if (b->bad || ns == 0 || groups < 2 || groups > 6 || nsel == 0) return QS_UP_BAD;
    for (uint32_t i = 0; i < groups; i++) order[i] = (uint8_t)i;
    for (uint32_t i = 0; i < nsel; i++) {
        uint32_t j = 0;
        while (bz_bits(b, 1)) if (++j >= groups) return QS_UP_BAD;
        uint8_t t = order[j];
        for (; j; j--) order[j] = order[j - 1];
        order[0] = t;
        if (i < sizeof sel) sel[i] = t;
    }
    if (nsel > sizeof sel) nsel = sizeof sel;
    for (uint32_t g = 0; g < groups; g++) {
        uint32_t l = bz_bits(b, 5);
        for (uint32_t i = 0; i < alpha; i++) {
            for (;;) {
                if (l < 1 || l > 20) return QS_UP_BAD;
                if (!bz_bits(b, 1)) break;
                l = bz_bits(b, 1) ? l - 1 : l + 1;
            }
            len[i] = (uint8_t)l;
        }
        if (b->bad || !bz_table(&c[g], len, alpha)) return QS_UP_BAD;
    }
    for (uint32_t i = 0; i < 256; i++) mtf[i] = (uint8_t)i;
    uint32_t group = 0, left = 0, run = 0, weight = 1;
    const bz_code *g = NULL;
    for (;;) {
        if (left == 0) {
            if (group == nsel) return QS_UP_BAD;
            g = &c[sel[group++]], left = 50;
        }
        left--;
        uint32_t l = g->min;
        int32_t code = (int32_t)bz_bits(b, l);
        while (code > g->limit[l]) {
            if (++l > g->max) return QS_UP_BAD;
            code = code << 1 | (int32_t)bz_bits(b, 1);
        }
        if (b->bad) return QS_UP_BAD;
        uint32_t s = g->perm[g->base[l] + code];
        if (s < 2) { /* run length in bijective base 2 */
            if (weight >= 2u << 20) return QS_UP_BAD;
            run += weight << s, weight <<= 1;
            continue;
        }
        if (run) {
            uint8_t v = seq[mtf[0]];
            if (run > max - n) return QS_UP_BAD;
            count[v] += run;
            for (; run; run--) tt[n++] = v;
        }
        weight = 1;
        if (s == ns + 1) break;
        if (n == max) return QS_UP_BAD;
        uint8_t m = mtf[s - 1];
        memmove(mtf + 1, mtf, s - 1), mtf[0] = m;
        tt[n++] = seq[m], count[seq[m]]++;
    }
    if (orig >= n) return QS_UP_BAD;
    uint32_t at = 0;
    for (uint32_t i = 0; i < 256; i++) { uint32_t k = count[i]; count[i] = at, at += k; }
    for (uint32_t i = 0; i < n; i++) tt[count[tt[i] & 255]++] |= i << 8;
    /* the first run-length code: four equal bytes are followed by a count */
    uint32_t pos = tt[orig] >> 8, same = 0, last = 256, sum = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t v = tt[pos], ch = v & 255, times = 1;
        pos = v >> 8;
        if (same == 4) times = ch, ch = last, same = 0;
        else {
            same = ch == last ? same + 1 : 1;
            last = ch;
        }
        if (same == 0) last = 256;
        if (o->cap - o->n < 256 && !qs_sink_room(o, 256)) return QS_UP_NO_MEMORY;
        for (; times; times--) {
            if (o->n == o->max) return QS_UP_FULL;
            o->p[o->n++] = (uint8_t)ch;
            if (ct) sum = sum << 8 ^ ct[(sum >> 24) ^ ch];
        }
    }
    if (ct == NULL) return QS_UP_DONE;
    if (DIFFER(~sum, crc)) return QS_UP_BAD;
    *combined = (*combined << 1 | *combined >> 31) ^ crc;
    return QS_UP_DONE;
}

static qs_up unbzip2(qs_buf f, qs_sink *o) {
    uint32_t ct[256], *tt = (uint32_t *)malloc(900000 * sizeof *tt);
    uint64_t at = 0;
    if (tt == NULL) return QS_UP_NO_MEMORY;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i << 24;
        for (int k = 0; k < 8; k++) v = v << 1 ^ (v >> 31 ? 0x04C11DB7u : 0);
        ct[i] = v;
    }
    qs_up rc = QS_UP_DONE;
    do {
        rc = QS_UP_BAD;
        if (f.len - at < 14 || memcmp(f.ptr + at, "BZh", 3) != 0 || f.ptr[at + 3] < '1' || f.ptr[at + 3] > '9') break;
        bz b = {f.ptr, f.len, at + 4, 0, 0, 0};
        uint32_t combined = 0;
        for (;;) {
            uint32_t hi = bz_bits(&b, 24), lo = bz_bits(&b, 24), crc = bz_bits(&b, 32);
            if (b.bad) break;
            if (hi == 0x177245 && lo == 0x385090) {
                if (!DIFFER(crc, combined)) rc = QS_UP_DONE;
                break;
            }
            if (hi != 0x314159 || lo != 0x265359) break;
            qs_up r = bz_block(&b, f.ptr[at + 3] - '0', tt, crc, &combined, ct, o);
            if (r != QS_UP_DONE) { rc = r; break; }
        }
        at = b.at - b.have / 8;
    } while (rc == QS_UP_DONE && at < f.len);
    free(tt);
    return rc;
}

/* ---- gzip (RFC 1952): one or more members ---- */
qs_up qs_unbzip2_nsis(const uint8_t *in, uint64_t n, qs_sink *o) {
    uint32_t *tt = (uint32_t *)malloc(900000 * sizeof *tt), none = 0;
    if (tt == NULL) return QS_UP_NO_MEMORY;
    bz b = {in, n, 0, 0, 0, 0};
    qs_up r;
    do {
        uint32_t mark = bz_bits(&b, 8);
        r = b.bad || (mark != 0x31 && mark != 0x17) ? QS_UP_BAD : QS_UP_DONE;
        if (r != QS_UP_DONE || mark == 0x17) break;
        r = bz_block(&b, 9, tt, 0, &none, NULL, o);
    } while (r == QS_UP_DONE);
    free(tt);
    return r;
}
static qs_up gunzip(qs_buf f, qs_sink *o) {
    uint64_t at = 0;
    do {
        if (!qs_range_ok(f.len, at, 18) || f.ptr[at] != 0x1F || f.ptr[at + 1] != 0x8B || f.ptr[at + 2] != 8 || (f.ptr[at + 3] & 0xE0)) return QS_UP_BAD;
        uint8_t fl = f.ptr[at + 3];
        uint64_t p = at + 10, used = 0, start = o->n;
        if (fl & 4) {
            uint16_t x;
            if (qs_rd_u16le(f, p, &x) != QS_RC_OK || !qs_range_ok(f.len, p + 2, x)) return QS_UP_BAD;
            p += 2u + (uint64_t)x;
        }
        for (int k = 8; k <= 16; k *= 2) {
            if (!(fl & k)) continue;
            while (p < f.len && f.ptr[p]) p++;
            p++;
        }
        if (fl & 2) p += 2;
        if (p >= f.len) return QS_UP_BAD;
        qs_up r = qs_inflate_to(f.ptr + p, f.len - p, o, &used);
        if (r != QS_UP_DONE) return r;
        p += used;
        if (!qs_range_ok(f.len, p, 8) || DIFFER(rd32(f.ptr + p), qs_crc32(o->p + start, o->n - start)) || rd32(f.ptr + p + 4) != (uint32_t)(o->n - start)) return QS_UP_BAD;
        at = p + 8;
        while (at < f.len && f.ptr[at] == 0) at++; /* padding, as tape archives have it */
    } while (at < f.len);
    return QS_UP_DONE;
}

qs_stream qs_stream_of(qs_buf f) {
    uint64_t size;
    if (f.len >= 18 && f.ptr[0] == 0x1F && f.ptr[1] == 0x8B && f.ptr[2] == 8) return QS_ST_GZIP;
    if (f.len >= 12 && memcmp(f.ptr, "\xFD" "7zXZ\0", 6) == 0) return QS_ST_XZ;
    if (f.len >= 8 && (memcmp(f.ptr, "\x28\xB5\x2F\xFD", 4) == 0 || ((rd32(f.ptr) & 0xFFFFFFF0u) == 0x184D2A50u))) return QS_ST_ZSTD;
    if (f.len >= 14 && memcmp(f.ptr, "BZh", 3) == 0 && f.ptr[3] >= '1' && f.ptr[3] <= '9' && (memcmp(f.ptr + 4, "\x31\x41\x59\x26\x53\x59", 6) == 0 || memcmp(f.ptr + 4, "\x17\x72\x45\x38\x50\x90", 6) == 0)) return QS_ST_BZIP2;
    return lzma_header(f, &size) ? QS_ST_LZMA : QS_ST_NONE;
}

qs_up qs_unstream(qs_stream s, qs_buf f, qs_sink *o) {
    switch (s) {
    case QS_ST_GZIP: return gunzip(f, o);
    case QS_ST_XZ: return unxz(f, o);
    case QS_ST_ZSTD: return unzstd(f, o);
    case QS_ST_BZIP2: return unbzip2(f, o);
    case QS_ST_LZMA: return unlzma(f, o);
    default: return QS_UP_METHOD;
    }
}
