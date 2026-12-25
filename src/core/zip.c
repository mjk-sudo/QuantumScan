/* ZIP reader and DEFLATE decoder (SPEC D58); contract: include/qs/zip.h. Written from the two specifications. */
#include "qs/zip.h"
#include "qs/cab.h"
#include "qs/carrier.h"
#include "qs/macho.h"
#include "qs/sevenzip.h"
#include "qs/tar.h"
#include "qs/streams.h"

#include <intrin.h>
#include <stdlib.h>
#include <string.h>

/* ---- DEFLATE (RFC 1951) ---- */
typedef struct bits { const uint8_t *p, *end; uint64_t v; uint32_t n; int bad; } bits;

static void fill(bits *b) {
    while (b->n <= 56 && b->p < b->end) b->v |= (uint64_t)*b->p++ << b->n, b->n += 8;
}
static uint32_t take(bits *b, uint32_t k) { /* k <= 16 */
    if (b->n < k) fill(b);
    if (b->n < k) { b->bad = 1; return 0; }
    uint32_t r = (uint32_t)(b->v & ((1u << k) - 1));
    b->v >>= k, b->n -= k;
    return r;
}

#define FAST 10u
typedef struct huff {
    uint16_t fast[1u << FAST]; /* symbol << 4 | length; 0: longer than FAST, or no such code */
    uint16_t count[16], sym[288];
} huff;

/* RFC 1951 3.2.2. Over-subscribed code lengths are refused; an incomplete set is not, and an unused code fails when met. */
static int build(huff *h, const uint8_t *len, uint32_t n) {
    uint16_t at[16], code = 0, next[16];
    int left = 1;
    memset(h->count, 0, sizeof h->count), memset(h->fast, 0, sizeof h->fast);
    for (uint32_t i = 0; i < n; i++) h->count[len[i]]++;
    h->count[0] = 0;
    at[0] = at[1] = 0, next[0] = 0;
    for (uint32_t l = 1; l < 16; l++) {
        left = left * 2 - h->count[l];
        if (left < 0) return -1;
        code = (uint16_t)((code + h->count[l - 1]) << 1);
        next[l] = code;
        if (l < 15) at[l + 1] = (uint16_t)(at[l] + h->count[l]);
    }
    for (uint32_t i = 0; i < n; i++) {
        uint32_t l = len[i];
        if (!l) continue;
        h->sym[at[l]++] = (uint16_t)i;
        uint32_t c = next[l]++, r = 0;
        if (l > FAST) continue;
        for (uint32_t k = 0; k < l; k++) r |= (c >> k & 1) << (l - 1 - k); /* codes are packed most significant bit first */
        for (; r < 1u << FAST; r += 1u << l) h->fast[r] = (uint16_t)(i << 4 | l);
    }
    return 0;
}

static int decode(bits *b, const huff *h) {
    if (b->n < 15) fill(b);
    uint32_t f = h->fast[b->v & ((1u << FAST) - 1)];
    if (f && (f & 15) <= b->n) {
        b->v >>= f & 15, b->n -= f & 15;
        return (int)(f >> 4);
    }
    int code = 0, first = 0, index = 0;
    for (uint32_t l = 1; l < 16 && l <= b->n; l++) {
        code |= (int)(b->v >> (l - 1) & 1);
        int c = h->count[l];
        if (code - first < c) {
            b->v >>= l, b->n -= l;
            return h->sym[index + code - first];
        }
        index += c, first = (first + c) << 1, code <<= 1;
    }
    b->bad = 1;
    return -1;
}

/* base: distances reach back to there */
static qs_up inflate(const uint8_t *in, uint64_t n, qs_sink *s, uint64_t base, uint64_t *used, int nsis) {
    static const uint16_t LB[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t LX[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t DB[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t DX[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    static const uint8_t ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    bits b = {in, in + n, 0, 0, 0};
    uint64_t o = s->n, cap = s->cap;
    uint8_t *out = s->p;
    huff lit, dst;
    int last;
    #define ROOM if (o == cap) { s->n = o; if (o == s->max) return QS_UP_FULL; if (!qs_sink_room(s, 1)) return QS_UP_NO_MEMORY; out = s->p, cap = s->cap; }
    do {
        last = (int)take(&b, 1);
        uint32_t type = take(&b, 2);
        if (b.bad || type == 3) goto bad;
        if (type == 0) {
            take(&b, b.n & 7); /* to the next byte */
            uint32_t len = take(&b, 16);
            if (nsis) { /* version 2 does not write the complement, version 3 does not look at it */
                bits t = b;
                if (take(&t, 16) == (len ^ 0xFFFF) && !t.bad) b = t;
                if (b.bad) goto bad;
            } else if (take(&b, 16) != (len ^ 0xFFFF) || b.bad) goto bad;
            for (; len; len--) {
                ROOM
                uint32_t c = take(&b, 8);
                if (b.bad) goto bad;
                out[o++] = (uint8_t)c;
            }
            continue;
        }
        uint8_t len[320] = {0};
        if (type == 1) {
            for (int i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
            build(&lit, len, 288);
            memset(len, 5, 30);
            build(&dst, len, 30);
        } else {
            uint32_t nl = take(&b, 5) + 257, nd = take(&b, 5) + 1, nc = take(&b, 4) + 4, i = 0;
            for (; i < nc; i++) len[ORDER[i]] = (uint8_t)take(&b, 3);
            if (b.bad || nl > 286 || nd > 30 || build(&lit, len, 19)) goto bad;
            memset(len, 0, sizeof len);
            for (i = 0; i < nl + nd;) {
                int v = decode(&b, &lit);
                if (v < 0) goto bad;
                if (v < 16) { len[i++] = (uint8_t)v; continue; }
                if (v == 16 && i == 0) goto bad;
                uint8_t w = v == 16 ? len[i - 1] : 0;
                uint32_t r = v == 16 ? 3 + take(&b, 2) : v == 17 ? 3 + take(&b, 3) : 11 + take(&b, 7);
                if (b.bad || i + r > nl + nd) goto bad;
                while (r--) len[i++] = w;
            }
            if (len[256] == 0 || build(&lit, len, nl) || build(&dst, len + nl, nd)) goto bad;
        }
        for (;;) {
            int v = decode(&b, &lit);
            if (v < 0) goto bad;
            if (v == 256) break;
            if (v < 256) {
                ROOM
                out[o++] = (uint8_t)v;
                continue;
            }
            if (v > 285) goto bad;
            uint32_t l = LB[v - 257] + take(&b, LX[v - 257]);
            int d = decode(&b, &dst);
            if (d < 0 || d > 29) goto bad;
            uint64_t back = (uint64_t)DB[d] + take(&b, DX[d]);
            if (b.bad || back > o - base) goto bad;
            for (; l; l--, o++) {
                ROOM
                out[o] = out[o - back];
            }
        }
    } while (!last);
    s->n = o;
    if (used) *used = (uint64_t)(b.p - in) - b.n / 8; /* whole bytes that were read ahead */
    return QS_UP_DONE;
bad:
    s->n = o;
    return QS_UP_BAD;
    #undef ROOM
}
qs_up qs_inflate_to(const uint8_t *in, uint64_t n, qs_sink *o, uint64_t *used) { return inflate(in, n, o, o->n, used, 0); }
qs_up qs_inflate_size(const uint8_t *in, uint64_t n, uint64_t *size) {
    qs_sink o = {0};
    o.max = QS_ZIP_MAX_MEMBER;
    qs_up r = inflate(in, n, &o, 0, NULL, 0);
    free(o.p);
    *size = o.n;
    return r;
}
qs_up qs_inflate_nsis(const uint8_t *in, uint64_t n, qs_sink *o) { return inflate(in, n, o, o->n, NULL, 1); }

int qs_inflate(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t cap, uint64_t *got) { return qs_inflate_after(in, n, out, 0, cap, got); }
int qs_inflate_after(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t have, uint64_t cap, uint64_t *got) {
    qs_sink o = {out, have, cap, cap};
    qs_up r = inflate(in, n, &o, 0, NULL, 0);
    *got = o.n;
    return r == QS_UP_DONE ? 1 : r == QS_UP_FULL ? 2 : 0;
}

uint32_t qs_crc32(const uint8_t *p, uint64_t n) { /* APPNOTE 4.4.7; bit-reversed polynomial 0xEDB88320, eight bytes at a time */
    static uint32_t t[8][256];
    static volatile long ready;
    uint32_t c = 0xFFFFFFFFu;
    if (!ready) { /* two threads may write the same values */
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t v = i;
            for (int k = 0; k < 8; k++) v = v >> 1 ^ (v & 1 ? 0xEDB88320u : 0);
            t[0][i] = v;
        }
        for (int k = 1; k < 8; k++)
            for (uint32_t i = 0; i < 256; i++) t[k][i] = t[k - 1][i] >> 8 ^ t[0][t[k - 1][i] & 255];
        _InterlockedExchange(&ready, 1);
    }
    for (; n >= 8; n -= 8, p += 8) {
        uint32_t a = c ^ ((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
        c = t[7][a & 255] ^ t[6][a >> 8 & 255] ^ t[5][a >> 16 & 255] ^ t[4][a >> 24] ^ t[3][p[4]] ^ t[2][p[5]] ^ t[1][p[6]] ^ t[0][p[7]];
    }
    while (n--) c = c >> 8 ^ t[0][(c ^ *p++) & 255];
    return ~c;
}

/* ---- ZIP ---- */
static uint16_t r16(qs_buf f, uint64_t o) { uint16_t v; qs_rd_u16le(f, o, &v); return v; } /* 0 outside the file */
static uint32_t r32(qs_buf f, uint64_t o) { uint32_t v; qs_rd_u32le(f, o, &v); return v; }
static uint64_t r64(qs_buf f, uint64_t o) { uint64_t v; qs_rd_u64le(f, o, &v); return v; }

static int pk(qs_buf f) { return r32(f, 0) == 0x04034b50u || (r32(f, 0) == 0x06054b50u && f.len >= 22); }

/* one stream; .lzma has no magic number: only when a program, key or archive comes out */
static int stream_is(qs_buf f) {
    qs_stream s = qs_stream_of(f);
    if (s != QS_ST_LZMA) return s != QS_ST_NONE;
    qs_zip z;
    int yes = qs_stream_open(f, NULL, 0, &z) == QS_RC_OK && z.files + z.archives;
    qs_zip_free(&z);
    return yes;
}
static int crx(qs_buf f) { return f.len >= 16 && memcmp(f.ptr, "Cr24", 4) == 0; } /* a browser extension: a header, then a ZIP file */

int qs_zip_is(qs_buf f) {
    return pk(f) || crx(f) || qs_cab_is(f) || qs_cfb_is(f) || qs_tar_is(f) || qs_7z_is(f) || qs_deb_is(f) || qs_rpm_is(f) || qs_cpio_is(f) || stream_is(f) || qs_script_payload(f) != 0 || qs_macho_universal(f.ptr, f.len);
}
const char *qs_zip_format_name(uint8_t format) {
    static const char *const N[QS_AF_COUNT] = {"ZIP archive", "Cabinet", "Windows installer", "tar archive", "gzip file", "7z archive", "xz file", "Zstandard file", "bzip2 file", "LZMA file",
                                               "Debian package", "RPM package", "cpio archive", "Program with archives inside", "Universal macOS program"};
    return format < QS_AF_COUNT ? N[format] : "?";
}
const uint8_t *qs_zip_name(qs_buf f, const qs_zip *z, uint32_t i) { return (z->names ? z->names : f.ptr) + z->e[i].name_off; }

static int ends(const uint8_t *name, uint32_t len, const char *ext) {
    size_t n = strlen(ext);
    return len > n && _strnicmp((const char *)name + len - n, ext, n) == 0;
}

/* what the first bytes and the name alone say */
static qs_zip_kind plain_kind(const uint8_t *b, uint64_t got, const uint8_t *name, uint32_t len) {
    static const char *const KEY[] = {".der", ".cer", ".crt", ".pem", ".key", ".pfx", ".p12", ".p7b", ".jks", ".jceks"};
    qs_buf f = {b, got};
    if (got >= 4 && memcmp(b, "PK\3\4", 4) == 0) return QS_ZK_ARCHIVE;
    if (got >= 8 && memcmp(b, "MSCF\0\0\0\0", 8) == 0) return QS_ZK_ARCHIVE;
    if (got >= 512 && qs_tar_is(f)) return QS_ZK_ARCHIVE;
    if (qs_7z_is(f) || qs_deb_is(f) || qs_rpm_is(f) || qs_cpio_is(f)) return QS_ZK_ARCHIVE;
    /* archives of a kind that is not opened: what they hold must not be passed over in silence */
    if (got >= 6 && memcmp(b, "Rar!\x1A\x07", 6) == 0) return QS_ZK_UNREADABLE;
    if (got >= 4 && (memcmp(b, "\xFE\xED\xFE\xED", 4) == 0 || memcmp(b, "\xCE\xCE\xCE\xCE", 4) == 0) && got >= 12 && b[4] == 0 && b[5] == 0 && b[6] == 0) return QS_ZK_FILE; /* SPEC D64 */
    if (got >= 8 && memcmp(b, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) /* also the format of old Office documents */
        return ends(name, len, ".msi") || ends(name, len, ".msp") || ends(name, len, ".msm") ? QS_ZK_ARCHIVE : QS_ZK_OTHER;
    if (got >= 4 && memcmp(b, "\xCA\xFE\xBA\xBE", 4) == 0 && ends(name, len, ".class")) return QS_ZK_JAVA;
    if (qs_macho_universal(b, got)) return QS_ZK_ARCHIVE;
    if (qs_macho_starts(b, got)) return QS_ZK_FILE;
    if (got >= 4 && memcmp(b, "dex\n", 4) == 0) return QS_ZK_DEX;
    if ((got >= 2 && b[0] == 'M' && b[1] == 'Z') || (got >= 4 && memcmp(b, "\x7f" "ELF", 4) == 0) || (got >= 11 && memcmp(b, "-----BEGIN ", 11) == 0))
        return QS_ZK_FILE;
    for (size_t i = 0; i < sizeof KEY / sizeof *KEY; i++)
        if (ends(name, len, KEY[i])) return QS_ZK_FILE;
    return QS_ZK_OTHER;
}

qs_zip_kind qs_zip_kind_of(const uint8_t *b, uint64_t got, uint64_t size, const uint8_t *name, uint32_t len) {
    /* SPEC D73: a stream is worth opening when what it holds is; "x.tar.gz" is known by its name when b is only its beginning */
    static const char *const TAR[] = {".tar.gz", ".tgz", ".crate", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".tar.bz2", ".tbz2", ".tbz", ".tar.lzma", ".tlz"};
    qs_stream s = qs_stream_of((qs_buf){b, got});
    if (s == QS_ST_NONE) return plain_kind(b, got, name, len);
    for (size_t i = 0; i < sizeof TAR / sizeof *TAR; i++)
        if (ends(name, len, TAR[i])) return QS_ZK_ARCHIVE;
    uint8_t head[512];
    qs_sink o = {head, 0, sizeof head, sizeof head};
    qs_up r = qs_unstream(s, (qs_buf){b, got}, &o);
    qs_zip_kind k = QS_ZK_OTHER;
    if (o.n) {
        uint32_t in = len; /* "x.pem.gz" holds "x.pem" */
        while (in && name[in - 1] != '.') in--;
        k = plain_kind(head, o.n, name, in ? in - 1 : 0);
        qs_stream t = qs_stream_of((qs_buf){head, o.n});
        if (k == QS_ZK_OTHER && t != QS_ST_NONE && t != QS_ST_LZMA) k = QS_ZK_ARCHIVE;
    }
    if (k == QS_ZK_FILE || k == QS_ZK_ARCHIVE || k == QS_ZK_JAVA) return QS_ZK_ARCHIVE;
    if (s == QS_ST_LZMA) return plain_kind(b, got, name, len); /* most likely something else */
    if (o.n == 0 && got < size) return QS_ZK_ARCHIVE;
    return k == QS_ZK_UNREADABLE || (r != QS_UP_DONE && r != QS_UP_FULL && got == size) ? QS_ZK_UNREADABLE : QS_ZK_OTHER;
}

static int in_place(const qs_zip *z, const qs_zip_entry *t) { /* the bytes of the member lie in the file one after the other */
    return z->format == QS_AF_TAR || z->format == QS_AF_CPIO || z->format == QS_AF_DEB || z->format == QS_AF_UNIVERSAL || ((z->format == QS_AF_ZIP || z->format == QS_AF_EXE) && t->method == 0);
}
void qs_zip_count(qs_zip *z, qs_zip_entry *t, qs_zip_kind k) {
    if ((k == QS_ZK_FILE || k == QS_ZK_ARCHIVE) && ((t->usize > QS_ZIP_MAX_MEMBER && !(k == QS_ZK_ARCHIVE && in_place(z, t))) || z->files + z->archives == QS_ZIP_MAX_SCANNED)) k = QS_ZK_UNREADABLE;
    if (k == QS_ZK_JAVA && t->usize > QS_ZIP_MAX_CLASS) k = QS_ZK_UNREADABLE;
    t->kind = (uint8_t)k;
    z->files += k == QS_ZK_FILE, z->archives += k == QS_ZK_ARCHIVE, z->java += k == QS_ZK_JAVA;
    z->dex += k == QS_ZK_DEX, z->unreadable += k == QS_ZK_UNREADABLE;
}
int qs_zip_view(qs_buf f, const qs_zip *z, uint32_t i, qs_buf *v) {
    if (i >= z->n || z->e[i].kind != QS_ZK_ARCHIVE || !in_place(z, &z->e[i]) || !qs_range_ok(f.len, z->e[i].data_off, z->e[i].usize)) return 0;
    *v = (qs_buf){f.ptr + z->e[i].data_off, z->e[i].usize};
    return z->format != QS_AF_ZIP || qs_crc32(v->ptr, v->len) == z->e[i].crc;
}

/* APPNOTE 4.4.5: the methods that are read. The sink's max is the size the directory gives. */
static int zip_method(uint32_t m) { return m == 0 || m == 8 || m == 12 || m == 14 || m == 93 || m == 95; }
static qs_up zip_unpack(uint32_t m, const uint8_t *p, uint64_t n, qs_sink *o) {
    qs_buf f = {p, n};
    switch (m) {
    case 8: return qs_inflate_to(p, n, o, NULL);
    case 12: return qs_unstream(QS_ST_BZIP2, f, o);
    case 14: /* 5.8.8: version, length of the properties, properties, stream */
        if (n < 9 || p[2] != 5 || p[3] != 0 || p[4] >= 9 * 5 * 5) return QS_UP_BAD;
        return qs_lzma1(p + 9, n - 9, p[4] % 9u, p[4] / 9u % 5, p[4] / 45u, UINT64_MAX, o);
    case 93: return qs_unstream(QS_ST_ZSTD, f, o);
    case 95: return qs_unstream(QS_ST_XZ, f, o);
    default: return QS_UP_METHOD;
    }
}
static qs_zip_kind kind_of(qs_buf f, qs_zip_entry *e) {
    const uint8_t *p = f.ptr + e->data_off, *name = f.ptr + e->name_off;
    if (e->method == 0) return e->carries = (uint8_t)qs_carrier_may(p, e->csize, e->csize), qs_zip_kind_of(p, e->csize, e->csize, name, e->name_len);
    uint8_t b[QS_CARRIER_HEAD];
    qs_sink o = {b, 0, sizeof b, sizeof b};
    qs_up r = zip_unpack(e->method, p, e->csize, &o);
    if (r != QS_UP_DONE && r != QS_UP_FULL) return QS_ZK_UNREADABLE;
    e->carries = (uint8_t)qs_carrier_may(b, o.n, e->usize);
    qs_stream s = qs_stream_of((qs_buf){b, o.n});
    if (s == QS_ST_NONE || s == QS_ST_LZMA || r == QS_UP_DONE) return qs_zip_kind_of(b, o.n, e->usize, name, e->name_len);
    /* a stream that was compressed again: 1 MB of it holds the first block of every format */
    qs_sink w = {0};
    w.max = e->usize < 1u << 20 ? e->usize : 1u << 20;
    r = zip_unpack(e->method, p, e->csize, &w);
    qs_zip_kind k = (r == QS_UP_DONE || r == QS_UP_FULL) && w.n ? qs_zip_kind_of(w.p, w.n, e->usize, name, e->name_len) : QS_ZK_UNREADABLE;
    free(w.p);
    return k;
}

/* sizes and offset that do not fit 32 bits: APPNOTE 4.5.3. 0 = a needed value is missing */
static int zip64(qs_buf f, uint64_t o, uint64_t end, uint64_t *us, uint64_t *cs, uint64_t *lo) {
    uint64_t *need[3] = {us, cs, lo};
    if (*us != 0xFFFFFFFFu && *cs != 0xFFFFFFFFu && *lo != 0xFFFFFFFFu) return 1;
    for (; o + 4 <= end; o += 4u + r16(f, o + 2)) {
        if (r16(f, o) != 1) continue;
        uint64_t q = o + 4, e = q + r16(f, o + 2);
        if (e > end) return 0;
        for (int i = 0; i < 3; i++) {
            if (*need[i] != 0xFFFFFFFFu) continue;
            if (q + 8 > e) return 0;
            *need[i] = r64(f, q), q += 8;
        }
        return 1;
    }
    return 0;
}

qs_rc qs_zip_open_quick(qs_buf f, qs_zip *z) { return qs_zip_open_as(f, 0, NULL, 0, z); }
qs_rc qs_zip_open(qs_buf f, qs_zip *z) { return qs_zip_open_as(f, 1, NULL, 0, z); }

qs_rc qs_zip_open_as(qs_buf f, int full, const uint8_t *name, uint32_t name_len, qs_zip *z) {
    if (f.len >= 4 && ((f.ptr[0] == 'M' && f.ptr[1] == 'Z') || memcmp(f.ptr, "\x7F" "ELF", 4) == 0)) return qs_carrier_open(f, full, z);
    if (f.len >= 2 && f.ptr[0] == '#' && f.ptr[1] == '!') return qs_script_open(f, z);
    if (qs_macho_universal(f.ptr, f.len)) return qs_macho_universal_open(f, z);
    if (qs_cab_is(f)) return qs_cab_open(f, full, z);
    if (qs_cfb_is(f)) return qs_cfb_open(f, z);
    if (qs_tar_is(f)) return qs_tar_open(f, z);
    if (qs_7z_is(f)) return qs_7z_open(f, full, z);
    if (qs_deb_is(f)) return qs_deb_open(f, z);
    if (qs_rpm_is(f)) return qs_rpm_open(f, z);
    if (qs_cpio_is(f)) return qs_cpio_open(f, z);
    if (!pk(f) && !crx(f) && qs_stream_of(f) != QS_ST_NONE) return qs_stream_open(f, name, name_len, z);
    memset(z, 0, sizeof *z);
    z->damaged = 1;
    if (f.len < 22) return QS_RC_OK;
    uint64_t e = f.len - 22, stop = e > 65535 ? e - 65535 : 0;
    while (r32(f, e) != 0x06054b50u || e + 22 + r16(f, e + 20) > f.len)
        if (e-- == stop) return QS_RC_OK;
    uint64_t n = r16(f, e + 10), size = r32(f, e + 12), off = r32(f, e + 16), dir_end = e;
    if ((n == 0xFFFF || size == 0xFFFFFFFFu || off == 0xFFFFFFFFu) && e >= 20 && r32(f, e - 20) == 0x07064b50u) {
        uint64_t r = r64(f, e - 12);
        if (!qs_range_ok(f.len, r, 56) || r32(f, r) != 0x06064b50u) return QS_RC_OK;
        n = r64(f, r + 32), size = r64(f, r + 40), off = r64(f, r + 48), dir_end = r;
    }
    if (size > dir_end || off > dir_end - size) return QS_RC_OK;
    uint64_t base = dir_end - size - off, p = off + base; /* bytes in front of the archive move every offset */
    uint64_t cap = size / 46 < n ? size / 46 : n;
    z->damaged = cap != n;
    if (cap > QS_ZIP_MAX_ENTRIES) cap = QS_ZIP_MAX_ENTRIES, z->damaged = 1;
    if (cap && (z->e = (qs_zip_entry *)calloc((size_t)cap, sizeof *z->e)) == NULL) return QS_RC_NO_MEMORY;
    uint64_t packed = 0, total = 0;
    while (z->n < cap) {
        if (!qs_range_ok(dir_end, p, 46) || r32(f, p) != 0x02014b50u) { z->damaged = 1; break; }
        qs_zip_entry *t = &z->e[z->n];
        uint64_t nl = r16(f, p + 28), xl = r16(f, p + 30), cl = r16(f, p + 32), lo = r32(f, p + 42), len = 46 + nl + xl + cl;
        if (!qs_range_ok(dir_end, p, len)) { z->damaged = 1; break; }
        t->method = r16(f, p + 10), t->crc = r32(f, p + 16), t->csize = r32(f, p + 20), t->usize = r32(f, p + 24);
        t->name_off = p + 46, t->name_len = (uint16_t)nl;
        int ok = zip64(f, p + 46 + nl, p + 46 + nl + xl, &t->usize, &t->csize, &lo);
        z->n++;
        if (nl && f.ptr[p + 46 + nl - 1] == '/' && t->usize == 0) t->kind = QS_ZK_FOLDER;
        else {
            /* bit 0: encrypted */
            z->encrypted += r16(f, p + 8) & 1;
            ok = ok && !(r16(f, p + 8) & 1) && zip_method(t->method) && lo <= f.len - base && qs_range_ok(f.len, lo + base, 30) &&
                 r32(f, lo + base) == 0x04034b50u;
            if (ok) {
                t->data_off = lo + base + 30 + r16(f, lo + base + 26) + r16(f, lo + base + 28);
                ok = qs_range_ok(f.len, t->data_off, t->csize) && (t->method != 0 || t->csize == t->usize);
            }
            t->kind = (uint8_t)(!ok ? QS_ZK_UNREADABLE : t->usize == 0 ? QS_ZK_OTHER : kind_of(f, t));
            if (t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE || t->kind == QS_ZK_JAVA) {
                /* members that share data ("zip bombs") add up to more than the file holds */
                if (t->usize > (t->kind == QS_ZK_JAVA ? QS_ZIP_MAX_CLASS : t->kind == QS_ZK_ARCHIVE && t->method == 0 ? QS_ZIP_MAX_TOTAL : QS_ZIP_MAX_MEMBER) || t->usize > QS_ZIP_MAX_TOTAL - total || t->csize > f.len - packed ||
                    (t->kind != QS_ZK_JAVA && z->files + z->archives == QS_ZIP_MAX_SCANNED))
                    t->kind = QS_ZK_UNREADABLE;
                else packed += t->csize, total += t->usize;
            }
        }
        z->files += t->kind == QS_ZK_FILE, z->archives += t->kind == QS_ZK_ARCHIVE;
        z->java += t->kind == QS_ZK_JAVA, z->dex += t->kind == QS_ZK_DEX, z->unreadable += t->kind == QS_ZK_UNREADABLE;
        p += len;
    }
    return QS_RC_OK;
}

void qs_zip_free(qs_zip *z) {
    free(z->e), free(z->names), free(z->block.p);
    if (z->drop) z->drop(z->more);
    memset(z, 0, sizeof *z);
}

qs_rc qs_zip_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len) {
    *out = NULL, *len = 0;
    if (i >= z->n || (z->e[i].kind != QS_ZK_FILE && z->e[i].kind != QS_ZK_ARCHIVE && z->e[i].kind != QS_ZK_JAVA)) return QS_RC_BAD_ARG;
    const qs_zip_entry *t = &z->e[i];
    if (z->format == QS_AF_EXE) return qs_carrier_extract(f, z, i, out, len);
    if (t->method == 0xFFFF) return qs_stream_extract(f, out, len);
    qs_sink o = {(uint8_t *)malloc((size_t)t->usize ? (size_t)t->usize : 1), 0, t->usize, t->usize};
    if (o.p == NULL) return QS_RC_NO_MEMORY;
    qs_rc rc = QS_RC_OK;
    switch (z->format) {
    case QS_AF_CAB: rc = qs_cab_extract(f, z, i, o.p); break;
    case QS_AF_CFB: rc = qs_cfb_extract(f, t, o.p); break;
    case QS_AF_7Z: rc = qs_7z_extract(f, z, i, o.p); break;
    case QS_AF_ZIP: {
        qs_up r = QS_UP_DONE;
        if (t->method == 0) memcpy(o.p, f.ptr + t->data_off, (size_t)t->usize), o.n = t->usize;
        else r = zip_unpack(t->method, f.ptr + t->data_off, t->csize, &o);
        /* LZMA may have its end marker still to come when the size is reached */
        rc = r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : (r == QS_UP_DONE || (r == QS_UP_FULL && t->method == 14)) && o.n == t->usize && qs_crc32(o.p, o.n) == t->crc ? QS_RC_OK : QS_RC_BAD_ARG;
        break;
    }
    default: memcpy(o.p, f.ptr + t->data_off, (size_t)t->usize); /* the bytes lie in the file as they are */
    }
    if (rc != QS_RC_OK) { free(o.p); return rc; }
    *out = o.p, *len = t->usize;
    return QS_RC_OK;
}
