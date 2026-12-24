/* ZIP reader and DEFLATE decoder (SPEC D58); contract: include/qs/zip.h. Written from the two specifications. */
#include "qs/zip.h"
#include "qs/cab.h"
#include "qs/tar.h"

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

int qs_inflate(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t cap, uint64_t *got) { return qs_inflate_after(in, n, out, 0, cap, got); }

int qs_inflate_after(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t have, uint64_t cap, uint64_t *got) {
    static const uint16_t LB[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const uint8_t LX[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint16_t DB[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const uint8_t DX[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    static const uint8_t ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    bits b = {in, in + n, 0, 0, 0};
    uint64_t o = have;
    huff lit, dst;
    int last;
    *got = have;
    do {
        last = (int)take(&b, 1);
        uint32_t type = take(&b, 2);
        if (b.bad || type == 3) return 0;
        if (type == 0) {
            take(&b, b.n & 7); /* to the next byte */
            uint32_t len = take(&b, 16), inv = take(&b, 16);
            if (b.bad || (len ^ inv) != 0xFFFF) return 0;
            for (; len; len--) {
                if (o == cap) return 2;
                uint32_t c = take(&b, 8);
                if (b.bad) return 0;
                out[o++] = (uint8_t)c, *got = o;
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
            if (b.bad || nl > 286 || nd > 30 || build(&lit, len, 19)) return 0;
            memset(len, 0, sizeof len);
            for (i = 0; i < nl + nd;) {
                int s = decode(&b, &lit);
                if (s < 0) return 0;
                if (s < 16) { len[i++] = (uint8_t)s; continue; }
                if (s == 16 && i == 0) return 0;
                uint8_t v = s == 16 ? len[i - 1] : 0;
                uint32_t r = s == 16 ? 3 + take(&b, 2) : s == 17 ? 3 + take(&b, 3) : 11 + take(&b, 7);
                if (b.bad || i + r > nl + nd) return 0;
                while (r--) len[i++] = v;
            }
            if (len[256] == 0 || build(&lit, len, nl) || build(&dst, len + nl, nd)) return 0;
        }
        for (;;) {
            int s = decode(&b, &lit);
            if (s < 0) return 0;
            if (s == 256) break;
            if (s < 256) {
                if (o == cap) return 2;
                out[o++] = (uint8_t)s, *got = o;
                continue;
            }
            if (s > 285) return 0;
            uint32_t l = LB[s - 257] + take(&b, LX[s - 257]);
            int d = decode(&b, &dst);
            if (d < 0 || d > 29) return 0;
            uint64_t back = (uint64_t)DB[d] + take(&b, DX[d]);
            if (b.bad || back > o) return 0;
            for (; l; l--, o++) {
                if (o == cap) { *got = o; return 2; }
                out[o] = out[o - back];
            }
            *got = o;
        }
    } while (!last);
    return 1;
}

uint32_t qs_crc32(const uint8_t *p, uint64_t n) { /* APPNOTE 4.4.7; bit-reversed polynomial 0xEDB88320, four bits at a time */
    uint32_t t[16], c = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < 16; i++) {
        uint32_t v = i;
        for (int k = 0; k < 4; k++) v = v >> 1 ^ (v & 1 ? 0xEDB88320u : 0);
        t[i] = v;
    }
    for (uint64_t i = 0; i < n; i++) {
        c ^= p[i];
        c = c >> 4 ^ t[c & 15];
        c = c >> 4 ^ t[c & 15];
    }
    return ~c;
}

/* ---- ZIP ---- */
static uint16_t r16(qs_buf f, uint64_t o) { uint16_t v; qs_rd_u16le(f, o, &v); return v; } /* 0 outside the file */
static uint32_t r32(qs_buf f, uint64_t o) { uint32_t v; qs_rd_u32le(f, o, &v); return v; }
static uint64_t r64(qs_buf f, uint64_t o) { uint64_t v; qs_rd_u64le(f, o, &v); return v; }

static int pk(qs_buf f) { return r32(f, 0) == 0x04034b50u || (r32(f, 0) == 0x06054b50u && f.len >= 22); }

int qs_zip_is(qs_buf f) { return pk(f) || qs_cab_is(f) || qs_cfb_is(f) || qs_tar_is(f) || qs_gz_is(f); }
const uint8_t *qs_zip_name(qs_buf f, const qs_zip *z, uint32_t i) { return (z->names ? z->names : f.ptr) + z->e[i].name_off; }

static int ends(const uint8_t *name, uint32_t len, const char *ext) {
    size_t n = strlen(ext);
    return len > n && _strnicmp((const char *)name + len - n, ext, n) == 0;
}

qs_zip_kind qs_zip_kind_of(const uint8_t *b, uint32_t got, const uint8_t *name, uint32_t len) {
    static const char *const KEY[] = {".der", ".cer", ".crt", ".pem", ".key", ".pfx", ".p12", ".p7b", ".jks", ".jceks"};
    static const char *const GZ[] = {".tar.gz", ".tgz", ".crate"};
    if (got >= 4 && memcmp(b, "PK\3\4", 4) == 0) return QS_ZK_ARCHIVE;
    if (got >= 8 && memcmp(b, "MSCF\0\0\0\0", 8) == 0) return QS_ZK_ARCHIVE;
    if (got >= 512 && qs_tar_is((qs_buf){b, 512})) return QS_ZK_ARCHIVE;
    if (got >= 3 && b[0] == 0x1F && b[1] == 0x8B && b[2] == 8)
        for (size_t i = 0; i < sizeof GZ / sizeof *GZ; i++)
            if (ends(name, len, GZ[i])) return QS_ZK_ARCHIVE;
    if (qs_gz_holds_tar((qs_buf){b, got})) return QS_ZK_ARCHIVE; /* SPEC D68 */
    /* archives of kinds that are not opened (zstd, xz, 7z, rar): what they hold must not be passed over in silence */
    if (got >= 6 && (memcmp(b, "\x28\xB5\x2F\xFD", 4) == 0 || memcmp(b, "\xFD" "7zXZ\0", 6) == 0 || memcmp(b, "7z\xBC\xAF\x27\x1C", 6) == 0 || memcmp(b, "Rar!\x1A\x07", 6) == 0)) return QS_ZK_UNREADABLE;
    if (got >= 4 && (memcmp(b, "\xFE\xED\xFE\xED", 4) == 0 || memcmp(b, "\xCE\xCE\xCE\xCE", 4) == 0) && got >= 12 && b[4] == 0 && b[5] == 0 && b[6] == 0) return QS_ZK_FILE; /* SPEC D64 */
    if (got >= 8 && memcmp(b, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) /* also the format of old Office documents */
        return ends(name, len, ".msi") || ends(name, len, ".msp") || ends(name, len, ".msm") ? QS_ZK_ARCHIVE : QS_ZK_OTHER;
    if (got >= 4 && memcmp(b, "\xCA\xFE\xBA\xBE", 4) == 0 && ends(name, len, ".class")) return QS_ZK_JAVA;
    if (got >= 4 && memcmp(b, "dex\n", 4) == 0) return QS_ZK_DEX;
    if ((got >= 2 && b[0] == 'M' && b[1] == 'Z') || (got >= 4 && memcmp(b, "\x7f" "ELF", 4) == 0) || (got >= 11 && memcmp(b, "-----BEGIN ", 11) == 0))
        return QS_ZK_FILE;
    for (size_t i = 0; i < sizeof KEY / sizeof *KEY; i++)
        if (ends(name, len, KEY[i])) return QS_ZK_FILE;
    return QS_ZK_OTHER;
}
static qs_zip_kind kind_of(qs_buf f, const qs_zip_entry *e) {
    uint8_t b[512];
    uint64_t got = 0;
    const uint8_t *p = f.ptr + e->data_off;
    if (e->method == 0) {
        got = e->csize < sizeof b ? e->csize : sizeof b;
        memcpy(b, p, (size_t)got);
    } else if (!qs_inflate(p, e->csize, b, sizeof b, &got)) {
        return QS_ZK_UNREADABLE;
    }
    return qs_zip_kind_of(b, (uint32_t)got, f.ptr + e->name_off, e->name_len);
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

qs_rc qs_zip_open_quick(qs_buf f, qs_zip *z) { return qs_cab_is(f) ? qs_cab_open(f, 0, z) : qs_zip_open(f, z); }

qs_rc qs_zip_open(qs_buf f, qs_zip *z) {
    if (qs_cab_is(f)) return qs_cab_open(f, 1, z);
    if (qs_cfb_is(f)) return qs_cfb_open(f, z);
    if (qs_gz_is(f)) return qs_gz_open(f, z);
    if (qs_tar_is(f)) return qs_tar_open(f, z);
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
            ok = ok && !(r16(f, p + 8) & 1) && (t->method == 0 || t->method == 8) && lo <= f.len - base && qs_range_ok(f.len, lo + base, 30) &&
                 r32(f, lo + base) == 0x04034b50u;
            if (ok) {
                t->data_off = lo + base + 30 + r16(f, lo + base + 26) + r16(f, lo + base + 28);
                ok = qs_range_ok(f.len, t->data_off, t->csize) && (t->method == 8 || t->csize == t->usize);
            }
            t->kind = (uint8_t)(!ok ? QS_ZK_UNREADABLE : t->usize == 0 ? QS_ZK_OTHER : kind_of(f, t));
            if (t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE || t->kind == QS_ZK_JAVA) {
                /* members that share data ("zip bombs") add up to more than the file holds */
                if (t->usize > (t->kind == QS_ZK_JAVA ? QS_ZIP_MAX_CLASS : QS_ZIP_MAX_MEMBER) || t->usize > QS_ZIP_MAX_TOTAL - total || t->csize > f.len - packed ||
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
    free(z->e), free(z->names);
    memset(z, 0, sizeof *z);
}

qs_rc qs_zip_extract(qs_buf f, const qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len) {
    *out = NULL, *len = 0;
    if (i >= z->n || (z->e[i].kind != QS_ZK_FILE && z->e[i].kind != QS_ZK_ARCHIVE && z->e[i].kind != QS_ZK_JAVA)) return QS_RC_BAD_ARG;
    const qs_zip_entry *t = &z->e[i];
    uint8_t *b = (uint8_t *)malloc((size_t)t->usize);
    if (b == NULL) return QS_RC_NO_MEMORY;
    if (z->format == QS_AF_TAR) {
        memcpy(b, f.ptr + t->data_off, (size_t)t->usize);
        *out = b, *len = t->usize;
        return QS_RC_OK;
    }
    if (z->format != QS_AF_ZIP && z->format != QS_AF_GZ) {
        qs_rc rc = z->format == QS_AF_CAB ? qs_cab_extract(f, t, b) : qs_cfb_extract(f, t, b);
        if (rc != QS_RC_OK) { free(b); return rc; }
        *out = b, *len = t->usize;
        return QS_RC_OK;
    }
    uint64_t got = t->usize;
    int ok = 1;
    if (t->method == 0) memcpy(b, f.ptr + t->data_off, (size_t)t->usize);
    else ok = qs_inflate(f.ptr + t->data_off, t->csize, b, t->usize, &got) == 1;
    if (!ok || got != t->usize || qs_crc32(b, got) != t->crc) {
        free(b);
        return QS_RC_BAD_ARG;
    }
    *out = b, *len = got;
    return QS_RC_OK;
}
