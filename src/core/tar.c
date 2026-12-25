/* tar, single compressed streams, Debian and RPM packages, cpio (SPEC D64, D73); contract: include/qs/tar.h. Every offset and size comes from the file and is checked before use. */
#include "qs/carrier.h"
#include "qs/tar.h"
#include "qs/streams.h"

#include <stdlib.h>
#include <string.h>

/* a number field: octal digits, or (GNU, S74) base 256 when the first bit is set. 0 = not a number */
static int number(const uint8_t *p, uint32_t n, uint64_t *v) {
    uint32_t i = 0;
    *v = 0;
    if (p[0] & 0x80) {
        if (p[0] != 0x80) return 0; /* negative */
        for (i = 1; i < n; i++) {
            if (*v >> 55) return 0;
            *v = *v << 8 | p[i];
        }
        return 1;
    }
    while (i < n && p[i] == ' ') i++;
    uint32_t from = i;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) *v = *v << 3 | (uint64_t)(p[i] - '0'); /* at most 12 digits */
    return i > from && (i == n || p[i] == 0 || p[i] == ' ');
}

/* the 512 bytes at o are a header with a correct checksum */
static int header(qs_buf f, uint64_t o) {
    if (!qs_range_ok(f.len, o, 512) || memcmp(f.ptr + o + 257, "ustar", 5) != 0) return 0;
    uint64_t want, sum = 0;
    if (!number(f.ptr + o + 148, 8, &want)) return 0;
    for (uint32_t i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? ' ' : f.ptr[o + i];
    return sum == want;
}

int qs_tar_is(qs_buf f) { return header(f, 0); }
int qs_gz_is(qs_buf f) { return f.len >= 18 && f.ptr[0] == 0x1F && f.ptr[1] == 0x8B && f.ptr[2] == 8; }

static uint32_t text_len(const uint8_t *p, uint32_t n) {
    uint32_t i = 0;
    while (i < n && p[i]) i++;
    return i;
}

/* "%d %s=%s\n" records of a pax header: the values of path and size, where present. 0 = damaged */
static int pax(qs_buf f, uint64_t o, uint64_t end, uint64_t *path, uint32_t *path_len, uint64_t *size) {
    while (o < end) {
        uint64_t n = 0, p = o;
        for (; p < end && f.ptr[p] >= '0' && f.ptr[p] <= '9'; p++)
            if ((n = n * 10 + (uint64_t)(f.ptr[p] - '0')) > end - o) return 0;
        if (p == o || p == end || f.ptr[p] != ' ' || n < p - o + 3 || f.ptr[o + n - 1] != '\n') return 0;
        const uint8_t *k = f.ptr + ++p;
        uint64_t left = o + n - 1 - p; /* keyword=value */
        if (left >= 5 && memcmp(k, "path=", 5) == 0) *path = p + 5, *path_len = left - 5 > 65535 ? 65535 : (uint32_t)(left - 5);
        if (left > 5 && memcmp(k, "size=", 5) == 0) {
            uint64_t v = 0;
            for (uint64_t i = 5; i < left; i++) {
                if (k[i] < '0' || k[i] > '9' || v > UINT64_MAX / 10 - 1) return 0;
                v = v * 10 + (uint64_t)(k[i] - '0');
            }
            *size = v;
        }
        o += n;
    }
    return 1;
}

qs_rc qs_tar_open(qs_buf f, qs_zip *z) {
    memset(z, 0, sizeof *z);
    z->format = QS_AF_TAR;
    uint32_t cap = 0, ncap = 0, nn = 0;
    uint64_t o = 0, path = 0, psize = UINT64_MAX;
    uint32_t path_len = 0;
    int have_path = 0;
    while (header(f, o)) {
        const uint8_t *h = f.ptr + o;
        uint64_t size, data = o + 512;
        uint8_t type = h[156];
        if (!number(h + 124, 12, &size)) { z->damaged = 1; break; }
        int special = type == 'x' || type == 'g' || type == 'L' || type == 'K';
        if (!special && psize != UINT64_MAX) size = psize;
        int data_follows = !(type >= '1' && type <= '6'); /* links, devices, folders and FIFOs have none */
        if (!data_follows) size = 0;
        if (!qs_range_ok(f.len, data, size)) { z->damaged = 1; break; }
        uint64_t next = data + (size + 511) / 512 * 512; /* size is at most the file's */
        if (special) {
            if (type == 'x' && !pax(f, data, data + size, &path, &path_len, &psize)) { z->damaged = 1; break; }
            if (type == 'x' && path) have_path = 1;
            if (type == 'L') path = data, path_len = text_len(f.ptr + data, size > 65535 ? 65535 : (uint32_t)size), have_path = 1;
            o = next;
            continue;
        }
        if (z->n == QS_ZIP_MAX_ENTRIES) { z->damaged = 1; break; }
        uint32_t a = text_len(h + 345, 155), b = text_len(h, 100);
        int posix = memcmp(h + 257, "ustar\0", 6) == 0; /* GNU's older format uses the prefix field for other things */
        uint32_t need = have_path ? path_len : b + (posix && a ? a + 1 : 0);
        if (z->n == cap) {
            uint32_t c = cap ? cap * 2 : 64;
            qs_zip_entry *q = (qs_zip_entry *)realloc(z->e, (size_t)c * sizeof *q);
            if (!q) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
            z->e = q, cap = c;
        }
        if (need > QS_TAR_MAX_NAMES - nn) { z->damaged = 1; break; }
        if (nn + need + 1 > ncap) {
            uint32_t c = (nn + need + 1) * 2;
            uint8_t *q = (uint8_t *)realloc(z->names, c);
            if (!q) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
            z->names = q, ncap = c;
        }
        qs_zip_entry *t = &z->e[z->n++];
        memset(t, 0, sizeof *t);
        t->name_off = nn, t->name_len = (uint16_t)need, t->data_off = data, t->csize = t->usize = size;
        uint8_t *nm = z->names + nn;
        if (have_path) memcpy(nm, f.ptr + path, need);
        else {
            if (posix && a) memcpy(nm, h + 345, a), nm[a] = '/', nm += a + 1;
            memcpy(nm, h, b);
        }
        nm = z->names + nn, nn += need;
        if (type == '5' || (type != '0' && type != 0 && type != '7')) t->kind = type == '5' ? QS_ZK_FOLDER : type == 'S' ? QS_ZK_UNREADABLE : QS_ZK_OTHER;
        else t->kind = (uint8_t)(size == 0 ? QS_ZK_OTHER : qs_zip_kind_of(f.ptr + data, size, size, nm, need)), t->carries = (uint8_t)qs_carrier_may(f.ptr + data, size, size);
        qs_zip_count(z, t, (qs_zip_kind)t->kind);
        have_path = 0, path = 0, psize = UINT64_MAX;
        if (next >= f.len) { o = f.len; break; }
        o = next;
    }
    /* the archive ends with two blocks of zero bytes, or simply with the file */
    if (!z->damaged && o < f.len)
        for (uint64_t i = o; i < f.len && i < o + 512; i++) z->damaged |= f.ptr[i] != 0;
    return QS_RC_OK;
}

/* ---- one compressed stream ---- */
qs_rc qs_stream_open(qs_buf f, const uint8_t *name, uint32_t name_len, qs_zip *z) {
    static const char *const EXT[] = {".gz", ".xz", ".zst", ".bz2", ".lzma"}, *const TAR[] = {".tgz", ".txz", ".tzst", ".tbz2", ".tbz", ".tlz", ".crate"};
    int tar = 0;
    memset(z, 0, sizeof *z);
    for (int i = 0; i < 12; i++) {
        const char *x = i < 5 ? EXT[i] : TAR[i - 5];
        uint32_t n = (uint32_t)strlen(x), k = 0;
        if (name_len <= n) continue;
        while (k < n && (name[name_len - n + k] | (k ? 32 : 0)) == x[k]) k++;
        if (k == n) { name_len -= n, tar = i >= 5; break; }
    }
    if (name_len > 1000) name_len = 1000;

    qs_stream s = qs_stream_of(f);
    z->format = s == QS_ST_XZ ? QS_AF_XZ : s == QS_ST_ZSTD ? QS_AF_ZSTD : s == QS_ST_BZIP2 ? QS_AF_BZIP2 : s == QS_ST_LZMA ? QS_AF_LZMA : QS_AF_GZ;
    if (name_len == 0) name = (const uint8_t *)"content", name_len = 7;
    if (s == QS_ST_GZIP && (f.ptr[3] & 8)) { /* RFC 1952 2.3: the name follows the extra field */
        uint64_t o = 10;
        uint16_t x = 0;
        if (f.ptr[3] & 4) qs_rd_u16le(f, o, &x), o += 2u + (uint64_t)x;
        uint64_t e = o;
        while (e < f.len && f.ptr[e] && e - o < 65535) e++;
        if (e < f.len && e > o) name = f.ptr + o, name_len = (uint32_t)(e - o), tar = 0;
    }
    z->e = (qs_zip_entry *)calloc(1, sizeof *z->e);
    z->names = (uint8_t *)malloc((size_t)name_len + 4);
    if (!z->e || !z->names) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
    memcpy(z->names, name, name_len);
    if (tar) memcpy(z->names + name_len, ".tar", 4), name_len += 4;
    name = z->names;
    z->n = 1, z->e->name_len = (uint16_t)name_len, z->e->csize = f.len, z->e->method = 0xFFFF;
    uint8_t head[512];
    qs_sink o = {head, 0, sizeof head, sizeof head};
    qs_up r = qs_unstream(s, f, &o);
    if (r == QS_UP_NO_MEMORY) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
    qs_zip_count(z, z->e, r == QS_UP_DONE || r == QS_UP_FULL ? (o.n ? qs_zip_kind_of(head, o.n, r == QS_UP_FULL ? UINT64_MAX : o.n, name, name_len) : QS_ZK_OTHER) : QS_ZK_UNREADABLE);
    return QS_RC_OK;
}

qs_rc qs_stream_extract(qs_buf f, uint8_t **out, uint64_t *len) {
    qs_sink o = {0};
    qs_stream s = qs_stream_of(f);
    uint32_t isize;
    o.max = QS_ZIP_MAX_MEMBER;
    /* one gzip member says how long it is; DEFLATE makes at most 258 bytes out of 2 bits */
    if (s == QS_ST_GZIP && qs_rd_u32le(f, f.len - 4, &isize) == QS_RC_OK && isize <= o.max && isize / 1032 <= f.len && !qs_sink_room(&o, isize)) return QS_RC_NO_MEMORY;
    qs_up r = qs_unstream(s, f, &o);
    if (r != QS_UP_DONE) {
        free(o.p);
        return r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : r == QS_UP_FULL ? QS_RC_TOO_LARGE : QS_RC_BAD_ARG;
    }
    if (o.p == NULL && (o.p = (uint8_t *)malloc(1)) == NULL) return QS_RC_NO_MEMORY;
    *out = o.p, *len = o.n;
    return QS_RC_OK;
}

/* adds a member whose bytes lie in the file as they are */
static qs_rc add(qs_zip *z, uint32_t *cap, uint32_t *ncap, uint32_t *nn, qs_buf f, const uint8_t *name, uint32_t name_len, uint64_t off, uint64_t size, int kind) {
    if (z->n == *cap) {
        uint32_t c = *cap ? *cap * 2 : 64;
        qs_zip_entry *q = (qs_zip_entry *)realloc(z->e, (size_t)c * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        z->e = q, *cap = c;
    }
    if (*nn + name_len + 1 > *ncap) {
        uint32_t c = (*nn + name_len + 1) * 2;
        uint8_t *q = (uint8_t *)realloc(z->names, c);
        if (!q) return QS_RC_NO_MEMORY;
        z->names = q, *ncap = c;
    }
    qs_zip_entry *t = &z->e[z->n++];
    memset(t, 0, sizeof *t);
    memcpy(z->names + *nn, name, name_len);
    t->name_off = *nn, t->name_len = (uint16_t)name_len, t->data_off = off, t->csize = t->usize = size, *nn += name_len;
    qs_zip_count(z, t, kind >= 0 ? (qs_zip_kind)kind : size == 0 ? QS_ZK_OTHER : qs_zip_kind_of(f.ptr + off, size, size, name, name_len));
    return QS_RC_OK;
}

/* ---- Debian packages: deb(5) ---- */
int qs_deb_is(qs_buf f) { return f.len >= 68 && memcmp(f.ptr, "!<arch>\ndebian-binary", 21) == 0; }
qs_rc qs_deb_open(qs_buf f, qs_zip *z) {
    uint32_t cap = 0, ncap = 0, nn = 0;
    uint64_t at = 8;
    memset(z, 0, sizeof *z);
    z->format = QS_AF_DEB;
    while (at < f.len) {
        if (!qs_range_ok(f.len, at, 60) || memcmp(f.ptr + at + 58, "`\n", 2) != 0 || z->n == 64) { z->damaged = 1; break; }
        const uint8_t *h = f.ptr + at;
        uint64_t size = 0;
        uint32_t i = 48, nl = 0;
        for (; i < 58 && h[i] >= '0' && h[i] <= '9'; i++) size = size * 10 + (uint64_t)(h[i] - '0');
        while (nl < 16 && h[nl] != ' ' && h[nl] != '/') nl++;
        if (i == 48 || !qs_range_ok(f.len, at + 60, size)) { z->damaged = 1; break; }
        qs_rc rc = add(z, &cap, &ncap, &nn, f, h, nl, at + 60, size, -1);
        if (rc != QS_RC_OK) { qs_zip_free(z); return rc; }
        at += 60 + size + (size & 1);
    }
    return QS_RC_OK;
}

/* ---- RPM packages, format version 4: lead, signature header, header, payload ---- */
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
int qs_rpm_is(qs_buf f) { return f.len >= 96 + 32 && memcmp(f.ptr, "\xED\xAB\xEE\xDB", 4) == 0; }
qs_rc qs_rpm_open(qs_buf f, qs_zip *z) {
    uint32_t cap = 0, ncap = 0, nn = 0;
    uint64_t at = 96;
    memset(z, 0, sizeof *z);
    z->format = QS_AF_RPM;
    for (int k = 0; k < 2; k++) {
        if (!qs_range_ok(f.len, at, 16) || memcmp(f.ptr + at, "\x8E\xAD\xE8\x01", 4) != 0) { z->damaged = 1; return QS_RC_OK; }
        at += 16 + (uint64_t)be32(f.ptr + at + 8) * 16 + be32(f.ptr + at + 12);
        if (k == 0) at = (at + 7) & ~UINT64_C(7); /* the signature is padded */
    }
    if (at >= f.len) { z->damaged = 1; return QS_RC_OK; }
    qs_rc rc = add(z, &cap, &ncap, &nn, f, (const uint8_t *)"payload.cpio", 12, at, f.len - at, -1);
    if (rc == QS_RC_OK && z->e->kind != QS_ZK_ARCHIVE && z->e->kind != QS_ZK_UNREADABLE) z->damaged = 1; /* a payload is always an archive */
    if (rc != QS_RC_OK) qs_zip_free(z);
    return rc;
}

/* ---- cpio, the "new ASCII" format: cpio(5) ---- */
static int hex8(const uint8_t *p, uint32_t *v) {
    *v = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t c = p[i], d = c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : 16;
        if (d == 16) return 0;
        *v = *v << 4 | d;
    }
    return 1;
}
int qs_cpio_is(qs_buf f) {
    uint32_t v;
    return f.len >= 110 && memcmp(f.ptr, "07070", 5) == 0 && (f.ptr[5] == '1' || f.ptr[5] == '2') && hex8(f.ptr + 6, &v) && hex8(f.ptr + 94, &v) && v > 0;
}
qs_rc qs_cpio_open(qs_buf f, qs_zip *z) {
    uint32_t cap = 0, ncap = 0, nn = 0;
    uint64_t at = 0;
    memset(z, 0, sizeof *z);
    z->format = QS_AF_CPIO;
    for (;;) {
        uint32_t mode, size, nl;
        z->damaged = 1; /* until the trailer */
        if (!qs_range_ok(f.len, at, 110) || !qs_cpio_is((qs_buf){f.ptr + at, f.len - at}) || !hex8(f.ptr + at + 14, &mode) || !hex8(f.ptr + at + 54, &size) || !hex8(f.ptr + at + 94, &nl)) break;
        uint64_t name = at + 110, data = (name + nl + 3) & ~UINT64_C(3);
        if (nl > 65535 || !qs_range_ok(f.len, name, nl) || data > f.len || !qs_range_ok(f.len, data, size)) break;
        if (nl == 11 && memcmp(f.ptr + name, "TRAILER!!!", 11) == 0) { z->damaged = 0; break; }
        if (z->n == QS_ZIP_MAX_ENTRIES || nn > QS_TAR_MAX_NAMES - nl) break;
        uint32_t type = mode & 0170000;
        qs_rc rc = add(z, &cap, &ncap, &nn, f, f.ptr + name, nl - 1, data, size, type == 0040000 ? QS_ZK_FOLDER : type == 0100000 ? -1 : QS_ZK_OTHER);
        if (rc != QS_RC_OK) { qs_zip_free(z); return rc; }
        at = (data + size + 3) & ~UINT64_C(3);
    }
    return QS_RC_OK;
}
