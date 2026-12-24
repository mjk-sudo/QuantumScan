/* tar and gzip (SPEC D64); contract: include/qs/tar.h. Every offset and size comes from the file and is checked before use. */
#include "qs/tar.h"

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
        uint32_t got = size < 512 ? (uint32_t)size : 512;
        if (type == '5' || (type != '0' && type != 0 && type != '7')) t->kind = type == '5' ? QS_ZK_FOLDER : type == 'S' ? QS_ZK_UNREADABLE : QS_ZK_OTHER;
        else t->kind = (uint8_t)(size == 0 ? QS_ZK_OTHER : qs_zip_kind_of(f.ptr + data, got, nm, need));
        if ((t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE || t->kind == QS_ZK_JAVA) &&
            (size > (t->kind == QS_ZK_JAVA ? QS_ZIP_MAX_CLASS : QS_ZIP_MAX_MEMBER) || (t->kind != QS_ZK_JAVA && z->files + z->archives == QS_ZIP_MAX_SCANNED)))
            t->kind = QS_ZK_UNREADABLE;
        z->files += t->kind == QS_ZK_FILE, z->archives += t->kind == QS_ZK_ARCHIVE, z->java += t->kind == QS_ZK_JAVA;
        z->dex += t->kind == QS_ZK_DEX, z->unreadable += t->kind == QS_ZK_UNREADABLE;
        have_path = 0, path = 0, psize = UINT64_MAX;
        if (next >= f.len) { o = f.len; break; }
        o = next;
    }
    /* the archive ends with two blocks of zero bytes, or simply with the file */
    if (!z->damaged && o < f.len)
        for (uint64_t i = o; i < f.len && i < o + 512; i++) z->damaged |= f.ptr[i] != 0;
    return QS_RC_OK;
}

int qs_gz_holds_tar(qs_buf f) {
    if (!qs_gz_is(f) || (f.ptr[3] & 0xE0)) return 0;
    uint64_t o = 10, got = 0;
    if (f.ptr[3] & 4) {
        uint16_t x;
        if (qs_rd_u16le(f, o, &x) != QS_RC_OK) return 0;
        o += 2u + (uint64_t)x;
    }
    for (int k = 8; k <= 16; k *= 2) {
        if (!(f.ptr[3] & k)) continue;
        while (o < f.len && f.ptr[o]) o++;
        o++;
    }
    if (f.ptr[3] & 2) o += 2;
    if (o >= f.len) return 0;
    uint8_t head[512];
    qs_inflate(f.ptr + o, f.len - o, head, sizeof head, &got); /* the input ends early: what came out is what counts */
    return got == sizeof head && qs_tar_is((qs_buf){head, sizeof head});
}

qs_rc qs_gz_open(qs_buf f, qs_zip *z) {
    memset(z, 0, sizeof *z);
    z->format = QS_AF_GZ;
    z->damaged = 1;
    if (!qs_gz_is(f) || (f.ptr[3] & 0xE0)) return QS_RC_OK; /* reserved flags must be zero */
    uint8_t flags = f.ptr[3];
    uint64_t o = 10, end = f.len - 8, name = 0;
    uint32_t name_len = 0;
    if (flags & 4) { /* FEXTRA */
        uint16_t x;
        if (qs_rd_u16le(f, o, &x) != QS_RC_OK || (o += 2u + (uint64_t)x) > end) return QS_RC_OK;
    }
    for (int k = 0; k < 2; k++) { /* FNAME, FCOMMENT: zero-terminated */
        if (!(flags & (k ? 16 : 8))) continue;
        uint64_t s = o;
        while (o < end && f.ptr[o]) o++;
        if (o >= end) return QS_RC_OK;
        if (!k) name = s, name_len = o - s > 65535 ? 65535 : (uint32_t)(o - s);
        o++;
    }
    if (flags & 2) o += 2; /* FHCRC */
    if (o >= end) return QS_RC_OK;
    z->e = (qs_zip_entry *)calloc(1, sizeof *z->e);
    z->names = (uint8_t *)malloc((size_t)name_len + 8);
    if (!z->e || !z->names) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
    z->damaged = 0, z->n = 1;
    qs_zip_entry *t = z->e;
    uint32_t isize, crc;
    qs_rd_u32le(f, end, &crc), qs_rd_u32le(f, end + 4, &isize);
    t->crc = crc, t->usize = isize, t->data_off = o, t->csize = end - o, t->method = 8;
    uint8_t head[512];
    uint64_t got = 0;
    int ok = qs_inflate(f.ptr + o, t->csize, head, sizeof head, &got);
    if (name_len) memcpy(z->names, f.ptr + name, name_len), t->name_len = (uint16_t)name_len;
    else memcpy(z->names, "content", 7), t->name_len = 7;
    /* DEFLATE makes at most 258 bytes out of 2 bits */
    if (!ok || isize > QS_ZIP_MAX_MEMBER || isize / 1032 > t->csize) t->kind = QS_ZK_UNREADABLE;
    else t->kind = (uint8_t)(got == 0 ? QS_ZK_OTHER : qs_zip_kind_of(head, (uint32_t)got, z->names, t->name_len));
    if (t->kind == QS_ZK_JAVA && isize > QS_ZIP_MAX_CLASS) t->kind = QS_ZK_UNREADABLE;
    z->files = t->kind == QS_ZK_FILE, z->archives = t->kind == QS_ZK_ARCHIVE, z->java = t->kind == QS_ZK_JAVA;
    z->dex = t->kind == QS_ZK_DEX, z->unreadable = t->kind == QS_ZK_UNREADABLE;
    return QS_RC_OK;
}
