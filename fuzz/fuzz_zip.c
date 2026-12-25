/* Fuzz harness for the archive readers, those of installers and the decompressors (SPEC D58, D60, D64, D73, D75).
 * First byte 0..125: the rest is an archive; 126: the second byte chooses a stream format or a filter; 128..255: the rest is a DEFLATE stream, decoded into a buffer of a small exact size.
 * First byte 127: the rest is a Java class file (SPEC D59).
 * Invariants: only documented return values; an extracted member has the length and CRC-32 that the directory states; a smaller buffer
 * gets a prefix of what a larger one gets. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/cab.h"
#include "qs/carrier.h"
#include "qs/java.h"
#include "qs/streams.h"
#include "qs/zip.h"

static void die(const char *what) {
    fprintf(stderr, "fuzz_zip invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    if (data[0] >= 128) {
        uint32_t cap = 1u + data[1] * 257u, half = cap / 2;
        uint8_t *in = (uint8_t *)malloc(size - 1), *a = (uint8_t *)malloc(cap), *b = (uint8_t *)malloc(half ? half : 1);
        if (in && a && b) {
            uint64_t ga, gb;
            memcpy(in, data + 2, size - 2);
            int ra = qs_inflate(in, size - 2, a, cap, &ga), rb = qs_inflate(in, size - 2, b, half, &gb);
            if (ra < 0 || ra > 2 || ga > cap || (ra == 2 && ga != cap)) die("inflate result");
            if (gb > half || memcmp(a, b, (size_t)gb) != 0 || (ra != rb && !(rb == 2 && gb == half))) die("smaller buffer");
        }
        free(in), free(a), free(b);
        return 0;
    }
    if (data[0] == 126) {
        qs_buf in = {data + 2, size - 2};
        uint32_t cap = 64u << (data[1] >> 4), kind = data[1] & 15;
        qs_sink a = {0}, b = {0};
        a.max = 1u << 20, b.max = cap;
        if (kind <= QS_ST_LZMA) {
            qs_up ra = qs_unstream((qs_stream)kind, in, &a), rb = qs_unstream((qs_stream)kind, in, &b);
            if (a.n > a.max || b.n > b.max || a.n < b.n || (b.n && memcmp(a.p, b.p, (size_t)b.n) != 0)) die("stream: a smaller limit gives other bytes");
            if (ra == QS_UP_DONE && a.n <= b.max && (rb != QS_UP_DONE || a.n != b.n)) die("stream: limit not reached");
            if (ra == QS_UP_DONE && a.n > b.max && rb != QS_UP_FULL) die("stream: limit not told");
        } else if (kind == 8 && size > 20) {
            uint64_t q = (size - 2) / 4;
            qs_buf four[4] = {{in.ptr, q}, {in.ptr + q, q}, {in.ptr + 2 * q, q}, {in.ptr + 3 * q, q}};
            qs_unbcj2(four, cap * 4ull, &a);
        } else if (size > 6 && (a.p = (uint8_t *)malloc(size - 6)) != NULL) { /* exact size */
            uint32_t arg;
            memcpy(&arg, data + 2, 4), memcpy(a.p, data + 6, size - 6);
            qs_unfilter(data[1] >> 4, arg, a.p, size - 6);
        }
        free(a.p), free(b.p);
        return 0;
    }
    if (data[0] == 127) {
        uint8_t *b = (uint8_t *)malloc(size - 1); /* exact size: a read past the end is seen */
        qs_java r;
        memset(&r, 0, sizeof r);
        if (b) {
            memcpy(b, data + 1, size - 1);
            qs_buf c = {b, size - 1};
            for (int k = 0; k < 2; k++)
                if (qs_java_class(&r, c, 0, 1) != QS_RC_OK) die("java result");
            uint64_t n = 0;
            for (uint32_t i = 0; i < r.n_rows; i++) {
                if (!r.rows[i].algorithm || !r.rows[i].n || !r.rows[i].calls[0]) die("java row");
                if (!qs_java_is_name(r.rows[i].calls)) n += r.rows[i].n;
            }
            if (r.classes != 2 || (r.undecodable & 1) || (!r.truncated && n != r.calls)) die("java counts");
        }
        qs_java_free(&r), free(b);
        return 0;
    }
    qs_buf f = {data + 1, size - 1};
    qs_zip z;
    qs_rc rc = qs_zip_open(f, &z);
    if (rc != QS_RC_OK && rc != QS_RC_NO_MEMORY) die("open");
    if (z.format == QS_AF_CFB) {
        qs_msi_names m;
        if (qs_msi_read(f, &m) == QS_RC_OK) {
            for (uint32_t i = 0; i < m.n; i++)
                if (!qs_msi_find(&m, m.text + m.v[i].key, m.v[i].key_len) || (uint64_t)m.v[i].name + m.v[i].name_len > m.text_len) die("installer name");
            qs_msi_free(&m);
        }
    }
    for (uint32_t i = 0; i < z.n; i++)
        if (z.format >= QS_AF_TAR) { /* names of their own; every byte is read */
            if (!z.names) die("names");
            volatile uint8_t sink = 0;
            for (uint32_t k = 0; k < z.e[i].name_len; k++) sink ^= z.names[z.e[i].name_off + k];
        } else if (z.names ? z.e[i].name_off + z.e[i].name_len > 64ull * (size / 128 + 1) : z.e[i].name_off + z.e[i].name_len > f.len) die("name");
    if (z.format == QS_AF_EXE && !(f.len > 1 && f.ptr[0] == '#')) {
        int all = qs_carrier_may(f.ptr, f.len, f.len);
        if (z.n && !all) die("carrier: members in a program that has none");
        /* the section table of a Linux program stands at its end: from the first bytes only those with 1 MB behind the last segment are seen */
        int elf = f.len > 4 && memcmp(f.ptr, "\x7f" "ELF", 4) == 0;
        if (all && !elf && f.len > QS_CARRIER_HEAD && !qs_carrier_may(f.ptr, QS_CARRIER_HEAD, f.len)) die("carrier: not seen from the first bytes");
    }
    uint64_t left = 4u << 20;
    z.keep = data[0] & 1;
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t n;
        qs_buf v;
        if (qs_zip_view(f, &z, i, &v) && (v.ptr < f.ptr || v.len > f.len || (uint64_t)(v.ptr - f.ptr) > f.len - v.len)) die("view");
        if (z.e[i].usize > left) continue;
        rc = qs_zip_extract(f, &z, i, &b, &n);
        if ((b != NULL) != (rc == QS_RC_OK)) die("extract");
        if (b && ((n != z.e[i].usize && z.e[i].method != 0xFFFF && z.format != QS_AF_EXE) || (z.format == QS_AF_ZIP && qs_crc32(b, n) != z.e[i].crc))) die("content");
        if (b) left -= n < left ? n : left;
        free(b);
    }
    qs_zip_free(&z);
    return 0;
}
