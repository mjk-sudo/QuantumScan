/* Fuzz harness for the ZIP, cabinet and compound file readers and the DEFLATE decoder (SPEC D58, D60).
 * First byte 0..127: the rest is an archive; 128..255: the rest is a DEFLATE stream, decoded into a buffer of a small exact size.
 * First byte 127: the rest is a Java class file (SPEC D59).
 * Invariants: only documented return values; an extracted member has the length and CRC-32 that the directory states; a smaller buffer
 * gets a prefix of what a larger one gets. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/cab.h"
#include "qs/java.h"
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
        if (z.format == QS_AF_TAR || z.format == QS_AF_GZ) { /* a name is a piece of the file, or two joined by '/'; every byte is read */
            if (!z.names || z.e[i].name_len > size + 8) die("tar name");
            volatile uint8_t sink = 0;
            for (uint32_t k = 0; k < z.e[i].name_len; k++) sink ^= z.names[z.e[i].name_off + k];
        } else if (z.names ? z.e[i].name_off + z.e[i].name_len > 64ull * (size / 128 + 1) : z.e[i].name_off + z.e[i].name_len > f.len) die("name");
    uint64_t left = 4u << 20;
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t n;
        if (z.e[i].usize > left) continue;
        rc = qs_zip_extract(f, &z, i, &b, &n);
        if ((b != NULL) != (rc == QS_RC_OK)) die("extract");
        if (b && (n != z.e[i].usize || (z.format == QS_AF_ZIP && qs_crc32(b, n) != z.e[i].crc))) die("content");
        left -= z.e[i].usize;
        free(b);
    }
    qs_zip_free(&z);
    return 0;
}
