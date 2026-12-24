/* Fuzz harness for the ZIP reader and the DEFLATE decoder (SPEC D58).
 * First byte 0..127: the rest is an archive; 128..255: the rest is a DEFLATE stream, decoded into a buffer of a small exact size.
 * Invariants: only documented return values; an extracted member has the length and CRC-32 that the directory states; a smaller buffer
 * gets a prefix of what a larger one gets. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    qs_buf f = {data + 1, size - 1};
    qs_zip z;
    qs_rc rc = qs_zip_open(f, &z);
    if (rc != QS_RC_OK && rc != QS_RC_NO_MEMORY) die("open");
    uint64_t left = 4u << 20;
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t n;
        if (z.e[i].usize > left) continue;
        rc = qs_zip_extract(f, &z, i, &b, &n);
        if ((b != NULL) != (rc == QS_RC_OK)) die("extract");
        if (b && (n != z.e[i].usize || qs_crc32(b, n) != z.e[i].crc)) die("content");
        left -= z.e[i].usize;
        free(b);
    }
    qs_zip_free(&z);
    return 0;
}
