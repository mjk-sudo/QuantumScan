/* Fuzz harness for the static UPX unpacker (SPEC D38).
 *
 * Checksums are skipped: random bytes never pass Adler-32, and the decoders and the rebuild step must
 * hold up without them. First byte of the input: 0..127 = the rest is a packed PE file;
 * 128..255 = the rest goes straight into one decoder or filter.
 * Invariants: only documented return values; an image only with status OK, never over the limit;
 * a verified unpacking that succeeds gives the same bytes as the unverified one.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/upx.h"

#define LIMIT (8u << 20)

static void die(const char *what) {
    fprintf(stderr, "fuzz_upx invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    uint8_t sel = data[0];
    const uint8_t *p = data + 1;
    uint32_t n = (uint32_t)size - 1;
    if (sel >= 128) {
        uint32_t out_len = 1u + p[0] * 64u, k = sel & 15u;
        p++, n--;
        uint8_t *in = (uint8_t *)malloc(n ? n : 1), *out = (uint8_t *)calloc(1, out_len); /* exact sizes: ASan sees any overrun */
        if (in && out) {
            memcpy(in, p, n);
            int r = 0;
            if (k <= 11) r = qs_nrv_decode(k, in, n, out, out_len);
            else if (k <= 13) r = qs_upx_lzma_decode(in, n, out, out_len);
            else if (n) qs_upx_unfilter((sel & 16) ? 0x49 : 0x11 + (sel >> 5 & 3), in[0], sel, in, n);
            if (r > 0 || r < -2) die("decoder result");
        }
        free(in), free(out);
        return 0;
    }
    static qs_pe pe;
    qs_buf f = {p, n};
    qs_upx u, v;
    if (qs_pe_parse(f, &pe) != QS_RC_OK) return 0;
    qs_rc rc = qs_upx_unpack_unverified(f, &pe, LIMIT, &u);
    if (rc != QS_RC_OK && rc != QS_RC_NO_MEMORY) die("return value");
    if ((u.image != NULL) != (rc == QS_RC_OK && u.status == QS_UPX_OK)) die("image without OK, or OK without image");
    if (u.image_len > LIMIT) die("limit");
    if (qs_upx_unpack(f, &pe, LIMIT, &v) == QS_RC_OK && v.status == QS_UPX_OK && rc == QS_RC_OK &&
        (u.status != QS_UPX_OK || u.image_len != v.image_len || memcmp(u.image, v.image, (size_t)v.image_len) != 0))
        die("verified and unverified differ");
    qs_upx_free(&u);
    qs_upx_free(&v);
    return 0;
}
