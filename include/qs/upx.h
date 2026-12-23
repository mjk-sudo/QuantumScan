/* Static UPX unpacking for x64 and x86 PE files (SPEC D38).
 *
 * The packed file is only read: its loader stub is never executed or emulated. The compressed
 * bytes are decompressed by our own bounded decoders (NRV2B/2D/2E and LZMA), and an image of the
 * original program is rebuilt in memory, comparable to what `upx -d` writes. Format facts come from
 * the UPX 5.3.1 sources (docs/sources.md); no UPX code is used (UPX is GPL).
 *
 * The result is accepted only if both Adler-32 checksums that UPX stored (compressed and
 * uncompressed data) match, so a wrong or damaged unpacking is never analysed as if it were
 * the program. Adler-32 is not a signature: a hostile file can carry any content, as any file can.
 */
#ifndef QS_UPX_H
#define QS_UPX_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/status.h"

#define QS_UPX_MAX_IMAGE (UINT64_C(512) << 20) /* policy: largest rebuilt image */

typedef enum qs_upx_status {
    QS_UPX_NOT_UPX = 0,     /* no valid UPX pack header */
    QS_UPX_OK,
    QS_UPX_BAD_CHECKSUM,    /* stored Adler-32 does not match: damaged or modified */
    QS_UPX_BAD_DATA,        /* the compressed stream does not decode */
    QS_UPX_BAD_LAYOUT,      /* decoded, but the stored original headers / tables are inconsistent */
    QS_UPX_UNSUPPORTED,     /* a format, method, filter or option this code does not handle */
    QS_UPX_TOO_LARGE,       /* over the image limit */
    QS_UPX_STATUS_COUNT_
} qs_upx_status;

typedef struct qs_upx {
    qs_upx_status status;
    uint8_t version, format, method, filter;
    uint32_t c_len, u_len;
    uint64_t header_off;    /* file offset of the pack header */
    uint8_t *image;         /* QS_UPX_OK: the rebuilt file, malloc'ed */
    uint64_t image_len;
    int dropped_signature;  /* the packed file's own certificate table was left out of the image */
} qs_upx;

#ifdef __cplusplus
extern "C" {
#endif

/* pe must be the parsed headers of file. max_image: 0 = QS_UPX_MAX_IMAGE (values above are clamped).
 * Hostile input only ever yields a status; the return value is OK, BAD_ARG or NO_MEMORY. */
qs_rc qs_upx_unpack(qs_buf file, const qs_pe *pe, uint64_t max_image, qs_upx *out);

/* The same without the checksum tests: fuzzing only (random bytes never pass Adler-32). */
qs_rc qs_upx_unpack_unverified(qs_buf file, const qs_pe *pe, uint64_t max_image, qs_upx *out);

void qs_upx_free(qs_upx *u);

const char *qs_upx_status_name(uint32_t s);
const char *qs_upx_method_name(uint32_t method); /* "NRV2B" ... "LZMA", or "?" */

/* The decoders, for tests. All of out[0..out_len) must be produced: 0 on success, -1 otherwise. */
int qs_nrv_decode(uint32_t method, const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len);
int qs_upx_lzma_decode(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len); /* -2: no memory */
void qs_upx_unfilter(uint32_t filter, uint8_t cto, uint32_t add, uint8_t *b, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif /* QS_UPX_H */
