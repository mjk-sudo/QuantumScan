/* SPEC D73: 7z archives, listed and read like a ZIP file (qs/zip.h). Format: 7zFormat.txt and Methods.txt of 7-Zip 26.04 (S87).
 * Methods: stored, LZMA, LZMA2, Deflate, bzip2, Zstandard and the filters BCJ, BCJ2, Delta, Arm, Arm64, PowerPC, SPARC.
 * Not read: PPMd, Deflate64, encrypted members, a second volume. */
#ifndef QS_SEVENZIP_H
#define QS_SEVENZIP_H
#include "qs/zip.h"
#ifdef __cplusplus
extern "C" {
#endif
#ifdef QS_FUZZING
#define QS_7Z_MAX_BLOCK (UINT64_C(4) << 20)
#else
#define QS_7Z_MAX_BLOCK (UINT64_C(2) << 30) /* of a solid block, unpacked */
#endif
int qs_7z_is(qs_buf f);
/* full: unpacks everything once to see what each member is; otherwise every readable file is of kind FILE. */
qs_rc qs_7z_open(qs_buf f, int full, qs_zip *z);
qs_rc qs_7z_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t *out); /* z->e[i].usize bytes */
#ifdef __cplusplus
}
#endif
#endif
