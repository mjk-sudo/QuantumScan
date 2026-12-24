/* SPEC D64: tar archives (POSIX.1-2024 pax "ustar Interchange Format" and "pax Extended Header", S72) and gzip files (RFC 1952, S73),
 * listed and read like a ZIP file (qs/zip.h). A .tar.gz is a gzip file whose one member is a tar archive. */
#ifndef QS_TAR_H
#define QS_TAR_H
#include "qs/zip.h"
#ifdef __cplusplus
extern "C" {
#endif
int qs_tar_is(qs_buf f); /* first header has the ustar magic and a correct checksum */
int qs_gz_is(qs_buf f);
qs_rc qs_tar_open(qs_buf f, qs_zip *z);
/* SPEC D68: f is the beginning of a file. 1 if it is gzip whose content begins like a tar archive, as the layers of container images do. */
int qs_gz_holds_tar(qs_buf f);
qs_rc qs_gz_open(qs_buf f, qs_zip *z); /* one member; kind UNREADABLE when it is not one complete stream within the limits */
#ifdef __cplusplus
}
#endif
#endif
