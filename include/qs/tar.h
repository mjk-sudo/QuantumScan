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
/* SPEC D73: one compressed stream (qs/streams.h) is listed as an archive with one member. It is called as in the gzip header, else
 * like the stream (name, may be empty) without its last extension, else "content". Its size is not known before it is unpacked. */
qs_rc qs_stream_open(qs_buf f, const uint8_t *name, uint32_t name_len, qs_zip *z);
qs_rc qs_stream_extract(qs_buf f, uint8_t **out, uint64_t *len);
/* Debian packages (an ar archive of two compressed tar archives), RPM packages (one compressed cpio archive), cpio "newc" (S89) */
int qs_deb_is(qs_buf f);
int qs_rpm_is(qs_buf f);
int qs_cpio_is(qs_buf f);
qs_rc qs_deb_open(qs_buf f, qs_zip *z);
qs_rc qs_rpm_open(qs_buf f, qs_zip *z);
qs_rc qs_cpio_open(qs_buf f, qs_zip *z);
#ifdef __cplusplus
}
#endif
#endif
