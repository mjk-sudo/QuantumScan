/* SPEC D73: decompressors for the streams that packages are made of, and the filters that go with them. All of them read a
 * buffer and write to memory; every length and distance comes from hostile data and is checked before use.
 * Sources (docs/sources.md S86-S90): xz file format 1.2.1 and LZMA SDK (LZMA2 control bytes), RFC 8878 (Zstandard), xxHash
 * specification, bzip2 1.0.8, RFC 1951/1952, liblzma 5.8.1 simple/ (branch filters), LZMA SDK Bcj2. */
#ifndef QS_STREAMS_H
#define QS_STREAMS_H
#include <stdint.h>
#include "qs/bytes.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct qs_sink {
    uint8_t *p;             /* malloc'ed and grown when cap < max; the caller frees it. cap == max from the start: never moved */
    uint64_t n, cap, max;   /* bytes written; room; never more than max */
} qs_sink;
int qs_sink_room(qs_sink *o, uint64_t k); /* room for k more bytes, or up to max. 0: no memory */

typedef enum {
    QS_UP_BAD = 0,      /* not valid, or a checksum differs */
    QS_UP_DONE = 1,     /* the whole input, checksums included */
    QS_UP_FULL = 2,     /* max bytes were written, more would follow */
    QS_UP_NO_MEMORY = 3,
    QS_UP_METHOD = 4    /* well-formed so far, but made with a method that is not supported here */
} qs_up;

typedef enum { QS_ST_NONE = 0, QS_ST_GZIP, QS_ST_XZ, QS_ST_ZSTD, QS_ST_BZIP2, QS_ST_LZMA } qs_stream;
qs_stream qs_stream_of(qs_buf f);       /* by the first bytes; .lzma files have no magic number and pass a plausibility check */
qs_up qs_unstream(qs_stream s, qs_buf f, qs_sink *o); /* a complete file: all streams, members or frames in it */

/* raw streams */
qs_up qs_inflate_to(const uint8_t *in, uint64_t n, qs_sink *o, uint64_t *used);                     /* RFC 1951 */
/* how much it would give, without keeping it */
qs_up qs_inflate_size(const uint8_t *in, uint64_t n, uint64_t *size);
/* the forms that NSIS uses (S91): stored blocks may lack the complement of their size; bzip2 without header, checksums and "randomised" bit */
qs_up qs_inflate_nsis(const uint8_t *in, uint64_t n, qs_sink *o);
qs_up qs_unbzip2_nsis(const uint8_t *in, uint64_t n, qs_sink *o);
qs_up qs_lzma1(const uint8_t *in, uint64_t n, uint32_t lc, uint32_t lp, uint32_t pb, uint64_t size, qs_sink *o); /* size UINT64_MAX: up to the end marker */
qs_up qs_lzma2(const uint8_t *in, uint64_t n, qs_sink *o, uint64_t *used);
/* undoes a filter on b[0..n), which begins at offset 0 of its stream. id as in xz (3..10); arg: distance - 1, or the start offset. 0: unknown id */
int qs_unfilter(uint64_t id, uint32_t arg, uint8_t *b, uint64_t n);
/* the four streams of a BCJ2 filter */
qs_up qs_unbcj2(const qs_buf in[4], uint64_t size, qs_sink *o);

uint64_t qs_crc64(const uint8_t *p, uint64_t n);
uint64_t qs_xxh64(const uint8_t *p, uint64_t n); /* seed 0 */
#ifdef __cplusplus
}
#endif
#endif
