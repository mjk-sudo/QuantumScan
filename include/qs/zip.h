/* SPEC D58: members of a ZIP archive (.zip, .jar, .whl, .nupkg, ...), read in memory, never written to disk.
 * Layout: APPNOTE.TXT 4.3.7, 4.3.12, 4.3.14-4.3.16, 4.5.3 (docs/sources.md S55). Methods: stored, DEFLATE (RFC 1951, S56).
 * Every offset and size comes from the file and is checked before use. */
#ifndef QS_ZIP_H
#define QS_ZIP_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif
/* limits (policy): what lies beyond them is counted as not read */
#define QS_ZIP_MAX_ENTRIES 1000000u
#define QS_ZIP_MAX_SCANNED 20000u                  /* members scanned per archive */
#define QS_ZIP_MAX_MEMBER (UINT64_C(512) << 20)    /* one member, unpacked */
#define QS_ZIP_MAX_TOTAL (UINT64_C(8) << 30)       /* all members read, unpacked */
#define QS_ZIP_MAX_CLASS (UINT64_C(16) << 20)      /* one Java class */

typedef enum { QS_ZK_OTHER = 0, QS_ZK_FOLDER, QS_ZK_FILE, QS_ZK_ARCHIVE, QS_ZK_JAVA, QS_ZK_DEX, QS_ZK_UNREADABLE } qs_zip_kind;

typedef struct qs_zip_entry {
    uint64_t data_off, csize, usize, name_off;
    uint32_t crc;
    uint16_t name_len, method;
    uint8_t kind;                     /* qs_zip_kind: FILE = a program, key or certificate file */
} qs_zip_entry;

typedef struct qs_zip {
    uint32_t n;
    int damaged;                      /* the directory ends early or names more entries than can be read */
    qs_zip_entry *e;                  /* malloc'ed */
    uint32_t files, archives, java, dex, unreadable; /* java: class files; dex: Android code */
} qs_zip;

int qs_zip_is(qs_buf f);              /* starts like a ZIP file */
/* Reads the directory and looks at the first bytes of every member. QS_RC_OK also for a damaged archive (n may be 0). */
qs_rc qs_zip_open(qs_buf f, qs_zip *z);
void qs_zip_free(qs_zip *z);
/* Unpacks member i into *out (malloc'ed, never NULL on success). QS_RC_BAD_ARG: not readable, damaged, or its CRC-32 differs. */
qs_rc qs_zip_extract(qs_buf f, const qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len);

/* RFC 1951. Returns 1 when the stream ended, 2 when out was full first, 0 when the data is not valid; *got bytes were written. */
int qs_inflate(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t cap, uint64_t *got);
uint32_t qs_crc32(const uint8_t *p, uint64_t n);
#ifdef __cplusplus
}
#endif
#endif
