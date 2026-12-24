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
#define QS_TAR_MAX_NAMES (UINT32_C(256) << 20)     /* all names of a tar archive */
#define QS_ZIP_MAX_CLASS (UINT64_C(16) << 20)      /* one Java class */

typedef enum { QS_ZK_OTHER = 0, QS_ZK_FOLDER, QS_ZK_FILE, QS_ZK_ARCHIVE, QS_ZK_JAVA, QS_ZK_DEX, QS_ZK_UNREADABLE } qs_zip_kind;

typedef enum { QS_AF_ZIP = 0, QS_AF_CAB, QS_AF_CFB, QS_AF_TAR, QS_AF_GZ } qs_arc_format; /* SPEC D60, D64: the others are listed the same way */

typedef struct qs_zip_entry {
    uint64_t data_off, csize, usize, name_off; /* cabinet: data_off = folder record, csize = place in the folder */
    uint32_t crc;
    uint16_t name_len, method;
    uint8_t kind;                     /* qs_zip_kind: FILE = a program, key or certificate file */
} qs_zip_entry;

typedef struct qs_zip {
    uint32_t n;
    uint8_t format, msi, msi_files;   /* qs_arc_format; an installer database; one that lists files */
    uint8_t *names;                   /* NULL: names lie in the file at name_off; otherwise here (malloc'ed) */
    int damaged;                      /* the directory ends early or names more entries than can be read */
    qs_zip_entry *e;                  /* malloc'ed */
    uint32_t files, archives, java, dex, unreadable; /* java: class files; dex: Android code */
} qs_zip;

int qs_zip_is(qs_buf f);              /* starts like a ZIP file, cabinet, compound file, tar archive or gzip file */
/* kind of a member from its first bytes (16 are enough, 512 for a tar archive) and its name */
qs_zip_kind qs_zip_kind_of(const uint8_t *b, uint32_t got, const uint8_t *name, uint32_t name_len);
const uint8_t *qs_zip_name(qs_buf f, const qs_zip *z, uint32_t i);
/* Reads the directory and looks at the first bytes of every member. QS_RC_OK also for a damaged archive (n may be 0). */
qs_rc qs_zip_open(qs_buf f, qs_zip *z);
/* To read one member: the same indexes, but the members of a cabinet are not looked at (all are of kind FILE). */
qs_rc qs_zip_open_quick(qs_buf f, qs_zip *z);
void qs_zip_free(qs_zip *z);
/* Unpacks member i into *out (malloc'ed, never NULL on success). QS_RC_BAD_ARG: not readable, damaged, or its CRC-32 differs. */
qs_rc qs_zip_extract(qs_buf f, const qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len);

/* RFC 1951. Returns 1 when the stream ended, 2 when out was full first, 0 when the data is not valid; *got bytes were written. */
int qs_inflate(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t cap, uint64_t *got);
/* The same with have bytes of history already in out (cap counts them, *got too). */
int qs_inflate_after(const uint8_t *in, uint64_t n, uint8_t *out, uint64_t have, uint64_t cap, uint64_t *got);
uint32_t qs_crc32(const uint8_t *p, uint64_t n);
#ifdef __cplusplus
}
#endif
#endif
