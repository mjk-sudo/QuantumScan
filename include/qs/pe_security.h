#ifndef QS_PE_SECURITY_H
#define QS_PE_SECURITY_H

/* T5: security directory (Authenticode certificate table) and overlay composition.
 * Facts: docs/sources.md §4. The directory's VirtualAddress is a FILE OFFSET.
 * Everything here is CODE_SIGNING_CONTEXT (SPEC principle 8): never application crypto.
 * Certificate contents are not parsed in M1; each entry is identified by the SHA-256 of
 * its bCertificate bytes. Signatures are NOT verified: nothing here says a file is
 * validly signed. */

#include <stdint.h>

#include "qs/pe.h"
#include "qs/pe_tables.h"

/* Directory flags (qs_tbl_info.flags, in addition to QS_TF_*). */
#define QS_SF_NOT_IN_OVERLAY   0x0100u /* table starts before the end of section raw data */
#define QS_SF_UNALIGNED        0x0200u /* table offset not 8-byte aligned */
#define QS_SF_PAST_EOF         0x0400u /* offset + Size beyond the file */
#define QS_SF_PAD_PAST_SIZE    0x0800u /* last entry's 8-byte padding runs past Size */

/* Entry flags. */
#define QS_CF_UNKNOWN_REVISION 0x0001u /* not 0x0100 / 0x0200 */
#define QS_CF_UNKNOWN_TYPE     0x0002u /* not 0x0001 / 0x0002 / 0x0004 */

typedef struct qs_cert_entry {
    uint64_t file_offset;   /* of the WIN_CERTIFICATE header */
    uint32_t length;        /* dwLength, includes the 8-byte header */
    uint16_t revision;
    uint16_t type;
    uint16_t flags;         /* QS_CF_* */
    uint8_t sha256[32];     /* of bCertificate = bytes [file_offset + 8, file_offset + length) */
} qs_cert_entry;

typedef struct qs_byte_range { uint64_t off, len; } qs_byte_range;

typedef struct qs_pe_security {
    qs_tbl_info info;       /* dir_rva holds the FILE OFFSET */
    qs_cert_entry *v;
    uint32_t n;
    /* overlay = [pe.overlay_offset, file_len) */
    uint64_t overlay_offset, overlay_size;
    uint64_t overlay_cert_bytes;   /* overlay bytes inside the certificate table */
    qs_byte_range uncovered[2];    /* overlay bytes outside it (before / after), len 0 = none */
} qs_pe_security;

#ifdef __cplusplus
extern "C" {
#endif

/* Same contract as the other table parsers. max_certs 0 = default (64).
 * Returns QS_RC_CRYPTO if hashing fails (out freed). */
qs_rc qs_pe_security_parse(qs_buf file, const qs_pe *pe, uint32_t max_certs, qs_pe_security *out);
/* The bytes are a certificate table and nothing else. */
int qs_pe_only_certificates(const uint8_t *p, uint64_t n);
/* A packer that repacks a signed program often keeps the old certificate table as an overlay that no
 * directory points at. Then this points pe's (parsed) directory at it and returns 1, so that signing data is
 * not read as program data. */
int qs_pe_leftover_signature(qs_buf file, qs_pe *pe);
void qs_pe_security_free(qs_pe_security *s);
void qs_pe_security_dump(void *fp, const qs_pe_security *s);

#ifdef __cplusplus
}
#endif

#endif /* QS_PE_SECURITY_H */
