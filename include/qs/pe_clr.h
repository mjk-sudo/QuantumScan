/* .NET (CLI) metadata: the TypeRef table, i.e. every type of another assembly this file names
 * (SPEC D33). Format: ECMA-335 6th edition, Partition II (docs/sources.md S22): CLI header II.25.3.3,
 * metadata root II.24.2.1, stream headers II.24.2.2, #Strings II.24.2.3, #~ II.24.2.6, Module
 * II.22.30, TypeRef II.22.38. Module (table 0) and TypeRef (table 1) come first in the #~ stream, so
 * no other table's layout is needed for the TypeRef rows. The tables up to MemberRef (0x0A) and the
 * #Blob and #US heaps are located for qs/pe_il.h, which reads the method bodies. */
#ifndef QS_PE_CLR_H
#define QS_PE_CLR_H

#include <stdint.h>
#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/pe_tables.h" /* qs_tbl_info */

#ifdef __cplusplus
extern "C" {
#endif

#define QS_CLR_MAX_NAME 1023u     /* longer names (ours; the standard sets no limit here) are not compared */
#define QS_CLR_MAX_TYPEREFS 1000000u

/* Row i as file offsets: the row, and the two strings (length without the NUL; -1 = QS_CLR_BAD_NAME
 * when the index is outside #Strings, unterminated or over QS_CLR_MAX_NAME). */
#define QS_CLR_BAD_NAME 0xFFFFu
typedef struct qs_clr_typeref {
    uint64_t row, name, ns;
    uint16_t name_len, ns_len;
} qs_clr_typeref;

typedef struct qs_pe_clr {
    qs_tbl_info info;     /* ABSENT: not a .NET image; MALFORMED; UNSUPPORTED (#- or unknown heap bits) */
    uint32_t cli_flags;   /* II.25.3.3.1; bit 0 = IL only */
    uint32_t rows;        /* TypeRef rows the header declares */
    uint32_t row_size;
    /* internal: where the rows and strings are */
    uint64_t rows_off, str_off;
    uint32_t str_len, scope_size, str_size;
    /* SPEC D46, valid when code_ok: TypeDef (02), MethodDef (06) and MemberRef (0A) rows, #Blob and #US */
    uint8_t code_ok, blob_size, method_idx, parent_size;
    uint32_t typedefs, typedef_size, methods, method_size, members, member_size, blob_len, us_len;
    uint64_t typedef_off, method_off, member_off, blob_off, us_off;
} qs_pe_clr;

/* pe must be VALID or VALID_EMPTY for f. Returns BAD_ARG or OK; the outcome is in out->info. Allocates nothing. */
qs_rc qs_pe_clr_parse(qs_buf f, const qs_pe *pe, qs_pe_clr *out);
/* Row i < out->rows of an ANALYZED (or PARTIAL) result. */
void qs_pe_clr_row(qs_buf f, const qs_pe_clr *c, uint32_t i, qs_clr_typeref *r);

#ifdef __cplusplus
}
#endif
#endif
