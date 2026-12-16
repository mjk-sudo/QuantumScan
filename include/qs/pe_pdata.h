#ifndef QS_PE_PDATA_H
#define QS_PE_PDATA_H

/* T5: exception directory (.pdata): RUNTIME_FUNCTION entries and their UNWIND_INFO.
 * Facts: docs/sources.md §3 (S2 "x64 exception handling", which documents Version 1 only).
 *
 * Two statuses per entry, kept apart on purpose:
 *  - status: the RUNTIME_FUNCTION record itself (function range). Version-independent.
 *  - uw_status: its UNWIND_INFO. Version 1 is documented. Version 2 occurs in real binaries
 *    but no primary source gives its layout: it is decoded with the layout observed from
 *    dumpbin (SPEC D8, sources.md §3) and flagged QS_RF_V2_TOOL_DERIVED. Any other version
 *    is UNSUPPORTED(UNWIND_VERSION): raw header bytes only, nothing derived from them. */

#include <stdint.h>

#include "qs/pe.h"
#include "qs/pe_tables.h" /* qs_tbl_info, qs_tbl_status, qs_tbl_reason */

/* Table flags (in addition to QS_TF_*). */
#define QS_TF_PDATA_UNSORTED      0x0100u /* BeginAddress not ascending */
#define QS_TF_PDATA_OVERLAP       0x0200u /* an entry starts before the previous one ends */
#define QS_TF_PDATA_SIZE_REMAINDER 0x0400u /* Size not a multiple of 12 */
#define QS_TF_PDATA_ZERO_FILL     0x0800u /* records in a section's zero fill: all zero, counted in n_zero_fill, not stored */

/* Entry flags. */
#define QS_RF_NOT_EXEC            0x0001u /* BeginAddress not in an executable section */
#define QS_RF_CHAINED             0x0002u /* UNW_FLAG_CHAININFO set */
#define QS_RF_HAS_HANDLER         0x0004u /* EHANDLER or UHANDLER set; handler_rva valid */
#define QS_RF_CODES_UNSUPPORTED   0x0008u /* an unwind op outside the documented set (v1: 6, 7, >10; v2: 7, >10) */
#define QS_RF_CODES_OVERRUN       0x0010u /* an op's slots run past CountOfCodes */
#define QS_RF_PARENT_NOT_IN_TABLE 0x0020u /* chained parent record not found in .pdata (table sorted) */
#define QS_RF_V2_TOOL_DERIVED     0x0040u /* this entry or its chain uses UNWIND_INFO version 2, decoded from
                                         * dumpbin's observed behaviour, NOT documentation (sources.md section 3) */

/* UNWIND_INFO flag values (sources.md §3). */
#define QS_UNW_FLAG_EHANDLER  0x1u
#define QS_UNW_FLAG_UHANDLER  0x2u
#define QS_UNW_FLAG_CHAININFO 0x4u

typedef struct qs_rf_entry {
    uint32_t begin, end, unwind_rva;   /* as written */
    uint8_t status;     /* qs_tbl_status of the record (range) */
    uint8_t uw_status;  /* qs_tbl_status of its UNWIND_INFO */
    uint16_t reason;    /* qs_tbl_reason for status */
    uint16_t uw_reason; /* qs_tbl_reason for uw_status */
    uint16_t flags;     /* QS_RF_* */
    uint8_t has_header; /* the 4 header bytes were readable */
    uint8_t version, uw_flags, prolog_size, count_codes, frame; /* raw header (frame = byte 3) */
    uint32_t handler_rva;               /* if QS_RF_HAS_HANDLER */
    uint32_t parent_begin, parent_end, parent_unwind; /* immediate parent, if QS_RF_CHAINED */
    uint32_t primary_begin, primary_end; /* function the chain resolves to (self if not chained);
                                            valid only when uw_status == ANALYZED */
    uint8_t chain_depth;                /* hops to the primary */
} qs_rf_entry;

typedef struct qs_pe_pdata_limits {
    uint32_t max_functions;   /* RUNTIME_FUNCTION records read */
    uint32_t max_chain_depth; /* hops followed per entry */
} qs_pe_pdata_limits;

typedef struct qs_pe_pdata {
    qs_tbl_info info;
    qs_rf_entry *v;
    uint32_t n;
    uint32_t n_v1, n_v2, n_unsupported_version, n_chained, n_malformed_unwind; /* summary counts */
    uint32_t n_zero_fill; /* records skipped because they lie wholly in zero fill (QS_TF_PDATA_ZERO_FILL) */
} qs_pe_pdata;

#ifdef __cplusplus
extern "C" {
#endif

qs_pe_pdata_limits qs_pe_pdata_limits_default(void);

/* Same contract as qs_pe_tables_parse: pe VALID/VALID_EMPTY from this buffer, else BAD_ARG;
 * NO_MEMORY frees and zeroes out. Always call qs_pe_pdata_free. */
qs_rc qs_pe_pdata_parse(qs_buf file, const qs_pe *pe, const qs_pe_pdata_limits *lim, qs_pe_pdata *out);
void qs_pe_pdata_free(qs_pe_pdata *p);

/* Index of the entry whose [begin, end) contains rva, or -1. Requires a sorted,
 * non-overlapping table (else -1 always: we do not guess). */
int64_t qs_pe_pdata_find(const qs_pe_pdata *p, uint32_t rva);

/* Line-based dump (FILE* as void*), format shared with tools/make_test_pe.py. */
void qs_pe_pdata_dump(void *fp, const qs_pe_pdata *p);

#ifdef __cplusplus
}
#endif

#endif /* QS_PE_PDATA_H */
