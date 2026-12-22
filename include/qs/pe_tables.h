#ifndef QS_PE_TABLES_H
#define QS_PE_TABLES_H

/* T4: imports, delay imports, bound imports, exports, API-set names.
 * Layout facts: docs/sources.md §2. Walk policies that no primary source fixes
 * (marked POLICY below) are our choices and are documented as such.
 *
 * Everything here is evidence ABOUT the file, read as data. Nothing is resolved:
 * forwarders are recorded verbatim, API-set names are only recognized by their
 * documented prefix, bound-import module names are not interpreted (TODO-VERIFY). */

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/location.h"
#include "qs/pe.h"
#include "qs/status.h"

/* Status of a table, a module (descriptor) or a single entry. */
typedef enum qs_tbl_status {
    QS_TBL_ABSENT = 0,  /* directory not present (VirtualAddress 0, or beyond NumberOfRvaAndSizes) */
    QS_TBL_ANALYZED,    /* walked to its terminator / declared end */
    QS_TBL_PARTIAL,     /* stopped by a budget; what was read is valid */
    QS_TBL_MALFORMED,   /* structure broken; what was read before the break is kept */
    QS_TBL_UNSUPPORTED  /* recognized form we do not decode in M1 */
} qs_tbl_status;

typedef enum qs_tbl_reason {
    QS_TR_NONE = 0,
    QS_TR_DIR_UNMAPPED,          /* directory start is not file-backed */
    QS_TR_DESC_TRUNCATED,        /* a descriptor runs out of its file-backed region */
    QS_TR_RVA_OVERFLOW,          /* rva + index * size wrapped past 4 GiB */
    QS_TR_BUDGET_EXHAUSTED,
    QS_TR_NAME_UNMAPPED,
    QS_TR_NAME_UNTERMINATED,     /* no NUL inside the region (or the export directory, for forwarders) */
    QS_TR_NAME_TOO_LONG,
    QS_TR_NO_THUNKS,             /* both thunk-array RVAs are 0 */
    QS_TR_THUNKS_UNMAPPED,       /* thunk array start is not file-backed */
    QS_TR_THUNKS_UNTERMINATED,   /* thunk array leaves its region before the 0 entry */
    QS_TR_THUNK_RESERVED_BITS,   /* name import with bits 62-31 set: not decoded */
    QS_TR_HINTNAME_UNMAPPED,
    QS_TR_DELAY_VA_FORM,         /* RvaBased clear: fields are VAs (UNSUPPORTED in M1) */
    QS_TR_BOUND_IAT_NO_ILT,      /* no ILT and TimeDateStamp != 0: IAT may hold addresses (winnt.h) */
    QS_TR_EAT_TRUNCATED,         /* export address table leaves its region */
    QS_TR_NAME_PTRS_TRUNCATED,   /* name pointer or ordinal table leaves its region */
    QS_TR_ORDINAL_INDEX_RANGE,   /* ordinal-table value >= NumberOfFunctions */
    /* T5 */
    QS_TR_RANGE_INVERTED,        /* RUNTIME_FUNCTION BeginAddress >= EndAddress */
    QS_TR_UNWIND_UNMAPPED,       /* UNWIND_INFO header not in the image */
    QS_TR_UNWIND_UNALIGNED,      /* UnwindData not DWORD-aligned (sources.md §3) */
    QS_TR_UNWIND_VERSION,        /* Version != 1: layout not in our sources (UNSUPPORTED) */
    QS_TR_UNWIND_TRUNCATED,      /* code array or tail leaves the image */
    QS_TR_FLAGS_CONFLICT,        /* CHAININFO together with EHANDLER/UHANDLER */
    QS_TR_CHAIN_CYCLE,
    QS_TR_CHAIN_TOO_DEEP,
    QS_TR_CHAIN_UNMAPPED,        /* a parent's UNWIND_INFO is not in the image */
    QS_TR_CERT_BAD_LENGTH,       /* WIN_CERTIFICATE dwLength < 8 */
    QS_TR_CERT_TRUNCATED,        /* entry runs past the directory or the file */
    QS_TR_CLR_BAD_ROOT,          /* .NET metadata root or stream headers */
    QS_TR_CLR_BAD_TABLES,        /* .NET #~ stream missing, short or inconsistent */
    QS_TR_CLR_UNKNOWN_LAYOUT,    /* .NET #- stream or undefined heap-size bits: not in ECMA-335 */
    QS_TR_COUNT_
} qs_tbl_reason;

/* Table-level flags. */
#define QS_TF_PAST_DIR_SIZE      0x0001u /* walk went beyond the directory's declared Size */
#define QS_TF_NAMES_UNSORTED     0x0002u /* export name pointer table not lexically sorted */
#define QS_TF_DIR_SIZE_ZERO      0x0004u /* VirtualAddress set but Size 0 */
/* Module-level flags. */
#define QS_MF_API_SET            0x0001u /* name begins with "api-" or "ext-", case-insensitive (API sets doc) */
#define QS_MF_ILT_ABSENT         0x0002u /* ILT RVA 0: names read from the IAT */
#define QS_MF_ATTR_RESERVED_BITS 0x0004u /* delay Attributes bits 31-1 set */
#define QS_MF_NAME_IN_ZERO_FILL  0x0008u /* module name terminated by section zero fill */
/* Entry-level flags. */
#define QS_EF_BY_ORDINAL         0x0001u
#define QS_EF_ORDINAL_RESERVED   0x0002u /* import by ordinal with bits 62-16 set (IMAGE_ORDINAL64 ignores them) */
#define QS_EF_NAMED              0x0004u /* export has a name */
#define QS_EF_FORWARDER          0x0008u
#define QS_EF_ORDINAL_GT_16BIT   0x0010u /* biased export ordinal > 0xFFFF */
#define QS_EF_NAME_IN_ZERO_FILL  0x0020u

/* A string in the pool: bytes are copied verbatim (hostile; not necessarily ASCII). */
typedef struct qs_str {
    uint32_t off;   /* offset into qs_pe_tables.pool; QS_STR_NONE if absent */
    uint32_t len;   /* bytes, excluding the terminating NUL (which the pool also stores) */
} qs_str;
#define QS_STR_NONE 0xFFFFFFFFu

typedef struct qs_tbl_info {
    uint8_t status;  /* qs_tbl_status */
    uint16_t reason; /* qs_tbl_reason */
    uint16_t flags;  /* QS_TF_* */
    uint32_t dir_rva;
    uint32_t dir_size;
} qs_tbl_info;

typedef enum qs_imp_kind { QS_IMPK_IMPORT = 0, QS_IMPK_DELAY = 1 } qs_imp_kind;

typedef struct qs_imp_module {
    uint8_t kind;      /* qs_imp_kind */
    uint8_t status;    /* qs_tbl_status of this descriptor's walk */
    uint16_t reason;
    uint16_t flags;    /* QS_MF_* */
    uint32_t index;    /* position in its descriptor table */
    qs_location desc_loc;
    qs_str name;
    uint16_t name_reason; /* QS_TR_NONE or why the module name could not be read */
    qs_location name_loc;
    uint32_t attributes;  /* delay only */
    uint32_t timestamp;
    uint32_t names_rva;   /* ILT (import) / INT (delay) as written */
    uint32_t iat_rva;     /* FirstThunk (import) / delay IAT */
    uint32_t first_entry; /* entries[first_entry .. first_entry + num_entries) */
    uint32_t num_entries;
} qs_imp_module;

typedef struct qs_imp_entry {
    uint32_t module;    /* index into modules[] */
    uint16_t reason;    /* QS_TR_NONE, or why the name could not be read */
    uint16_t flags;     /* QS_EF_* */
    uint16_t ordinal;   /* BY_ORDINAL */
    uint16_t hint;      /* by name, if the hint was readable */
    uint32_t index;     /* position in the thunk array */
    uint64_t thunk;     /* raw thunk value */
    qs_str name;
    qs_location slot_loc;  /* the IAT slot this import is bound into (where code references it) */
    qs_location name_loc;  /* the hint/name entry */
} qs_imp_entry;

typedef struct qs_bound_entry {
    uint8_t is_forwarder_ref;
    uint32_t timestamp;
    uint16_t offset_module_name; /* raw; meaning TODO-VERIFY (docs/sources.md §2), not resolved */
    uint16_t num_forwarder_refs_or_reserved;
    qs_location loc;
} qs_bound_entry;

typedef enum qs_exp_kind {
    QS_EXPK_CODE = 0,   /* RVA inside a section with IMAGE_SCN_MEM_EXECUTE */
    QS_EXPK_DATA,       /* RVA mapped, but not in an executable section */
    QS_EXPK_FORWARDER,  /* RVA inside the export directory range */
    QS_EXPK_UNMAPPED,   /* RVA in no header or section */
    QS_EXPK_ZERO        /* EAT value 0 (only emitted for named entries; POLICY) */
} qs_exp_kind;

typedef struct qs_exp_entry {
    uint8_t kind;        /* qs_exp_kind */
    uint16_t reason;
    uint16_t flags;      /* QS_EF_* */
    uint32_t eat_index;
    uint64_t ordinal;    /* biased: OrdinalBase + eat_index (64-bit, cannot wrap) */
    uint32_t rva;        /* EAT value */
    uint32_t name_index; /* position in the name pointer table, if NAMED */
    qs_str name;
    qs_str forwarder;    /* verbatim, never resolved */
    qs_location eat_loc;
    qs_location target_loc;
    qs_location name_loc;
} qs_exp_entry;

typedef struct qs_exp_header {
    qs_str dll_name;
    uint16_t dll_name_reason;
    qs_location dll_name_loc;
    uint32_t timestamp;
    uint32_t ordinal_base;
    uint32_t num_functions;
    uint32_t num_names;
    uint32_t eat_rva, names_rva, ordinals_rva;
} qs_exp_header;

typedef struct qs_pe_tbl_limits {
    uint32_t max_modules;           /* import + delay descriptors, each */
    uint32_t max_thunks_per_module;
    uint32_t max_imports;           /* total import + delay entries */
    uint32_t max_exports;           /* EAT entries and name pointers considered, each */
    uint32_t max_bound;             /* bound descriptors + forwarder refs */
    uint32_t max_name_len;          /* longest name read, excluding NUL */
    uint32_t max_pool_bytes;
} qs_pe_tbl_limits;

typedef struct qs_pe_tables {
    qs_tbl_info imports, delay, bound, exports;
    qs_imp_module *modules;  uint32_t num_modules;   /* import descriptors first, then delay */
    qs_imp_entry *entries;   uint32_t num_entries;
    qs_bound_entry *bounds;  uint32_t num_bounds;
    qs_exp_header exp;
    qs_exp_entry *exports_v; uint32_t num_exports;
    char *pool;              uint32_t pool_len;
    /* internal capacities */
    uint32_t cap_modules_, cap_entries_, cap_bounds_, cap_exports_, cap_pool_;
} qs_pe_tables;

#ifdef __cplusplus
extern "C" {
#endif

qs_pe_tbl_limits qs_pe_tbl_limits_default(void);

/* pe must come from qs_pe_parse(file) and be VALID or VALID_EMPTY (else QS_RC_BAD_ARG).
 * lim may be NULL (defaults). Returns QS_RC_NO_MEMORY on allocation failure (out is
 * then freed and zeroed); every property of the file is reported inside *out.
 * Call qs_pe_tables_free(out) afterwards in all cases. */
qs_rc qs_pe_tables_parse(qs_buf file, const qs_pe *pe, const qs_pe_tbl_limits *lim, qs_pe_tables *out);
void qs_pe_tables_free(qs_pe_tables *t);

/* Pointer to a pool string (NUL-terminated), or "" for QS_STR_NONE. */
const char *qs_pe_str(const qs_pe_tables *t, qs_str s);

/* Stable, line-based text form used by tests, qs-pedump and the dumpbin cross-check.
 * Strings are escaped (printable ASCII except '"' and '\\' as-is, everything else \xNN).
 * fp is a FILE*; declared as void* so this header does not pull in <stdio.h>. */
void qs_pe_tables_dump(void *fp, const qs_pe_tables *t);

const char *qs_tbl_status_name(qs_tbl_status s);
const char *qs_tbl_reason_name(qs_tbl_reason r);
const char *qs_exp_kind_name(qs_exp_kind k);

#ifdef __cplusplus
}
#endif

#endif /* QS_PE_TABLES_H */
