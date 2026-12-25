#ifndef QS_PE_H
#define QS_PE_H

/* PE32+ (x64) and PE32 (x86, SPEC D32) header, section-table and RVA-mapping parser (SPEC §5).
 *
 * Every layout constant used here is listed in docs/sources.md §1 and §5.
 * Windows-loader quirks that are NOT in sources.md (rounding of PointerToRawData,
 * rounding of SizeOfRawData to FileAlignment, alignment checks) are deliberately
 * not emulated. Values are taken as written, and the anomalies record what looks odd.
 *
 * Outcome taxonomy:
 *   VALID        headers and section table are consistent; mapping is defined.
 *   VALID_EMPTY  VALID, but no section has file-backed bytes (header-only image).
 *   MALFORMED    it is an x64 or x86 image, but its structure cannot be trusted.
 *   UNSUPPORTED  not a PE at all, or a PE this milestone does not analyze
 *                (other machine, header format that does not match the machine, ROM,
 *                hybrid ARM64EC/ARM64X/CHPE metadata).
 * Malformed and unsupported files are results, never errors (SPEC §2.5).
 */

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/location.h"
#include "qs/status.h"

#define QS_PE_MAX_SECTIONS 96u  /* Windows loader limit, docs/sources.md §1 */
#define QS_PE_NUM_DIRS 16u

/* PE constants (docs/sources.md §1). */
#define QS_PE_MACHINE_AMD64 0x8664u
#define QS_PE_MACHINE_I386 0x14Cu
#define QS_PE_MACHINE_ARM64 0xAA64u /* SPEC D66, D78 */
#define QS_PE_MAGIC_PE32 0x10Bu
#define QS_PE_MAGIC_PE32PLUS 0x20Bu
#define QS_PE_MAGIC_ROM 0x107u
#define QS_PE_DIR_EXPORT 0u
#define QS_PE_DIR_IMPORT 1u
#define QS_PE_DIR_EXCEPTION 3u
#define QS_PE_DIR_SECURITY 4u /* VirtualAddress is a FILE OFFSET */
#define QS_PE_DIR_TLS 9u
#define QS_PE_DIR_LOAD_CONFIG 10u
#define QS_PE_DIR_BOUND_IMPORT 11u
#define QS_PE_DIR_DELAY_IMPORT 13u

typedef enum qs_pe_outcome {
    QS_PE_VALID = 0,
    QS_PE_VALID_EMPTY = 1,
    QS_PE_MALFORMED = 2,
    QS_PE_UNSUPPORTED = 3
} qs_pe_outcome;

typedef enum qs_pe_reason {
    QS_PER_NONE = 0,
    /* UNSUPPORTED */
    QS_PER_NOT_PE,                  /* no "MZ" */
    QS_PER_NO_PE_HEADER,            /* MZ, but no PE signature where e_lfanew points (DOS/NE/LE/other) */
    QS_PER_ARCH,                    /* Machine != AMD64 */
    QS_PER_PE32,                    /* optional header magic 0x10B */
    QS_PER_ROM,                     /* optional header magic 0x107 */
    QS_PER_HYBRID,                  /* CHPE metadata present (docs/sources.md §6) */
    /* MALFORMED */
    QS_PER_TRUNCATED_DOS_HEADER,
    QS_PER_TRUNCATED_COFF_HEADER,
    QS_PER_OPT_HEADER_TOO_SMALL,    /* SizeOfOptionalHeader cannot hold the PE32+ fixed fields */
    QS_PER_TRUNCATED_OPT_HEADER,
    QS_PER_BAD_OPT_MAGIC,
    QS_PER_DATA_DIRS_EXCEED_OPT_HEADER,
    QS_PER_SECTION_TABLE_TRUNCATED,
    QS_PER_TOO_MANY_SECTIONS,
    QS_PER_SECTION_VA_OVERFLOW,
    QS_PER_SECTION_VA_OVERLAP,
    QS_PER_COUNT_
} qs_pe_reason;

/* Non-fatal anomalies (bit flags in qs_pe.anomalies). */
enum {
    QS_PEA_NUMRVA_GT_16 = 1u << 0,          /* NumberOfRvaAndSizes > 16; extra entries ignored */
    QS_PEA_SECTION_RAW_TRUNCATED = 1u << 1, /* a section's raw data runs past EOF; clipped */
    QS_PEA_SECTION_RAW_OVERLAP = 1u << 2,   /* two sections share file bytes */
    QS_PEA_HEADERS_OVERLAP_SECTIONS = 1u << 3, /* SizeOfHeaders reaches past the lowest section VA */
    QS_PEA_HYBRID_CHECK_INCONCLUSIVE = 1u << 4, /* load config present but not readable */
    QS_PEA_SECTION_EMPTY_EXTENT = 1u << 5,  /* VirtualSize and SizeOfRawData both 0 */
    QS_PEA_RAW_IN_HEADERS = 1u << 6,        /* section raw data overlaps the header bytes */
    QS_PEA_COUNT_ = 7
};

typedef struct qs_pe_dir {
    uint32_t va;   /* RVA, except the security directory, where it is a file offset */
    uint32_t size;
} qs_pe_dir;

typedef struct qs_pe_section {
    char name[9];             /* raw 8-byte name, NUL-terminated; not trusted, may be any bytes */
    uint32_t va;
    uint32_t vsize;           /* as written */
    uint32_t raw_ptr;         /* as written */
    uint32_t raw_size;        /* as written */
    uint32_t characteristics;
    uint32_t vext;            /* virtual extent used for mapping: vsize, or raw_size if vsize == 0 */
    uint32_t backed;          /* bytes of [va, va+vext) backed by file data (clipped at EOF) */
    uint64_t file_lo;         /* file range of the backed bytes: [file_lo, file_lo + backed) */
} qs_pe_section;

typedef struct qs_pe {
    qs_pe_outcome outcome;
    qs_pe_reason reason;
    uint32_t anomalies;
    uint8_t hybrid; /* ARM64 with x64 code beside it (ARM64X): not every code byte is ARM64 */
    uint64_t file_len;

    uint32_t e_lfanew;
    uint16_t machine;          /* valid once the COFF header was read (else 0) */
    uint16_t num_sections;
    uint16_t opt_size;
    uint16_t characteristics;
    uint16_t magic;            /* optional header magic (else 0) */
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint64_t image_base;
    uint32_t entry_rva;
    uint32_t section_alignment;
    uint32_t file_alignment;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t num_rva_and_sizes; /* as written */
    uint32_t num_dirs;          /* min(num_rva_and_sizes, 16) */
    qs_pe_dir dirs[QS_PE_NUM_DIRS];

    uint32_t header_backed;     /* file bytes [0, header_backed) form the mapped header region */
    uint64_t overlay_offset;    /* first byte past all section raw data */
    uint64_t overlay_size;

    qs_pe_section sections[QS_PE_MAX_SECTIONS];
} qs_pe;

/* 1 for a 32-bit x86 image: 4-byte thunks and pointers, no .pdata, 32-bit code */
static __inline int qs_pe_is32(const qs_pe *pe) { return pe->machine == QS_PE_MACHINE_I386; }
static __inline int qs_pe_is_arm64(const qs_pe *pe) { return pe->machine == QS_PE_MACHINE_ARM64; }

#ifdef __cplusplus
extern "C" {
#endif

/* Parses headers and the section table. Returns QS_RC_BAD_ARG only for caller
 * errors; every property of the file itself is reported in out->outcome/reason.
 * The input buffer is not referenced after return. */
qs_rc qs_pe_parse(qs_buf file, qs_pe *out);

/* Map one RVA. Always fills *loc (HAS_RVA set). HAS_FILE_OFFSET only if file-backed.
 * Returns QS_RC_RANGE if the RVA lies in no header or section. Requires VALID/VALID_EMPTY. */
qs_rc qs_pe_rva_to_loc(const qs_pe *pe, uint32_t rva, qs_location *loc);

/* Map a file offset. Fills *loc; HAS_RVA only if the byte is mapped into the image.
 * Returns QS_RC_RANGE if off >= file_len. Requires VALID/VALID_EMPTY. */
qs_rc qs_pe_off_to_loc(const qs_pe *pe, uint64_t off, qs_location *loc);

/* [rva, rva+n) must be entirely file-backed inside ONE region (the header or one
 * section); then *file_off is the offset of rva. n == 0 is allowed.
 * QS_RC_RANGE otherwise. This is what table parsers (T4/T5) use. */
qs_rc qs_pe_rva_span(const qs_pe *pe, uint32_t rva, uint32_t n, uint64_t *file_off);

/* rva must be file-backed. *avail = file-backed bytes from rva to the end of its region
 * (header or one section), *zero_follows = 1 if that region continues as zero fill
 * (a section whose virtual extent exceeds its backed bytes). QS_RC_RANGE otherwise. */
qs_rc qs_pe_rva_avail(const qs_pe *pe, uint32_t rva, uint64_t *file_off, uint32_t *avail, int *zero_follows);

/* Reads n bytes of the loaded IMAGE at [rva, rva+n) into out: file-backed bytes are copied,
 * bytes in a section's zero fill read as 0 (sources.md §1). QS_RC_RANGE if any byte lies in
 * no header or section, or rva+n exceeds 2^32. file must be the buffer pe was parsed from. */
qs_rc qs_pe_read_image(const qs_pe *pe, qs_buf file, uint32_t rva, uint32_t n, uint8_t *out);

const char *qs_pe_outcome_name(qs_pe_outcome o);
const char *qs_pe_reason_name(qs_pe_reason r);
const char *qs_pe_anomaly_name(uint32_t single_flag);

#ifdef __cplusplus
}
#endif

#endif /* QS_PE_H */
