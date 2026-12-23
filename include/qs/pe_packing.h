#ifndef QS_PE_PACKING_H
#define QS_PE_PACKING_H

/* T7: packing / opacity assessment (SPEC §5.3).
 *
 * Every indicator is a structural fact from the PE format (sources.md §1, §5) measured on
 * this file; the THRESHOLDS are our policy (sources.md §9) and TODO-VERIFY until tuned on the
 * dev split. Outcome:
 *   CONFIRMED      a packer signature from the signed DB matched (each signature carries its
 *                  own citation). The M1 DB has none yet, so M1 never reports CONFIRMED.
 *   SUSPECTED      >= 2 distinct indicators (entropy counts as one at most)
 *   NOT_INDICATED  0 or 1 indicator (still listed)
 *   OPAQUE         no executable section has any file-backed bytes: code cannot be examined
 * Packing never stops other analyses; it marks regions whose results may be incomplete. */

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/status.h"

typedef enum qs_pack_outcome {
    QS_PACK_NOT_INDICATED = 1,
    QS_PACK_SUSPECTED,
    QS_PACK_CONFIRMED,
    QS_PACK_OPAQUE
} qs_pack_outcome;

typedef enum qs_pack_ind {
    QS_PI_HIGH_ENTROPY_EXEC = 1, /* executable section, >= 512 raw bytes, entropy >= threshold */
    QS_PI_WX_SECTION,            /* MEM_EXECUTE and MEM_WRITE on one section */
    QS_PI_EP_NOT_FIRST_EXEC,     /* entry point not in the first executable section */
    QS_PI_EP_IN_WRITABLE,        /* entry point in a MEM_WRITE section */
    QS_PI_EP_OUTSIDE_SECTIONS,   /* non-zero entry point mapped by no section */
    QS_PI_FEW_IMPORTS,           /* import count at most the threshold (incl. none) */
    QS_PI_TLS_CALLBACKS,         /* TLS callback array has >= 1 entry */
    QS_PI_EXEC_NO_RAW,           /* executable section with virtual size but no file bytes */
    QS_PI_PACKER_SIGNATURE,      /* DB packer signature (only source of CONFIRMED) */
    QS_PI_EXEC_GROWS,            /* executable section with file bytes, but >= 4096 more in memory (S44: 0 of 7,612 ordinary files) */
    QS_PI_FIRST_NO_RAW,          /* SPEC D52: first of several sections has memory but no file bytes; enough alone for SUSPECTED (1 of 38,018 ordinary files) */
    QS_PI_COUNT_
} qs_pack_ind;

#define QS_PACK_ENTROPY_MILLI_THRESHOLD 7200u /* bits/byte x 1000. POLICY, TODO-VERIFY (dev split) */
#define QS_PACK_FEW_IMPORTS_THRESHOLD 4u      /* POLICY, TODO-VERIFY (dev split) */
#define QS_PACK_MIN_ENTROPY_BYTES 512u
#define QS_PACK_MAX_TLS_CALLBACKS 64u

typedef struct qs_pack_hit {
    uint8_t ind;        /* qs_pack_ind */
    uint16_t section;   /* section index or 0xFFFF */
    uint32_t value;     /* entropy_milli, import count, callback count, rva ... */
} qs_pack_hit;

typedef struct qs_pe_packing {
    uint8_t outcome;           /* qs_pack_outcome */
    uint32_t n_indicators;     /* distinct indicator kinds */
    qs_pack_hit hits[QS_PE_MAX_SECTIONS * 4 + 8];
    uint32_t n_hits;
    uint32_t entropy_milli[QS_PE_MAX_SECTIONS]; /* per section over file-backed raw bytes; 0 if none */
    uint32_t tls_callbacks;
    int tls_status;            /* 0 absent, 1 read, 2 unreadable / truncated (stated, not guessed) */
} qs_pe_packing;

#ifdef __cplusplus
extern "C" {
#endif

/* import_count: total imports + delay imports found by the table walk (caller supplies it so
 * this module does not re-walk tables). packer_sig_hits: DB packer-signature matches. */
qs_rc qs_pe_packing_assess(qs_buf file, const qs_pe *pe, uint32_t import_count, uint32_t packer_sig_hits,
                           qs_pe_packing *out);

/* Shannon entropy of b in milli-bits per byte (0..8000), rounded to nearest. */
uint32_t qs_entropy_milli(const uint8_t *p, uint64_t n);

const char *qs_pack_outcome_name(uint32_t o);
const char *qs_pack_ind_name(uint32_t i);

#ifdef __cplusplus
}
#endif

#endif /* QS_PE_PACKING_H */
