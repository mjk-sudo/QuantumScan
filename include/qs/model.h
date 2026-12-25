#ifndef QS_MODEL_H
#define QS_MODEL_H

/* T6: evidence / relation / hypothesis / classification / coverage model (SPEC §2, §4).
 *
 * Items are added in DISCOVERY order and refer to each other by discovery index. Nothing
 * outside this module ever sees a discovery index: qs_model_finalize() sorts everything
 * canonically (SPEC §4.1), merges exact duplicate evidence, and assigns the final ids that
 * the report uses. Same input + DB + options => same ids, whatever the discovery order.
 *
 * Principle 10: KEY_MATERIAL evidence never carries text; only location, type (subtype),
 * size (length) and SHA-256 of the DER. qs_model_add_evidence() refuses text for it. */

#include <stddef.h>
#include <stdint.h>

#include "qs/location.h"
#include "qs/status.h"

typedef enum qs_ev_kind {
    QS_EV_IMPORT = 1,
    QS_EV_DELAY_IMPORT,
    QS_EV_BOUND_IMPORT,
    QS_EV_EXPORT,
    QS_EV_FORWARDER,
    QS_EV_STRING_ANSI,
    QS_EV_STRING_UTF16,
    QS_EV_BYTE_PATTERN,
    QS_EV_DER_OBJECT,
    QS_EV_AUTHENTICODE,
    QS_EV_PDATA_FUNCTION,
    QS_EV_KEY_MATERIAL,
    QS_EV_PACKING_INDICATOR,
    QS_EV_CODE_REFERENCE, /* M3: an instruction or relocated pointer that references other evidence */
    QS_EV_CODE_IMMEDIATE, /* SPEC D23: a decoded instruction whose immediate operand is a DB value */
    QS_EV_CLR_TYPEREF,    /* SPEC D33: a .NET TypeRef row naming a DB type (metadata, not code) */
    QS_EV_CALL_ARGUMENT,  /* SPEC D42: a decoded call that passes an algorithm to a Windows crypto function */
    QS_EV_CLR_CALL,       /* SPEC D46: a call in a .NET method body to a public-key type of another assembly */
    QS_EV_CLR_TYPEDEF,    /* SPEC D47: a DB type that the .NET file itself defines, with code; param: 1 = code outside the type uses it */
    QS_EV_BUILT_STRING,   /* SPEC D53: a function that, interpreted from its start, writes a DB name the file does not hold */
    QS_EV_GO_FUNCTION,    /* SPEC D54: a DB function name in the Go function table; located at the function (or at the name) */
    QS_EV_SYMBOL,         /* SPEC D56: a DB function name that an ELF file's .symtab defines */
    QS_EV_JAVA_CALL,      /* SPEC D59: a call in a Java class of an archive to a crypto API; located at the class's data */
    QS_EV_CODE_PATTERN,   /* SPEC D63: instructions with a shape that a standard prescribes; located at the first of them */
    QS_EV_KIND_COUNT_
} qs_ev_kind;

typedef enum qs_strength { QS_STR_NONE = 0, QS_STR_WEAK = 1, QS_STR_MODERATE = 2, QS_STR_STRONG = 3 } qs_strength;

#define QS_EVF_CODE_SIGNING_CONTEXT 0x0001u /* principle 8: Authenticode, never app crypto */
#define QS_EVF_WHOLE_STRING         0x0002u /* NUL-terminated on both sides */
#define QS_EVF_IN_PACKED_REGION     0x0004u
#define QS_EVF_TOOL_DERIVED         0x0008u /* depends on undocumented, tool-observed layout */
#define QS_EVF_DECODED_FROM_ENTRY   0x0010u /* CODE_IMMEDIATE: the instruction was decoded from an entry root */

typedef enum qs_rel_kind {
    QS_REL_CONTAINED_IN = 1,
    QS_REL_REFERENCES,
    QS_REL_CO_LOCATED,
    QS_REL_PART_OF_FUNCTION,
    QS_REL_CONTRADICTS,
    QS_REL_SIGNS,
    QS_REL_KIND_COUNT_
} qs_rel_kind;

typedef enum qs_algorithm {
    QS_ALG_RSA = 1,
    QS_ALG_FFDH,
    QS_ALG_ECDH,
    QS_ALG_ECDSA,
    QS_ALG_EC_UNSPECIFIED, /* elliptic-curve use whose operation (ECDH vs ECDSA) is not evidenced */
    QS_ALG_X25519,
    QS_ALG_ED25519,
    QS_ALG_DSA,
    QS_ALG_CURVE25519_UNSPECIFIED, /* Curve25519/edwards25519 field arithmetic whose use (X25519 vs
                                      Ed25519) is not evidenced; added last so DB numbers stay */
    QS_ALG_X448, /* SPEC D72 */
    QS_ALG_ED448,
    QS_ALG_COUNT_
} qs_algorithm;

typedef enum qs_asset_class {
    QS_AC_IMPLEMENTATION = 1,
    QS_AC_API_DEPENDENCY,
    QS_AC_KEY_MATERIAL,
    QS_AC_CERTIFICATE,
    QS_AC_PROTOCOL_CONFIG,
    QS_AC_COUNT_
} qs_asset_class;

typedef enum qs_outcome { QS_OUT_SUPPORTED = 1, QS_OUT_UNRESOLVED, QS_OUT_CONFLICTED, QS_OUT_COUNT_ } qs_outcome;

typedef enum qs_reach {
    QS_REACH_NO_REFERENCE_FOUND = 1,
    QS_REACH_REFERENCED,
    QS_REACH_POTENTIALLY_REACHABLE,
    QS_REACH_PROVEN_UNREACHABLE,
    QS_REACH_COUNT_
} qs_reach;

typedef enum qs_runtime { QS_RT_NOT_TESTED = 1, QS_RT_NOT_OBSERVED, QS_RT_OBSERVED, QS_RT_COUNT_ } qs_runtime;

typedef enum qs_cov_status { QS_COV_ANALYZED = 1, QS_COV_PARTIAL, QS_COV_UNANALYZED, QS_COV_UNSUPPORTED, QS_COV_COUNT_ } qs_cov_status;

typedef enum qs_cov_reason {
    QS_CR_NONE = 0,
    QS_CR_PACKED_CONFIRMED,
    QS_CR_PACKED_SUSPECTED,
    QS_CR_OPAQUE,
    QS_CR_UNKNOWN_INSTR,
    QS_CR_UNRESOLVED_INDIRECT,
    QS_CR_ARCH_UNSUPPORTED,
    QS_CR_MALFORMED,
    QS_CR_BUDGET_EXHAUSTED,
    QS_CR_TOO_LARGE,
    QS_CR_IO_ERROR,
    QS_CR_NOT_IMPLEMENTED,
    QS_CR_ABSENT,           /* structure not present in this file (still a statement) */
    QS_CR_WORKER_PROTOCOL,
    QS_CR_WORKER_FAILED,
    QS_CR_COUNT_
} qs_cov_reason;

typedef enum qs_stage {
    QS_STAGE_HEADERS = 1,
    QS_STAGE_IMPORTS,
    QS_STAGE_DELAY_IMPORTS,
    QS_STAGE_BOUND_IMPORTS,
    QS_STAGE_EXPORTS,
    QS_STAGE_PDATA,
    QS_STAGE_SECURITY,
    QS_STAGE_OVERLAY,
    QS_STAGE_STRINGS,
    QS_STAGE_BYTE_SCAN,
    QS_STAGE_PACKING,
    QS_STAGE_SECTION,
    QS_STAGE_INSTRUCTIONS, /* code analysis: M3; always NOT_IMPLEMENTED in M1 */
    QS_STAGE_CLR_METADATA, /* SPEC D33: the .NET TypeRef table */
    QS_STAGE_CLR_CODE,     /* SPEC D46: .NET method bodies */
    QS_STAGE_COUNT_
} qs_stage;

#define QS_NO_TEXT UINT32_MAX

typedef struct qs_evidence {
    uint32_t id;          /* final id (after finalize) */
    qs_location loc;
    uint16_t kind, subtype;
    uint8_t strength;     /* qs_strength */
    uint8_t has_sha256;
    uint32_t flags;       /* QS_EVF_* */
    uint32_t rule_id;
    uint16_t rule_version;
    uint64_t length;
    uint32_t param;       /* KEY_MATERIAL: modulus bits (SPEC D36), else 0 */
    uint32_t text;        /* pool offset of a NUL-terminated label, or QS_NO_TEXT */
    uint8_t sha256[32];
    uint8_t cert_sig;     /* certificates (SPEC D56): signature algorithm; 0 = not a certificate */
    uint64_t not_before, not_after; /* certificates: YYYYMMDDhhmmss UTC, 0 = not readable */
} qs_evidence;

typedef struct qs_relation {
    uint32_t from, to;    /* evidence ids (final) */
    uint16_t kind;        /* qs_rel_kind */
} qs_relation;

typedef struct qs_hypothesis {
    uint32_t id;
    uint16_t algorithm, asset_class;
    uint32_t param;       /* e.g. key size in bits, 0 if unknown */
    uint32_t first_ev, n_ev; /* slice of qs_model.hyp_ev (final evidence ids, ascending) */
    /* classification (SPEC §4) */
    uint8_t outcome, strength, reach, runtime;
    uint32_t rule_id;     /* classification rule */
    uint16_t rule_version;
} qs_hypothesis;

typedef struct qs_coverage {
    uint32_t id;
    uint16_t stage, reason;
    uint8_t status;       /* qs_cov_status */
    uint64_t file_offset, length; /* region; 0/0 = whole input */
    uint32_t text;        /* optional label (e.g. section name) */
} qs_coverage;

typedef struct qs_model {
    qs_evidence *ev;   uint32_t n_ev, cap_ev;
    qs_relation *rel;  uint32_t n_rel, cap_rel;
    qs_hypothesis *hyp; uint32_t n_hyp, cap_hyp;
    uint32_t *hyp_ev;  uint32_t n_hyp_ev, cap_hyp_ev;
    qs_coverage *cov;  uint32_t n_cov, cap_cov;
    char *pool;        uint32_t pool_len, pool_cap;
    uint32_t max_items; /* budget per array; exceeding it => QS_RC_TOO_LARGE from add_* */
    int finalized;
    int truncated;      /* an add_* hit max_items (caller records BUDGET_EXHAUSTED coverage) */
} qs_model;

#ifdef __cplusplus
extern "C" {
#endif

void qs_model_init(qs_model *m, uint32_t max_items); /* 0 => default 1<<20 */
void qs_model_free(qs_model *m);

/* Each returns a discovery index in *idx (may be NULL). text may be NULL. */
qs_rc qs_model_add_evidence(qs_model *m, const qs_evidence *e, const char *text, uint32_t *idx);
qs_rc qs_model_add_relation(qs_model *m, uint32_t from_idx, uint32_t to_idx, qs_rel_kind kind);
qs_rc qs_model_add_hypothesis(qs_model *m, const qs_hypothesis *h, const uint32_t *ev_idx, uint32_t n_ev, uint32_t *idx);
qs_rc qs_model_add_coverage(qs_model *m, qs_stage stage, qs_cov_status st, qs_cov_reason reason, uint64_t off,
                            uint64_t len, const char *text);

/* Canonical sort, duplicate merge, final id assignment. Idempotent. */
qs_rc qs_model_finalize(qs_model *m);

static inline const char *qs_model_text(const qs_model *m, uint32_t t) { return t == QS_NO_TEXT ? NULL : m->pool + t; }

const char *qs_ev_kind_name(uint32_t k);
const char *qs_strength_name(uint32_t s);
const char *qs_rel_kind_name(uint32_t k);
const char *qs_algorithm_name(uint32_t a);
const char *qs_asset_class_name(uint32_t a);
const char *qs_outcome_name(uint32_t o);
const char *qs_reach_name(uint32_t r);
const char *qs_runtime_name(uint32_t r);
const char *qs_cov_status_name(uint32_t s);
const char *qs_cov_reason_name(uint32_t r);
const char *qs_stage_name(uint32_t s);

#ifdef __cplusplus
}
#endif

#endif /* QS_MODEL_H */
