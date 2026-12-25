/* T11: per-file analysis pipeline (runs inside the worker process).
 *
 *   input bytes -> PE parse -> tables / .pdata / security / packing -> byte scan with the
 *   signed DB (MASM kernel) -> evidence -> hypotheses + classification -> coverage -> model
 *
 * Classification rules (policy, ours; docs/sources.md §9 "Classification"):
 *   R1001 API_DEPENDENCY: whole-string CNG algorithm identifiers outside the certificate
 *         table, grouped per algorithm. SUPPORTED if any is MODERATE or stronger, else
 *         UNRESOLVED. The claim is "the file contains this CNG identifier as a whole string",
 *         never "the algorithm runs".
 *   R1002 IMPLEMENTATION: DER OIDs outside the certificate table, grouped per algorithm.
 *         Always UNRESOLVED in M1 (no DER walk, no code references).
 *   Matches inside the Authenticode certificate table are CODE_SIGNING_CONTEXT evidence and
 *   never form a hypothesis (principle 8).
 * Reachability is always NO_REFERENCE_FOUND (no code analysis in M1; never "unreachable")
 * and runtime is always NOT_TESTED.
 */
#ifndef QS_ANALYZE_H
#define QS_ANALYZE_H

#include <stdint.h>

#include "qs/pqscan.h"
#include "qs/protocol.h"
#include "qs/input.h"
#include "qs/java.h"
#include "qs/json.h"
#include "qs/libver.h"
#include "qs/model.h"
#include "qs/pe.h"
#include "qs/report.h"
#include "qs/scan.h"
#include "qs/sigdb.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_RULE_API_DEPENDENCY 1001u
#define QS_RULE_IMPLEMENTATION 1002u
#define QS_RULE_CODE_REFERENCE 1003u /* M3: reference evidence and reachability (SPEC D20) */
#define QS_RULE_KEY 1004u         /* SPEC D36: RSA public key or certificate stored in the file */
#define QS_RULE_CALL_ARGUMENT 1006u /* SPEC D42 */
#define QS_RULE_CLR_CALL 1007u /* SPEC D46 */
#define QS_RULE_ENCRYPTED_KEY 1008u /* SPEC D48: encrypted private key or key store; evidence only, no finding */
#define QS_RULE_PQ_KEY 1010u    /* SPEC D61: ML-KEM, ML-DSA or SLH-DSA key or certificate; evidence only, no finding */
#define QS_RULE_RSA_PADDING 1012u /* SPEC D63: code that writes 00 01 FF.. in a file with big-number code */
#define QS_RULE_CERT_SIGNATURE 1011u /* SPEC D61: a certificate for a post-quantum key, signed with RSA, ECDSA or Ed25519 */
#define QS_RULE_JAVA_CALL 1009u /* SPEC D59 */
#define QS_RULE_PRIVATE_KEY 1005u /* SPEC D36: RSA private key stored in the file */
#define QS_ANALYZE_MAX_KEYS 4096u  /* budget: more => BYTE_SCAN PARTIAL(BUDGET_EXHAUSTED) */
#define QS_CODE_REFS_PER_EVIDENCE 3u   /* reference evidence items reported per referenced evidence */
#define QS_RULE_DB_MATCH_VERSION 1u
#define QS_ANALYZE_MAX_MATCHES 200000u /* budget: more => BYTE_SCAN PARTIAL(BUDGET_EXHAUSTED) */

typedef struct qs_analysis {
    qs_model m;
    qs_pe pe;
    int have_pe;
    const char *format;       /* SPEC D56: "KEY_FILE", "ELF" or "ARCHIVE" (D58); NULL for a Windows program or an unknown file */
    uint32_t elf_machine;
    qs_java java;             /* SPEC D59: classes of an archive */
    qs_libvers libs;          /* SPEC D57 */
    qs_file_result result;
    const char *reason; /* static string or NULL */
    int has_input;
    uint64_t input_size;
    uint8_t input_sha256[32];
    uint32_t n_matches, n_whole_rejected;
    uint32_t n_oid_value_in_der; /* OID_VALUE matches inside a full DER OID (06 len value): counted once, as OID_DER */
    uint64_t imm_watch[QS_SIGDB_MAX_IMMEDIATES];               /* SPEC D23: the DB's IMMEDIATE values */
    const qs_db_entry *imm_entry[QS_SIGDB_MAX_IMMEDIATES];     /* ... and their entries */
    uint32_t n_imm_watch;
    char *call_graph_json;    /* SPEC D24: the "call_graph" value (qs_analyze_opts.call_graph), else NULL */
    size_t call_graph_len;
    uint64_t *heat_dec;       /* SPEC D27: decoded bytes per heatmap bin (filled by code analysis) */
    int heat_code;            /* code analysis ran, heat_dec is meaningful */
    char *calls_json;         /* SPEC D42: canonical "crypto_calls", when the module imports a watched function */
    size_t calls_len;
    char *il_json;            /* SPEC D46: canonical "managed_code", for a .NET image */
    size_t il_len;
    qs_pq_result pq;          /* SPEC D44: post-quantum evidence, valid when have_pq */
    int have_pq;
    qs_protocols prot;        /* SPEC D76, valid when have_pq */
    char *bignum_json;        /* SPEC D37: canonical "bignum_code", when code analysis ran */
    size_t bignum_len;
    qs_report_unpacked unpacked; /* SPEC D38: the model describes the image rebuilt from a packed file */
    int packing_indicated;    /* the PACKING stage found packing indicators */
    char *heatmap_json;       /* SPEC D27: the "heatmap" value, for every input that was read */
    size_t heatmap_len;
} qs_analysis;

typedef struct qs_analyze_opts {
    int call_graph; /* build the interprocedural call graph (callgraph.h) */
    const char *name; /* of the input, UTF-8, or NULL: only used to name the content of "x.key.gz" (SPEC D73) */
    struct qs_zip *inside; /* what qs_zip_open_as(full) said about the input, an archive or a program that carries files; NULL: found out here */
    int closed;       /* why the files inside the input are not scanned: 0 they are, 1 --no-archives, 2 too many archives inside each other */
} qs_analyze_opts;

/* in may be NULL when the input could not be read (then reason says why). Never fails on
 * hostile input: every problem becomes a result / coverage record. Returns QS_RC_NO_MEMORY
 * or QS_RC_BAD_ARG only. */
qs_rc qs_analyze(const qs_input *in, const char *load_failure_reason, const qs_sigdb *db, const qs_scan_impl *impl,
                 qs_analysis *a);

/* Fills the canonical parts of a report_info from an analysis and the DB. */
/* qs_analyze with options (opts may be NULL: defaults). */
qs_rc qs_analyze_ex(const qs_input *in, const char *load_failure_reason, const qs_sigdb *db, const qs_scan_impl *impl,
                    const qs_analyze_opts *opts, qs_analysis *a);

void qs_analysis_info(const qs_analysis *a, const qs_sigdb *db, qs_report_info *info);

void qs_analysis_free(qs_analysis *a);

#ifdef __cplusplus
}
#endif

#endif /* QS_ANALYZE_H */
