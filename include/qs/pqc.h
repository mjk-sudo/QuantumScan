/* Post-quantum assessment of a report's findings (SPEC D30).
 *
 * For each finding: the hard problem behind the algorithm, the role it plays (from the
 * evidence where a rule tells it, else every role the algorithm can play), the parameters
 * the evidence names (curves) with their classical security strength, the NIST IR 8547
 * transition (deprecated after 2030, disallowed after 2035) where IR 8547 lists the
 * algorithm, whether "harvest now, decrypt later" applies, and the NIST replacement.
 * Every statement is taken from a cited standard (docs/sources.md S15, S17, S20 and section 13; RFC 5480);
 * nothing is scored. It is a pure function of the canonical part: report_check recomputes
 * it and refuses a saved report whose copy differs.
 */
#ifndef QS_PQC_H
#define QS_PQC_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef struct qs_pqc_param {
    char name[16];     /* "P-256", "Curve25519", "RSA-2048", ... */
    const char *curve; /* CycloneDX curve name: "secp256r1", "curve25519", ...; NULL for RSA */
    uint32_t bits;     /* classical security strength */
    int approx;        /* 1: "~" level from RFC 7748, not an SP 800-57 table value */
    const char *source;
    const char *relation; /* NULL: equal; "at least" / "at most": RSA size between table rows */
} qs_pqc_param;

#define QS_PQC_MAX_PARAMS 16

/* Parameters named by finding node f (canonical c of document d), in table order. */
uint32_t qs_pqc_params(const qs_jv *d, uint32_t c, uint32_t f, qs_pqc_param *out, uint32_t max);

/* Write the "pqc_assessment" value for canonical c of document d. */
qs_rc qs_pqc_write(qs_json *j, const qs_jv *d, uint32_t c);

/* One line per finding of a final report (pqc_assessment present) to f. */
void qs_pqc_print(FILE *f, const char *report_json, size_t len);

#ifdef __cplusplus
}
#endif
#endif
