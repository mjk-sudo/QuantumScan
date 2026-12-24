/* Evidence of the post-quantum algorithms ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) in a file
 * (SPEC D44). Three kinds, strongest first:
 *   NTT_TABLE  entries 1..16 of the precomputed table of powers of zeta that FIPS 203 App. A and FIPS 204 App. B
 *              print, in the layouts C libraries store (16/32-bit, plain or Montgomery form, 0..q or centred).
 *              The library's arithmetic is in the file. The entries are computed here from the standards' formula.
 *   OID        the content bytes of a parameter set's OBJECT IDENTIFIER (RFC 9935, 9881, 9909)
 *   NAME       a name in ASCII or UTF-16; HYBRID_NAME: a name that joins a classical curve and ML-KEM
 *   KEY        a key or certificate of a parameter set (SPEC D61); found by qs/rsakey.h, counted by the caller
 * None of them shows that the program uses the algorithm. */
#ifndef QS_PQSCAN_H
#define QS_PQSCAN_H

#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_PQ_MAX_ITEMS 64u

typedef struct qs_pq_item { const char *algorithm, *evidence, *set; } qs_pq_item; /* set: NULL when not named */
typedef struct qs_pq_result {
    uint64_t count[QS_PQ_MAX_ITEMS], first[QS_PQ_MAX_ITEMS]; /* by item index; first: lowest file offset */
} qs_pq_result;

uint32_t qs_pq_n_items(void);
const qs_pq_item *qs_pq_item_at(uint32_t i); /* i < qs_pq_n_items() */

uint32_t qs_pq_key_item(uint32_t set); /* item of a key; set: 1..18, qs_rsa_key.pq */
/* Counts every item in f but keys; matches starting in [skip_lo, skip_hi) (the code signature) are left out. */
qs_rc qs_pq_scan(qs_buf f, uint64_t skip_lo, uint64_t skip_hi, qs_pq_result *r);

/* VULNERABLE_ONLY, BOTH, POST_QUANTUM_ONLY or NO_EVIDENCE */
const char *qs_pq_status(int vulnerable_findings, int post_quantum);
int qs_pq_any(const qs_pq_result *r);
/* The report's canonical "post_quantum" value. */
void qs_pq_write(qs_json *j, const qs_pq_result *r, int vulnerable_findings);

/* The bytes looked for: form 0..3 ML-KEM, 4..7 ML-DSA (for tests). Returns the length. */
uint32_t qs_pq_table(uint32_t form, uint8_t out[64]);
#define QS_PQ_FORMS 8u

#ifdef __cplusplus
}
#endif
#endif
