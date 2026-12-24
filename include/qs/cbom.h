/* CycloneDX 1.6 CBOM (cryptography bill of materials) built from a QuantumScan report.
 *
 * Input: the controller's report document {"schema", "canonical", "run_metadata"}. It is parsed
 * with the strict bounded reader (jsonv.h) and every field is type-checked again, so a damaged
 * or hostile report can only produce a refusal or a smaller CBOM, never a crash.
 *
 * Mapping (field names and enum values are from bom-1.6.schema.json, CycloneDX 1.6.2, see
 * docs/sources.md):
 *   metadata.component  the scanned file (type "file", SHA-256 hash)
 *   components[]        one "cryptographic-asset" per finding, of every outcome; the outcome,
 *                       strength, reachability and rule are kept as "quantumscan:" properties and
 *                       spelled out in the description, so an UNRESOLVED finding is never shown
 *                       as an established use
 *   evidence.occurrences  up to QS_CBOM_MAX_OCCURRENCES evidence items per finding (file offset,
 *                       matched text as "symbol"); the number left out is a property
 *   nistQuantumSecurityLevel 0 for families NIST IR 8547 (October 2026, Tables 2 and 4) or
 *                       OMB M-26-15 (June 2026, Appendix A) counts as quantum-vulnerable
 *   compositions        one entry, aggregate "unknown": the scan is best effort and absence of a
 *                       finding is not evidence of absence
 * No probabilities, confidences or scores are written. */
#ifndef QS_CBOM_H
#define QS_CBOM_H

#include <stddef.h>

#include "qs/json.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_CBOM_SPEC_VERSION "1.6"
#define QS_CBOM_MAX_OCCURRENCES 64u
#define QS_CBOM_SCAN_OCCURRENCES 8u

/* serial: "urn:uuid:<36 chars lower-case>" or NULL to omit serialNumber.
 * On success returns 0 and *out holds the CBOM (caller calls qs_json_free).
 * On failure returns -1, *why names the reason (static string) and *out is freed. */
int qs_cbom_from_report(const char *report, size_t len, const char *serial, qs_json *out, const char **why);

/* SPEC D67: one CBOM for a whole scan. The document is the head, then one object per file separated by commas, then "]}":
 * so a scan of any size is written file by file. A file is a component of type "file" that holds its findings as nested
 * components, with at most QS_CBOM_SCAN_OCCURRENCES places each. number counts from 1. 0 = done, -1 = failed and *out freed. */
int qs_cbom_scan_head(const char *serial, const char *utc, const char *version, const char *name, qs_json *out);
int qs_cbom_scan_file(const char *report, size_t len, uint32_t number, const char *name, qs_json *out);

/* Formats 16 random bytes as a version-4 UUID URN (RFC 9562 layout: version nibble 4,
 * variant bits 10). out must hold 46 bytes. */
void qs_cbom_uuid_urn(const unsigned char rnd[16], char out[46]);

#ifdef __cplusplus
}
#endif

#endif /* QS_CBOM_H */
