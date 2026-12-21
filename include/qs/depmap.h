/* Cross-module cryptographic dependency map (SPEC D26).
 *
 * Input: the final reports (with "call_graph", quantumscan --call-graph) of several files
 * scanned together, e.g. a program and the DLLs it loads. Output: one JSON document
 * ("quantumscan-depmap/1") that links them:
 *   - modules: each scanned file and its findings;
 *   - dependencies: module A imports functions from scanned module B (by file name, case-
 *     insensitive); how many resolve to a named export of B; whether B has findings;
 *   - crypto_reach: an import of A that resolves to an export of B from which B's call graph
 *     reaches a function holding a code use (sink) of a finding, with the callers in A and the
 *     fewest calls inside B;
 *   - unscanned_modules / unresolved_imports: what could not be linked (never guessed).
 * Limits: only imports that code calls are in the call graph; one export name per function
 * (aliases and forwarders do not resolve); imports by ordinal and API-set names do not resolve;
 * reach inside B follows CALL and TAIL_JMP edges only; DATA_POINTER sinks have no function.
 */
#ifndef QS_DEPMAP_H
#define QS_DEPMAP_H
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include "qs/json.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_DEPMAP_SCHEMA "quantumscan-depmap/1"
#define QS_DEPMAP_MAX_MODULES 4096u
#define QS_DEPMAP_MAX_CHAIN_LINKS 6u   /* modules in one chain after the importer */
#define QS_DEPMAP_MAX_CHAINS 100000u  /* chains listed (all are counted) */

/* reports[i] / lens[i]: report texts as the controller writes them (already checked).
   names[i]: the file name shown for module i (its base name). Returns OK, NO_MEMORY or BAD_ARG. */
qs_rc qs_depmap_write(qs_json *out, const char *const *reports, const size_t *lens, const char *const *names,
                      uint32_t n);

/* Print the map's crypto_reach and crypto_chains as one line each ("a -> b!f -> c!g : RSA ECDH"),
   at most max_lines per list, to f. json: a document qs_depmap_write produced. */
void qs_depmap_print(FILE *f, const char *json, size_t len, uint32_t max_lines);

#ifdef __cplusplus
}
#endif
#endif
