/* Evidence coverage heatmap (SPEC D27).
 *
 * The input file is cut into at most QS_HEAT_BINS consecutive bins of bin_size bytes (the last
 * may be shorter). For each bin the report gives:
 *   - what the bytes are, one class per byte, by priority: certificate table (security
 *     directory) > PE headers > executable section data > other section data > other (overlay,
 *     gaps). The five counts add up to the bin length;
 *   - decoded: bytes inside a decoded instruction (each file byte once);
 *   - unanalyzed: bytes inside a coverage region whose status is not ANALYZED;
 *   - evidence / finding_evidence / supported_evidence: evidence items that start in the bin;
 *     of them, those cited by any finding, and those cited by a SUPPORTED finding.
 * Counts only; a hot bin is where evidence is, never a score.
 */
#ifndef QS_HEATMAP_H
#define QS_HEATMAP_H
#include <stdio.h>
#include <stdint.h>
#include "qs/json.h"
#include "qs/model.h"
#include "qs/pe.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_HEAT_BINS 256u

/* bin size for a file of file_len bytes: ceil(file_len / QS_HEAT_BINS), at least 1 */
uint64_t qs_heat_bin_size(uint64_t file_len);
/* number of bins: ceil(file_len / bin_size) (0 for an empty file) */
uint32_t qs_heat_bin_count(uint64_t file_len);

/* Writes the "heatmap" object. pe may be NULL or not VALID (all bytes then count as other);
   decoded: per-bin decoded byte counts (qs_heat_bin_count entries) or NULL; m must be final. */
qs_rc qs_heatmap_write(qs_json *j, uint64_t file_len, const qs_pe *pe, const uint64_t *decoded, const qs_model *m);

/* Print the "heatmap" of a report as three strips of at most 64 characters (class, evidence, gaps). */
void qs_heatmap_print(FILE *f, const char *report_json, size_t len);

#ifdef __cplusplus
}
#endif
#endif
