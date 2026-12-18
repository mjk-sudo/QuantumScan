/* Cryptographic change impact analysis (SPEC D28).
 *
 * Compares two checked reports of the same program (an older and a newer build) and writes one
 * "quantumscan-impact/1" JSON document listing what changed in the crypto inventory.
 *   - Findings are matched by (algorithm, asset_class, param); several findings with the same
 *     key are paired in report order. Unpaired ones are ADDED or REMOVED.
 *   - A paired finding is CHANGED if its outcome, strength, reachability or runtime differs, or
 *     its evidence differs. Evidence is compared by identity (kind, rule id, text), never by
 *     file offset, because offsets move between builds.
 *   - With call graphs in both reports, exposure is compared by counts (sinks, reachable sinks,
 *     fewest calls to a sink) and by the names of the exported functions that reach the
 *     finding's code (RVAs are not compared: they move between builds).
 *   - Different inputs DB or tool versions are flagged: a change may come from the DB, not the
 *     program.
 * Counts and facts only, no risk score.
 */
#ifndef QS_IMPACT_H
#define QS_IMPACT_H
#include <stdint.h>
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_IMPACT_SCHEMA "quantumscan-impact/1"
#define QS_IMPACT_MAX_LISTED 16u /* evidence identities / root names listed per change (all counted) */

typedef struct qs_impact_summary {
    uint32_t added, removed, changed, unchanged;
    uint32_t supported_before, supported_after;
} qs_impact_summary;

/* d_old / d_new: parsed reports that passed qs_report_check_saved (or qs_report_check).
   Names are shown as given. Returns OK, NO_MEMORY or BAD_ARG. */
qs_rc qs_impact_write(qs_json *j, const qs_jv *d_old, const char *name_old, const qs_jv *d_new, const char *name_new,
                      qs_impact_summary *sum);

#ifdef __cplusplus
}
#endif
#endif
