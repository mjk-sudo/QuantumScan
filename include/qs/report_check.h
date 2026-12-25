/* Controller-side check of a worker report (SPEC §3.1: worker output is untrusted).
 *
 * The worker sends {"schema": "quantumscan-report/1", "canonical": {...}} and nothing else.
 * The controller parses it with the strict reader (jsonv.h), checks the structure and enum
 * values it relies on, and RECOMPUTES the exit class from result + coverage + findings
 * (SPEC §3.2). If the worker's own summary.exit_class disagrees, the report is rejected
 * (WORKER_PROTOCOL): a worker cannot make a file look cleaner than its own content says.
 */
#ifndef QS_REPORT_CHECK_H
#define QS_REPORT_CHECK_H

#include <stddef.h>
#include <stdint.h>

#include "qs/jsonv.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct qs_report_view {
    qs_jv doc;              /* owns the node array; text belongs to the caller */
    uint32_t canonical;     /* node of the canonical object */
    uint32_t call_graph;    /* node of the optional "call_graph" object (SPEC D24), 0 if absent */
    uint32_t cg_functions, cg_edges, cg_reachable;
    uint32_t unpacked; /* SPEC D38: node of canonical "unpacked", 0 if absent */
    uint32_t bn_regions, bn_reachable; /* SPEC D37 */
    uint32_t pq;                       /* SPEC D44: node of post_quantum, 0 = none */
    uint32_t calls;                    /* SPEC D42: node of crypto_calls, 0 = none */
    uint32_t java; /* SPEC D59: node of java_code, 0: none */
    uint32_t il;                       /* SPEC D46: node of managed_code, 0 = none */
    uint32_t heatmap;       /* node of the "heatmap" object (SPEC D27), 0 if absent */
    int exit_class;         /* recomputed, 0..3 */
    char result[16];        /* COMPLETE / PARTIAL / UNSUPPORTED / FAILED */
    uint32_t n_evidence, n_findings, n_supported, n_coverage_not_analyzed;
    uint32_t libs;          /* SPEC D57: node of "crypto_libraries", 0 = none */
    uint32_t prot;          /* SPEC D76: node of "protocols", 0 = none */
} qs_report_view;

/* 0 if valid; otherwise -1 and *why names the first violation (static string). */
int qs_report_check(const char *json, size_t len, qs_report_view *v, const char **why);
/* The same checks on a report as quantumscan saves it (with "run_metadata"; SPEC D28). */
int qs_report_check_saved(const char *json, size_t len, qs_report_view *v, const char **why);
void qs_report_view_free(qs_report_view *v);

#ifdef __cplusplus
}
#endif

#endif /* QS_REPORT_CHECK_H */
