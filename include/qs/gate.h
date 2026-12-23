/* CI gate: policy rules, baseline and SARIF 2.1.0 output (SPEC D40).
 *
 * Works on the controller's final reports, one per input, given in input order. It adds no
 * analysis: every result is a finding of a report.
 *
 * Policy file (strict JSON; an unknown, repeated or missing member is an error, so a typing mistake
 * cannot weaken a policy silently):
 *   {"schema": "quantumscan-policy/1",
 *    "fail_on": ["RSA", ...] or ["*"],     algorithm names as in the report
 *    "outcome": "SUPPORTED" or "ANY",      which findings count
 *    "on_partial": "fail" or "pass",       a file (or folder) that was only partly analysed
 *    "on_failed": "fail" or "pass",        a file that failed or is unsupported
 *    "allow": [{"file": PATH or "*", "algorithm": NAME or "*", "reason": TEXT}]}   (optional)
 * PATH is relative to the scanned folder, with '/'; ASCII letters compare without case.
 *
 * Baseline: the findings accepted earlier ("quantumscan-baseline/1"). A finding is covered by one
 * unused entry with the same file, algorithm, asset class and size, whose outcome was at least as
 * strong and which lists every key (SHA-256) the finding has now. Each entry covers one finding. */
#ifndef QS_GATE_H
#define QS_GATE_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_POLICY_SCHEMA "quantumscan-policy/1"
#define QS_BASELINE_SCHEMA "quantumscan-baseline/1"
#define QS_GATE_MAX_LINES 50u /* violations printed; all are counted and all are in the SARIF file */
#define QS_GATE_MAX_RELATED 16u /* further evidence places per SARIF result; the total is a property */

typedef struct qs_gate {
    int has_policy, has_baseline;
    uint32_t alg_mask; /* bit qs_algorithm */
    int any_outcome, partial_fails, failed_fails;
    qs_jv policy, base; /* base is a view into the caller's text, which must outlive the gate */
    char *policy_text;  /* owned: the policy with non-ASCII characters as \uXXXX, as in reports */
    uint32_t allow;     /* policy node, 0 if absent */
    uint32_t *head, *next, *node; /* baseline entries by file-name hash */
    uint8_t *used;
    uint32_t n_base;
    qs_json results, artifacts, notes, base_out;
    uint32_t n_files, n_failed, n_incomplete, n_findings;
    uint32_t n_violations, n_allowed, n_known; /* findings that break / are allowed / are in the baseline */
    uint32_t n_file_violations;                /* partial or failed inputs the policy does not accept */
    int bad; /* a report could not be used: the outputs are incomplete */
} qs_gate;

void qs_gate_init(qs_gate *g);
void qs_gate_free(qs_gate *g);
/* 0, or -1 with *why (static string). */
int qs_gate_policy(qs_gate *g, const char *text, size_t len, const char **why);
int qs_gate_baseline(qs_gate *g, const char *text, size_t len, const char **why);

/* One final report. file: UTF-8 path relative to the scanned folder. Violations go to out (may be NULL). */
void qs_gate_add(qs_gate *g, const char *file, const char *report, size_t len, FILE *out);
/* n folders could not be listed. */
void qs_gate_unread(qs_gate *g, uint32_t n, FILE *out);

int qs_gate_violated(const qs_gate *g);
void qs_gate_print(const qs_gate *g, FILE *out);
/* Each may be called once, after the last report. */
qs_rc qs_gate_write_sarif(qs_gate *g, const char *tool_version, int exit_code, qs_json *j);
qs_rc qs_gate_write_baseline(qs_gate *g, qs_json *j);

#ifdef __cplusplus
}
#endif
#endif
