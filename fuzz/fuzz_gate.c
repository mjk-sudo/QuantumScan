/* Fuzz harness for the CI gate (src/core/gate.c): policy NUL baseline NUL report.
 * The input lies flush against a NOACCESS guard page. Invariants (abort() = crash):
 *   - a refused policy or baseline gives a reason;
 *   - SARIF and baseline are strict JSON, printable ASCII, with one entry per counted finding;
 *   - without a policy nothing is violated; a written baseline is accepted again and then covers
 *     every finding it was written from. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/gate.h"

#define MAX_IN (1u << 16)

static qs_gp_region g_gp;

static void die(const char *what) {
    fprintf(stderr, "fuzz_gate invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    if (qs_gp_alloc(MAX_IN, &g_gp) != 0) die("guard alloc");
    return 0;
}

static void check(const qs_json *j, const char *arr1, uint32_t n) {
    for (size_t i = 0; i < j->len; i++)
        if (j->buf[i] != '\n' && (j->buf[i] < 0x20 || j->buf[i] > 0x7E)) die("non-ASCII output");
    qs_jv d;
    if (qs_jv_parse(&d, j->buf, j->len, 0) != 0) die("output is not strict JSON");
    uint32_t runs = qs_jv_get(&d, 0, "runs"), a = qs_jv_get(&d, runs ? d.v[runs].first : 0, arr1);
    if (runs == 0) a = qs_jv_get(&d, 0, arr1);
    if (a == 0 || d.v[a].type != QS_JV_ARR || d.v[a].count != n) die("entry count");
    qs_jv_free(&d);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > MAX_IN) return -1;
    char *p = (char *)qs_gp_trailing(&g_gp, size);
    memcpy(p, data, size);
    const char *part[3] = {p, p, p};
    size_t len[3] = {0, 0, 0}, at = 0;
    for (int k = 0; k < 3; k++) {
        const char *z = k < 2 ? (const char *)memchr(p + at, 0, size - at) : NULL;
        part[k] = p + at, len[k] = z ? (size_t)(z - p) - at : size - at;
        at += len[k] + (z ? 1 : 0);
    }
    const char *why = NULL;
    qs_gate g, h;
    qs_gate_init(&g);
    int pol = qs_gate_policy(&g, part[0], len[0], &why) == 0;
    if (!pol && why == NULL) die("policy refused without a reason");
    why = NULL;
    if (qs_gate_baseline(&g, part[1], len[1], &why) != 0 && why == NULL) die("baseline refused without a reason");
    qs_gate_add(&g, "a.dll", part[2], len[2], NULL);
    if (!pol && qs_gate_violated(&g)) die("violation without a policy");
    if (g.n_violations + g.n_allowed + g.n_known > g.n_findings) die("counts");
    uint32_t n = g.n_findings;
    qs_json s, b;
    qs_json_init(&s, 0, 0);
    qs_json_init(&b, 0, 0);
    if (qs_gate_write_sarif(&g, "0", 0, &s) == QS_RC_OK) check(&s, "results", n);
    else if (!g.bad) die("SARIF refused");
    if (qs_gate_write_baseline(&g, &b) == QS_RC_OK) {
        static const char all[] = "{\"schema\":\"quantumscan-policy/1\",\"fail_on\":[\"*\"],\"outcome\":\"ANY\",\"on_partial\":\"pass\",\"on_failed\":\"pass\"}";
        check(&b, "findings", n);
        qs_gate_init(&h);
        if (qs_gate_policy(&h, all, sizeof all - 1, &why) != 0 || qs_gate_baseline(&h, b.buf, b.len, &why) != 0) die("own baseline refused");
        qs_gate_add(&h, "A.DLL", part[2], len[2], NULL);
        if (h.n_known != n || qs_gate_violated(&h)) die("own baseline does not cover its findings");
        qs_gate_free(&h);
    } else if (!g.bad) {
        die("baseline refused");
    }
    qs_json_free(&s), qs_json_free(&b);
    qs_gate_free(&g);
    return 0;
}
