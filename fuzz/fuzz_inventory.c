/* Fuzz harness for the inventory (src/core/inventory.c): up to 4 reports separated by NUL.
 * The input lies flush against a NOACCESS guard page. Invariants (abort() = crash):
 *   - the JSON is strict, printable ASCII, and the same whatever the order of the reports;
 *   - every report is counted exactly once: used, superseded, other or rejected;
 *   - the CSV has no control characters except its own line ends. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/inventory.h"

#define MAX_IN (1u << 16)
static qs_gp_region g_gp;
static FILE *g_csv;

static void die(const char *what) {
    fprintf(stderr, "fuzz_inventory invariant broken: %s\n", what);
    abort();
}
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    if (qs_gp_alloc(MAX_IN, &g_gp) != 0 || tmpfile_s(&g_csv) != 0) die("setup");
    return 0;
}

static void merge(qs_inventory *v, const char *const *p, const size_t *n, int k, int back, int checked, qs_json *j) {
    qs_inv_init(v);
    for (int i = 0; i < k; i++) {
        int x = back ? k - 1 - i : i;
        char src[2] = {(char)('a' + x), 0};
        qs_jv d;
        if (checked) { qs_inv_add(v, src, p[x], n[x]); continue; }
        if (qs_jv_parse(&d, p[x], n[x], 0) == 0) qs_inv_add_doc(v, src, &d); /* reaches more than report_check lets through */
        else qs_inv_reject(v, src, "json");
        qs_jv_free(&d);
    }
    if (v->n_reports + v->n_other + v->n_bad != (uint32_t)k) die("a report was lost");
    if (qs_inv_finish(v) != QS_RC_OK || v->n_rec + v->n_superseded != v->n_reports) die("finish");
    qs_json_init(j, 0, 0);
    if (qs_inv_write_json(v, "0", j) != QS_RC_OK) die("JSON refused");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > MAX_IN) return -1;
    char *p = (char *)qs_gp_trailing(&g_gp, size);
    memcpy(p, data, size);
    const char *part[4];
    size_t len[4], at = 0;
    int k = 0;
    for (; k < 4 && at <= size; k++) {
        const char *z = k < 3 && at < size ? (const char *)memchr(p + at, 0, size - at) : NULL;
        part[k] = p + at, len[k] = z ? (size_t)(z - p) - at : size - at;
        at = z ? at + len[k] + 1 : size + 1;
    }
    for (int checked = 0; checked < 2; checked++) {
        qs_inventory a, b;
        qs_json x, y;
        qs_jv d;
        merge(&a, part, len, k, 0, checked, &x);
        merge(&b, part, len, k, 1, checked, &y);
        for (size_t i = 0; i < x.len; i++)
            if (x.buf[i] < 0x20 || x.buf[i] > 0x7E) die("non-ASCII output");
        if (qs_jv_parse(&d, x.buf, x.len, 0) != 0) die("output is not strict JSON");
        qs_jv_free(&d);
        const char *px = strstr(x.buf, "\"hosts\":["), *py = strstr(y.buf, "\"hosts\":["); /* the rejected list keeps its order */
        if (!px || !py || strcmp(px, py) != 0) die("the order of the reports matters");
        rewind(g_csv);
        if (qs_inv_write_csv(&a, g_csv) != 0) die("CSV");
        long n = ftell(g_csv);
        rewind(g_csv);
        for (long i = 0, c, last = 0; i < n && (c = fgetc(g_csv)) != EOF; i++, last = c)
            if ((c < 0x20 && c != '\r' && c != '\n') || (c == '\n') != (last == '\r')) die("control character in the CSV");
        qs_json_free(&x), qs_json_free(&y);
        qs_inv_free(&a), qs_inv_free(&b);
    }
    return 0;
}
