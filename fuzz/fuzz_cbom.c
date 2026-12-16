/* Fuzz harness for the CycloneDX CBOM builder (src/core/cbom.c).
 *
 * The input is placed flush against a NOACCESS guard page (tests/guardpage.h), so reading even
 * one byte past the report faults.
 *
 * Invariants (abort() = libFuzzer crash):
 *   - on success the CBOM is strict JSON by our own reader, pure printable ASCII + newlines,
 *     starts with bomFormat "CycloneDX" / specVersion "1.6", has a components array;
 *   - never more components than the input has findings entries;
 *   - every component has a properties array with exactly one quantumscan:evidence_count;
 *   - on failure a reason is given and the output buffer is freed.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/cbom.h"
#include "qs/jsonv.h"

#define MAX_IN (1u << 16)

static void die(const char *what) {
    fprintf(stderr, "fuzz_cbom invariant broken: %s\n", what);
    abort();
}

static qs_gp_region g_gp;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    if (qs_gp_alloc(MAX_IN, &g_gp) != 0) die("guard alloc");
    return 0;
}

/* Entries of canonical.findings in the input, or 0 if it does not parse that far. */
static uint32_t input_findings(const char *p, size_t n) {
    qs_jv d;
    if (qs_jv_parse(&d, p, n, 0) != 0) return 0;
    uint32_t c = qs_jv_get(&d, 0, "canonical"), f = c ? qs_jv_get(&d, c, "findings") : 0;
    uint32_t k = f && d.v[f].type == QS_JV_ARR ? d.v[f].count : 0;
    qs_jv_free(&d);
    return k;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > MAX_IN) return -1;
    char *p = (char *)qs_gp_trailing(&g_gp, size);
    memcpy(p, data, size);
    qs_json j;
    const char *why = NULL;
    int rc = qs_cbom_from_report(p, size, size & 1 ? "urn:uuid:00000000-0000-4000-8000-000000000000" : NULL, &j, &why);
    if (rc != 0) {
        if (why == NULL) die("failure without a reason");
        if (j.buf != NULL) die("output not freed on failure");
        return 0;
    }
    for (size_t i = 0; i < j.len; i++) {
        unsigned char ch = (unsigned char)j.buf[i];
        if (!(ch == '\n' || (ch >= 0x20 && ch < 0x7F))) die("non-ASCII output");
    }
    qs_jv d;
    if (qs_jv_parse(&d, j.buf, j.len, 0) != 0) die("CBOM is not strict JSON");
    if (!qs_jv_str_is(&d, qs_jv_get(&d, 0, "bomFormat"), "CycloneDX")) die("bomFormat");
    if (!qs_jv_str_is(&d, qs_jv_get(&d, 0, "specVersion"), "1.6")) die("specVersion");
    uint32_t cs = qs_jv_get(&d, 0, "components");
    if (cs == 0 || d.v[cs].type != QS_JV_ARR) die("components array");
    if (d.v[cs].count > input_findings(p, size)) die("more components than findings");
    for (uint32_t c = d.v[cs].first; c; c = d.v[c].next) {
        uint32_t ps = qs_jv_get(&d, c, "properties"), seen = 0;
        if (ps == 0 || d.v[ps].type != QS_JV_ARR) die("component without properties");
        for (uint32_t x = d.v[ps].first; x; x = d.v[x].next)
            if (qs_jv_str_is(&d, qs_jv_get(&d, x, "name"), "quantumscan:evidence_count")) seen++;
        if (seen != 1) die("component without exactly one evidence_count");
    }
    qs_jv_free(&d);
    qs_json_free(&j);
    return 0;
}
