/* T10 fuzz harness: what the controller does with the worker's stdout (untrusted, SPEC §3.1).
 *
 *   bytes -> qs_proto_check_report_frame (the controller's own framing check)
 *         -> qs_report_check (strict bounded JSON, schema-level checks, exit-class recompute)
 *         -> the controller's wrap: canonical span copied raw + run_metadata
 *
 * Invariants on every accepted report (abort() = libFuzzer crash):
 *   - the canonical span lies inside the JSON and is itself a complete JSON object;
 *   - the recomputed exit class is 0..3;
 *   - the wrapped report re-parses with the same strict reader.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proto.h"
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/report.h"
#include "qs/report_check.h"

static void die(const char *what) {
    fprintf(stderr, "fuzz_worker_proto invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= 4 && memcmp(data, QS_PROTO_LIST_MAGIC, 4) == 0) { /* the member list of an archive (SPEC D58) */
        int64_t n = qs_proto_check_list_frame(data, size);
        uint32_t at = QS_PROTO_LIST_HEAD, sum = 0;
        for (int64_t i = 0; i < n; i++) {
            qs_proto_member m = qs_proto_next_member(data, &at);
            for (uint32_t k = 0; k < m.name_len; k++) sum += m.name[k]; /* ASan: inside the frame */
        }
        if (n >= 0 && at != size - 12) die("member list length");
        return (int)(sum & 0);
    }
    uint32_t jl = 0;
    if (qs_proto_check_report_frame(data, size, &jl) != 0) {
        /* also feed unframed bytes straight to the checker, so the fuzzer need not learn
         * the frame before it reaches the JSON reader */
        qs_report_view v;
        const char *why = NULL;
        if (qs_report_check((const char *)data, size, &v, &why) == 0) qs_report_view_free(&v);
        return 0;
    }
    const char *json = (const char *)data + 8;
    qs_report_view v;
    const char *why = NULL;
    if (qs_report_check(json, jl, &v, &why) != 0) return 0;
    if (v.exit_class < 0 || v.exit_class > 3) die("exit class out of range");
    const qs_jv_node *cn = &v.doc.v[v.canonical];
    if (cn->type != QS_JV_OBJ || cn->off > jl || cn->len > jl - cn->off) die("canonical span outside JSON");
    qs_jv sub;
    if (qs_jv_parse(&sub, json + cn->off, cn->len, 1u << 22) != 0) die("canonical span does not re-parse");
    qs_jv_free(&sub);

    qs_json j;
    qs_json_init(&j, 0, 0);
    qs_json_obj_begin(&j);
    qs_json_kstr(&j, "schema", QS_REPORT_SCHEMA);
    qs_json_key(&j, "canonical");
    qs_json_raw(&j, json + cn->off, cn->len);
    qs_json_key(&j, "run_metadata");
    qs_report_run run = {"fuzz-input", "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", "fuzz-host",
                         "scalar-masm", 1, "2026-01-01T00:00:00Z", 0, 1};
    qs_report_write_run_metadata(&j, &run);
    qs_json_obj_end(&j);
    if (qs_json_finish(&j) == QS_RC_OK) {
        qs_jv whole;
        if (qs_jv_parse(&whole, j.buf, j.len, 1u << 22) != 0) die("wrapped report does not re-parse");
        qs_jv_free(&whole);
    }
    qs_json_free(&j);
    qs_report_view_free(&v);
    return 0;
}
