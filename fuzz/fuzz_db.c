/* T10 fuzz harness: the signature-DB loader on hostile bytes.
 *
 * Built with QS_SIGDB_FUZZ_NOVERIFY (fuzz builds only; src/core/sigdb.c refuses it
 * otherwise), so the signature and payload-hash checks are skipped and the record parser,
 * duplicate checks and scan-view construction behind them are reachable. Bounds and layout
 * checks before the signatures still run as in the product.
 *
 * Invariants on every accepted DB (abort() = libFuzzer crash):
 *   - every entry's pattern lies inside the owned copy and has a valid kind and length;
 *   - pattern ids are strictly increasing (the scanner's contract) and qs_db_init accepted it;
 *   - a scan of the DB's own bytes with it does not fail.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/scan.h"
#include "qs/sigdb.h"

#ifndef QS_SIGDB_FUZZ_NOVERIFY
#error "fuzz_db must be built with QS_SIGDB_FUZZ_NOVERIFY"
#endif

static void die(const char *what) {
    fprintf(stderr, "fuzz_db invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    qs_sigdb db;
    /* now inside a typical created..expiry window of the seeds; last_seen 0 */
    uint64_t now = 0;
    if (size >= 48) memcpy(&now, data + 24, 8), now += 1; /* created + 1: get past expiry often */
    if (qs_sigdb_load(data, size, NULL, 0, now, 0, &db) != QS_DB_OK) return 0;
    if (db.n == 0) die("accepted an empty DB");
    if (db.n_pats > db.n) die("more scanner patterns than entries");
    for (uint32_t i = 1; i < db.n_pats; i++)
        if (db.pats[i].id <= db.pats[i - 1].id) die("scanner ids not increasing");
    for (uint32_t i = 0; i < db.n; i++) {
        const qs_db_entry *e = &db.entries[i];
        if (e->pattern < db.bytes || e->pattern + e->pattern_len > db.bytes + db.size) die("pattern outside DB");
        if (e->kind == 0 || e->kind >= QS_PK_COUNT_) die("bad kind");
        if (e->pattern_len == 0 || e->pattern_len > QS_SCAN_MAX_PATTERN_LEN) die("bad pattern length");
        if (i && e->id <= db.entries[i - 1].id) die("ids not increasing");
        if (e->kind == QS_PK_IMMEDIATE && e->pattern_len != 8) die("immediate not 8 bytes");
    }
    const qs_scan_impl *impl;
    if (qs_select_impl(QS_IMPL_SCALAR_ASM, &impl) != QS_DONE) die("impl");
    qs_cursor cur;
    qs_cursor_init(&cur, db.size, &db.scan);
    uint32_t cap = 256, got = 0, need = 0;
    qs_match *out = (qs_match *)malloc(cap * sizeof *out);
    if (out == NULL) die("oom");
    for (int guard = 0; guard < 100000; guard++) {
        qs_status s = qs_scan(impl, db.bytes, db.size, &db.scan, &cur, out, cap, &got, 1u << 20, &need);
        if (s == QS_DONE) break;
        if (s == QS_ERR_OUT_CAP && need > cap) { /* one segment needs more slots: grow, retry */
            free(out);
            cap = need;
            out = (qs_match *)malloc((size_t)cap * sizeof *out);
            if (out == NULL) die("oom");
            continue;
        }
        if (s != QS_OUTPUT_FULL && s != QS_BUDGET_EXHAUSTED) die("scan of an accepted DB failed");
    }
    free(out);
    qs_sigdb_free(&db);
    return 0;
}
