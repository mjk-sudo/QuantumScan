/* Unit tests for change impact analysis (SPEC D28, impact.h) on hand-written reports. */
#include <stdio.h>
#include <string.h>
#include "qs_test.h"
#include "qs/impact.h"

#define HEAD(sha, db) "{\"schema\":\"quantumscan-report/1\",\"canonical\":{\"tool\":{\"name\":\"QuantumScan\",\"version\":\"1\"}," \
    "\"db\":{\"version\":1,\"sha256\":\"" db "\"},\"input\":{\"sha256\":\"" sha "\",\"size\":10},\"result\":\"COMPLETE\","
#define EV(id, kind, text) "{\"id\":" #id ",\"kind\":\"" kind "\",\"rule\":{\"id\":7,\"version\":1},\"text\":\"" text "\"}"
#define FI(id, alg, cls, out, reach, evs) "{\"id\":" #id ",\"algorithm\":\"" alg "\",\"asset_class\":\"" cls "\",\"param\":0," \
    "\"outcome\":\"" out "\",\"strength\":\"WEAK\",\"reachability\":\"" reach "\",\"runtime\":\"NOT_TESTED\",\"evidence\":[" evs "]}"
#define XP(f, alg, tot, rs, rft, rf) "{\"finding\":" #f ",\"algorithm\":\"" alg "\",\"sinks_total\":" #tot ",\"reachable_sinks\":" #rs \
    ",\"sink_functions\":[],\"reached_from_total\":" #rft ",\"reached_from\":[" rf "],\"sinks\":[]}"

/* old: RSA (2 findings, same key), ECDH, DSA. new: RSA x2 (2nd one's evidence text changed), ECDH
   SUPPORTED now, DSA gone, X25519 added. RSA #1 evidence differs only by an address. */
static const char *OLD =
    HEAD("aa", "d1")
    "\"evidence\":[" EV(0, "STRING_UTF16", "RSA at 0x1A2B") "," EV(1, "OID_DER", "1.2.840.113549.1.1.1") ","
    EV(2, "STRING_UTF16", "ECDH") "," EV(3, "IMPORT", "BCryptSignHash") "," EV(4, "STRING_ASCII", "RSA_old") "],"
    "\"findings\":[" FI(0, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "0") ","
    FI(1, "ECDH", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "2") ","
    FI(2, "DSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "3") ","
    FI(3, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "1,4") "]},"
    "\"call_graph\":{\"exposure_paths\":[" XP(0, "RSA", 3, 1, 2, "\"A\",\"B\"") "," XP(1, "ECDH", 1, 0, 0, "") ","
    XP(2, "DSA", 0, 0, 0, "") "," XP(3, "RSA", 1, 1, 1, "\"A\"") "]}}";

static const char *NEW =
    HEAD("bb", "d1")
    "\"evidence\":[" EV(0, "STRING_UTF16", "RSA at 0x9F00") "," EV(1, "OID_DER", "1.2.840.113549.1.1.1") ","
    EV(2, "STRING_UTF16", "ECDH") "," EV(3, "STRING_ASCII", "RSA_new") "," EV(4, "HEX", "X25519 const") "],"
    "\"findings\":[" FI(0, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "0") ","
    FI(1, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "1,3") ","
    FI(2, "ECDH", "API_DEPENDENCY", "SUPPORTED", "REFERENCED", "2") ","
    FI(3, "X25519", "LIBRARY_PRESENCE", "UNRESOLVED", "NO_REFERENCE_FOUND", "4") "]},"
    "\"call_graph\":{\"exposure_paths\":[" XP(0, "RSA", 3, 1, 2, "\"A\",\"B\"") "," XP(1, "RSA", 1, 1, 2, "\"A\",\"C\"") ","
    XP(2, "ECDH", 1, 0, 0, "") "," XP(3, "X25519", 0, 0, 0, "") "]}}";

static char *compare(const char *a, const char *b, qs_impact_summary *s) {
    qs_jv da, db;
    QS_CHECK(qs_jv_parse(&da, a, strlen(a), 0) == 0);
    QS_CHECK(qs_jv_parse(&db, b, strlen(b), 0) == 0);
    static qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_impact_write(&j, &da, "old.json", &db, "new.json", s) == QS_RC_OK);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    qs_jv_free(&da);
    qs_jv_free(&db);
    return j.buf;
}
static void done(char *m) {
    qs_json j = {0};
    j.buf = m;
    qs_json_free(&j);
}

/* SPEC D36: another key of the same size is a change; the same key is not */
static void key_replaced(void) {
#define KEYREP(sha) HEAD("aa", "d1") "\"evidence\":[{\"id\":0,\"kind\":\"KEY_MATERIAL\",\"rule\":{\"id\":1004,\"version\":1},\"sha256\":\"" sha "\"}]," \
    "\"findings\":[" FI(0, "RSA", "CERTIFICATE", "SUPPORTED", "REFERENCED", "0") "]}}"
    qs_impact_summary s;
    done(compare(KEYREP("11aa"), KEYREP("11ab"), &s));
    QS_CHECK(s.changed == 1 && s.unchanged == 0);
    done(compare(KEYREP("11aa"), KEYREP("11aa"), &s));
    QS_CHECK(s.changed == 0 && s.unchanged == 1);
}

static void changes_between_builds(void) {
    qs_impact_summary s;
    char *m = compare(OLD, NEW, &s);
    QS_CHECK(s.added == 1 && s.removed == 1 && s.changed == 2 && s.unchanged == 1);
    QS_CHECK(s.supported_before == 0 && s.supported_after == 1);
    QS_CHECK(strstr(m, "\"same_input\":false,\"same_db\":true,\"same_tool\":true,\"exposure_compared\":true") != NULL);
    /* RSA #1: only an address moved -> unchanged (not listed) */
    QS_CHECK(strstr(m, "\"old\":{\"id\":0,") == NULL);
    /* RSA #2 (old id 3 <-> new id 1): evidence RSA_old -> RSA_new, reached from A -> A and C */
    QS_CHECK(strstr(m, "\"change\":\"CHANGED\",\"algorithm\":\"RSA\",\"asset_class\":\"API_DEPENDENCY\",\"param\":0,"
                       "\"old\":{\"id\":3,") != NULL);
    QS_CHECK(strstr(m, "\"differences\":[\"evidence\",\"exposure\"],\"evidence_added\":[\"STRING_ASCII|7|RSA_new\"],"
                       "\"evidence_removed\":[\"STRING_ASCII|7|RSA_old\"],\"evidence_added_total\":1,\"evidence_removed_total\":1") != NULL);
    QS_CHECK(strstr(m, "\"reached_from_added\":[\"C\"],\"reached_from_added_total\":1,\"reached_from_removed\":[],"
                       "\"reached_from_removed_total\":0") != NULL);
    /* ECDH: outcome changed, evidence and exposure did not */
    QS_CHECK(strstr(m, "\"algorithm\":\"ECDH\"") != NULL && strstr(m, "\"differences\":[\"outcome\"]") != NULL);
    QS_CHECK(strstr(m, "{\"change\":\"REMOVED\",\"algorithm\":\"DSA\"") != NULL);
    QS_CHECK(strstr(m, "{\"change\":\"ADDED\",\"algorithm\":\"X25519\",\"asset_class\":\"LIBRARY_PRESENCE\",\"param\":0,"
                       "\"old\":null,\"new\":{\"id\":3,") != NULL);
    done(m);
}

static void same_report_and_no_call_graph(void) {
    qs_impact_summary s;
    char *m = compare(OLD, OLD, &s);
    QS_CHECK(s.added == 0 && s.removed == 0 && s.changed == 0 && s.unchanged == 4);
    QS_CHECK(strstr(m, "\"changes\":[]") != NULL && strstr(m, "\"same_input\":true") != NULL);
    done(m);
    /* without a call graph on one side, exposure is not compared (no "exposure" difference) */
    const char *nocg = HEAD("aa", "d2") "\"evidence\":[" EV(0, "STRING_UTF16", "RSA at 0x1") "," EV(1, "OID_DER",
        "1.2.840.113549.1.1.1") "," EV(2, "STRING_UTF16", "ECDH") "," EV(3, "IMPORT", "BCryptSignHash") ","
        EV(4, "STRING_ASCII", "RSA_old") "],\"findings\":[" FI(0, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "0") ","
        FI(1, "ECDH", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "2") ","
        FI(2, "DSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "3") ","
        FI(3, "RSA", "API_DEPENDENCY", "UNRESOLVED", "REFERENCED", "1,4") "]}}";
    m = compare(OLD, nocg, &s);
    QS_CHECK(s.changed == 0 && s.unchanged == 4);
    QS_CHECK(strstr(m, "\"same_db\":false") != NULL && strstr(m, "\"exposure_compared\":false") != NULL);
    done(m);
    qs_json k;
    qs_json_init(&k, 0, 0);
    QS_CHECK(qs_impact_write(&k, NULL, "a", NULL, "b", NULL) == QS_RC_BAD_ARG);
    qs_json_free(&k);
}

/* one-finding reports differing in exactly one thing */
static char g_a[2048], g_b[2048];
static const char *one(char *buf, const char *cls, unsigned param, const char *reach, const char *evs, const char *ids,
                       unsigned rft, const char *rf) {
    snprintf(buf, 2048,
             HEAD("aa", "d1") "\"evidence\":[%s],\"findings\":[{\"id\":0,\"algorithm\":\"RSA\",\"asset_class\":\"%s\","
             "\"param\":%u,\"outcome\":\"UNRESOLVED\",\"strength\":\"WEAK\",\"reachability\":\"%s\","
             "\"runtime\":\"NOT_TESTED\",\"evidence\":[%s]}]},\"call_graph\":{\"exposure_paths\":[{\"finding\":0,"
             "\"algorithm\":\"RSA\",\"sinks_total\":1,\"reachable_sinks\":1,\"sink_functions\":[],"
             "\"reached_from_total\":%u,\"reached_from\":[%s],\"sinks\":[]}]}}",
             evs, cls, param, reach, ids, rft, rf);
    return buf;
}
#define E1 EV(0, "STRING_UTF16", "RSA")
#define E2 EV(0, "STRING_UTF16", "RSA") "," EV(1, "STRING_UTF16", "RSA")

static void single_changes(void) {
    qs_impact_summary s;
    char *m;
    /* param differs: a different finding (removed + added) */
    m = compare(one(g_a, "KEY", 2048, "REFERENCED", E1, "0", 1, "\"A\""), one(g_b, "KEY", 4096, "REFERENCED", E1, "0", 1, "\"A\""), &s);
    QS_CHECK(s.added == 1 && s.removed == 1 && s.changed == 0);
    done(m);
    /* asset class differs: a different finding */
    m = compare(one(g_a, "KEY", 0, "REFERENCED", E1, "0", 1, "\"A\""), one(g_b, "API", 0, "REFERENCED", E1, "0", 1, "\"A\""), &s);
    QS_CHECK(s.added == 1 && s.removed == 1 && s.changed == 0);
    done(m);
    /* only reachability differs */
    m = compare(one(g_a, "KEY", 0, "REFERENCED", E1, "0", 1, "\"A\""), one(g_b, "KEY", 0, "NO_REFERENCE_FOUND", E1, "0", 1, "\"A\""), &s);
    QS_CHECK(s.changed == 1 && strstr(m, "\"differences\":[\"reachability\"]") != NULL);
    done(m);
    /* only the evidence differs: the same item twice vs once (a multiset) */
    m = compare(one(g_a, "KEY", 0, "REFERENCED", E2, "0,1", 1, "\"A\""), one(g_b, "KEY", 0, "REFERENCED", E1, "0", 1, "\"A\""), &s);
    QS_CHECK(s.changed == 1 && strstr(m, "\"differences\":[\"evidence\"],\"evidence_added\":[],"
                                         "\"evidence_removed\":[\"STRING_UTF16|7|RSA\"],\"evidence_added_total\":0,"
                                         "\"evidence_removed_total\":1") != NULL);
    done(m);
    /* only the names reaching it differ (same count) */
    m = compare(one(g_a, "KEY", 0, "REFERENCED", E1, "0", 2, "\"A\",\"B\""), one(g_b, "KEY", 0, "REFERENCED", E1, "0", 2, "\"A\",\"C\""), &s);
    QS_CHECK(s.changed == 1 && strstr(m, "\"differences\":[\"exposure\"]") != NULL &&
             strstr(m, "\"reached_from_added\":[\"C\"],\"reached_from_added_total\":1,\"reached_from_removed\":[\"B\"]") != NULL);
    done(m);
    /* identical */
    m = compare(one(g_a, "KEY", 0, "REFERENCED", E1, "0", 1, "\"A\""), one(g_b, "KEY", 0, "REFERENCED", E1, "0", 1, "\"A\""), &s);
    QS_CHECK(s.changed == 0 && s.unchanged == 1 && s.added == 0 && s.removed == 0);
    done(m);
}

QS_TEST_MAIN(QS_T(changes_between_builds), QS_T(key_replaced), QS_T(same_report_and_no_call_graph), QS_T(single_changes))
