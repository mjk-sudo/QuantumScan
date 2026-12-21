/* Unit tests for the cross-module dependency map (SPEC D26, depmap.h), on hand-written reports:
 *   app.exe calls b.dll!F, b.dll!Alias (another name of F), b.dll!Fwd (forwarded to d.F2),
 *   b.dll!Gone (not exported), b.dll by ordinal, c.dll!G (c.dll not scanned);
 *   b.dll: F (0x1000) -> 0x2000 holds a use of finding 0 (RSA); Fwd -> "d.F2";
 *   d.dll: F2 (0x3000) holds a use of finding 0 (X25519) directly.
 * Expected values follow from the rules in depmap.h. */
#include <stdio.h>
#include <string.h>
#include "qs_test.h"
#include "qs/depmap.h"

#define CANON(sha, findings) "\"canonical\":{\"input\":{\"sha256\":\"" sha "\"},\"findings\":[" findings "]}"
#define FIND(id, alg) "{\"id\":" #id ",\"algorithm\":\"" alg "\",\"outcome\":\"UNRESOLVED\"}"

static const char *APP =
    "{\"schema\":\"quantumscan-report/1\"," CANON("aa", "") ",\"call_graph\":{"
    "\"functions\":[{\"rva\":4096,\"name\":null,\"export_names\":[]},{\"rva\":4352,\"name\":null,\"export_names\":[]}],"
    "\"imports\":["
    "{\"id\":0,\"module\":\"B.DLL\",\"name\":\"F\",\"ordinal\":null},"
    "{\"id\":1,\"module\":\"b.dll\",\"name\":\"Alias\",\"ordinal\":null},"
    "{\"id\":2,\"module\":\"b.dll\",\"name\":\"Fwd\",\"ordinal\":null},"
    "{\"id\":3,\"module\":\"b.dll\",\"name\":\"Gone\",\"ordinal\":null},"
    "{\"id\":4,\"module\":\"b.dll\",\"name\":null,\"ordinal\":7},"
    "{\"id\":5,\"module\":\"c.dll\",\"name\":\"G\",\"ordinal\":null}],"
    "\"edges\":["
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":0,\"sites\":2,\"first_site\":4100},"
    "{\"caller\":4352,\"kind\":\"IMPORT_CALL\",\"import\":0,\"sites\":1,\"first_site\":4360},"
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":1,\"sites\":1,\"first_site\":4110},"
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":2,\"sites\":1,\"first_site\":4120},"
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":3,\"sites\":1,\"first_site\":4130},"
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":4,\"sites\":1,\"first_site\":4140},"
    "{\"caller\":4096,\"kind\":\"IMPORT_CALL\",\"import\":5,\"sites\":1,\"first_site\":4150}],"
    "\"forwarders\":[],\"exposure_paths\":[]}}";

static const char *BDLL =
    "{\"schema\":\"quantumscan-report/1\"," CANON("bb", FIND(0, "RSA")) ",\"call_graph\":{"
    "\"functions\":[{\"rva\":4096,\"name\":\"Alias\",\"export_names\":[\"Alias\",\"F\"]},"
    "{\"rva\":8192,\"name\":null,\"export_names\":[]}],"
    "\"imports\":[],\"edges\":[{\"caller\":4096,\"kind\":\"CALL\",\"callee\":8192,\"sites\":1,\"first_site\":4100}],"
    "\"forwarders\":[{\"name\":\"Fwd\",\"target\":\"d.F2\"}],"
    "\"exposure_paths\":[{\"finding\":0,\"algorithm\":\"RSA\",\"sinks_total\":1,\"reachable_sinks\":0,"
    "\"sink_functions\":[8192],\"sinks\":[]}]}}";

static const char *DDLL =
    "{\"schema\":\"quantumscan-report/1\"," CANON("dd", FIND(0, "X25519")) ",\"call_graph\":{"
    "\"functions\":[{\"rva\":12288,\"name\":\"F2\",\"export_names\":[\"F2\"]}],"
    "\"imports\":[],\"edges\":[],\"forwarders\":[],"
    "\"exposure_paths\":[{\"finding\":0,\"algorithm\":\"X25519\",\"sinks_total\":1,\"reachable_sinks\":0,"
    "\"sink_functions\":[12288],\"sinks\":[]}]}}";

static char *map_of(const char **reps, const char **names, uint32_t n) {
    size_t lens[8];
    for (uint32_t i = 0; i < n; i++) lens[i] = strlen(reps[i]);
    static qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_depmap_write(&j, reps, lens, names, n) == QS_RC_OK);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    return j.buf;
}

static void links_modules(void) {
    const char *reps[] = {APP, BDLL, DDLL};
    const char *names[] = {"app.exe", "b.dll", "d.dll"};
    char *m = map_of(reps, names, 3);
    /* app -> b: 5 imports, 3 resolve (F, Alias, Fwd via d), 1 of them through a forwarder; 7 sites */
    QS_CHECK(strstr(m, "{\"from\":0,\"to\":1,\"imported_functions\":5,\"resolved_exports\":3,"
                       "\"resolved_through_forwarders\":1,\"call_sites\":7,\"to_has_findings\":true}") != NULL);
    QS_CHECK(strstr(m, "{\"from\":0,\"module\":\"c.dll\",\"imported_functions\":1,\"ambiguous\":false}") != NULL);
    QS_CHECK(strstr(m, "\"name\":\"Gone\",\"ordinal\":null,\"reason\":\"NO_NAMED_EXPORT_FUNCTION\"") != NULL);
    QS_CHECK(strstr(m, "\"name\":null,\"ordinal\":7,\"reason\":\"BY_ORDINAL\"") != NULL);
    /* F reaches finding 0 of b.dll in 1 call; both callers listed */
    QS_CHECK(strstr(m, "{\"from\":0,\"import\":\"F\",\"to\":1,\"imported_from\":1,\"forwarder_hops\":0,\"export_rva\":4096,"
                       "\"callers\":[4096,4352],\"findings\":[{\"id\":0,\"algorithm\":\"RSA\",\"sink_function\":8192,"
                       "\"calls_inside\":1}]}") != NULL);
    QS_CHECK(strstr(m, "\"import\":\"Alias\",\"to\":1,\"imported_from\":1,\"forwarder_hops\":0,\"export_rva\":4096") != NULL);
    /* Fwd is implemented by d.dll!F2, which is itself a sink function (0 calls) */
    QS_CHECK(strstr(m, "{\"from\":0,\"import\":\"Fwd\",\"to\":2,\"imported_from\":1,\"forwarder_hops\":1,\"export_rva\":12288,"
                       "\"callers\":[4096],\"findings\":[{\"id\":0,\"algorithm\":\"X25519\",\"sink_function\":12288,"
                       "\"calls_inside\":0}]}") != NULL);
    QS_CHECK(strstr(m, "\"import\":\"Gone\"") == NULL);
    qs_json j = {0};
    j.buf = m;
    qs_json_free(&j);
}

static void forwarder_to_unscanned_and_ambiguous(void) {
    const char *reps[] = {APP, BDLL, BDLL};
    const char *names[] = {"app.exe", "b.dll", "B.dll"}; /* two scanned files named b.dll: never guessed */
    char *m = map_of(reps, names, 3);
    QS_CHECK(strstr(m, "{\"from\":0,\"module\":\"B.DLL\",\"imported_functions\":5,\"ambiguous\":true}") != NULL);
    QS_CHECK(strstr(m, "\"crypto_reach\":[]") != NULL);
    qs_json j = {0};
    j.buf = m;
    qs_json_free(&j);
    const char *reps2[] = {APP, BDLL};
    const char *names2[] = {"app.exe", "b.dll"}; /* d.dll not scanned: Fwd does not resolve */
    m = map_of(reps2, names2, 2);
    QS_CHECK(strstr(m, "\"name\":\"Fwd\",\"ordinal\":null,\"reason\":\"FORWARDER_NOT_RESOLVED\"") != NULL);
    QS_CHECK(strstr(m, "\"resolved_exports\":2,\"resolved_through_forwarders\":0") != NULL);
    j.buf = m;
    qs_json_free(&j);
}

static void no_call_graph(void) {
    const char *noc = "{\"schema\":\"quantumscan-report/1\"," CANON("ee", FIND(0, "RSA")) "}";
    const char *reps[] = {APP, noc};
    const char *names[] = {"app.exe", "b.dll"};
    char *m = map_of(reps, names, 2);
    QS_CHECK(strstr(m, "\"file\":\"b.dll\",\"sha256\":\"ee\",\"call_graph\":false") != NULL);
    QS_CHECK(strstr(m, "\"name\":\"F\",\"ordinal\":null,\"reason\":\"NO_CALL_GRAPH\"") != NULL);
    qs_json j = {0};
    j.buf = m;
    qs_json_free(&j);
    size_t l = 1;
    qs_json k;
    qs_json_init(&k, 0, 0);
    QS_CHECK(qs_depmap_write(&k, NULL, &l, NULL, 1) == QS_RC_BAD_ARG);
    qs_json_free(&k);
}

/* chains: app.exe -> b.dll!F -> (CALL) -> c.dll!G (RSA) -> d.dll!K (X25519); c.dll!G also calls b.dll!F
   (a cycle). b.dll holds no finding, so app's import F has no crypto_reach entry, only chains. */
#define FN(rva, nm) "{\"rva\":" #rva ",\"name\":" nm ",\"export_names\":[" nm "]}"
#define IMP(id, m, nm) "{\"id\":" #id ",\"module\":\"" m "\",\"name\":\"" nm "\",\"ordinal\":null}"
#define IEDGE(c, id) "{\"caller\":" #c ",\"kind\":\"IMPORT_CALL\",\"import\":" #id ",\"sites\":1,\"first_site\":" #c "}"
#define XPS(alg, sink) "\"exposure_paths\":[{\"finding\":0,\"algorithm\":\"" alg "\",\"sinks_total\":1,\"reachable_sinks\":0,\"sink_functions\":[" #sink "],\"sinks\":[]}]"
static const char *CH_APP = "{\"schema\":\"quantumscan-report/1\"," CANON("a1", "") ",\"call_graph\":{\"functions\":[" FN(4096, "null")
    "],\"imports\":[" IMP(0, "b.dll", "F") "],\"edges\":[" IEDGE(4096, 0) "],\"forwarders\":[],\"exposure_paths\":[]}}";
static const char *CH_B = "{\"schema\":\"quantumscan-report/1\"," CANON("b1", "") ",\"call_graph\":{\"functions\":[" FN(4096, "\"F\"") ","
    FN(8192, "null") "],\"imports\":[" IMP(0, "c.dll", "G") "," IMP(1, "c.dll", "G2") "],\"edges\":[{\"caller\":4096,"
    "\"kind\":\"CALL\",\"callee\":8192,\"sites\":1,\"first_site\":4100}," IEDGE(8192, 0) "," IEDGE(8192, 1) "],\"forwarders\":[],\"exposure_paths\":[]}}";
/* c.dll: G and G2 both hold RSA uses (one chain per target module, not per function); H holds a DSA
   use but nothing calls H, so no chain reports DSA */
static const char *CH_C = "{\"schema\":\"quantumscan-report/1\"," CANON("c1", FIND(0, "RSA") "," FIND(1, "DSA"))
    ",\"call_graph\":{\"functions\":[" FN(12288, "\"G\"") "," FN(20480, "\"G2\"") "," FN(24576, "\"H\"") "],\"imports\":["
    IMP(0, "d.dll", "K") "," IMP(1, "b.dll", "F") "],\"edges\":[" IEDGE(12288, 0) "," IEDGE(12288, 1) "],\"forwarders\":[],"
    "\"exposure_paths\":[{\"finding\":0,\"algorithm\":\"RSA\",\"sinks_total\":2,\"reachable_sinks\":0,"
    "\"sink_functions\":[12288,20480],\"sinks\":[]},{\"finding\":1,\"algorithm\":\"DSA\",\"sinks_total\":1,"
    "\"reachable_sinks\":0,\"sink_functions\":[24576],\"sinks\":[]}]}}";
static const char *CH_D = "{\"schema\":\"quantumscan-report/1\"," CANON("d1", FIND(0, "X25519")) ",\"call_graph\":{\"functions\":["
    FN(16384, "\"K\"") "],\"imports\":[],\"edges\":[],\"forwarders\":[]," XPS("X25519", 16384) "}}";

static void chains_through_modules(void) {
    const char *reps[] = {CH_APP, CH_B, CH_C, CH_D}, *names[] = {"app.exe", "b.dll", "c.dll", "d.dll"};
    char *m = map_of(reps, names, 4);
    QS_CHECK(strstr(m, "{\"from\":0,\"import\":\"F\",\"links\":[{\"module\":1,\"function\":\"F\",\"export_rva\":4096},"
                       "{\"module\":2,\"function\":\"G\",\"export_rva\":12288}],\"to\":2,\"algorithms\":[\"RSA\"]}") != NULL);
    QS_CHECK(strstr(m, "{\"from\":0,\"import\":\"F\",\"links\":[{\"module\":1,\"function\":\"F\",\"export_rva\":4096},"
                       "{\"module\":2,\"function\":\"G\",\"export_rva\":12288},{\"module\":3,\"function\":\"K\",\"export_rva\":16384}],"
                       "\"to\":3,\"algorithms\":[\"X25519\"]}") != NULL);
    /* app: 2; b (G -> K): 1; c (F -> G, F -> G -> K): 2; the cycle ends because each node is visited once */
    QS_CHECK(strstr(m, "\"crypto_chains_total\":5,\"chain_search_truncated\":false") != NULL);
    QS_CHECK(strstr(m, "{\"from\":0,\"import\":\"F\",\"to\":") == NULL); /* no crypto_reach for app: b holds no finding */
    QS_CHECK(strstr(strstr(m, "\"crypto_chains\""), "DSA") == NULL); /* H is never reached */
    /* b's import G reaches c's crypto directly: no longer chain back into c (b -> c!G -> b!F -> c!G2) */
    QS_CHECK(strstr(m, "\"function\":\"G2\"") == NULL);
    FILE *f = tmpfile();
    QS_CHECK(f != NULL);
    if (f) {
        qs_depmap_print(f, m, strlen(m), 10);
        char buf[4096];
        size_t n = (rewind(f), fread(buf, 1, sizeof buf - 1, f));
        buf[n] = 0;
        fclose(f);
        QS_CHECK(strstr(buf, "  app.exe -> b.dll!F -> c.dll!G -> d.dll!K : X25519\n") != NULL);
        QS_CHECK(strstr(buf, "dependency chains through further modules (5):") != NULL);
    }
    qs_json k = {0};
    k.buf = m;
    qs_json_free(&k);
}

QS_TEST_MAIN(QS_T(links_modules), QS_T(forwarder_to_unscanned_and_ambiguous), QS_T(no_call_graph), QS_T(chains_through_modules))
