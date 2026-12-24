/* CycloneDX CBOM builder (src/core/cbom.c). Writes the CBOMs it builds to
 * QS_TEST_OUT_DIR/cbom, where test_cbom_schema validates them against the official
 * CycloneDX 1.6.2 schema (tools/validate_cbom.py). */
#include "qs_test.h"
#include "qs/cbom.h"
#include "qs/jsonv.h"
#include "qs/report.h"

#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef QS_TEST_OUT_DIR
#error "QS_TEST_OUT_DIR must be defined by the build"
#endif

#define SERIAL "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"

static char *g_doc; /* report text built by make_report */

/* A report with: an escaped input path, a SUPPORTED API finding (2 evidence), an UNRESOLVED
 * IMPLEMENTATION finding with 70 evidence ids (over the occurrence cap) of which one is
 * missing, a DSA finding (not named in IR 8547), KEY_MATERIAL evidence carrying text (must be
 * dropped), and one non-ANALYZED coverage stage. */
static const char *make_report(void) {
    size_t cap = 1 << 16, n = 0;
    free(g_doc);
    g_doc = malloc(cap);
#define P(...) n += (size_t)snprintf(g_doc + n, cap - n, __VA_ARGS__)
    P("{\"schema\":\"%s\",\"canonical\":{", QS_REPORT_SCHEMA);
    P("\"tool\":{\"name\":\"QuantumScan\",\"version\":\"0.0.1-test\"},");
    P("\"db\":{\"version\":1,\"sha256\":\"%064d\",\"signer_id\":\"qs-dev-DEV-ONLY\",\"expiry\":1},", 0);
    P("\"input\":{\"sha256\":\"%s\",\"size\":4096},",
      "60c2dca749915c55fe3959a846d5cc9b17bf6f543b3e39fa37d4cf9a0c2f84da");
    P("\"result\":\"PARTIAL\",\"result_reason\":null,");
    P("\"scope\":{\"performed\":[\"PE_HEADERS\"],\"not_performed\":[\"INSTRUCTION_DECODING\",\"RUNTIME_OBSERVATION\"],"
      "\"statement\":\"Absence of a finding is not evidence of absence of cryptography.\"},");
    P("\"summary\":{\"supported\":1,\"unresolved\":2,\"conflicted\":0,\"coverage_not_analyzed\":1,"
      "\"model_truncated\":false,\"exit_class\":2},");
    P("\"coverage\":[{\"stage\":\"PE_HEADERS\",\"status\":\"ANALYZED\",\"reason\":null},"
      "{\"stage\":\"PDATA\",\"status\":\"PARTIAL\",\"reason\":\"BUDGET\"}],");
    P("\"evidence\":[");
    P("{\"id\":1,\"kind\":\"STRING_UTF16\",\"subtype\":2,\"strength\":\"MODERATE\",\"flags\":[\"WHOLE_STRING\"],"
      "\"rule\":{\"id\":101,\"version\":1},\"location\":{\"file_offset\":4660,\"rva\":4660,\"section_index\":1,"
      "\"region\":[\"SECTION\"]},\"length\":10,\"text\":\"ECDH_P256\"},");
    P("{\"id\":2,\"kind\":\"STRING_ANSI\",\"subtype\":1,\"strength\":\"WEAK\",\"flags\":[],"
      "\"rule\":{\"id\":102,\"version\":1},\"location\":{\"region\":[\"OVERLAY\"]},\"length\":6,"
      "\"text\":\"q\\\"\\\\\\u00e9\"},");
    P("{\"id\":3,\"kind\":\"KEY_MATERIAL\",\"subtype\":0,\"strength\":\"WEAK\",\"flags\":[],"
      "\"rule\":{\"id\":0,\"version\":1},\"location\":{\"file_offset\":16,\"region\":[\"SECTION\"]},\"length\":4,"
      "\"text\":\"SECRETKEYBYTES\"}");
    for (int i = 0; i < 70; i++)
        P(",{\"id\":%d,\"kind\":\"BYTE_PATTERN\",\"subtype\":5,\"strength\":\"WEAK\",\"flags\":[],"
          "\"rule\":{\"id\":300,\"version\":1},\"location\":{\"file_offset\":%d,\"region\":[\"SECTION\"]},"
          "\"length\":7,\"text\":\"OID 2a 86 48 86 f7 0d 01\"}",
          10 + i, 8192 + 16 * i);
    P("],\"findings\":[");
    P("{\"id\":1,\"algorithm\":\"ECDH\",\"asset_class\":\"API_DEPENDENCY\",\"param\":0,\"outcome\":\"SUPPORTED\","
      "\"strength\":\"MODERATE\",\"reachability\":\"NO_REFERENCE_FOUND\",\"runtime\":\"NOT_TESTED\","
      "\"rule\":{\"id\":1000,\"version\":1},\"evidence\":[1,2,3]},");
    P("{\"id\":2,\"algorithm\":\"RSA\",\"asset_class\":\"IMPLEMENTATION\",\"param\":0,\"outcome\":\"UNRESOLVED\","
      "\"strength\":\"WEAK\",\"reachability\":\"NO_REFERENCE_FOUND\",\"runtime\":\"NOT_TESTED\","
      "\"rule\":{\"id\":1002,\"version\":1},\"evidence\":[999");
    for (int i = 0; i < 70; i++) P(",%d", 10 + i);
    P("]},");
    P("{\"id\":3,\"algorithm\":\"DSA\",\"asset_class\":\"API_DEPENDENCY\",\"param\":0,\"outcome\":\"UNRESOLVED\","
      "\"strength\":\"WEAK\",\"reachability\":\"NO_REFERENCE_FOUND\",\"runtime\":\"NOT_TESTED\","
      "\"rule\":{\"id\":1001,\"version\":1},\"evidence\":[2]}");
    P("]},\"run_metadata\":{\"input_path\":\"C:\\\\samples\\\\dir\\\\caf\\u00e9.dll\",\"started_utc\":\"2026-12-17T00:00:00Z\","
      "\"finished_utc\":\"2026-12-17T00:00:01Z\",\"host\":\"h\",\"scanner_impl\":\"scalar-masm\",\"duration_ms\":5,"
      "\"db_expiry_checked_utc\":null}}");
#undef P
    return g_doc;
}

static void save(const char *name, const qs_json *j) {
    char path[512];
    _mkdir(QS_TEST_OUT_DIR); /* separate from test_out: validate_reports walks that tree */
    snprintf(path, sizeof path, "%s/cbom", QS_TEST_OUT_DIR);
    _mkdir(path);
    snprintf(path, sizeof path, "%s/cbom/%s", QS_TEST_OUT_DIR, name);
    FILE *f = fopen(path, "wb");
    QS_REQUIRE(f != NULL);
    fwrite(j->buf, 1, j->len, f);
    fclose(f);
}

static uint32_t component_by_ref(const qs_jv *d, const char *ref) {
    uint32_t cs = qs_jv_get(d, 0, "components");
    for (uint32_t c = cs ? d->v[cs].first : 0; c; c = d->v[c].next)
        if (qs_jv_str_is(d, qs_jv_get(d, c, "bom-ref"), ref)) return c;
    return 0;
}

static const qs_jv_node *prop_value(const qs_jv *d, uint32_t obj, const char *name) {
    uint32_t ps = qs_jv_get(d, obj, "properties");
    for (uint32_t p = ps ? d->v[ps].first : 0; p; p = d->v[p].next)
        if (qs_jv_str_is(d, qs_jv_get(d, p, "name"), name)) return &d->v[qs_jv_get(d, p, "value")];
    return NULL;
}

static int prop_is(const qs_jv *d, uint32_t obj, const char *name, const char *val) {
    const qs_jv_node *v = prop_value(d, obj, name);
    return v && v->len == strlen(val) && memcmp(d->text + v->off, val, v->len) == 0;
}

static void mapping(void) {
    const char *rep = make_report();
    qs_json j;
    const char *why = NULL;
    QS_REQUIRE(qs_cbom_from_report(rep, strlen(rep), SERIAL, &j, &why) == 0);
    save("synthetic.cdx.json", &j);
    qs_jv d;
    QS_REQUIRE(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, 0, "bomFormat"), "CycloneDX"));
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, 0, "specVersion"), "1.6"));
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, 0, "serialNumber"), SERIAL));
    uint32_t md = qs_jv_get(&d, 0, "metadata"), mc = qs_jv_get(&d, md, "component");
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, md, "timestamp"), "2026-12-17T00:00:01Z"));
    /* basename of an escaped path, re-escaped: caf\u00e9.dll */
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, mc, "name"), "caf\\u00e9.dll"));
    QS_CHECK(prop_is(&d, md, "quantumscan:result", "PARTIAL"));
    QS_CHECK(prop_is(&d, md, "quantumscan:exit_class", "2"));
    QS_CHECK(prop_is(&d, md, "quantumscan:coverage_not_analyzed", "PDATA PARTIAL BUDGET"));
    QS_CHECK(prop_value(&d, md, "quantumscan:result_reason") == NULL); /* null is left out */

    uint32_t ecdh = component_by_ref(&d, "qs-finding-1"), rsa = component_by_ref(&d, "qs-finding-2"),
             dsa = component_by_ref(&d, "qs-finding-3");
    QS_REQUIRE(ecdh && rsa && dsa);
    uint32_t ap = qs_jv_get(&d, qs_jv_get(&d, ecdh, "cryptoProperties"), "algorithmProperties");
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, ap, "primitive"), "key-agree"));
    uint32_t lvl = qs_jv_get(&d, ap, "nistQuantumSecurityLevel");
    QS_CHECK(lvl && d.v[lvl].type == QS_JV_INT && d.v[lvl].u == 0);
    QS_CHECK(qs_jv_get(&d, ap, "implementationPlatform") == 0); /* API dependency: not code in the file */
    QS_CHECK(prop_is(&d, ecdh, "quantumscan:outcome", "SUPPORTED"));
    /* occurrences: the KEY_MATERIAL item is listed (offset) but its text is not */
    uint32_t occ = qs_jv_get(&d, qs_jv_get(&d, ecdh, "evidence"), "occurrences");
    QS_REQUIRE(occ && d.v[occ].count == 3);
    uint32_t o1 = d.v[occ].first, o2 = d.v[o1].next, o3 = d.v[o2].next;
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, o1, "symbol"), "ECDH_P256"));
    QS_CHECK(d.v[qs_jv_get(&d, o1, "offset")].u == 4660);
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, o2, "symbol"), "q\\\"\\\\\\u00e9")); /* escapes kept */
    QS_CHECK(qs_jv_get(&d, o2, "offset") == 0);                                    /* overlay: no offset */
    QS_CHECK(qs_jv_get(&d, o3, "symbol") == 0);
    QS_CHECK(strstr(j.buf, "SECRETKEYBYTES") == NULL);
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, o1, "additionalContext"),
                          "evidence kind=STRING_UTF16 strength=MODERATE rule=101 WHOLE_STRING"));

    /* RSA: cap at 64 occurrences, one id missing, x86_64 for an IMPLEMENTATION finding */
    uint32_t rap = qs_jv_get(&d, qs_jv_get(&d, rsa, "cryptoProperties"), "algorithmProperties");
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, rap, "primitive"), "unknown"));
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, rap, "implementationPlatform"), "x86_64"));
    QS_CHECK_EQ_U64(d.v[qs_jv_get(&d, qs_jv_get(&d, rsa, "evidence"), "occurrences")].count, 64);
    QS_CHECK(prop_is(&d, rsa, "quantumscan:evidence_count", "71"));
    QS_CHECK(prop_is(&d, rsa, "quantumscan:occurrences_not_listed", "7"));
    QS_CHECK(prop_is(&d, rsa, "quantumscan:evidence_ids_not_found", "1"));
    QS_CHECK(prop_is(&d, rsa, "quantumscan:outcome", "UNRESOLVED"));
    uint32_t desc = qs_jv_get(&d, rsa, "description");
    QS_CHECK(desc && strstr(d.text + d.v[desc].off, "does not establish") != NULL);

    /* DSA: not named in IR 8547, but in OMB M-26-15 */
    uint32_t dap = qs_jv_get(&d, qs_jv_get(&d, dsa, "cryptoProperties"), "algorithmProperties");
    uint32_t dl = qs_jv_get(&d, dap, "nistQuantumSecurityLevel");
    QS_CHECK(dl && d.v[dl].type == QS_JV_INT && d.v[dl].u == 0);
    QS_CHECK(prop_is(&d, dsa, "quantumscan:quantum_vulnerable_source",
                     "OMB M-26-15 (June 2026) Appendix A Sec. 2 (DSA); not named in NIST IR 8547"));
    uint32_t comp = d.v[qs_jv_get(&d, 0, "compositions")].first;
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, comp, "aggregate"), "unknown"));
    QS_CHECK(strstr(j.buf, "confidence") == NULL);
    qs_jv_free(&d);
    qs_json_free(&j);
}

/* SPEC D36: a private key is related-crypto-material with its size, a certificate is a certificate */
static void keys(void) {
    static const struct { const char *cls; int rule; const char *want; } T[] = {
        {"KEY_MATERIAL", 1005, "\"assetType\":\"related-crypto-material\",\"relatedCryptoMaterialProperties\":{\"type\":\"private-key\",\"size\":2048}"},
        {"KEY_MATERIAL", 1004, "\"relatedCryptoMaterialProperties\":{\"type\":\"public-key\",\"size\":2048}"},
        {"CERTIFICATE", 1004, "\"assetType\":\"certificate\",\"certificateProperties\":{\"certificateFormat\":\"X.509\"}"}};
    for (int i = 0; i < 3; i++) {
        char rep[2000], file[32], flat[8000];
        snprintf(rep, sizeof rep, "{\"schema\":\"%s\",\"canonical\":{\"tool\":{\"name\":\"QuantumScan\",\"version\":\"1\"},"
                 "\"input\":{\"sha256\":\"60c2dca749915c55fe3959a846d5cc9b17bf6f543b3e39fa37d4cf9a0c2f84da\",\"size\":9},\"result\":\"COMPLETE\","
                 "\"coverage\":[],\"evidence\":[{\"id\":0,\"kind\":\"KEY_MATERIAL\",\"strength\":\"STRONG\",\"flags\":[],\"rule\":{\"id\":%d,\"version\":1},"
                 "\"location\":{\"file_offset\":16}}],\"findings\":[{\"id\":0,\"algorithm\":\"RSA\",\"asset_class\":\"%s\",\"param\":2048,"
                 "\"outcome\":\"SUPPORTED\",\"rule\":{\"id\":%d,\"version\":1},\"evidence\":[0]}]},"
                 "\"run_metadata\":{\"input_path\":\"C:\\\\a.dll\",\"finished_utc\":\"2026-12-23T00:00:01Z\"}}",
                 QS_REPORT_SCHEMA, T[i].rule, T[i].cls, T[i].rule);
        qs_json j;
        const char *why = NULL;
        QS_REQUIRE(qs_cbom_from_report(rep, strlen(rep), SERIAL, &j, &why) == 0);
        snprintf(file, sizeof file, "key%d.cdx.json", i);
        save(file, &j);
        size_t n = 0;
        for (const char *c = j.buf; *c && n + 1 < sizeof flat; c++)
            if (*c != ' ' && *c != '\n' && *c != '\r') flat[n++] = *c;
        flat[n] = 0;
        QS_CHECK(strstr(flat, T[i].want) != NULL);
        QS_CHECK(strstr(flat, "\"name\":\"quantumscan:key_bits\",\"value\":\"2048\"") != NULL);
        QS_CHECK(strstr(flat, "algorithmProperties") == NULL);
        qs_json_free(&j);
    }
}

/* A FAILED scan: no input hash, no findings. Still a valid CBOM saying so. */
static void failed_report(void) {
    char rep[2048];
    snprintf(rep, sizeof rep,
             "{\"schema\":\"%s\",\"canonical\":{\"tool\":{\"name\":\"QuantumScan\",\"version\":\"v\"},"
             "\"input\":{\"sha256\":null,\"size\":null},\"result\":\"FAILED\",\"result_reason\":\"WORKER_TIMEOUT\","
             "\"summary\":{\"exit_class\":3},\"coverage\":[],\"evidence\":[],\"findings\":[]},"
             "\"run_metadata\":{\"input_path\":\"plain\",\"finished_utc\":null}}",
             QS_REPORT_SCHEMA);
    qs_json j;
    QS_REQUIRE(qs_cbom_from_report(rep, strlen(rep), NULL, &j, NULL) == 0);
    save("failed.cdx.json", &j);
    qs_jv d;
    QS_REQUIRE(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    uint32_t md = qs_jv_get(&d, 0, "metadata");
    QS_CHECK(qs_jv_get(&d, 0, "serialNumber") == 0);
    QS_CHECK(qs_jv_get(&d, md, "timestamp") == 0);
    QS_CHECK(qs_jv_get(&d, qs_jv_get(&d, md, "component"), "hashes") == 0);
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, qs_jv_get(&d, md, "component"), "name"), "plain"));
    QS_CHECK(prop_is(&d, md, "quantumscan:result", "FAILED"));
    QS_CHECK(prop_is(&d, md, "quantumscan:result_reason", "WORKER_TIMEOUT"));
    QS_CHECK_EQ_U64(d.v[qs_jv_get(&d, 0, "components")].count, 0);
    qs_jv_free(&d);
    qs_json_free(&j);
}

static void refusals(void) {
    qs_json j;
    const char *why = NULL;
    QS_CHECK(qs_cbom_from_report("{", 1, NULL, &j, &why) != 0 && why != NULL);
    QS_CHECK(qs_cbom_from_report(NULL, 0, NULL, &j, &why) != 0);
    const char *other = "{\"schema\":\"other/1\",\"canonical\":{\"findings\":[],\"evidence\":[]}}";
    QS_CHECK(qs_cbom_from_report(other, strlen(other), NULL, &j, &why) != 0);
    char nof[256];
    snprintf(nof, sizeof nof, "{\"schema\":\"%s\",\"canonical\":{\"evidence\":[]}}", QS_REPORT_SCHEMA);
    QS_CHECK(qs_cbom_from_report(nof, strlen(nof), NULL, &j, &why) != 0);
    const char *rep = make_report();
    QS_CHECK(qs_cbom_from_report(rep, strlen(rep), "urn:uuid:short", &j, &why) != 0);
    QS_CHECK(qs_cbom_from_report(rep, strlen(rep), "xxx:uuid:3e671687-395b-41f5-a30f-a58921a69b79", &j, &why) != 0);
    /* every truncation of a valid report is refused, never half-converted */
    size_t n = strlen(rep), passed = 0;
    for (size_t k = 0; k < n; k += 7)
        if (qs_cbom_from_report(rep, k, NULL, &j, NULL) == 0) {
            passed++;
            qs_json_free(&j);
        }
    QS_CHECK_EQ_U64(passed, 0);
}

/* Wrong types in every place the builder reads: smaller CBOM, never a crash or bad output. */
static void hostile_types(void) {
    char rep[2048];
    snprintf(rep, sizeof rep,
             "{\"schema\":\"%s\",\"canonical\":{\"tool\":7,\"db\":[],\"input\":{\"sha256\":\"ABC\"},"
             "\"result\":1,\"scope\":{\"not_performed\":\"x\"},\"summary\":[],\"coverage\":{},"
             "\"evidence\":[1,{\"id\":-5,\"location\":3,\"flags\":7}],"
             "\"findings\":[5,{\"algorithm\":3},{\"algorithm\":\"ZZZ\",\"id\":\"x\",\"evidence\":[-5,\"y\",{}],"
             "\"rule\":7,\"outcome\":9}]},\"run_metadata\":{\"input_path\":\"a/b\\\\\",\"finished_utc\":5}}",
             QS_REPORT_SCHEMA);
    qs_json j;
    QS_REQUIRE(qs_cbom_from_report(rep, strlen(rep), NULL, &j, NULL) == 0);
    save("hostile.cdx.json", &j);
    qs_jv d;
    QS_REQUIRE(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    QS_CHECK_EQ_U64(d.v[qs_jv_get(&d, 0, "components")].count, 1); /* only the string algorithm */
    uint32_t c = d.v[qs_jv_get(&d, 0, "components")].first;
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, qs_jv_get(&d, qs_jv_get(&d, c, "cryptoProperties"), "algorithmProperties"),
                                        "primitive"),
                          "unknown"));
    QS_CHECK(prop_is(&d, c, "quantumscan:evidence_ids_not_found", "3"));
    QS_CHECK(qs_jv_str_is(&d, qs_jv_get(&d, qs_jv_get(&d, qs_jv_get(&d, 0, "metadata"), "component"), "name"),
                          "input")); /* path ends in a separator */
    qs_jv_free(&d);
    qs_json_free(&j);
}

static void uuid(void) {
    unsigned char z[16] = {0}, f[16];
    memset(f, 0xFF, sizeof f);
    char u[46];
    qs_cbom_uuid_urn(z, u);
    QS_CHECK_STR_EQ(u, "urn:uuid:00000000-0000-4000-8000-000000000000");
    qs_cbom_uuid_urn(f, u);
    QS_CHECK_STR_EQ(u, "urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffffff");
    QS_CHECK_EQ_U64(strlen(u), 45);
}

QS_TEST_MAIN(QS_T(mapping), QS_T(keys), QS_T(failed_report), QS_T(refusals), QS_T(hostile_types), QS_T(uuid))
