/* T4: imports, delay imports, bound imports, exports.
 * Expected dumps are hand-written in tools/make_test_pe.py (<case>.tables). */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/input.h"
#include "qs/pe_tables.h"

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

static qs_pe g_pe; /* large: static */

static int load_case(const char *name, qs_input *in) {
    char path[MAX_PATH];
    wchar_t wpath[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.bin", QS_PE_TESTDATA_DIR, name);
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH)) return -1;
    return qs_input_load_file(wpath, 0, in) == QS_RC_OK ? 0 : -1;
}

/* Parses headers + tables of a case; returns 0 and leaves in/t for the caller to free. */
static int parse_case(const char *name, const qs_pe_tbl_limits *lim, qs_input *in, qs_pe_tables *t) {
    if (load_case(name, in) != 0) return -1;
    if (qs_pe_parse(qs_input_buf(in), &g_pe) != QS_RC_OK || g_pe.outcome != QS_PE_VALID) return -1;
    return qs_pe_tables_parse(qs_input_buf(in), &g_pe, lim, t) == QS_RC_OK ? 0 : -1;
}

/* Dump to a temp file and read it back as one string (caller frees). */
static char *dump_text(const qs_pe_tables *t) {
    FILE *fp = NULL;
    if (tmpfile_s(&fp) != 0 || fp == NULL) return NULL;
    qs_pe_tables_dump(fp, t);
    long n = ftell(fp);
    rewind(fp);
    char *s = (char *)malloc((size_t)n + 1);
    if (s) s[fread(s, 1, (size_t)n, fp)] = '\0';
    fclose(fp);
    return s;
}

static char *read_text(const char *path) {
    FILE *fp = NULL;
    if (fopen_s(&fp, path, "rb") != 0 || fp == NULL) return NULL;
    fseek(fp, 0, SEEK_END);
    long n = ftell(fp);
    rewind(fp);
    char *s = (char *)malloc((size_t)n + 1);
    if (s) s[fread(s, 1, (size_t)n, fp)] = '\0';
    fclose(fp);
    return s;
}

/* Compare line by line; print the first differing line pair. */
static int same_text(const char *name, const char *got, const char *want) {
    int line = 1;
    const char *g = got, *w = want;
    while (*g || *w) {
        const char *ge = strchr(g, '\n'), *we = strchr(w, '\n');
        size_t gl = ge ? (size_t)(ge - g) : strlen(g), wl = we ? (size_t)(we - w) : strlen(w);
        if (gl != wl || memcmp(g, w, gl) != 0) {
            fprintf(stdout, "    %s line %d\n      got:  %.*s\n      want: %.*s\n", name, line, (int)gl, g, (int)wl, w);
            return 0;
        }
        g += gl + (ge ? 1 : 0);
        w += wl + (we ? 1 : 0);
        line++;
    }
    return 1;
}

static void expected_dumps(void) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/manifest.txt", QS_PE_TESTDATA_DIR);
    FILE *fh = NULL;
    QS_REQUIRE(fopen_s(&fh, path, "r") == 0 && fh);
    char line[256], name[128];
    int n = 0;
    while (fgets(line, sizeof line, fh)) {
        if (sscanf_s(line, "tables %127s", name, (unsigned)sizeof name) != 1) continue;
        n++;
        qs_input in;
        qs_pe_tables t;
        if (parse_case(name, NULL, &in, &t) != 0) {
            fprintf(stdout, "    %s: could not parse\n", name);
            QS_CHECK(!"parse failed");
            continue;
        }
        char *got = dump_text(&t);
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.tables", QS_PE_TESTDATA_DIR, name);
        char *want = read_text(path);
        QS_CHECK(got != NULL && want != NULL);
        if (got && want) QS_CHECK(same_text(name, got, want));
        free(got);
        free(want);
        qs_pe_tables_free(&t);
        qs_input_free(&in);
    }
    fclose(fh);
    fprintf(stdout, "    %d table cases compared\n", n);
    QS_CHECK(n >= 17);
}

/* ---------- budgets ---------------------------------------------------------------- */

static void budgets(void) {
    qs_input in;
    qs_pe_tables t;
    qs_pe_tbl_limits l = qs_pe_tbl_limits_default();

    l.max_imports = 2; /* KERNEL32.dll has 3 */
    QS_REQUIRE(parse_case("tbl_imp_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.imports.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.imports.reason, QS_TR_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(t.num_modules, 1);
    QS_CHECK_EQ_U64(t.num_entries, 2);
    QS_CHECK_EQ_U64(t.modules[0].status, QS_TBL_PARTIAL);
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_modules = 1;
    QS_REQUIRE(parse_case("tbl_imp_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.imports.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.num_modules, 1);
    QS_CHECK_EQ_U64(t.modules[0].status, QS_TBL_ANALYZED);
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_thunks_per_module = 1;
    QS_REQUIRE(parse_case("tbl_imp_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.imports.status, QS_TBL_ANALYZED); /* per-module budget: table walk completed */
    QS_CHECK_EQ_U64(t.modules[0].status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.modules[0].num_entries, 1);
    QS_CHECK_EQ_U64(t.modules[1].status, QS_TBL_ANALYZED); /* Sleep: exactly one thunk */
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_name_len = 5; /* "KERNEL32.dll" too long; "Sleep" (5) fits; "fa"... */
    QS_REQUIRE(parse_case("tbl_imp_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.modules[0].name_reason, QS_TR_NAME_TOO_LONG);
    QS_CHECK_EQ_U64(t.entries[0].reason, QS_TR_NAME_TOO_LONG); /* CreateFileW */
    QS_CHECK_STR_EQ(qs_pe_str(&t, t.entries[t.num_entries - 1].name), "Sleep");
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_pool_bytes = 13; /* "KERNEL32.dll\0" exactly; the next name does not fit */
    QS_REQUIRE(parse_case("tbl_imp_basic", &l, &in, &t) == 0);
    QS_CHECK_STR_EQ(qs_pe_str(&t, t.modules[0].name), "KERNEL32.dll");
    QS_CHECK_EQ_U64(t.imports.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.imports.reason, QS_TR_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(t.pool_len, 13);
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_exports = 2;
    QS_REQUIRE(parse_case("tbl_exp_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.exports.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.num_exports, 2);
    QS_CHECK_STR_EQ(qs_pe_str(&t, t.exports_v[1].name), "Beta");
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    l = qs_pe_tbl_limits_default();
    l.max_bound = 2;
    QS_REQUIRE(parse_case("tbl_bound_basic", &l, &in, &t) == 0);
    QS_CHECK_EQ_U64(t.bound.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(t.num_bounds, 2);
    qs_pe_tables_free(&t);
    qs_input_free(&in);
}

static void bad_args(void) {
    qs_input in;
    qs_pe_tables t;
    QS_REQUIRE(load_case("va_overlap", &in) == 0); /* MALFORMED headers */
    QS_REQUIRE(qs_pe_parse(qs_input_buf(&in), &g_pe) == QS_RC_OK);
    QS_CHECK_EQ_U64(qs_pe_tables_parse(qs_input_buf(&in), &g_pe, NULL, &t), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(t.num_modules, 0);
    qs_pe_tables_free(&t);
    qs_input_free(&in);

    QS_REQUIRE(load_case("tbl_imp_basic", &in) == 0);
    QS_REQUIRE(qs_pe_parse(qs_input_buf(&in), &g_pe) == QS_RC_OK);
    qs_buf shorter = qs_input_buf(&in);
    shorter.len--; /* a qs_pe from a different buffer */
    QS_CHECK_EQ_U64(qs_pe_tables_parse(shorter, &g_pe, NULL, &t), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_tables_parse(qs_input_buf(&in), NULL, NULL, &t), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_tables_parse(qs_input_buf(&in), &g_pe, NULL, NULL), QS_RC_BAD_ARG);
    qs_pe_tables_free(&t);
    qs_pe_tables_free(NULL);
    qs_input_free(&in);
    QS_CHECK_STR_EQ(qs_tbl_reason_name(QS_TR_COUNT_), "UNKNOWN");
    for (int r = 0; r < QS_TR_COUNT_; r++) QS_CHECK(strcmp(qs_tbl_reason_name((qs_tbl_reason)r), "UNKNOWN") != 0);
}

/* ---------- hostile mutations against a guard page ------------------------------------ */

static void check_invariants(const qs_pe_tables *t, int *bad) {
#define INV(c) do { if (!(c)) { (*bad)++; return; } } while (0)
    INV(t->num_modules <= t->cap_modules_ && t->num_entries <= t->cap_entries_);
    for (uint32_t i = 0; i < t->num_modules; i++) {
        const qs_imp_module *m = &t->modules[i];
        INV(m->status <= QS_TBL_UNSUPPORTED && m->reason < QS_TR_COUNT_ && m->name_reason < QS_TR_COUNT_);
        INV((uint64_t)m->first_entry + m->num_entries <= t->num_entries);
    }
    for (uint32_t i = 0; i < t->num_entries; i++) INV(t->entries[i].module < t->num_modules);
    const qs_str *strs[4];
    for (uint32_t i = 0; i < t->num_entries + t->num_modules + 2 * t->num_exports; i++) {
        qs_str s;
        if (i < t->num_entries) s = t->entries[i].name;
        else if (i < t->num_entries + t->num_modules) s = t->modules[i - t->num_entries].name;
        else {
            uint32_t k = i - t->num_entries - t->num_modules;
            s = (k % 2) ? t->exports_v[k / 2].forwarder : t->exports_v[k / 2].name;
        }
        if (s.off == QS_STR_NONE) continue;
        INV((uint64_t)s.off + s.len < t->pool_len && t->pool[s.off + s.len] == '\0');
        INV(strlen(t->pool + s.off) == s.len);
    }
    (void)strs;
    for (uint32_t i = 0; i < t->num_exports; i++) INV(t->exports_v[i].kind <= QS_EXPK_ZERO);
#undef INV
}

static void mutations(void) {
    static qs_gp_region r;
    QS_REQUIRE(r.base != NULL || qs_gp_alloc(64 * 1024, &r) == 0);
    const char *names[] = {"tbl_imp_basic", "tbl_imp_variants", "tbl_delay_mixed", "tbl_exp_basic", "tbl_bound_basic"};
    const uint8_t vals[] = {0x00, 0xFF, 0x7F};
    uint32_t runs = 0, mappable = 0, nonempty = 0;
    int bad = 0;
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        qs_input in;
        QS_REQUIRE(load_case(names[k], &in) == 0);
        uint8_t *buf = qs_gp_trailing(&r, (size_t)in.len);
        /* structures live in .rdata file bytes [0x600, 0x600 + 0x480) and at its end */
        for (uint64_t pos = 0x600; pos < in.len; pos++) {
            if (pos >= 0x600 + 0x480 && pos < 0x1600 - 0x40) continue;
            for (size_t v = 0; v < sizeof vals; v++) {
                memcpy(buf, in.data, (size_t)in.len);
                buf[pos] = vals[v];
                qs_buf b = {buf, in.len};
                QS_REQUIRE(qs_pe_parse(b, &g_pe) == QS_RC_OK);
                runs++;
                if (g_pe.outcome != QS_PE_VALID) continue;
                mappable++;
                qs_pe_tables t;
                QS_REQUIRE(qs_pe_tables_parse(b, &g_pe, NULL, &t) == QS_RC_OK);
                nonempty += (t.num_entries + t.num_exports + t.num_bounds) != 0;
                check_invariants(&t, &bad);
                qs_pe_tables_free(&t);
            }
        }
        qs_input_free(&in);
    }
    fprintf(stdout, "    %u mutated files, %u parsed as VALID, %u with entries, %d invariant failures\n", runs,
            mappable, nonempty, bad);
    QS_CHECK_EQ_U64(bad, 0);
    QS_CHECK(runs > 10000);
}

QS_TEST_MAIN(QS_T(expected_dumps), QS_T(budgets), QS_T(bad_args), QS_T(mutations))
