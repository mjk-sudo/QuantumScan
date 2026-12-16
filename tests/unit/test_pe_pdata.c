/* T5: .pdata / UNWIND_INFO and the certificate table + overlay.
 * Expected dumps are hand-written in tools/make_test_pe.py (<case>.pdata, <case>.security). */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/input.h"
#include "qs/pe_pdata.h"
#include "qs/pe_security.h"

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

static qs_pe g_pe; /* large: static */

static int load_case(const char *name, qs_input *in) {
    char path[MAX_PATH];
    wchar_t wpath[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.bin", QS_PE_TESTDATA_DIR, name);
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH)) return -1;
    if (qs_input_load_file(wpath, 0, in) != QS_RC_OK) return -1;
    if (qs_pe_parse(qs_input_buf(in), &g_pe) != QS_RC_OK || g_pe.outcome != QS_PE_VALID) {
        qs_input_free(in);
        return -1;
    }
    return 0;
}

static char *file_text(FILE *fp) {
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
    return file_text(fp);
}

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

/* kind 0: pdata, 1: security. Returns the dump text (caller frees) or NULL. */
static char *dump_case(const char *name, int kind) {
    qs_input in;
    if (load_case(name, &in) != 0) return NULL;
    FILE *fp = NULL;
    char *out = NULL;
    if (tmpfile_s(&fp) == 0 && fp) {
        if (kind == 0) {
            qs_pe_pdata p;
            if (qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, NULL, &p) == QS_RC_OK) qs_pe_pdata_dump(fp, &p);
            qs_pe_pdata_free(&p);
        } else {
            qs_pe_security s;
            if (qs_pe_security_parse(qs_input_buf(&in), &g_pe, 0, &s) == QS_RC_OK) qs_pe_security_dump(fp, &s);
            qs_pe_security_free(&s);
        }
        out = file_text(fp);
    }
    qs_input_free(&in);
    return out;
}

static void expected_dumps(void) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/manifest.txt", QS_PE_TESTDATA_DIR);
    FILE *fh = NULL;
    QS_REQUIRE(fopen_s(&fh, path, "r") == 0 && fh);
    char line[256], kind[16], name[128];
    int n[2] = {0, 0};
    while (fgets(line, sizeof line, fh)) {
        if (sscanf_s(line, "%15s %127s", kind, (unsigned)sizeof kind, name, (unsigned)sizeof name) != 2) continue;
        int k = strcmp(kind, "pdata") == 0 ? 0 : strcmp(kind, "security") == 0 ? 1 : -1;
        if (k < 0) continue;
        n[k]++;
        char *got = dump_case(name, k);
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.%s", QS_PE_TESTDATA_DIR, name, kind);
        char *want = read_text(path);
        if (!got) fprintf(stdout, "    %s: could not parse\n", name);
        QS_CHECK(got != NULL && want != NULL);
        if (got && want) QS_CHECK(same_text(name, got, want));
        free(got);
        free(want);
    }
    fclose(fh);
    fprintf(stdout, "    %d pdata cases, %d security cases compared\n", n[0], n[1]);
    QS_CHECK(n[0] >= 11);
    QS_CHECK(n[1] >= 10);
}

static void budgets_and_find(void) {
    qs_input in;
    qs_pe_pdata p;
    qs_pe_pdata_limits l = qs_pe_pdata_limits_default();

    QS_REQUIRE(load_case("pd_basic", &in) == 0);
    l.max_functions = 2;
    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, &l, &p) == QS_RC_OK);
    QS_CHECK_EQ_U64(p.info.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(p.info.reason, QS_TR_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(p.n, 2);
    qs_pe_pdata_free(&p);

    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, NULL, &p) == QS_RC_OK);
    QS_CHECK_EQ_U64(qs_pe_pdata_find(&p, 0x1000), 0);
    QS_CHECK_EQ_U64(qs_pe_pdata_find(&p, 0x103F), 0);
    QS_CHECK_EQ_U64(qs_pe_pdata_find(&p, 0x1040), 1);
    QS_CHECK_EQ_U64(qs_pe_pdata_find(&p, 0x10BF), 3);
    QS_CHECK(qs_pe_pdata_find(&p, 0x10C0) < 0);
    QS_CHECK(qs_pe_pdata_find(&p, 0xFFF) < 0);
    QS_CHECK(qs_pe_pdata_find(NULL, 0x1000) < 0);
    qs_pe_pdata_free(&p);
    qs_input_free(&in);

    QS_REQUIRE(load_case("pd_chain_deep", &in) == 0);
    l = qs_pe_pdata_limits_default();
    l.max_chain_depth = 33; /* entry 0 needs exactly 33 */
    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, &l, &p) == QS_RC_OK);
    QS_CHECK_EQ_U64(p.v[0].uw_status, QS_TBL_ANALYZED);
    QS_CHECK_EQ_U64(p.v[0].chain_depth, 33);
    QS_CHECK_EQ_U64(p.n_malformed_unwind, 0);
    qs_pe_pdata_free(&p);
    l.max_chain_depth = 1000; /* capped at 255 */
    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, &l, &p) == QS_RC_OK);
    QS_CHECK_EQ_U64(p.n_malformed_unwind, 0);
    qs_pe_pdata_free(&p);
    l.max_chain_depth = 0; /* no chain may be followed */
    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, &l, &p) == QS_RC_OK);
    QS_CHECK_EQ_U64(p.n_malformed_unwind, 33);
    qs_pe_pdata_free(&p);
    qs_input_free(&in);

    QS_REQUIRE(load_case("pd_order", &in) == 0);
    QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, NULL, &p) == QS_RC_OK);
    QS_CHECK(qs_pe_pdata_find(&p, 0x1000) < 0); /* unsorted: lookups refuse rather than guess */
    qs_pe_pdata_free(&p);
    qs_input_free(&in);

    qs_pe_security s;
    QS_REQUIRE(load_case("sec_basic", &in) == 0);
    QS_REQUIRE(qs_pe_security_parse(qs_input_buf(&in), &g_pe, 1, &s) == QS_RC_OK);
    QS_CHECK_EQ_U64(s.info.status, QS_TBL_PARTIAL);
    QS_CHECK_EQ_U64(s.info.reason, QS_TR_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(s.n, 1);
    qs_pe_security_free(&s);
    qs_input_free(&in);
}

/* A RUNTIME_FUNCTION array that lies in a section's zero fill (virtual size > raw size) is all
 * zero records (begin = end = 0): skipped and counted, not stored (efficiency: a small file used
 * to make the parser keep up to max_functions all-zero records). pd_edge_zf's .rdata has 0x100
 * bytes of zero fill. Case 2 makes that section's virtual size 256 MiB. */
static void zero_fill_records(void) {
    qs_input in;
    QS_REQUIRE(load_case("pd_edge_zf", &in) == 0);
    qs_buf b = qs_input_buf(&in);
    int zs = -1;
    for (uint32_t i = 0; i < g_pe.num_sections; i++)
        if (g_pe.sections[i].vext > g_pe.sections[i].backed && g_pe.sections[i].backed > 0) zs = (int)i;
    QS_REQUIRE(zs >= 0);
    qs_pe_section s = g_pe.sections[zs];
    uint32_t lfanew, k = (s.vext - s.backed) / 12;
    memcpy(&lfanew, b.ptr + 0x3C, 4);
    uint16_t opt;
    memcpy(&opt, b.ptr + lfanew + 20, 2);
    for (int c = 0; c < 2; c++) {
        uint8_t *p = (uint8_t *)malloc(b.len);
        QS_REQUIRE(p);
        memcpy(p, b.ptr, b.len);
        uint32_t va = s.va + s.backed, size = k * 12;
        if (c == 1) {
            uint32_t vs = 0x10000000;
            memcpy(p + lfanew + 24 + opt + (uint32_t)zs * 40 + 8, &vs, 4); /* VirtualSize */
            size = 0xFFFFFFF0u;
        }
        memcpy(p + lfanew + 24 + 112 + 3 * 8, &va, 4); /* data directory 3 (EXCEPTION) */
        memcpy(p + lfanew + 24 + 112 + 3 * 8 + 4, &size, 4);
        qs_input m;
        QS_REQUIRE(qs_input_from_memory(p, b.len, 0, &m) == QS_RC_OK);
        static qs_pe pe2;
        QS_REQUIRE(qs_pe_parse(qs_input_buf(&m), &pe2) == QS_RC_OK && pe2.outcome == QS_PE_VALID);
        qs_pe_pdata pd;
        DWORD t0 = GetTickCount();
        QS_REQUIRE(qs_pe_pdata_parse(qs_input_buf(&m), &pe2, NULL, &pd) == QS_RC_OK);
        DWORD ms = GetTickCount() - t0;
        fprintf(stdout, "    case %d: entries %u, zero-fill records %u, status %u, %lu ms\n", c, pd.n, pd.n_zero_fill,
                pd.info.status, (unsigned long)ms);
        QS_CHECK_EQ_U64(pd.n, 0);
        QS_CHECK(pd.info.flags & QS_TF_PDATA_ZERO_FILL);
        if (c == 0) {
            QS_CHECK_EQ_U64(pd.n_zero_fill, k);
            QS_CHECK_EQ_U64(pd.info.status, QS_TBL_ANALYZED);
        } else {
            QS_CHECK_EQ_U64(pd.n_zero_fill, qs_pe_pdata_limits_default().max_functions);
            QS_CHECK_EQ_U64(pd.info.status, QS_TBL_PARTIAL);
            QS_CHECK(ms < 1000);
        }
        qs_pe_pdata_free(&pd);
        qs_input_free(&m);
        free(p);
    }
    qs_input_free(&in);
}

static void bad_args(void) {
    qs_input in;
    qs_pe_pdata p;
    qs_pe_security s;
    QS_REQUIRE(load_case("pd_basic", &in) == 0);
    qs_buf shorter = qs_input_buf(&in);
    shorter.len--;
    QS_CHECK_EQ_U64(qs_pe_pdata_parse(shorter, &g_pe, NULL, &p), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_pdata_parse(qs_input_buf(&in), NULL, NULL, &p), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, NULL, NULL), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_security_parse(shorter, &g_pe, 0, &s), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_security_parse(qs_input_buf(&in), NULL, 0, &s), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_security_parse(qs_input_buf(&in), &g_pe, 0, NULL), QS_RC_BAD_ARG);
    g_pe.outcome = QS_PE_MALFORMED;
    QS_CHECK_EQ_U64(qs_pe_pdata_parse(qs_input_buf(&in), &g_pe, NULL, &p), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_security_parse(qs_input_buf(&in), &g_pe, 0, &s), QS_RC_BAD_ARG);
    qs_pe_pdata_free(&p);
    qs_pe_pdata_free(NULL);
    qs_pe_security_free(&s);
    qs_pe_security_free(NULL);
    qs_input_free(&in);
}

/* ---------- hostile mutations against a guard page ------------------------------------ */

static void pdata_invariants(const qs_pe_pdata *p, const qs_pe_pdata_limits *l, int *bad) {
#define INV(c) do { if (!(c)) { (*bad)++; return; } } while (0)
    INV(p->info.status <= QS_TBL_UNSUPPORTED && p->info.reason < QS_TR_COUNT_);
    INV(p->n <= p->info.dir_size / 12 && p->n <= l->max_functions);
    INV(p->n_v1 + p->n_v2 <= p->n && p->n_unsupported_version <= p->n && p->n_chained <= p->n && p->n_malformed_unwind <= p->n);
    for (uint32_t i = 0; i < p->n; i++) {
        const qs_rf_entry *e = &p->v[i];
        INV(e->status <= QS_TBL_UNSUPPORTED && e->uw_status <= QS_TBL_UNSUPPORTED);
        INV(e->reason < QS_TR_COUNT_ && e->uw_reason < QS_TR_COUNT_);
        INV(e->uw_status != QS_TBL_ANALYZED || (e->has_header && (e->version == 1 || e->version == 2)));
        INV(e->chain_depth <= l->max_chain_depth);
        INV(!(e->flags & QS_RF_HAS_HANDLER) || !(e->flags & QS_RF_CHAINED));
        if (e->uw_status == QS_TBL_ANALYZED && (e->flags & QS_RF_CHAINED)) INV(e->chain_depth >= 1);
    }
#undef INV
}

static void security_invariants(const qs_pe_security *s, uint64_t len, int *bad) {
#define INV(c) do { if (!(c)) { (*bad)++; return; } } while (0)
    INV(s->info.status <= QS_TBL_UNSUPPORTED && s->info.reason < QS_TR_COUNT_);
    INV(s->n <= 64);
    for (uint32_t i = 0; i < s->n; i++) {
        INV(s->v[i].length >= 8 && s->v[i].file_offset + s->v[i].length <= len);
        INV(i == 0 || s->v[i].file_offset >= s->v[i - 1].file_offset + s->v[i - 1].length);
    }
    INV(s->overlay_cert_bytes + s->uncovered[0].len + s->uncovered[1].len == s->overlay_size);
    INV(s->overlay_offset + s->overlay_size == len);
#undef INV
}

static void mutations(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(64 * 1024, &r) == 0);
    /* structures: data directories 3 and 4 in the optional header, .rdata [0x600, 0x600 + 0x700)
     * and its last 0x10 bytes, and the overlay from 0x1600 */
    const char *names[] = {"pd_basic", "pd_chain_bad", "pd_malformed", "pd_edge_zf", "sec_basic", "sec_appended"};
    const uint8_t vals[] = {0x00, 0xFF, 0x7F, 0x21};
    uint32_t runs = 0, valid = 0, entries = 0;
    int bad = 0;
    qs_pe_pdata_limits l = qs_pe_pdata_limits_default();
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        qs_input in;
        QS_REQUIRE(load_case(names[k], &in) == 0);
        uint8_t *buf = qs_gp_trailing(&r, (size_t)in.len);
        for (uint64_t pos = 0x118; pos < in.len; pos++) {
            if (pos >= 0x130 && pos < 0x600) continue;
            if (pos >= 0x600 + 0x700 && pos < 0x1600 - 0x10) continue;
            for (size_t v = 0; v < sizeof vals; v++) {
                memcpy(buf, in.data, (size_t)in.len);
                buf[pos] = vals[v];
                qs_buf b = {buf, in.len};
                QS_REQUIRE(qs_pe_parse(b, &g_pe) == QS_RC_OK);
                runs++;
                if (g_pe.outcome != QS_PE_VALID && g_pe.outcome != QS_PE_VALID_EMPTY) continue;
                valid++;
                qs_pe_pdata p;
                QS_REQUIRE(qs_pe_pdata_parse(b, &g_pe, &l, &p) == QS_RC_OK);
                entries += p.n;
                pdata_invariants(&p, &l, &bad);
                for (uint32_t i = 0; i < p.n; i++) {
                    int64_t f = qs_pe_pdata_find(&p, p.v[i].begin);
                    if (f >= 0 && (f >= (int64_t)p.n || p.v[i].begin < p.v[f].begin || p.v[i].begin >= p.v[f].end)) bad++;
                }
                qs_pe_pdata_free(&p);
                qs_pe_security s;
                QS_REQUIRE(qs_pe_security_parse(b, &g_pe, 0, &s) == QS_RC_OK);
                entries += s.n;
                security_invariants(&s, in.len, &bad);
                qs_pe_security_free(&s);
            }
        }
        qs_input_free(&in);
    }
    fprintf(stdout, "    %u mutated files, %u parsed as VALID/VALID_EMPTY, %u entries, %d invariant failures\n", runs,
            valid, entries, bad);
    QS_CHECK_EQ_U64(bad, 0);
    QS_CHECK(runs > 10000);
    qs_gp_free(&r);
}

QS_TEST_MAIN(QS_T(expected_dumps), QS_T(budgets_and_find), QS_T(zero_fill_records), QS_T(bad_args), QS_T(mutations))
