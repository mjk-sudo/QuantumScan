/* T7: packing assessment against hand-written manifest lines (tools/make_test_pe.py). */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/input.h"
#include "qs/pe_packing.h"

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

static qs_pe g_pe;

static int load(const char *name, qs_input *in) {
    char path[MAX_PATH];
    wchar_t w[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.bin", QS_PE_TESTDATA_DIR, name);
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, w, MAX_PATH)) return -1;
    if (qs_input_load_file(w, 0, in) != QS_RC_OK) return -1;
    if (qs_pe_parse(qs_input_buf(in), &g_pe) != QS_RC_OK) { qs_input_free(in); return -1; }
    return 0;
}

static void indicator_names(const qs_pe_packing *p, char *out, size_t cap) {
    int seen[QS_PI_COUNT_] = {0};
    for (uint32_t i = 0; i < p->n_hits; i++) seen[p->hits[i].ind] = 1;
    /* sorted by name, as the manifest writes them */
    const char *names[QS_PI_COUNT_];
    int n = 0;
    for (int k = 1; k < QS_PI_COUNT_; k++)
        if (seen[k]) names[n++] = qs_pack_ind_name((uint32_t)k);
    for (int a = 1; a < n; a++)
        for (int b = a; b > 0 && strcmp(names[b - 1], names[b]) > 0; b--) {
            const char *t = names[b];
            names[b] = names[b - 1];
            names[b - 1] = t;
        }
    out[0] = '\0';
    for (int k = 0; k < n; k++) {
        if (k) strcat_s(out, cap, "|");
        strcat_s(out, cap, names[k]);
    }
    if (!n) strcpy_s(out, cap, "-");
}

static void manifest_cases(void) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/manifest.txt", QS_PE_TESTDATA_DIR);
    FILE *fh = NULL;
    QS_REQUIRE(fopen_s(&fh, path, "r") == 0 && fh);
    char line[512], name[64], outcome[32], inds[256], got[256];
    unsigned imports, sigs, tls, ent0;
    int n = 0;
    while (fgets(line, sizeof line, fh)) {
        if (sscanf_s(line, "pack %63s %u %u %31s %255s %u %u", name, (unsigned)sizeof name, &imports, &sigs, outcome,
                     (unsigned)sizeof outcome, inds, (unsigned)sizeof inds, &tls, &ent0) != 7)
            continue;
        n++;
        qs_input in;
        QS_REQUIRE(load(name, &in) == 0);
        qs_pe_packing p;
        QS_REQUIRE(qs_pe_packing_assess(qs_input_buf(&in), &g_pe, imports, sigs, &p) == QS_RC_OK);
        indicator_names(&p, got, sizeof got);
        int ok = strcmp(qs_pack_outcome_name(p.outcome), outcome) == 0 && strcmp(got, inds) == 0 &&
                 p.tls_callbacks == tls && (g_pe.num_sections == 0 || p.entropy_milli[0] == ent0);
        if (!ok)
            fprintf(stdout, "    %s: got %s %s tls=%u ent0=%u; want %s %s tls=%u ent0=%u\n", name,
                    qs_pack_outcome_name(p.outcome), got, p.tls_callbacks, g_pe.num_sections ? p.entropy_milli[0] : 0,
                    outcome, inds, tls, ent0);
        QS_CHECK(ok);
        qs_input_free(&in);
    }
    fclose(fh);
    fprintf(stdout, "    %d packing cases compared\n", n);
    QS_CHECK(n >= 9);
}

static void entropy_edges(void) {
    uint8_t b[256];
    QS_CHECK_EQ_U64(qs_entropy_milli(b, 0), 0);
    memset(b, 7, sizeof b);
    QS_CHECK_EQ_U64(qs_entropy_milli(b, sizeof b), 0);
    for (int i = 0; i < 256; i++) b[i] = (uint8_t)i;
    QS_CHECK_EQ_U64(qs_entropy_milli(b, 256), 8000);
    for (int i = 0; i < 256; i++) b[i] = (uint8_t)(i & 1);
    QS_CHECK_EQ_U64(qs_entropy_milli(b, 256), 1000);
    qs_pe_packing p;
    QS_CHECK_EQ_U64(qs_pe_packing_assess((qs_buf){b, 1}, NULL, 0, 0, &p), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_packing_assess((qs_buf){b, 1}, &g_pe, 0, 0, NULL), QS_RC_BAD_ARG);
}

static void mutations(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(64 * 1024, &r) == 0);
    const char *names[] = {"pk_tls", "pk_upx_like", "pk_wx_ep_last"};
    const uint8_t vals[] = {0x00, 0xFF, 0x7F, 0x20};
    uint32_t runs = 0, valid = 0;
    int bad = 0;
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        qs_input in;
        QS_REQUIRE(load(names[k], &in) == 0);
        uint8_t *buf = qs_gp_trailing(&r, (size_t)in.len);
        for (uint64_t pos = 0x80; pos < in.len; pos++) {
            if (pos >= 0x400 && pos < 0x600 && k != 0) continue; /* code bytes: only entropy changes */
            for (size_t v = 0; v < sizeof vals; v++) {
                memcpy(buf, in.data, (size_t)in.len);
                buf[pos] = vals[v];
                qs_buf b = {buf, in.len};
                QS_REQUIRE(qs_pe_parse(b, &g_pe) == QS_RC_OK);
                runs++;
                if (g_pe.outcome != QS_PE_VALID && g_pe.outcome != QS_PE_VALID_EMPTY) continue;
                valid++;
                qs_pe_packing p;
                QS_REQUIRE(qs_pe_packing_assess(b, &g_pe, 3, 0, &p) == QS_RC_OK);
                if (p.outcome < QS_PACK_NOT_INDICATED || p.outcome > QS_PACK_OPAQUE || p.n_indicators >= QS_PI_COUNT_ ||
                    p.tls_callbacks > QS_PACK_MAX_TLS_CALLBACKS || (p.outcome == QS_PACK_SUSPECTED && p.n_indicators < 2) ||
                    p.outcome == QS_PACK_CONFIRMED)
                    bad++;
                for (uint32_t i = 0; i < g_pe.num_sections; i++)
                    if (p.entropy_milli[i] > 8000) bad++;
            }
        }
        qs_input_free(&in);
    }
    fprintf(stdout, "    %u mutated files, %u VALID/VALID_EMPTY, %d invariant failures\n", runs, valid, bad);
    QS_CHECK_EQ_U64(bad, 0);
    QS_CHECK(runs > 5000);
    qs_gp_free(&r);
}

QS_TEST_MAIN(QS_T(manifest_cases), QS_T(entropy_edges), QS_T(mutations))
