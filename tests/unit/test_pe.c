/* T3: PE header/section parser and RVA mapping.
 * Cases and expected results come from tools/make_test_pe.py (written by hand there);
 * QS_PE_TESTDATA_DIR is set by CMake to the generated directory. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/input.h"
#include "qs/pe.h"

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

/* ---------- helpers -------------------------------------------------------------- */

static int load_case(const char *name, qs_input *in) {
    char path[MAX_PATH];
    wchar_t wpath[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s.bin", QS_PE_TESTDATA_DIR, name);
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH)) return -1;
    return qs_input_load_file(wpath, 0, in) == QS_RC_OK ? 0 : -1;
}

static uint16_t parse_flags(const char *s) {
    static const struct { const char *n; uint16_t f; } map[] = {
        {"FILE", QS_LOC_HAS_FILE_OFFSET}, {"RVA", QS_LOC_HAS_RVA}, {"HDR", QS_LOC_IN_HEADER},
        {"SEC", QS_LOC_IN_SECTION}, {"ZERO", QS_LOC_IN_ZERO_FILL}, {"OVL", QS_LOC_IN_OVERLAY},
        {"GAP", QS_LOC_IN_GAP}, {"AMB", QS_LOC_AMBIGUOUS},
    };
    if (strcmp(s, "-") == 0) return 0;
    uint16_t f = 0;
    char buf[128];
    strncpy_s(buf, sizeof buf, s, _TRUNCATE);
    char *ctx = NULL;
    for (char *t = strtok_s(buf, "|", &ctx); t; t = strtok_s(NULL, "|", &ctx)) {
        int hit = 0;
        for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
            if (strcmp(t, map[i].n) == 0) { f |= map[i].f; hit = 1; }
        if (!hit) return 0xFFFF; /* unknown token: makes the comparison fail loudly */
    }
    return f;
}

static uint32_t parse_anomalies(const char *s) {
    if (strcmp(s, "-") == 0) return 0;
    uint32_t a = 0;
    char buf[256];
    strncpy_s(buf, sizeof buf, s, _TRUNCATE);
    char *ctx = NULL;
    for (char *t = strtok_s(buf, "|", &ctx); t; t = strtok_s(NULL, "|", &ctx)) {
        int hit = 0;
        for (uint32_t bit = 0; bit < QS_PEA_COUNT_; bit++)
            if (strcmp(t, qs_pe_anomaly_name(1u << bit)) == 0) { a |= 1u << bit; hit = 1; }
        if (!hit) return 0xFFFFFFFFu;
    }
    return a;
}

static qs_rc rc_from(const char *s) {
    if (strcmp(s, "OK") == 0) return QS_RC_OK;
    if (strcmp(s, "RANGE") == 0) return QS_RC_RANGE;
    return (qs_rc)-1;
}

/* Cache of the most recently parsed case, keyed by name. */
static char g_name[64];
static qs_pe g_pe;
static int ensure_parsed(const char *name) {
    if (strcmp(name, g_name) == 0) return 0;
    qs_input in;
    if (load_case(name, &in) != 0) return -1;
    qs_rc rc = qs_pe_parse(qs_input_buf(&in), &g_pe);
    qs_input_free(&in);
    if (rc != QS_RC_OK) return -1;
    strncpy_s(g_name, sizeof g_name, name, _TRUNCATE);
    return 0;
}

/* ---------- manifest-driven cases ------------------------------------------------ */

static void manifest_cases(void) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/manifest.txt", QS_PE_TESTDATA_DIR);
    FILE *fh = NULL;
    QS_REQUIRE(fopen_s(&fh, path, "r") == 0 && fh);
    char line[512];
    int ncase = 0, nmap = 0, nomap = 0, lineno = 0;
    while (fgets(line, sizeof line, fh)) {
        lineno++;
        char kind[8], name[64], a[64], b[64], c[64], d[64], e[128];
        if (line[0] == '#' || line[0] == '\n') continue;
        /* lines that belong to other tests: test_pe_tables, test_pe_pdata, test_pe_packing */
        if (strncmp(line, "tables ", 7) == 0 || strncmp(line, "pdata ", 6) == 0 || strncmp(line, "security ", 9) == 0 ||
            strncmp(line, "pack ", 5) == 0)
            continue;
        int n = sscanf_s(line, "%7s %63s %63s %63s %63s %63s %127s", kind, (unsigned)sizeof kind, name,
                         (unsigned)sizeof name, a, (unsigned)sizeof a, b, (unsigned)sizeof b, c,
                         (unsigned)sizeof c, d, (unsigned)sizeof d, e, (unsigned)sizeof e);
        int before = qs__test_failed;
        if (strcmp(kind, "case") == 0 && n == 6) {
            ncase++;
            /* a=OUTCOME b=REASON c=ANOMALIES d=OVERLAY */
            g_name[0] = '\0';
            if (ensure_parsed(name) != 0) { QS_CHECK(!"could not load/parse case"); goto report; }
            QS_CHECK_STR_EQ(qs_pe_outcome_name(g_pe.outcome), a);
            QS_CHECK_STR_EQ(qs_pe_reason_name(g_pe.reason), b);
            QS_CHECK_EQ_U64(g_pe.anomalies, parse_anomalies(c));
            if (strcmp(d, "-") != 0) {
                QS_CHECK_EQ_U64(g_pe.overlay_offset, strtoull(d, NULL, 16));
                QS_CHECK_EQ_U64(g_pe.overlay_offset + g_pe.overlay_size, g_pe.file_len);
            }
        } else if (strcmp(kind, "map") == 0 && n == 6) {
            nmap++;
            /* a=RVA b=OFF c=RC d=FLAGS */
            if (ensure_parsed(name) != 0) { QS_CHECK(!"could not load/parse case"); goto report; }
            qs_location loc;
            qs_rc rc = qs_pe_rva_to_loc(&g_pe, (uint32_t)strtoul(a, NULL, 16), &loc);
            QS_CHECK_EQ_U64(rc, rc_from(c));
            QS_CHECK_EQ_U64(loc.validity, parse_flags(d));
            if (strcmp(b, "-") != 0) QS_CHECK_EQ_U64(loc.file_offset, strtoull(b, NULL, 16));
        } else if (strcmp(kind, "omap") == 0 && n == 7) {
            nomap++;
            /* a=OFF b=RVA c=SECTION d=RC e=FLAGS */
            if (ensure_parsed(name) != 0) { QS_CHECK(!"could not load/parse case"); goto report; }
            qs_location loc;
            qs_rc rc = qs_pe_off_to_loc(&g_pe, strtoull(a, NULL, 16), &loc);
            QS_CHECK_EQ_U64(rc, rc_from(d));
            QS_CHECK_EQ_U64(loc.validity, parse_flags(e));
            if (strcmp(b, "-") != 0) QS_CHECK_EQ_U64(loc.rva, strtoul(b, NULL, 16));
            QS_CHECK_EQ_U64(loc.section_id, strcmp(c, "-") == 0 ? QS_SECTION_NONE : strtoul(c, NULL, 10));
        } else {
            QS_CHECK(!"bad manifest line");
        }
    report:
        if (qs__test_failed != before) fprintf(stdout, "    ^ manifest line %d: %s", lineno, line);
    }
    fclose(fh);
    fprintf(stdout, "    manifest: %d cases, %d rva maps, %d offset maps\n", ncase, nmap, nomap);
    QS_CHECK(ncase >= 40 && nmap >= 20 && nomap >= 15);
}

/* ---------- properties over real case bytes, placed against guard pages ---------- */

static qs_gp_region g_r;
static int region(void) { return g_r.base != NULL || qs_gp_alloc(64 * 1024, &g_r) == 0; }

/* Copy bytes so that they end exactly at the trailing guard page; returns the buffer. */
static qs_buf at_guard(const uint8_t *src, uint64_t len) {
    qs_buf b = {NULL, 0};
    if (len > g_r.data_size) return b;
    uint8_t *p = qs_gp_trailing(&g_r, (size_t)len);
    if (len) memcpy(p, src, (size_t)len);
    b.ptr = len ? p : NULL;
    b.len = len;
    return b;
}

/* Mapping must be self-consistent: file offset -> RVA -> same file offset, and back. */
static void check_roundtrips(const qs_pe *pe) {
    for (uint64_t off = 0; off < pe->file_len; off++) {
        qs_location l1, l2;
        if (qs_pe_off_to_loc(pe, off, &l1) != QS_RC_OK) { QS_CHECK(!"off_to_loc failed"); return; }
        if (!(l1.validity & QS_LOC_HAS_RVA) || (l1.validity & QS_LOC_AMBIGUOUS)) continue;
        QS_CHECK_EQ_U64(qs_pe_rva_to_loc(pe, l1.rva, &l2), QS_RC_OK);
        QS_CHECK(l2.validity & QS_LOC_HAS_FILE_OFFSET);
        QS_CHECK_EQ_U64(l2.file_offset, off);
    }
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        for (uint32_t d = 0; d < s->backed; d++) {
            qs_location l1, l2;
            QS_CHECK_EQ_U64(qs_pe_rva_to_loc(pe, s->va + d, &l1), QS_RC_OK);
            QS_CHECK_EQ_U64(l1.file_offset, s->file_lo + d);
            QS_CHECK_EQ_U64(qs_pe_off_to_loc(pe, l1.file_offset, &l2), QS_RC_OK);
            if (!(l2.validity & QS_LOC_AMBIGUOUS)) QS_CHECK_EQ_U64(l2.rva, s->va + d);
        }
    }
}

static const char *const k_mappable[] = {"valid_min", "valid_overlay", "valid_gap", "valid_vsize0",
                                         "raw_overlap", "headers_overlap", "raw_truncated",
                                         "hybrid_chpe_zero", "empty_nosections"};

static void mapping_roundtrips(void) {
    QS_REQUIRE(region());
    for (size_t i = 0; i < sizeof k_mappable / sizeof k_mappable[0]; i++) {
        qs_input in;
        QS_REQUIRE(load_case(k_mappable[i], &in) == 0);
        qs_pe pe;
        QS_CHECK_EQ_U64(qs_pe_parse(at_guard(in.data, in.len), &pe), QS_RC_OK);
        QS_CHECK(pe.outcome == QS_PE_VALID || pe.outcome == QS_PE_VALID_EMPTY);
        check_roundtrips(&pe);
        qs_input_free(&in);
    }
}

/* rva_span: whole span inside one backed region, never across regions. */
static void rva_span_bounds(void) {
    QS_REQUIRE(ensure_parsed("valid_overlay") == 0);
    uint64_t off = 1;
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x1000, 0x200, &off), QS_RC_OK);
    QS_CHECK_EQ_U64(off, 0x400);
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x1000, 0x201, &off), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x21F0, 0x10, &off), QS_RC_OK);   /* ends at backed end */
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x21F0, 0x11, &off), QS_RC_RANGE); /* into zero fill */
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x2200, 0, &off), QS_RC_RANGE);    /* zero fill: no file bytes */
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x3F0, 0x10, &off), QS_RC_OK);     /* header */
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x3F0, 0x11, &off), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0xFFFFFFF0, 0xFFFFFFFF, &off), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x1000, 0xFFFFFFFF, &off), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_pe_rva_span(NULL, 0, 0, &off), QS_RC_BAD_ARG);
}

static void mapping_refused_when_not_valid(void) {
    QS_REQUIRE(ensure_parsed("va_overlap") == 0);
    qs_location loc;
    uint64_t off;
    QS_CHECK_EQ_U64(qs_pe_rva_to_loc(&g_pe, 0x1000, &loc), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_off_to_loc(&g_pe, 0, &loc), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_rva_span(&g_pe, 0x1000, 1, &off), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_pe_parse(qs_input_buf(&(qs_input){0}), NULL), QS_RC_BAD_ARG);
    qs_buf bad = {NULL, 5};
    qs_pe pe;
    QS_CHECK_EQ_U64(qs_pe_parse(bad, &pe), QS_RC_BAD_ARG);
}

/* Every prefix of a valid file: never crashes; never VALID before the section table is complete. */
static void truncation_sweep(void) {
    QS_REQUIRE(region());
    const char *names[] = {"valid_min", "valid_overlay", "hybrid_chpe_set"};
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        qs_input in;
        QS_REQUIRE(load_case(names[k], &in) == 0);
        qs_pe full;
        QS_REQUIRE(qs_pe_parse(qs_input_buf(&in), &full) == QS_RC_OK);
        uint64_t table_end = (uint64_t)full.e_lfanew + 4 + 20 + full.opt_size + 40ull * full.num_sections;
        for (uint64_t len = 0; len <= in.len; len++) {
            qs_pe pe;
            QS_REQUIRE(qs_pe_parse(at_guard(in.data, len), &pe) == QS_RC_OK);
            if (len < table_end) {
                QS_CHECK(pe.outcome == QS_PE_MALFORMED || pe.outcome == QS_PE_UNSUPPORTED);
            } else if (pe.outcome == QS_PE_VALID || pe.outcome == QS_PE_VALID_EMPTY) {
                check_roundtrips(&pe);
            }
            if (len == in.len) QS_CHECK_EQ_U64(pe.outcome, full.outcome);
        }
        qs_input_free(&in);
    }
}

/* Overwrite each header byte with several values: the parser must never crash, and any
 * file it calls mappable must have self-consistent mapping. */
static void header_byte_mutations(void) {
    QS_REQUIRE(region());
    qs_input in;
    QS_REQUIRE(load_case("hybrid_chpe_zero", &in) == 0);
    uint8_t *copy = (uint8_t *)malloc((size_t)in.len);
    QS_REQUIRE(copy != NULL);
    const uint8_t vals[] = {0x00, 0x01, 0x7F, 0x80, 0xFF};
    uint32_t runs = 0, valid = 0;
    uint64_t hdr_end = 0x80 + 4 + 20 + 240 + 2 * 40; /* COFF + optional header + 2 section headers */
    for (uint64_t pos = 0; pos < hdr_end; pos++) {
        for (size_t v = 0; v < sizeof vals; v++) {
            memcpy(copy, in.data, (size_t)in.len);
            copy[pos] = vals[v];
            qs_pe pe;
            QS_REQUIRE(qs_pe_parse(at_guard(copy, in.len), &pe) == QS_RC_OK);
            runs++;
            if (pe.outcome == QS_PE_VALID || pe.outcome == QS_PE_VALID_EMPTY) {
                valid++;
                check_roundtrips(&pe);
            }
        }
    }
    fprintf(stdout, "    %u mutated files parsed, %u still mappable\n", runs, valid);
    free(copy);
    qs_input_free(&in);
}

static void names_are_total(void) {
    for (int r = 0; r < QS_PER_COUNT_; r++) QS_CHECK(strcmp(qs_pe_reason_name((qs_pe_reason)r), "UNKNOWN") != 0);
    for (uint32_t b = 0; b < QS_PEA_COUNT_; b++) QS_CHECK(strcmp(qs_pe_anomaly_name(1u << b), "UNKNOWN") != 0);
    QS_CHECK_STR_EQ(qs_pe_reason_name(QS_PER_COUNT_), "UNKNOWN");
    QS_CHECK_STR_EQ(qs_pe_anomaly_name(1u << QS_PEA_COUNT_), "UNKNOWN");
}

QS_TEST_MAIN(
    QS_T(manifest_cases),
    QS_T(mapping_roundtrips),
    QS_T(rva_span_bounds),
    QS_T(mapping_refused_when_not_valid),
    QS_T(truncation_sweep),
    QS_T(header_byte_mutations),
    QS_T(names_are_total))
