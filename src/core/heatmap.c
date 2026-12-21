/* Evidence coverage heatmap (SPEC D27): see heatmap.h. */
#include "qs/heatmap.h"

#include <stdlib.h>
#include <string.h>

enum { C_CERT, C_HEADER, C_CODE, C_DATA, C_OTHER, N_CLASS };
static const char *const class_names[N_CLASS] = {"certificate", "header", "code", "data", "other"};

#define SCN_EXEC 0x20000000u

typedef struct range { uint64_t lo, hi; int cls; } range; /* [lo, hi); cls = class, or -1 = unanalyzed */

uint64_t qs_heat_bin_size(uint64_t file_len) {
    uint64_t s = file_len / QS_HEAT_BINS + (file_len % QS_HEAT_BINS != 0);
    return s ? s : 1;
}
uint32_t qs_heat_bin_count(uint64_t file_len) {
    uint64_t s = qs_heat_bin_size(file_len);
    return (uint32_t)(file_len / s + (file_len % s != 0));
}

static int u64_cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void add_range(range *r, uint32_t *n, uint64_t lo, uint64_t len, uint64_t file_len, int cls) {
    if (lo >= file_len || len == 0) return;
    uint64_t hi = len > file_len - lo ? file_len : lo + len;
    r[(*n)++] = (range){lo, hi, cls};
}

static void arr(qs_json *j, const char *k, const uint64_t *v, uint32_t n) {
    qs_json_key(j, k);
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < n; i++) qs_json_u64(j, v[i]);
    qs_json_arr_end(j);
}

qs_rc qs_heatmap_write(qs_json *j, uint64_t file_len, const qs_pe *pe, const uint64_t *decoded, const qs_model *m) {
    if (!j || !m) return QS_RC_BAD_ARG;
    const uint64_t bs = qs_heat_bin_size(file_len);
    const uint32_t nb = qs_heat_bin_count(file_len);
    const int valid = pe && (pe->outcome == QS_PE_VALID || pe->outcome == QS_PE_VALID_EMPTY);
    uint32_t cap = 2u + QS_PE_MAX_SECTIONS + m->n_cov, nr = 0;
    range *r = (range *)malloc((size_t)cap * sizeof *r);
    uint64_t *cuts = (uint64_t *)malloc(((size_t)cap * 2 + nb + 2) * sizeof *cuts);
    uint64_t *cnt = (uint64_t *)calloc((size_t)(N_CLASS + 5) * (nb + 1), sizeof *cnt);
    uint8_t *cited = (uint8_t *)calloc((size_t)m->n_ev + 1, 1); /* 1 = by a finding, 2 = by a SUPPORTED one */
    qs_rc rc = QS_RC_OK;
    if (!r || !cuts || !cnt || !cited) { rc = QS_RC_NO_MEMORY; goto out; }
    uint64_t *cls_cnt = cnt;                                  /* [c * nb + b] */
    uint64_t *unan = cnt + (size_t)N_CLASS * nb;
    uint64_t *ev = unan + nb, *fev = ev + nb, *sev = fev + nb, *dec = sev + nb;

    if (valid) {
        const qs_pe_dir *sd = &pe->dirs[QS_PE_DIR_SECURITY];
        add_range(r, &nr, sd->va, sd->size, file_len, C_CERT);
        add_range(r, &nr, 0, pe->size_of_headers, file_len, C_HEADER);
        for (uint32_t i = 0; i < pe->num_sections; i++) {
            const qs_pe_section *s = &pe->sections[i];
            add_range(r, &nr, s->file_lo, s->backed, file_len, (s->characteristics & SCN_EXEC) ? C_CODE : C_DATA);
        }
    }
    for (uint32_t i = 0; i < m->n_cov; i++)
        if (m->cov[i].status != QS_COV_ANALYZED) add_range(r, &nr, m->cov[i].file_offset, m->cov[i].length, file_len, -1);

    /* elementary segments: every range edge and every bin edge; each segment lies in one bin and
       has one class (the highest-priority range holding it, else other) */
    uint32_t nc = 0;
    for (uint32_t i = 0; i < nr; i++) cuts[nc++] = r[i].lo, cuts[nc++] = r[i].hi;
    for (uint32_t b = 0; b <= nb; b++) cuts[nc++] = (uint64_t)b * bs < file_len ? (uint64_t)b * bs : file_len;
    qsort(cuts, nc, sizeof *cuts, u64_cmp);
    for (uint32_t k = 0; k + 1 < nc; k++) {
        uint64_t lo = cuts[k], hi = cuts[k + 1];
        if (hi <= lo) continue;
        int cls = C_OTHER, un = 0;
        for (uint32_t i = 0; i < nr; i++) {
            if (lo < r[i].lo || lo >= r[i].hi) continue;
            if (r[i].cls < 0) un = 1;
            else if (r[i].cls < cls) cls = r[i].cls;
        }
        uint32_t b = (uint32_t)(lo / bs);
        cls_cnt[(size_t)cls * nb + b] += hi - lo;
        if (un) unan[b] += hi - lo;
    }

    for (uint32_t h = 0; h < m->n_hyp; h++) {
        const qs_hypothesis *y = &m->hyp[h];
        for (uint32_t k = 0; k < y->n_ev; k++) {
            uint32_t e = m->hyp_ev[y->first_ev + k];
            if (e >= m->n_ev) continue;
            if (!cited[e]) cited[e] = 1;
            if (y->outcome == QS_OUT_SUPPORTED) cited[e] = 2;
        }
    }
    for (uint32_t e = 0; e < m->n_ev; e++) {
        const qs_location *l = &m->ev[e].loc;
        if (!(l->validity & QS_LOC_HAS_FILE_OFFSET) || l->file_offset >= file_len) continue;
        uint32_t b = (uint32_t)(l->file_offset / bs);
        ev[b]++;
        if (cited[e]) fev[b]++;
        if (cited[e] == 2) sev[b]++;
    }
    for (uint32_t b = 0; decoded && b < nb; b++) dec[b] = decoded[b];

    qs_json_obj_begin(j);
    qs_json_ku64(j, "file_size", file_len);
    qs_json_ku64(j, "bin_size", bs);
    qs_json_ku64(j, "bins", nb);
    qs_json_kbool(j, "code_decoded", decoded != NULL);
    qs_json_key(j, "classes");
    qs_json_obj_begin(j);
    for (int c = 0; c < N_CLASS; c++) arr(j, class_names[c], cls_cnt + (size_t)c * nb, nb);
    qs_json_obj_end(j);
    arr(j, "decoded", dec, nb);
    arr(j, "unanalyzed", unan, nb);
    arr(j, "evidence", ev, nb);
    arr(j, "finding_evidence", fev, nb);
    arr(j, "supported_evidence", sev, nb);
    qs_json_obj_end(j);
    rc = j->err;
out:
    free(r);
    free(cuts);
    free(cnt);
    free(cited);
    return rc;
}

/* ---- terminal strip (one character per column of up to 64 columns) ---- */
#include <stdio.h>
#include "qs/jsonv.h"

static void hm_arr(const qs_jv *d, uint32_t a, uint64_t *out, uint32_t n) {
    uint32_t k = 0;
    for (uint32_t x = a ? d->v[a].first : 0; x && k < n; x = d->v[x].next, k++)
        out[k] = d->v[x].type == QS_JV_INT ? d->v[x].u : 0;
}

void qs_heatmap_print(FILE *f, const char *report_json, size_t len) {
    qs_jv d;
    if (!f || !report_json || qs_jv_parse(&d, report_json, len, 0) != 0) return;
    uint32_t h = qs_jv_get(&d, 0, "heatmap"), cl = qs_jv_get(&d, h, "classes"), nb = qs_jv_get(&d, h, "bins");
    uint32_t bins = nb && d.v[nb].type == QS_JV_INT && d.v[nb].u <= 256 ? (uint32_t)d.v[nb].u : 0;
    if (!h || !cl || !bins) { qs_jv_free(&d); return; }
    static uint64_t v[10][256];
    const char *ck[5] = {"certificate", "header", "code", "data", "other"};
    const char *ok[5] = {"decoded", "unanalyzed", "evidence", "finding_evidence", "supported_evidence"};
    for (int i = 0; i < 5; i++) {
        memset(v[i], 0, sizeof v[i]), memset(v[5 + i], 0, sizeof v[5 + i]);
        hm_arr(&d, qs_jv_get(&d, cl, ck[i]), v[i], bins);
        hm_arr(&d, qs_jv_get(&d, h, ok[i]), v[5 + i], bins);
    }
    uint32_t group = (bins + 63) / 64, cols = (bins + group - 1) / group, any_gap = 0;
    char map[65], ev[65], gap[65];
    for (uint32_t c = 0; c < cols; c++) {
        uint64_t s[10] = {0};
        for (uint32_t b = c * group; b < bins && b < (c + 1) * group; b++)
            for (int i = 0; i < 10; i++) s[i] += v[i][b];
        /* largest class wins; code is 'C' when at least half of its bytes were decoded */
        int best = 4;
        for (int i = 0; i < 4; i++)
            if (s[i] > s[best]) best = i;
        map[c] = s[best] == 0 ? ' ' : best == 0 ? 'S' : best == 1 ? 'H' : best == 3 ? 'D' : best == 4 ? '.'
               : 2 * s[5] >= s[2] ? 'C' : 'c';
        ev[c] = s[9] ? '!' : s[8] ? '*' : s[7] ? '+' : ' ';
        gap[c] = s[6] ? 'x' : ' ';
        any_gap |= s[6] != 0;
    }
    map[cols] = ev[cols] = gap[cols] = 0;
    uint32_t bs = qs_jv_get(&d, h, "bin_size"), fs = qs_jv_get(&d, h, "file_size");
    fprintf(f, "  heatmap: %llu bytes, %llu per column  (H header, C code decoded, c code not decoded, D data, "
               "S signature, . other)\n",
            (unsigned long long)(fs ? d.v[fs].u : 0), (unsigned long long)((bs ? d.v[bs].u : 0) * group));
    fprintf(f, "    file      |%s|\n", map);
    fprintf(f, "    evidence  |%s|  ! SUPPORTED finding  * other finding  + evidence only\n", ev);
    if (any_gap) fprintf(f, "    not read  |%s|  x part of the file not fully analyzed\n", gap);
    qs_jv_free(&d);
}
