/* Stable text form of qs_pe_tables (tests, qs-pedump, dumpbin cross-check).
 * Format is shared with tools/make_test_pe.py (expected output); change both together. */
#include "qs/pe_tables.h"

#include <stdio.h>

static void put_str(FILE *fp, const qs_pe_tables *t, qs_str s) {
    if (s.off == QS_STR_NONE) {
        fputc('-', fp);
        return;
    }
    const unsigned char *p = (const unsigned char *)qs_pe_str(t, s);
    fputc('"', fp);
    for (uint32_t i = 0; i < s.len; i++) {
        if (p[i] >= 0x20 && p[i] < 0x7F && p[i] != '"' && p[i] != '\\') fputc(p[i], fp);
        else fprintf(fp, "\\x%02X", p[i]);
    }
    fputc('"', fp);
}

typedef struct flagname { uint32_t bit; const char *name; } flagname;

static void put_flags(FILE *fp, uint32_t flags, const flagname *names, size_t n) {
    if (flags == 0) { fputc('-', fp); return; }
    int first = 1;
    for (size_t i = 0; i < n; i++) {
        if (flags & names[i].bit) {
            fprintf(fp, "%s%s", first ? "" : "|", names[i].name);
            first = 0;
            flags &= ~names[i].bit;
        }
    }
    if (flags) fprintf(fp, "%s0x%X", first ? "" : "|", flags); /* unknown bits stay visible */
}

static const flagname k_tf[] = {{QS_TF_PAST_DIR_SIZE, "PAST_DIR_SIZE"}, {QS_TF_NAMES_UNSORTED, "NAMES_UNSORTED"},
                                {QS_TF_DIR_SIZE_ZERO, "DIR_SIZE_ZERO"}};
static const flagname k_mf[] = {{QS_MF_API_SET, "API_SET"}, {QS_MF_ILT_ABSENT, "ILT_ABSENT"},
                                {QS_MF_ATTR_RESERVED_BITS, "ATTR_RESERVED_BITS"},
                                {QS_MF_NAME_IN_ZERO_FILL, "NAME_IN_ZERO_FILL"}};
static const flagname k_ef[] = {{QS_EF_BY_ORDINAL, "BY_ORDINAL"}, {QS_EF_ORDINAL_RESERVED, "ORDINAL_RESERVED"},
                                {QS_EF_NAMED, "NAMED"}, {QS_EF_FORWARDER, "FORWARDER"},
                                {QS_EF_ORDINAL_GT_16BIT, "ORDINAL_GT_16BIT"},
                                {QS_EF_NAME_IN_ZERO_FILL, "NAME_IN_ZERO_FILL"}};
#define N(a) (sizeof a / sizeof a[0])

static void put_tbl(FILE *fp, const char *what, const qs_tbl_info *i) {
    fprintf(fp, "%s status=%s reason=%s flags=", what, qs_tbl_status_name((qs_tbl_status)i->status),
            qs_tbl_reason_name((qs_tbl_reason)i->reason));
    put_flags(fp, i->flags, k_tf, N(k_tf));
}

void qs_pe_tables_dump(void *fpv, const qs_pe_tables *t) {
    FILE *fp = (FILE *)fpv;
    static const char *const kinds[] = {"IMPORT", "DELAY"};
    const qs_tbl_info *tbls[] = {&t->imports, &t->delay};
    for (int k = 0; k < 2; k++) {
        uint32_t n = 0;
        for (uint32_t i = 0; i < t->num_modules; i++) n += t->modules[i].kind == (uint8_t)k;
        put_tbl(fp, k == 0 ? "imports" : "delay", tbls[k]);
        fprintf(fp, " modules=%u\n", n);
        for (uint32_t i = 0; i < t->num_modules; i++) {
            const qs_imp_module *m = &t->modules[i];
            if (m->kind != (uint8_t)k) continue;
            fprintf(fp, "mod %s %u status=%s reason=%s flags=", kinds[k], m->index,
                    qs_tbl_status_name((qs_tbl_status)m->status), qs_tbl_reason_name((qs_tbl_reason)m->reason));
            put_flags(fp, m->flags, k_mf, N(k_mf));
            fputs(" name=", fp);
            put_str(fp, t, m->name);
            fprintf(fp, " name_reason=%s entries=%u\n", qs_tbl_reason_name((qs_tbl_reason)m->name_reason),
                    m->num_entries);
            for (uint32_t j = m->first_entry; j < m->first_entry + m->num_entries; j++) {
                const qs_imp_entry *e = &t->entries[j];
                fprintf(fp, "  imp %u ", e->index);
                if (e->flags & QS_EF_BY_ORDINAL) {
                    fprintf(fp, "ord=%u", e->ordinal);
                } else {
                    fputs("name=", fp);
                    put_str(fp, t, e->name);
                    fprintf(fp, " hint=0x%X", e->hint);
                }
                if (e->slot_loc.validity & QS_LOC_HAS_RVA) fprintf(fp, " slot=0x%X", e->slot_loc.rva);
                else fputs(" slot=-", fp);
                fprintf(fp, " reason=%s flags=", qs_tbl_reason_name((qs_tbl_reason)e->reason));
                put_flags(fp, e->flags, k_ef, N(k_ef));
                fputc('\n', fp);
            }
        }
    }
    put_tbl(fp, "bound", &t->bound);
    fprintf(fp, " entries=%u\n", t->num_bounds);
    for (uint32_t i = 0; i < t->num_bounds; i++) {
        const qs_bound_entry *b = &t->bounds[i];
        fprintf(fp, "bnd %s ts=0x%X omn=0x%X n=0x%X\n", b->is_forwarder_ref ? "fwd" : "desc", b->timestamp,
                b->offset_module_name, b->num_forwarder_refs_or_reserved);
    }
    put_tbl(fp, "exports", &t->exports);
    fputs(" name=", fp);
    put_str(fp, t, t->exp.dll_name);
    fprintf(fp, " name_reason=%s base=%u functions=%u names=%u entries=%u\n",
            qs_tbl_reason_name((qs_tbl_reason)t->exp.dll_name_reason), t->exp.ordinal_base, t->exp.num_functions,
            t->exp.num_names, t->num_exports);
    for (uint32_t i = 0; i < t->num_exports; i++) {
        const qs_exp_entry *e = &t->exports_v[i];
        fprintf(fp, "exp ord=%llu idx=%u rva=0x%X kind=%s name=", (unsigned long long)e->ordinal, e->eat_index, e->rva,
                qs_exp_kind_name((qs_exp_kind)e->kind));
        put_str(fp, t, e->name);
        fputs(" fwd=", fp);
        put_str(fp, t, e->forwarder);
        fprintf(fp, " reason=%s flags=", qs_tbl_reason_name((qs_tbl_reason)e->reason));
        put_flags(fp, e->flags, k_ef, N(k_ef));
        fputc('\n', fp);
    }
}
