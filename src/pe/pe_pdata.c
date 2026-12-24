/* T5: .pdata (RUNTIME_FUNCTION) and UNWIND_INFO. Version 1 is documented (docs/sources.md §3);
 * version 2 is decoded as observed from dumpbin (SPEC D8) and every such entry is flagged
 * QS_RF_V2_TOOL_DERIVED. Other versions are UNSUPPORTED.
 * All reads use image semantics (qs_pe_read_image). Chains are followed with a depth limit
 * and cycle detection; nothing is executed or emulated. */
#include "qs/pe_pdata.h"
#include "pe_layout.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RF_SIZE 12u
#define UW_HEADER 4u

qs_pe_pdata_limits qs_pe_pdata_limits_default(void) {
    qs_pe_pdata_limits l;
    l.max_functions = 1u << 20;
    l.max_chain_depth = 32;
    return l;
}

typedef struct uw_info {
    uint8_t has_header, version, flags, prolog, count, frame;
    uint8_t status;
    uint16_t reason;
    uint16_t rf_flags;  /* CODES_UNSUPPORTED / CODES_OVERRUN */
    uint32_t handler;
    uint32_t parent[3];
} uw_info;

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* Slots used by an unwind op (sources.md §3), or 0 if the op is outside the documented set. */
static uint32_t op_slots(uint8_t op, uint8_t info, uint8_t ver) {
    switch (op) {
    case 0: return 1;                          /* PUSH_NONVOL */
    case 1: return info == 0 ? 2 : info == 1 ? 3 : 0; /* ALLOC_LARGE */
    case 2: return 1;                          /* ALLOC_SMALL */
    case 3: return 1;                          /* SET_FPREG */
    case 4: return 2;                          /* SAVE_NONVOL */
    case 5: return 3;                          /* SAVE_NONVOL_FAR */
    case 8: return 2;                          /* SAVE_XMM128 */
    case 9: return 3;                          /* SAVE_XMM128_FAR */
    case 10: return 1;                         /* PUSH_MACHFRAME */
    case 6: return ver == 2 ? 1 : 0;           /* v2 EPILOG: 1 slot, tool-derived [bin] */
    default: return 0;                         /* 7, 11-15 (and 6 in v1): undefined */
    }
}

static void read_uw(const qs_pe *pe, qs_buf f, uint32_t rva, uw_info *u) {
    memset(u, 0, sizeof *u);
    if (rva & 3u) { /* sources.md §3: UNWIND_INFO is DWORD-aligned */
        u->status = QS_TBL_MALFORMED;
        u->reason = QS_TR_UNWIND_UNALIGNED;
        return;
    }
    uint8_t h[UW_HEADER];
    if (qs_pe_read_image(pe, f, rva, UW_HEADER, h) != QS_RC_OK) {
        u->status = QS_TBL_MALFORMED;
        u->reason = QS_TR_UNWIND_UNMAPPED;
        return;
    }
    u->has_header = 1;
    u->version = h[0] & 7u;
    u->flags = h[0] >> 3;
    u->prolog = h[1];
    u->count = h[2];
    u->frame = h[3];
    if (u->version == 2) u->rf_flags |= QS_RF_V2_TOOL_DERIVED;
    if (u->version != 1 && u->version != 2) {
        u->status = QS_TBL_UNSUPPORTED;
        u->reason = QS_TR_UNWIND_VERSION;
        return;
    }
    if ((u->flags & QS_UNW_FLAG_CHAININFO) && (u->flags & (QS_UNW_FLAG_EHANDLER | QS_UNW_FLAG_UHANDLER))) {
        u->status = QS_TBL_MALFORMED; /* sources.md §3: with CHAININFO, E/UHANDLER must be clear */
        u->reason = QS_TR_FLAGS_CONFLICT;
        return;
    }
    uint8_t codes[2 * 255];
    if (u->count && qs_pe_read_image(pe, f, rva + UW_HEADER, 2u * u->count, codes) != QS_RC_OK) {
        u->status = QS_TBL_MALFORMED;
        u->reason = QS_TR_UNWIND_TRUNCATED;
        return;
    }
    for (uint32_t i = 0; i < u->count;) {
        uint8_t b = codes[2 * i + 1];
        uint32_t s = op_slots(b & 0x0Fu, b >> 4, u->version);
        if (s == 0) { u->rf_flags |= QS_RF_CODES_UNSUPPORTED; break; }
        if (i + s > u->count) { u->rf_flags |= QS_RF_CODES_OVERRUN; break; }
        i += s;
    }
    /* tail at UnwindCode[(CountOfCodes + 1) & ~1] (sources.md §3) */
    uint64_t tail = (uint64_t)rva + UW_HEADER + 2u * ((u->count + 1u) & ~1u);
    uint8_t t[12];
    if (u->flags & QS_UNW_FLAG_CHAININFO) {
        if (tail + 12 > UINT64_C(0x100000000) || qs_pe_read_image(pe, f, (uint32_t)tail, 12, t) != QS_RC_OK) {
            u->status = QS_TBL_MALFORMED;
            u->reason = QS_TR_UNWIND_TRUNCATED;
            return;
        }
        u->parent[0] = le32(t);
        u->parent[1] = le32(t + 4);
        u->parent[2] = le32(t + 8);
    } else if (u->flags & (QS_UNW_FLAG_EHANDLER | QS_UNW_FLAG_UHANDLER)) {
        if (tail + 4 > UINT64_C(0x100000000) || qs_pe_read_image(pe, f, (uint32_t)tail, 4, t) != QS_RC_OK) {
            u->status = QS_TBL_MALFORMED;
            u->reason = QS_TR_UNWIND_TRUNCATED;
            return;
        }
        u->handler = le32(t);
    }
    u->status = QS_TBL_ANALYZED;
    u->reason = QS_TR_NONE;
}

static int grow(qs_pe_pdata *p, uint32_t *cap) {
    if (p->n < *cap) return 0;
    uint64_t nc = *cap ? (uint64_t)*cap * 2 : 256;
    if (nc > UINT32_MAX) nc = UINT32_MAX;
    void *q = realloc(p->v, (size_t)nc * sizeof *p->v);
    if (q == NULL) return -1;
    p->v = (qs_rf_entry *)q;
    *cap = (uint32_t)nc;
    return 0;
}

/* Follows e's chain from its immediate parent; fills primary / depth / uw status. */
static void follow_chain(const qs_pe *pe, qs_buf f, const qs_pe_pdata_limits *lim, qs_rf_entry *e) {
    uint32_t visited[257];
    uint32_t nv = 0;
    visited[nv++] = e->unwind_rva;
    uint32_t pb = e->parent_begin, pe_ = e->parent_end, pu = e->parent_unwind;
    for (uint32_t depth = 1;; depth++) {
        if (depth > lim->max_chain_depth) {
            e->uw_status = QS_TBL_MALFORMED;
            e->uw_reason = QS_TR_CHAIN_TOO_DEEP;
            return;
        }
        for (uint32_t k = 0; k < nv; k++) {
            if (visited[k] == pu) {
                e->uw_status = QS_TBL_MALFORMED;
                e->uw_reason = QS_TR_CHAIN_CYCLE;
                return;
            }
        }
        visited[nv++] = pu;
        uw_info u;
        read_uw(pe, f, pu, &u);
        if (u.has_header && u.version == 2) e->flags |= QS_RF_V2_TOOL_DERIVED;
        if (u.status != QS_TBL_ANALYZED) {
            e->uw_status = u.status;
            e->uw_reason = (uint16_t)(u.reason == QS_TR_UNWIND_UNMAPPED ? QS_TR_CHAIN_UNMAPPED : u.reason);
            return;
        }
        if (!(u.flags & QS_UNW_FLAG_CHAININFO)) {
            e->primary_begin = pb;
            e->primary_end = pe_;
            e->chain_depth = (uint8_t)depth;
            return;
        }
        pb = u.parent[0];
        pe_ = u.parent[1];
        pu = u.parent[2];
    }
}

void qs_pe_pdata_free(qs_pe_pdata *p) {
    if (p == NULL) return;
    free(p->v);
    memset(p, 0, sizeof *p);
}

static int64_t find_exact(const qs_pe_pdata *p, uint32_t begin) {
    uint32_t lo = 0, hi = p->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (p->v[mid].begin < begin) lo = mid + 1;
        else hi = mid;
    }
    return (lo < p->n && p->v[lo].begin == begin) ? (int64_t)lo : -1;
}

qs_rc qs_pe_pdata_parse(qs_buf f, const qs_pe *pe, const qs_pe_pdata_limits *limp, qs_pe_pdata *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    if (pe == NULL || (f.ptr == NULL && f.len != 0) || f.len != pe->file_len) return QS_RC_BAD_ARG;
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) return QS_RC_BAD_ARG;
    if (qs_pe_is_arm64(pe)) return QS_RC_OK; /* another format, not read (SPEC D66) */
    if (qs_pe_is32(pe)) return QS_RC_OK; /* ABSENT: x86 has no function table (sources.md §3 is x64 only) */
    qs_pe_pdata_limits lim = limp ? *limp : qs_pe_pdata_limits_default();
    if (lim.max_chain_depth > 255) lim.max_chain_depth = 255;
    qs_tbl_info *ti = &out->info;
    if (pe->num_dirs <= QS_PE_DIR_EXCEPTION || pe->dirs[QS_PE_DIR_EXCEPTION].va == 0) return QS_RC_OK; /* ABSENT */
    ti->dir_rva = pe->dirs[QS_PE_DIR_EXCEPTION].va;
    ti->dir_size = pe->dirs[QS_PE_DIR_EXCEPTION].size;
    ti->status = QS_TBL_ANALYZED;
    if (ti->dir_size == 0) ti->flags |= QS_TF_DIR_SIZE_ZERO;
    if (ti->dir_size % RF_SIZE) ti->flags |= QS_TF_PDATA_SIZE_REMAINDER;
    uint32_t count = ti->dir_size / RF_SIZE;
    if (count > lim.max_functions) {
        count = lim.max_functions;
        ti->status = QS_TBL_PARTIAL;
        ti->reason = QS_TR_BUDGET_EXHAUSTED;
    }

    uint32_t cap = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint8_t r[RF_SIZE];
        uint64_t a = (uint64_t)ti->dir_rva + (uint64_t)i * RF_SIZE;
        /* Records wholly inside a section's zero fill are all zero (begin = end = 0): no function.
         * Skip the whole run at once and count it, instead of storing each one. */
        qs_location zl;
        if (a + RF_SIZE <= UINT64_C(0x100000000) && qs_pe_rva_to_loc(pe, (uint32_t)a, &zl) == QS_RC_OK &&
            (zl.validity & QS_LOC_IN_ZERO_FILL)) {
            const qs_pe_section *zs = &pe->sections[zl.section_id];
            uint64_t run = ((uint64_t)zs->va + zs->vext - a) / RF_SIZE; /* whole records left in the zero fill */
            if (run > count - i) run = count - i;
            if (run > 0) {
                out->n_zero_fill += (uint32_t)run;
                ti->flags |= QS_TF_PDATA_ZERO_FILL;
                i += (uint32_t)run - 1;
                continue;
            }
        }
        if (a + RF_SIZE > UINT64_C(0x100000000) || qs_pe_read_image(pe, f, (uint32_t)a, RF_SIZE, r) != QS_RC_OK) {
            ti->status = QS_TBL_MALFORMED;
            ti->reason = (uint16_t)(i == 0 ? QS_TR_DIR_UNMAPPED : QS_TR_DESC_TRUNCATED);
            break;
        }
        if (grow(out, &cap) != 0) {
            qs_pe_pdata_free(out);
            return QS_RC_NO_MEMORY;
        }
        qs_rf_entry *e = &out->v[out->n++];
        memset(e, 0, sizeof *e);
        e->begin = le32(r);
        e->end = le32(r + 4);
        e->unwind_rva = le32(r + 8);
        e->status = QS_TBL_ANALYZED;
        if (e->begin >= e->end) {
            e->status = QS_TBL_MALFORMED;
            e->reason = QS_TR_RANGE_INVERTED;
        }
        qs_location loc;
        if (qs_pe_rva_to_loc(pe, e->begin, &loc) != QS_RC_OK || !(loc.validity & QS_LOC_IN_SECTION) ||
            !(pe->sections[loc.section_id].characteristics & QS_SCN_MEM_EXECUTE))
            e->flags |= QS_RF_NOT_EXEC;
        if (out->n > 1) {
            const qs_rf_entry *prev = &out->v[out->n - 2];
            if (e->begin < prev->begin) ti->flags |= QS_TF_PDATA_UNSORTED;
            else if (e->begin < prev->end) ti->flags |= QS_TF_PDATA_OVERLAP;
        }

        uw_info u;
        read_uw(pe, f, e->unwind_rva, &u);
        e->has_header = u.has_header;
        e->version = u.version;
        e->uw_flags = u.flags;
        e->prolog_size = u.prolog;
        e->count_codes = u.count;
        e->frame = u.frame;
        e->uw_status = u.status;
        e->uw_reason = u.reason;
        e->flags |= u.rf_flags;
        if (u.status == QS_TBL_ANALYZED) {
            if (u.flags & QS_UNW_FLAG_CHAININFO) {
                e->flags |= QS_RF_CHAINED;
                e->parent_begin = u.parent[0];
                e->parent_end = u.parent[1];
                e->parent_unwind = u.parent[2];
                follow_chain(pe, f, &lim, e);
            } else {
                e->primary_begin = e->begin;
                e->primary_end = e->end;
                if (u.flags & (QS_UNW_FLAG_EHANDLER | QS_UNW_FLAG_UHANDLER)) {
                    e->flags |= QS_RF_HAS_HANDLER;
                    e->handler_rva = u.handler;
                }
            }
        }
    }

    int searchable = !(ti->flags & (QS_TF_PDATA_UNSORTED | QS_TF_PDATA_OVERLAP));
    for (uint32_t i = 0; i < out->n; i++) {
        qs_rf_entry *e = &out->v[i];
        if (e->version == 1 && e->has_header) out->n_v1++;
        if (e->version == 2 && e->has_header) out->n_v2++;
        if (e->uw_status == QS_TBL_UNSUPPORTED && e->uw_reason == QS_TR_UNWIND_VERSION) out->n_unsupported_version++;
        if (e->flags & QS_RF_CHAINED) {
            out->n_chained++;
            if (searchable) {
                int64_t k = find_exact(out, e->parent_begin);
                if (k < 0 || out->v[k].end != e->parent_end || out->v[k].unwind_rva != e->parent_unwind)
                    e->flags |= QS_RF_PARENT_NOT_IN_TABLE;
            }
        }
        if (e->uw_status == QS_TBL_MALFORMED) out->n_malformed_unwind++;
    }
    return QS_RC_OK;
}

int64_t qs_pe_pdata_find(const qs_pe_pdata *p, uint32_t rva) {
    if (p == NULL || p->n == 0 || (p->info.flags & (QS_TF_PDATA_UNSORTED | QS_TF_PDATA_OVERLAP))) return -1;
    uint32_t lo = 0, hi = p->n; /* first entry with begin > rva */
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (p->v[mid].begin <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return -1;
    const qs_rf_entry *e = &p->v[lo - 1];
    return (e->status == QS_TBL_ANALYZED && rva < e->end) ? (int64_t)(lo - 1) : -1;
}

/* ---------- dump ----------------------------------------------------------------------- */

static void put_flags(FILE *fp, uint32_t f, const uint32_t *bits, const char *const *names, size_t n) {
    if (!f) { fputc('-', fp); return; }
    int first = 1;
    for (size_t i = 0; i < n; i++) {
        if (f & bits[i]) { fprintf(fp, "%s%s", first ? "" : "|", names[i]); first = 0; f &= ~bits[i]; }
    }
    if (f) fprintf(fp, "%s0x%X", first ? "" : "|", f);
}

void qs_pe_pdata_dump(void *fpv, const qs_pe_pdata *p) {
    FILE *fp = (FILE *)fpv;
    static const uint32_t tb[] = {QS_TF_DIR_SIZE_ZERO, QS_TF_PDATA_UNSORTED, QS_TF_PDATA_OVERLAP, QS_TF_PDATA_SIZE_REMAINDER,
                                  QS_TF_PDATA_ZERO_FILL};
    static const char *const tn[] = {"DIR_SIZE_ZERO", "UNSORTED", "OVERLAP", "SIZE_REMAINDER", "ZERO_FILL"};
    static const uint32_t eb[] = {QS_RF_NOT_EXEC, QS_RF_CHAINED, QS_RF_HAS_HANDLER, QS_RF_CODES_UNSUPPORTED,
                                  QS_RF_CODES_OVERRUN, QS_RF_PARENT_NOT_IN_TABLE, QS_RF_V2_TOOL_DERIVED};
    static const char *const en[] = {"NOT_EXEC", "CHAINED", "HANDLER", "CODES_UNSUPPORTED", "CODES_OVERRUN",
                                     "PARENT_NOT_IN_TABLE", "V2_TOOL_DERIVED"};
    fprintf(fp, "pdata status=%s reason=%s flags=", qs_tbl_status_name((qs_tbl_status)p->info.status),
            qs_tbl_reason_name((qs_tbl_reason)p->info.reason));
    put_flags(fp, p->info.flags, tb, tn, sizeof tb / sizeof tb[0]);
    fprintf(fp, " entries=%u v1=%u v2=%u unsupported_version=%u chained=%u malformed_unwind=%u\n", p->n, p->n_v1, p->n_v2,
            p->n_unsupported_version, p->n_chained, p->n_malformed_unwind);
    if (p->n_zero_fill) fprintf(fp, "zero_fill_records=%u\n", p->n_zero_fill); /* only when present: older expectations unchanged */
    for (uint32_t i = 0; i < p->n; i++) {
        const qs_rf_entry *e = &p->v[i];
        fprintf(fp, "rf 0x%X 0x%X 0x%X status=%s reason=%s uw=%s uw_reason=%s", e->begin, e->end, e->unwind_rva,
                qs_tbl_status_name((qs_tbl_status)e->status), qs_tbl_reason_name((qs_tbl_reason)e->reason),
                qs_tbl_status_name((qs_tbl_status)e->uw_status), qs_tbl_reason_name((qs_tbl_reason)e->uw_reason));
        if (e->has_header)
            fprintf(fp, " ver=%u uwflags=0x%X prolog=0x%X codes=%u", e->version, e->uw_flags, e->prolog_size,
                    e->count_codes);
        else
            fputs(" ver=- uwflags=- prolog=- codes=-", fp);
        fputs(" flags=", fp);
        put_flags(fp, e->flags, eb, en, sizeof eb / sizeof eb[0]);
        if (e->flags & QS_RF_HAS_HANDLER) fprintf(fp, " handler=0x%X", e->handler_rva);
        else fputs(" handler=-", fp);
        if (e->flags & QS_RF_CHAINED)
            fprintf(fp, " parent=0x%X,0x%X,0x%X", e->parent_begin, e->parent_end, e->parent_unwind);
        else
            fputs(" parent=-", fp);
        if (e->uw_status == QS_TBL_ANALYZED) fprintf(fp, " primary=0x%X depth=%u\n", e->primary_begin, e->chain_depth);
        else fputs(" primary=- depth=-\n", fp);
    }
}
