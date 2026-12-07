/* T4: import / delay-import / bound-import / export tables. Layout facts: docs/sources.md §2.
 *
 * Walk policies (ours, not from a primary source; see docs/sources.md §2 "T4 policies"):
 *  - Import and delay descriptor tables are walked to an all-zero descriptor (the import
 *    terminator is documented; the delay one is not), never trusting Size; walking past
 *    Size sets QS_TF_PAST_DIR_SIZE.
 *  - Bound-import records are read only inside the declared Size, stopping early at an
 *    all-zero descriptor; their module-name offsets are recorded raw, never resolved.
 *  - An unnamed EAT slot holding 0 is not emitted.
 * Every walk is bounded by qs_pe_tbl_limits; hitting one gives PARTIAL(BUDGET_EXHAUSTED). */
#include "qs/pe_tables.h"
#include "pe_layout.h"

#include <stdlib.h>
#include <string.h>

typedef struct ctx {
    qs_buf f;
    const qs_pe *pe;
    qs_pe_tbl_limits lim;
    qs_pe_tables *t;
    int oom;
} ctx;

qs_pe_tbl_limits qs_pe_tbl_limits_default(void) {
    qs_pe_tbl_limits l;
    l.max_modules = 4096;
    l.max_thunks_per_module = 65536;
    l.max_imports = 1u << 20;
    l.max_exports = 1u << 20;
    l.max_bound = 4096;
    l.max_name_len = 4096;
    l.max_pool_bytes = 64u << 20;
    return l;
}

/* ---------- small helpers --------------------------------------------------------- */

static int grow(void **p, uint32_t *cap, uint32_t need, size_t elem) {
    if (need <= *cap) return 0;
    uint64_t nc = *cap ? (uint64_t)*cap * 2 : 16;
    while (nc < need) nc *= 2;
    if (nc > UINT32_MAX) nc = UINT32_MAX;
    void *q = realloc(*p, (size_t)nc * elem);
    if (q == NULL) return -1;
    *p = q;
    *cap = (uint32_t)nc;
    return 0;
}

/* Reads n (<= 8) bytes of the IMAGE at rva + delta; 0 on success. A byte in a section's
 * zero fill reads as 0 (sources.md §1: VirtualSize beyond SizeOfRawData is zero-filled).
 * Fails if any byte lies in no header or section, or the RVA arithmetic leaves 32 bits. */
static int rd_at(const ctx *c, uint32_t rva, uint64_t delta, uint32_t n, uint64_t *v, qs_location *loc) {
    uint64_t a = (uint64_t)rva + delta;
    if (a + n > UINT64_C(0x100000000)) return -1;
    uint8_t b[8] = {0};
    uint64_t off;
    if (qs_pe_rva_span(c->pe, (uint32_t)a, n, &off) == QS_RC_OK) {
        if (qs_rd_bytes(c->f, off, n, b) != QS_RC_OK) return -1;
    } else {
        for (uint32_t i = 0; i < n; i++) { /* slow path: crosses into zero fill, or fails */
            qs_location l;
            if (qs_pe_rva_to_loc(c->pe, (uint32_t)(a + i), &l) != QS_RC_OK) return -1;
            if (l.validity & QS_LOC_HAS_FILE_OFFSET) {
                if (qs_rd_u8(c->f, l.file_offset, &b[i]) != QS_RC_OK) return -1;
            } else if (!(l.validity & QS_LOC_IN_ZERO_FILL)) {
                return -1;
            }
        }
    }
    if (loc) (void)qs_pe_rva_to_loc(c->pe, (uint32_t)a, loc);
    uint64_t x = 0;
    for (uint32_t i = n; i-- > 0;) x = (x << 8) | b[i];
    *v = x;
    return 0;
}

static uint32_t r32(uint64_t v) { return (uint32_t)v; }

/* Copies a NUL-terminated string at rva into the pool. limit_end (exclusive RVA, as u64)
 * bounds where the terminator may be; pass UINT64_MAX for "region end only". */
static qs_tbl_reason read_cstr(ctx *c, uint32_t rva, uint64_t limit_end, qs_str *out, qs_location *loc,
                               int *in_zero_fill) {
    out->off = QS_STR_NONE;
    out->len = 0;
    *in_zero_fill = 0;
    if (loc) (void)qs_pe_rva_to_loc(c->pe, rva, loc);
    uint64_t off;
    uint32_t avail;
    int zero_follows;
    if ((uint64_t)rva >= limit_end) return QS_TR_NAME_UNMAPPED;
    if (qs_pe_rva_avail(c->pe, rva, &off, &avail, &zero_follows) != QS_RC_OK) {
        qs_location l;
        if (qs_pe_rva_to_loc(c->pe, rva, &l) != QS_RC_OK || !(l.validity & QS_LOC_IN_ZERO_FILL))
            return QS_TR_NAME_UNMAPPED;
        avail = 0; /* starts in zero fill: the image holds an empty string here */
        zero_follows = 1;
        off = 0;
    }

    uint64_t cap = (uint64_t)c->lim.max_name_len + 1; /* a name of len max_name_len needs cap bytes */
    uint64_t lim = limit_end - rva;
    uint64_t scan = cap;
    if (lim < scan) scan = lim;
    if (avail < scan) scan = avail;

    const uint8_t *p = c->f.ptr + off; /* [off, off + avail) is inside the file: proven by the mapping */
    const uint8_t *z = (const uint8_t *)memchr(p, 0, (size_t)scan);
    uint64_t len;
    if (z != NULL) {
        len = (uint64_t)(z - p);
    } else if (scan == cap) {
        return QS_TR_NAME_TOO_LONG;
    } else if (scan == lim) {
        return QS_TR_NAME_UNTERMINATED;   /* would need a byte outside the allowed range */
    } else if (zero_follows) {
        len = avail;                      /* the image's zero fill terminates it */
        *in_zero_fill = 1;
    } else {
        return QS_TR_NAME_UNTERMINATED;
    }

    qs_pe_tables *t = c->t;
    if ((uint64_t)t->pool_len + len + 1 > c->lim.max_pool_bytes) return QS_TR_BUDGET_EXHAUSTED;
    if (grow((void **)&t->pool, &t->cap_pool_, (uint32_t)(t->pool_len + len + 1), 1) != 0) {
        c->oom = 1;
        return QS_TR_BUDGET_EXHAUSTED;
    }
    memcpy(t->pool + t->pool_len, p, (size_t)len);
    t->pool[t->pool_len + len] = '\0';
    out->off = t->pool_len;
    out->len = (uint32_t)len;
    t->pool_len += (uint32_t)len + 1;
    return QS_TR_NONE;
}

static void tbl_set(qs_tbl_info *i, qs_tbl_status s, qs_tbl_reason r) {
    i->status = (uint8_t)s;
    i->reason = (uint16_t)r;
}

/* API sets doc: "The name begins either with the string api- or ext-"; "The name is case insensitive." */
static int is_api_set_name(const char *s, uint32_t len) {
    if (len < 4) return 0;
    char p[4];
    for (int i = 0; i < 4; i++) p[i] = (char)((s[i] >= 'A' && s[i] <= 'Z') ? s[i] + 32 : s[i]);
    return memcmp(p, "api-", 4) == 0 || memcmp(p, "ext-", 4) == 0;
}

/* ---------- imports and delay imports --------------------------------------------- */

/* Returns 1 if the whole import pass must stop (global budget / OOM). */
static int walk_thunks(ctx *c, uint32_t mi, uint32_t names_rva, uint32_t iat_rva, qs_tbl_info *tbl) {
    qs_pe_tables *t = c->t;
    for (uint32_t j = 0;; j++) {
        qs_imp_module *m = &t->modules[mi];
        uint64_t v;
        if (rd_at(c, names_rva, (uint64_t)j * QS_THUNK64_SIZE, QS_THUNK64_SIZE, &v, NULL) != 0) {
            m->status = QS_TBL_MALFORMED;
            m->reason = (uint16_t)(j == 0 ? QS_TR_THUNKS_UNMAPPED : QS_TR_THUNKS_UNTERMINATED);
            return 0;
        }
        if (v == 0) return 0;
        if (j >= c->lim.max_thunks_per_module) { /* the limit counts entries, not the terminator */
            m->status = QS_TBL_PARTIAL;
            m->reason = QS_TR_BUDGET_EXHAUSTED;
            return 0;
        }
        if (t->num_entries >= c->lim.max_imports) {
            m->status = QS_TBL_PARTIAL;
            m->reason = QS_TR_BUDGET_EXHAUSTED;
            tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
            return 1;
        }
        if (grow((void **)&t->entries, &t->cap_entries_, t->num_entries + 1, sizeof *t->entries) != 0) {
            c->oom = 1;
            return 1;
        }
        qs_imp_entry *e = &t->entries[t->num_entries];
        memset(e, 0, sizeof *e);
        e->module = mi;
        e->index = j;
        e->thunk = v;
        e->name.off = QS_STR_NONE;
        uint64_t slot = (uint64_t)iat_rva + (uint64_t)j * QS_THUNK64_SIZE;
        if (iat_rva != 0 && slot < UINT64_C(0x100000000)) (void)qs_pe_rva_to_loc(c->pe, (uint32_t)slot, &e->slot_loc);

        if (v & QS_THUNK64_ORDINAL_FLAG) {
            e->flags |= QS_EF_BY_ORDINAL;
            e->ordinal = (uint16_t)(v & QS_THUNK64_ORDINAL_MASK);
            if (v & ~(QS_THUNK64_ORDINAL_FLAG | QS_THUNK64_ORDINAL_MASK)) e->flags |= QS_EF_ORDINAL_RESERVED;
        } else if (v >> 31) {
            e->reason = QS_TR_THUNK_RESERVED_BITS; /* sources.md §2: bits 62-31 must be zero */
        } else {
            uint32_t hn = (uint32_t)v;
            uint64_t hint;
            if (rd_at(c, hn, 0, 2, &hint, &e->name_loc) != 0) {
                e->reason = QS_TR_HINTNAME_UNMAPPED;
            } else {
                e->hint = (uint16_t)hint;
                int zf;
                qs_location nl;
                qs_tbl_reason r = read_cstr(c, hn + 2u, UINT64_MAX, &e->name, &nl, &zf);
                if (zf) e->flags |= QS_EF_NAME_IN_ZERO_FILL;
                if (r == QS_TR_BUDGET_EXHAUSTED) {
                    m->status = QS_TBL_PARTIAL;
                    m->reason = QS_TR_BUDGET_EXHAUSTED;
                    tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
                    return 1;
                }
                e->reason = (uint16_t)r;
            }
        }
        t->num_entries++;
        t->modules[mi].num_entries++;
    }
}

static void walk_descriptors(ctx *c, qs_imp_kind kind) {
    qs_pe_tables *t = c->t;
    const qs_pe *pe = c->pe;
    uint32_t dir_idx = kind == QS_IMPK_IMPORT ? QS_PE_DIR_IMPORT : QS_PE_DIR_DELAY_IMPORT;
    uint32_t dsz = kind == QS_IMPK_IMPORT ? QS_IMPDESC_SIZE : QS_DELAYDESC_SIZE;
    qs_tbl_info *tbl = kind == QS_IMPK_IMPORT ? &t->imports : &t->delay;
    if (pe->num_dirs <= dir_idx || pe->dirs[dir_idx].va == 0) return; /* ABSENT */
    tbl->dir_rva = pe->dirs[dir_idx].va;
    tbl->dir_size = pe->dirs[dir_idx].size;
    if (tbl->dir_size == 0) tbl->flags |= QS_TF_DIR_SIZE_ZERO;
    tbl_set(tbl, QS_TBL_ANALYZED, QS_TR_NONE);

    for (uint32_t i = 0;; i++) {
        if (i >= c->lim.max_modules) {
            tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
            return;
        }
        uint64_t base = (uint64_t)i * dsz;
        uint32_t w[8] = {0};
        qs_location dloc;
        memset(&dloc, 0, sizeof dloc);
        int bad = 0;
        for (uint32_t k = 0; k < dsz / 4 && !bad; k++) {
            uint64_t v = 0;
            bad = rd_at(c, tbl->dir_rva, base + 4u * k, 4, &v, k == 0 ? &dloc : NULL) != 0;
            w[k] = r32(v);
        }
        if (bad) {
            tbl_set(tbl, QS_TBL_MALFORMED, i == 0 ? QS_TR_DIR_UNMAPPED : QS_TR_DESC_TRUNCATED);
            return;
        }
        int all_zero = 1;
        for (uint32_t k = 0; k < dsz / 4; k++) all_zero &= w[k] == 0;
        if (all_zero) return;
        if (base + dsz > tbl->dir_size) tbl->flags |= QS_TF_PAST_DIR_SIZE;

        if (grow((void **)&t->modules, &t->cap_modules_, t->num_modules + 1, sizeof *t->modules) != 0) {
            c->oom = 1;
            return;
        }
        uint32_t mi = t->num_modules++;
        qs_imp_module *m = &t->modules[mi];
        memset(m, 0, sizeof *m);
        m->kind = (uint8_t)kind;
        m->status = QS_TBL_ANALYZED;
        m->index = i;
        m->desc_loc = dloc;
        m->first_entry = t->num_entries;
        m->name.off = QS_STR_NONE;
        uint32_t name_rva;
        if (kind == QS_IMPK_IMPORT) {
            m->names_rva = w[QS_IMPDESC_ILT / 4];
            m->timestamp = w[QS_IMPDESC_TIMESTAMP / 4];
            name_rva = w[QS_IMPDESC_NAME / 4];
            m->iat_rva = w[QS_IMPDESC_IAT / 4];
        } else {
            m->attributes = w[QS_DELAYDESC_ATTRIBUTES / 4];
            name_rva = w[QS_DELAYDESC_NAME / 4];
            m->iat_rva = w[QS_DELAYDESC_IAT / 4];
            m->names_rva = w[QS_DELAYDESC_INT / 4];
            m->timestamp = w[QS_DELAYDESC_TIMESTAMP / 4];
            if (m->attributes & ~QS_DELAY_ATTR_RVA_BASED) m->flags |= QS_MF_ATTR_RESERVED_BITS;
            if (!(m->attributes & QS_DELAY_ATTR_RVA_BASED)) {
                m->status = QS_TBL_UNSUPPORTED; /* fields are VAs (sources.md §2); not decoded in M1 */
                m->reason = QS_TR_DELAY_VA_FORM;
                continue;
            }
        }

        int zf;
        qs_tbl_reason nr = read_cstr(c, name_rva, UINT64_MAX, &m->name, &m->name_loc, &zf);
        if (nr == QS_TR_BUDGET_EXHAUSTED) {
            m->name_reason = (uint16_t)nr;
            tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
            return;
        }
        m->name_reason = (uint16_t)nr;
        if (zf) m->flags |= QS_MF_NAME_IN_ZERO_FILL;
        if (nr == QS_TR_NONE && is_api_set_name(qs_pe_str(t, m->name), m->name.len)) m->flags |= QS_MF_API_SET;

        uint32_t names_rva = m->names_rva;
        if (names_rva == 0) {
            if (kind == QS_IMPK_DELAY || m->iat_rva == 0) {
                m->status = QS_TBL_MALFORMED;
                m->reason = QS_TR_NO_THUNKS;
                continue;
            }
            if (m->timestamp != 0) { /* winnt.h: "if bound this IAT has actual addresses" */
                m->status = QS_TBL_UNSUPPORTED;
                m->reason = QS_TR_BOUND_IAT_NO_ILT;
                continue;
            }
            m->flags |= QS_MF_ILT_ABSENT;
            names_rva = m->iat_rva;
        }
        if (walk_thunks(c, mi, names_rva, m->iat_rva, tbl)) return;
    }
}

/* ---------- bound imports (recorded only) ------------------------------------------ */

static void walk_bound(ctx *c) {
    qs_pe_tables *t = c->t;
    const qs_pe *pe = c->pe;
    qs_tbl_info *tbl = &t->bound;
    if (pe->num_dirs <= QS_PE_DIR_BOUND_IMPORT || pe->dirs[QS_PE_DIR_BOUND_IMPORT].va == 0) return;
    tbl->dir_rva = pe->dirs[QS_PE_DIR_BOUND_IMPORT].va;
    tbl->dir_size = pe->dirs[QS_PE_DIR_BOUND_IMPORT].size;
    if (tbl->dir_size == 0) tbl->flags |= QS_TF_DIR_SIZE_ZERO;
    tbl_set(tbl, QS_TBL_ANALYZED, QS_TR_NONE);
    uint32_t n = tbl->dir_size / QS_BOUNDDESC_SIZE;
    uint32_t fwd_left = 0;
    for (uint32_t k = 0; k < n; k++) {
        if (t->num_bounds >= c->lim.max_bound) {
            tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
            return;
        }
        uint64_t v;
        qs_location loc;
        if (rd_at(c, tbl->dir_rva, (uint64_t)k * QS_BOUNDDESC_SIZE, QS_BOUNDDESC_SIZE, &v, &loc) != 0) {
            tbl_set(tbl, QS_TBL_MALFORMED, k == 0 ? QS_TR_DIR_UNMAPPED : QS_TR_DESC_TRUNCATED);
            return;
        }
        int is_ref = fwd_left > 0;
        if (!is_ref && v == 0) return;
        if (grow((void **)&t->bounds, &t->cap_bounds_, t->num_bounds + 1, sizeof *t->bounds) != 0) {
            c->oom = 1;
            return;
        }
        qs_bound_entry *b = &t->bounds[t->num_bounds++];
        b->is_forwarder_ref = (uint8_t)is_ref;
        b->timestamp = (uint32_t)v;
        b->offset_module_name = (uint16_t)(v >> 32);
        b->num_forwarder_refs_or_reserved = (uint16_t)(v >> 48);
        b->loc = loc;
        if (is_ref) fwd_left--;
        else fwd_left = b->num_forwarder_refs_or_reserved;
    }
    if (fwd_left) tbl_set(tbl, QS_TBL_MALFORMED, QS_TR_DESC_TRUNCATED); /* refs promised beyond Size */
}

/* ---------- exports ---------------------------------------------------------------- */

/* Fills kind/rva/ordinal/target/forwarder of e for EAT index idx. 0 ok, -1 EAT entry unreadable. */
static int resolve_eat(ctx *c, qs_exp_entry *e, uint32_t idx, uint64_t fwd_lo, uint64_t fwd_hi) {
    const qs_exp_header *h = &c->t->exp;
    uint64_t v;
    if (rd_at(c, h->eat_rva, (uint64_t)idx * 4u, 4, &v, &e->eat_loc) != 0) return -1;
    e->eat_index = idx;
    e->rva = (uint32_t)v;
    e->ordinal = (uint64_t)h->ordinal_base + idx;
    if (e->ordinal > 0xFFFF) e->flags |= QS_EF_ORDINAL_GT_16BIT;
    if (e->rva == 0) {
        e->kind = QS_EXPK_ZERO;
        return 0;
    }
    if (e->rva >= fwd_lo && e->rva < fwd_hi) { /* sources.md §2: inside the export directory => forwarder */
        e->kind = QS_EXPK_FORWARDER;
        e->flags |= QS_EF_FORWARDER;
        int zf;
        qs_tbl_reason r = read_cstr(c, e->rva, fwd_hi, &e->forwarder, &e->target_loc, &zf);
        if (r != QS_TR_NONE) e->reason = (uint16_t)r;
        return 0;
    }
    if (qs_pe_rva_to_loc(c->pe, e->rva, &e->target_loc) != QS_RC_OK) {
        e->kind = QS_EXPK_UNMAPPED;
    } else if ((e->target_loc.validity & QS_LOC_IN_SECTION) &&
               (c->pe->sections[e->target_loc.section_id].characteristics & QS_SCN_MEM_EXECUTE)) {
        e->kind = QS_EXPK_CODE;
    } else {
        e->kind = QS_EXPK_DATA;
    }
    return 0;
}

static qs_exp_entry *new_export(ctx *c) {
    qs_pe_tables *t = c->t;
    if (grow((void **)&t->exports_v, &t->cap_exports_, t->num_exports + 1, sizeof *t->exports_v) != 0) {
        c->oom = 1;
        return NULL;
    }
    qs_exp_entry *e = &t->exports_v[t->num_exports++];
    memset(e, 0, sizeof *e);
    e->name.off = QS_STR_NONE;
    e->forwarder.off = QS_STR_NONE;
    return e;
}

static void walk_exports(ctx *c) {
    qs_pe_tables *t = c->t;
    const qs_pe *pe = c->pe;
    qs_tbl_info *tbl = &t->exports;
    qs_exp_header *h = &t->exp;
    h->dll_name.off = QS_STR_NONE;
    if (pe->num_dirs <= QS_PE_DIR_EXPORT || pe->dirs[QS_PE_DIR_EXPORT].va == 0) return;
    tbl->dir_rva = pe->dirs[QS_PE_DIR_EXPORT].va;
    tbl->dir_size = pe->dirs[QS_PE_DIR_EXPORT].size;
    if (tbl->dir_size == 0) tbl->flags |= QS_TF_DIR_SIZE_ZERO;

    uint64_t w[10];
    static const uint32_t fo[10] = {4, QS_EXPDIR_NAME, QS_EXPDIR_BASE, QS_EXPDIR_NUM_FUNCTIONS, QS_EXPDIR_NUM_NAMES,
                                    QS_EXPDIR_EAT, QS_EXPDIR_NAME_PTRS, QS_EXPDIR_ORDINALS, 0, 0};
    uint64_t dummy;
    if (rd_at(c, tbl->dir_rva, 0, 4, &dummy, NULL) != 0) {
        tbl_set(tbl, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED);
        return;
    }
    for (int k = 0; k < 8; k++) {
        if (rd_at(c, tbl->dir_rva, fo[k], 4, &w[k], NULL) != 0) {
            tbl_set(tbl, QS_TBL_MALFORMED, QS_TR_DESC_TRUNCATED);
            return;
        }
    }
    tbl_set(tbl, QS_TBL_ANALYZED, QS_TR_NONE);
    h->timestamp = r32(w[0]);
    h->ordinal_base = r32(w[2]);
    h->num_functions = r32(w[3]);
    h->num_names = r32(w[4]);
    h->eat_rva = r32(w[5]);
    h->names_rva = r32(w[6]);
    h->ordinals_rva = r32(w[7]);
    int zf;
    qs_tbl_reason nr = read_cstr(c, r32(w[1]), UINT64_MAX, &h->dll_name, &h->dll_name_loc, &zf);
    h->dll_name_reason = (uint16_t)nr;
    if (nr == QS_TR_BUDGET_EXHAUSTED) {
        tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
        return;
    }

    uint64_t fwd_lo = tbl->dir_rva, fwd_hi = (uint64_t)tbl->dir_rva + tbl->dir_size;
    uint32_t n_eat = h->num_functions, n_names = h->num_names;
    if (n_eat > c->lim.max_exports) { n_eat = c->lim.max_exports; tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED); }
    if (n_names > c->lim.max_exports) { n_names = c->lim.max_exports; tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED); }

    uint8_t *named = n_eat ? (uint8_t *)calloc(((size_t)n_eat + 7) / 8, 1) : NULL;
    if (n_eat && named == NULL) { c->oom = 1; return; }

    uint32_t prev = QS_STR_NONE;
    for (uint32_t j = 0; j < n_names; j++) {
        uint64_t name_rva, idx;
        qs_location nploc;
        if (rd_at(c, h->names_rva, (uint64_t)j * 4u, 4, &name_rva, &nploc) != 0 ||
            rd_at(c, h->ordinals_rva, (uint64_t)j * 2u, 2, &idx, NULL) != 0) {
            tbl_set(tbl, QS_TBL_MALFORMED, QS_TR_NAME_PTRS_TRUNCATED);
            break;
        }
        qs_exp_entry *e = new_export(c);
        if (e == NULL) break;
        e->flags |= QS_EF_NAMED;
        e->name_index = j;
        qs_tbl_reason r = read_cstr(c, r32(name_rva), UINT64_MAX, &e->name, &e->name_loc, &zf);
        if (zf) e->flags |= QS_EF_NAME_IN_ZERO_FILL;
        if (r == QS_TR_BUDGET_EXHAUSTED) {
            t->num_exports--;
            tbl_set(tbl, QS_TBL_PARTIAL, QS_TR_BUDGET_EXHAUSTED);
            break;
        }
        e->reason = (uint16_t)r;
        if (r == QS_TR_NONE) {
            if (prev != QS_STR_NONE && strcmp(t->pool + prev, t->pool + e->name.off) > 0)
                tbl->flags |= QS_TF_NAMES_UNSORTED;
            prev = e->name.off;
        }
        uint32_t ix = (uint32_t)idx;
        e->eat_index = ix;
        e->ordinal = (uint64_t)h->ordinal_base + ix;
        if (e->ordinal > 0xFFFF) e->flags |= QS_EF_ORDINAL_GT_16BIT;
        if (ix >= h->num_functions) {
            e->kind = QS_EXPK_UNMAPPED;
            if (e->reason == QS_TR_NONE) e->reason = QS_TR_ORDINAL_INDEX_RANGE;
            continue;
        }
        if (ix < n_eat) named[ix / 8] |= (uint8_t)(1u << (ix % 8));
        int had = e->reason;
        if (resolve_eat(c, e, ix, fwd_lo, fwd_hi) != 0) {
            if (!had) e->reason = QS_TR_EAT_TRUNCATED;
            e->kind = QS_EXPK_UNMAPPED;
        } else if (had) {
            e->reason = (uint16_t)had; /* name problem takes precedence in the record */
        }
        if (c->oom) break;
    }

    for (uint32_t i = 0; i < n_eat && !c->oom; i++) {
        if (named[i / 8] & (1u << (i % 8))) continue;
        qs_exp_entry tmp;
        memset(&tmp, 0, sizeof tmp);
        tmp.name.off = QS_STR_NONE;
        tmp.forwarder.off = QS_STR_NONE;
        if (resolve_eat(c, &tmp, i, fwd_lo, fwd_hi) != 0) {
            tbl_set(tbl, QS_TBL_MALFORMED, QS_TR_EAT_TRUNCATED);
            break;
        }
        if (tmp.kind == QS_EXPK_ZERO) continue; /* POLICY: unused unnamed slot */
        qs_exp_entry *e = new_export(c);
        if (e == NULL) break;
        *e = tmp;
    }
    free(named);
}

/* ---------- public ------------------------------------------------------------------ */

void qs_pe_tables_free(qs_pe_tables *t) {
    if (t == NULL) return;
    free(t->modules);
    free(t->entries);
    free(t->bounds);
    free(t->exports_v);
    free(t->pool);
    memset(t, 0, sizeof *t);
}

qs_rc qs_pe_tables_parse(qs_buf f, const qs_pe *pe, const qs_pe_tbl_limits *lim, qs_pe_tables *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    out->exp.dll_name.off = QS_STR_NONE;
    if (pe == NULL || (f.ptr == NULL && f.len != 0) || f.len != pe->file_len) return QS_RC_BAD_ARG;
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) return QS_RC_BAD_ARG;
    ctx c;
    c.f = f;
    c.pe = pe;
    c.lim = lim ? *lim : qs_pe_tbl_limits_default();
    c.t = out;
    c.oom = 0;
    walk_descriptors(&c, QS_IMPK_IMPORT);
    if (!c.oom) walk_descriptors(&c, QS_IMPK_DELAY);
    if (!c.oom) walk_bound(&c);
    if (!c.oom) walk_exports(&c);
    if (c.oom) {
        qs_pe_tables_free(out);
        return QS_RC_NO_MEMORY;
    }
    return QS_RC_OK;
}

const char *qs_pe_str(const qs_pe_tables *t, qs_str s) {
    if (t == NULL || s.off == QS_STR_NONE || t->pool == NULL || s.off >= t->pool_len) return "";
    return t->pool + s.off;
}

const char *qs_tbl_status_name(qs_tbl_status s) {
    switch (s) {
    case QS_TBL_ABSENT: return "ABSENT";
    case QS_TBL_ANALYZED: return "ANALYZED";
    case QS_TBL_PARTIAL: return "PARTIAL";
    case QS_TBL_MALFORMED: return "MALFORMED";
    case QS_TBL_UNSUPPORTED: return "UNSUPPORTED";
    }
    return "UNKNOWN";
}

const char *qs_tbl_reason_name(qs_tbl_reason r) {
    static const char *const n[QS_TR_COUNT_] = {
        "NONE", "DIR_UNMAPPED", "DESC_TRUNCATED", "RVA_OVERFLOW", "BUDGET_EXHAUSTED", "NAME_UNMAPPED",
        "NAME_UNTERMINATED", "NAME_TOO_LONG", "NO_THUNKS", "THUNKS_UNMAPPED", "THUNKS_UNTERMINATED",
        "THUNK_RESERVED_BITS", "HINTNAME_UNMAPPED", "DELAY_VA_FORM", "BOUND_IAT_NO_ILT", "EAT_TRUNCATED",
        "NAME_PTRS_TRUNCATED", "ORDINAL_INDEX_RANGE",
    };
    return ((unsigned)r < QS_TR_COUNT_ && n[r]) ? n[r] : "UNKNOWN";
}

const char *qs_exp_kind_name(qs_exp_kind k) {
    switch (k) {
    case QS_EXPK_CODE: return "CODE";
    case QS_EXPK_DATA: return "DATA";
    case QS_EXPK_FORWARDER: return "FORWARDER";
    case QS_EXPK_UNMAPPED: return "UNMAPPED";
    case QS_EXPK_ZERO: return "ZERO";
    }
    return "UNKNOWN";
}
