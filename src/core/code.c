/* Recursive-descent code analysis and the reference index (include/qs/code.h, SPEC D20).
 * Layouts used here, from the Windows SDK winnt.h (docs/sources.md S4) and PE Format (S1):
 *   IMAGE_DIRECTORY_ENTRY_BASERELOC = 5, IMAGE_DIRECTORY_ENTRY_TLS = 9;
 *   IMAGE_BASE_RELOCATION { DWORD VirtualAddress; DWORD SizeOfBlock; } + WORD entries,
 *     entry = type (high 4 bits) | offset (low 12); IMAGE_REL_BASED_ABSOLUTE = 0 (padding),
 *     IMAGE_REL_BASED_DIR64 = 10;
 *   IMAGE_TLS_DIRECTORY64: AddressOfCallBacks is the ULONGLONG at +24 (a VA), pointing to a
 *     zero-terminated array of callback VAs.
 * All input is hostile: every RVA is range-checked, every read goes through the PE mapper. */
#include "qs/code.h"

#include <stdlib.h>
#include <string.h>

#include "qs/x86.h"

#define SCN_EXEC 0x20000000u /* IMAGE_SCN_MEM_EXECUTE (S1, S4) */
#define DIR_BASERELOC 5u
#define DIR_TLS 9u
#define REL_ABSOLUTE 0u
#define REL_DIR64 10u
#define MAX_TLS_CALLBACKS 64u

qs_code_limits qs_code_limits_default(void) {
    qs_code_limits l = {40000000ull, 8000000u, 4000000u};
    return l;
}

typedef struct exec_sec {
    uint32_t va, backed; /* file-backed part of an executable section: [va, va + backed) */
    uint64_t file_lo;
    uint8_t *seen;       /* bit per byte: an instruction was decoded starting here */
    uint8_t *covered;    /* bit per byte: part of a decoded instruction */
} exec_sec;

typedef struct ctx {
    qs_buf f;
    const qs_pe *pe;
    exec_sec *xs;
    uint32_t nxs;
    uint32_t *work;
    uint32_t n_work, cap_work;
    qs_code_result *out;
    const qs_code_limits *lim;
    uint32_t (*decode)(qs_x86_job *);
    int nomem;
} ctx;

static exec_sec *sec_of(ctx *c, uint32_t rva) {
    for (uint32_t i = 0; i < c->nxs; i++)
        if (rva >= c->xs[i].va && rva - c->xs[i].va < c->xs[i].backed) return &c->xs[i];
    return NULL;
}

static int bit_get(const uint8_t *b, uint32_t i) { return (b[i >> 3] >> (i & 7)) & 1; }
static void bit_set(uint8_t *b, uint32_t i) { b[i >> 3] |= (uint8_t)(1u << (i & 7)); }

static void push_work(ctx *c, uint32_t rva) {
    if (c->n_work == c->cap_work) {
        uint32_t nc = c->cap_work ? c->cap_work * 2 : 1024;
        uint32_t *nw = (uint32_t *)realloc(c->work, (size_t)nc * sizeof *nw);
        if (!nw) { c->nomem = 1; return; }
        c->work = nw;
        c->cap_work = nc;
    }
    c->work[c->n_work++] = rva;
}

static void add_ref(ctx *c, uint32_t target, uint32_t from, uint8_t kind, uint8_t reachable, uint8_t ilen) {
    qs_code_result *o = c->out;
    if (o->n_refs >= c->lim->max_refs) { o->budget_hit = 1; return; }
    if (o->n_refs == o->cap_refs) {
        uint32_t nc = o->cap_refs ? o->cap_refs * 2 : 4096;
        if (nc > c->lim->max_refs) nc = c->lim->max_refs;
        qs_code_ref *nr = (qs_code_ref *)realloc(o->refs, (size_t)nc * sizeof *nr);
        if (!nr) { c->nomem = 1; return; }
        o->refs = nr;
        o->cap_refs = nc;
    }
    qs_code_ref *r = &o->refs[o->n_refs++];
    r->target_rva = target;
    r->from_rva = from;
    r->kind = kind;
    r->reachable = reachable;
    r->ilen = ilen;
    r->pad = 0;
}

/* Decode from every queued root until the queue is empty. */
static void descend(ctx *c, int reachable) {
    qs_code_result *o = c->out;
    while (c->n_work && !c->nomem && !o->budget_hit) {
        uint32_t rva = c->work[--c->n_work];
        exec_sec *s = sec_of(c, rva);
        if (!s) continue; /* outside file-backed executable bytes */
        const uint8_t *base = c->f.ptr + s->file_lo;
        for (;;) {
            uint32_t off = rva - s->va;
            if (off >= s->backed || bit_get(s->seen, off)) break; /* end of section or already decoded */
            if (o->insns >= c->lim->max_insns) { o->budget_hit = 1; break; }
            qs_x86_job j;
            memset(&j, 0, sizeof j);
            j.p = base;
            j.len = s->backed;
            j.pos = off;
            if (c->decode(&j) != QS_X86_OK) { o->stop_invalid++; break; }
            bit_set(s->seen, off);
            for (uint32_t k = 0; k < j.ilen; k++)
                if (!bit_get(s->covered, off + k)) bit_set(s->covered, off + k), o->decoded_bytes++;
            o->insns++;
            if (reachable) o->insns_reachable++;
            uint64_t next = (uint64_t)rva + j.ilen;
            if (j.flags & QS_X86_F_RIPREL) {
                int64_t t = (int64_t)next + j.disp;
                if (t >= 0 && (uint64_t)t < c->pe->size_of_image)
                    add_ref(c, (uint32_t)t, rva, QS_CREF_CODE_RIP, (uint8_t)reachable, j.ilen);
            }
            int64_t tgt = (int64_t)next + j.rel;
            int stop = 0;
            switch (j.kind) {
            case QS_X86_K_JMP: stop = 1; /* fall into the target push */
            /* fallthrough */
            case QS_X86_K_JCC:
            case QS_X86_K_CALL:
                if (tgt >= 0 && tgt <= 0xFFFFFFFFll) push_work(c, (uint32_t)tgt);
                break;
            case QS_X86_K_JMP_IND: o->indirect++; stop = 1; break;
            case QS_X86_K_CALL_IND: o->indirect++; break;
            case QS_X86_K_RET:
            case QS_X86_K_STOP: stop = 1; break;
            default: break;
            }
            if (stop || next > 0xFFFFFFFFull) break;
            rva = (uint32_t)next;
        }
    }
}

static int read_u64(ctx *c, uint32_t rva, uint64_t *v) {
    uint64_t off;
    if (qs_pe_rva_span(c->pe, rva, 8, &off) != QS_RC_OK) return 0;
    const uint8_t *p = c->f.ptr + off;
    uint64_t x = 0;
    for (int k = 7; k >= 0; k--) x = x << 8 | p[k];
    *v = x;
    return 1;
}

static int va_to_rva(const qs_pe *pe, uint64_t va, uint32_t *rva) {
    if (va < pe->image_base || va - pe->image_base >= pe->size_of_image) return 0;
    *rva = (uint32_t)(va - pe->image_base);
    return 1;
}

static void tls_roots(ctx *c) {
    const qs_pe *pe = c->pe;
    if (pe->num_dirs <= DIR_TLS || pe->dirs[DIR_TLS].va == 0) return;
    uint64_t cb_va;
    uint32_t arr;
    if (!read_u64(c, pe->dirs[DIR_TLS].va + 24u, &cb_va) || !va_to_rva(pe, cb_va, &arr)) return;
    for (uint32_t k = 0; k < MAX_TLS_CALLBACKS; k++) {
        uint64_t v;
        uint32_t r;
        if (arr > 0xFFFFFFFFu - 8u * (k + 1)) return;
        if (!read_u64(c, arr + 8u * k, &v) || v == 0) return;
        if (va_to_rva(pe, v, &r)) push_work(c, r), c->out->roots_entry++;
    }
}

static void relocations(ctx *c) {
    const qs_pe *pe = c->pe;
    qs_code_result *o = c->out;
    if (pe->num_dirs <= DIR_BASERELOC || pe->dirs[DIR_BASERELOC].va == 0 || pe->dirs[DIR_BASERELOC].size == 0) {
        o->reloc_status = QS_TBL_ABSENT;
        return;
    }
    uint32_t rva = pe->dirs[DIR_BASERELOC].va, left = pe->dirs[DIR_BASERELOC].size;
    o->reloc_status = QS_TBL_ANALYZED;
    while (left >= 8) {
        uint64_t off;
        if (qs_pe_rva_span(pe, rva, 8, &off) != QS_RC_OK) { o->reloc_status = QS_TBL_MALFORMED; return; }
        const uint8_t *h = c->f.ptr + off;
        uint32_t page = (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
        uint32_t bsz = (uint32_t)h[4] | (uint32_t)h[5] << 8 | (uint32_t)h[6] << 16 | (uint32_t)h[7] << 24;
        if (bsz < 8 || bsz > left || (bsz & 1)) { o->reloc_status = QS_TBL_MALFORMED; return; }
        uint32_t n = (bsz - 8) / 2;
        if (qs_pe_rva_span(pe, rva + 8, n * 2, &off) != QS_RC_OK) { o->reloc_status = QS_TBL_MALFORMED; return; }
        const uint8_t *e = c->f.ptr + off;
        for (uint32_t k = 0; k < n; k++) {
            uint32_t w = (uint32_t)e[2 * k] | (uint32_t)e[2 * k + 1] << 8;
            uint32_t type = w >> 12, slot = page + (w & 0xFFFu);
            if (type == REL_ABSOLUTE) continue;
            if (type != REL_DIR64) { o->relocs_other++; continue; }
            if (o->relocs_dir64 >= c->lim->max_relocs) { o->reloc_status = QS_TBL_PARTIAL; return; }
            o->relocs_dir64++;
            uint64_t v;
            uint32_t t;
            if (slot >= page && read_u64(c, slot, &v) && va_to_rva(pe, v, &t))
                add_ref(c, t, slot, QS_CREF_DATA_PTR, 0, 0);
            if (c->nomem || o->budget_hit) return;
        }
        rva += bsz;
        left -= bsz;
    }
}

static int ref_cmp(const void *a, const void *b) {
    const qs_code_ref *x = (const qs_code_ref *)a, *y = (const qs_code_ref *)b;
    if (x->target_rva != y->target_rva) return x->target_rva < y->target_rva ? -1 : 1;
    if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
    if (x->reachable != y->reachable) return x->reachable > y->reachable ? -1 : 1;
    if (x->from_rva != y->from_rva) return x->from_rva < y->from_rva ? -1 : 1;
    return 0;
}

qs_rc qs_code_analyze(qs_buf f, const qs_pe *pe, const qs_pe_tables *t, const qs_pe_pdata *pd, int use_asm,
                      const qs_code_limits *lim, qs_code_result *out) {
    if (!out || !pe || (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) || pe->machine != 0x8664 ||
        pe->num_sections > QS_PE_MAX_SECTIONS || (f.len && !f.ptr))
        return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    qs_code_limits dl = qs_code_limits_default();
    ctx c;
    memset(&c, 0, sizeof c);
    c.f = f;
    c.pe = pe;
    c.out = out;
    c.lim = lim ? lim : &dl;
    c.decode = use_asm ? qs_x86_decode_asm : qs_x86_decode_c;
    c.xs = (exec_sec *)calloc(QS_PE_MAX_SECTIONS, sizeof *c.xs);
    if (!c.xs) return QS_RC_NO_MEMORY;
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (!(s->characteristics & SCN_EXEC) || s->backed == 0) continue;
        exec_sec *x = &c.xs[c.nxs];
        x->va = s->va;
        x->backed = s->backed;
        x->file_lo = s->file_lo;
        x->seen = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1);
        x->covered = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1);
        c.nxs++;
        if (!x->seen || !x->covered) { c.nomem = 1; break; }
        out->code_bytes += s->backed;
    }
    if (!c.nomem) {
        /* pass 1: entry roots (entry point, exported code, TLS callbacks) */
        if (pe->entry_rva) push_work(&c, pe->entry_rva), out->roots_entry++;
        if (t)
            for (uint32_t i = 0; i < t->num_exports; i++)
                if (t->exports_v[i].kind == QS_EXPK_CODE) push_work(&c, t->exports_v[i].rva), out->roots_entry++;
        tls_roots(&c);
        descend(&c, 1);
        /* pass 2: every .pdata function start not reached yet */
        if (pd)
            for (uint32_t i = pd->n; i-- > 0;)
                if (!(pd->v[i].flags & QS_RF_NOT_EXEC)) push_work(&c, pd->v[i].begin), out->roots_pdata++;
        descend(&c, 0);
        if (!c.nomem && !out->budget_hit) relocations(&c);
    }
    for (uint32_t i = 0; i < c.nxs; i++) free(c.xs[i].seen), free(c.xs[i].covered);
    free(c.xs);
    free(c.work);
    if (c.nomem) {
        qs_code_free(out);
        return QS_RC_NO_MEMORY;
    }
    if (out->n_refs > 1) qsort(out->refs, out->n_refs, sizeof *out->refs, ref_cmp);
    return QS_RC_OK;
}

void qs_code_free(qs_code_result *r) {
    if (!r) return;
    free(r->refs);
    memset(r, 0, sizeof *r);
}

uint32_t qs_code_refs_in(const qs_code_result *r, uint32_t rva, uint64_t len, uint32_t *first) {
    /* lower bound of target_rva >= rva */
    uint32_t lo = 0, hi = r->n_refs;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (r->refs[mid].target_rva < rva) lo = mid + 1;
        else hi = mid;
    }
    uint32_t k = lo;
    while (k < r->n_refs && (uint64_t)r->refs[k].target_rva < (uint64_t)rva + len) k++;
    if (first) *first = lo;
    return k - lo;
}
