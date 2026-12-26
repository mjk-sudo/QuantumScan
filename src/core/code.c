/* Recursive-descent code analysis and the reference index (include/qs/code.h, SPEC D20).
 * Layouts used here, from the Windows SDK winnt.h (docs/sources.md S4) and PE Format (S1):
 *   IMAGE_DIRECTORY_ENTRY_BASERELOC = 5, IMAGE_DIRECTORY_ENTRY_TLS = 9;
 *   IMAGE_BASE_RELOCATION { DWORD VirtualAddress; DWORD SizeOfBlock; } + WORD entries,
 *     entry = type (high 4 bits) | offset (low 12); IMAGE_REL_BASED_ABSOLUTE = 0 (padding),
 *     IMAGE_REL_BASED_DIR64 = 10;
 *   IMAGE_TLS_DIRECTORY64: AddressOfCallBacks is the ULONGLONG at +24 (a VA), pointing to a
 *     zero-terminated array of callback VAs.
 * All input is hostile: every RVA is range-checked, every read goes through the PE mapper. */
#include "qs/model.h" /* before pe_tables.h: both define QS_STR_NONE */
#include "qs/code.h"

#include <stdlib.h>
#include <string.h>

#include "qs/x86.h"

#define SCN_EXEC 0x20000000u /* IMAGE_SCN_MEM_EXECUTE (S1, S4) */
#define DIR_BASERELOC 5u
#define DIR_TLS 9u
#define REL_ABSOLUTE 0u
#define REL_HIGHLOW 3u /* IMAGE_REL_BASED_HIGHLOW: a 32-bit address (sources.md S4) */
#define REL_DIR64 10u
#define MAX_TLS_CALLBACKS 64u

qs_code_limits qs_code_limits_default(void) {
    qs_code_limits l = {160000000ull, 32000000u, 16000000u};
    return l;
}

#define EDGES_MAX (4u << 20)
#define DF_STEPS_MAX (4u << 20)
typedef struct edge { uint32_t to, from; } edge;

typedef struct exec_sec {
    uint32_t va, backed; /* file-backed part of an executable section: [va, va + backed) */
    uint64_t file_lo;
    uint8_t *seen;       /* bit per byte: an instruction was decoded starting here */
    uint8_t *covered;    /* bit per byte: part of a decoded instruction */
    uint8_t *ends;       /* 32-bit images: bit per byte: an instruction that never falls through ends here */
    uint8_t *leader;     /* df_imports: bit per byte: control flow may enter here */
    uint8_t *entry;      /* df_imports: ... from somewhere that is not a direct jump or call */
    uint8_t *label;      /* images without relocations: bit per byte: a switch table names this address */
} exec_sec;

typedef struct rel32 { uint32_t slot, target; uint8_t in_table, tab_start; } rel32;
typedef struct tab32 { uint32_t rva; } tab32;

typedef struct ctx {
    qs_buf f;
    const qs_pe *pe;
    exec_sec *xs;
    uint32_t nxs;
    uint32_t *work;
    uint32_t n_work, cap_work;
    uint32_t *ind;              /* RVAs of indirect JMPs decoded from entry roots (sorted later) */
    uint32_t n_ind, cap_ind;
    qs_code_result *out;
    const qs_code_limits *lim;
    uint32_t (*decode)(qs_x86_job *);
    int nomem;
    /* 32-bit images */
    int is32;
    rel32 *rl;                  /* HIGHLOW slots with a target inside the image, sorted by slot */
    uint32_t n_rl;
    tab32 *tabs;                /* tables indexed by decoded indirect JMPs */
    uint32_t n_tabs, cap_tabs, next_tab; /* tabs[0..next_tab) are done */
    edge *edge;                 /* df_imports: direct jumps and calls, for following values back (SPEC D45) */
    uint32_t n_edge, cap_edge;
    int edges_lost;
    uint32_t df_steps;          /* instructions left for following values */
    struct frame_at { uint32_t rva, frame; int64_t esc[2]; } *fr_map; /* SPEC D87: instruction -> its function in frames (hash table; rva 0: free); esc: at the start of a run, see qs_df_set_frame */
    uint32_t n_fr_map;
    qs_df_frame *frames;
    uint32_t n_frames;
    struct open_call { uint32_t rva; uint64_t global; } *open; /* calls that open an algorithm handle, by RVA (SPEC D81); global: address of the variable, 0 = on the stack */
    uint32_t n_open;
    uint32_t *imm_ptr;          /* addresses seen as immediates (possible function pointers) */
    uint32_t n_imm_ptr, cap_imm_ptr;
} ctx;

static exec_sec *sec_of(ctx *c, uint32_t rva) {
    for (uint32_t i = 0; i < c->nxs; i++)
        if (rva >= c->xs[i].va && rva - c->xs[i].va < c->xs[i].backed) return &c->xs[i];
    return NULL;
}

static uint32_t rd32(const uint8_t *q) {
    return (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
}

static int bit_get(const uint8_t *b, uint32_t i) { return (b[i >> 3] >> (i & 7)) & 1; }
static void bit_set(uint8_t *b, uint32_t i) { b[i >> 3] |= (uint8_t)(1u << (i & 7)); }

static void add_call(ctx *c, uint32_t from, uint32_t target, uint8_t kind, int reachable) {
    qs_code_result *o = c->out;
    if ((!c->lim->record_calls && !c->lim->n_df_imports) || o->calls_budget_hit) return;
    if (o->n_calls >= QS_CODE_MAX_CALLS) { o->calls_budget_hit = 1; return; }
    if (o->n_calls == o->cap_calls) {
        uint32_t nc = o->cap_calls ? o->cap_calls * 2 : 1024;
        if (nc > QS_CODE_MAX_CALLS) nc = QS_CODE_MAX_CALLS;
        qs_code_call *n = (qs_code_call *)realloc(o->calls, (size_t)nc * sizeof *n);
        if (!n) { c->nomem = 1; return; }
        o->calls = n;
        o->cap_calls = nc;
    }
    o->calls[o->n_calls++] = (qs_code_call){from, target, kind, (uint8_t)reachable, {0, 0}};
}

static void add_root(ctx *c, uint32_t rva, uint8_t kind) {
    qs_code_result *o = c->out;
    if (!c->lim->record_calls) return;
    if (o->n_roots == o->cap_roots) {
        uint32_t nc = o->cap_roots ? o->cap_roots * 2 : 64;
        qs_code_root *n = (qs_code_root *)realloc(o->roots, (size_t)nc * sizeof *n);
        if (!n) { c->nomem = 1; return; }
        o->roots = n;
        o->cap_roots = nc;
    }
    o->roots[o->n_roots++] = (qs_code_root){rva, kind, {0, 0, 0}};
}

static void mark_leader(ctx *c, uint32_t rva) {
    if (!c->lim->n_df_imports) return;
    exec_sec *s = sec_of(c, rva);
    if (s) bit_set(s->leader, rva - s->va);
}

/* rva can be entered from a place that is not in c->edge */
static void mark_entry(ctx *c, uint32_t rva) {
    exec_sec *s = c->lim->n_df_imports ? sec_of(c, rva) : NULL;
    if (s) bit_set(s->leader, rva - s->va), bit_set(s->entry, rva - s->va);
}

static void add_edge(ctx *c, uint32_t from, uint32_t to) {
    if (!c->lim->n_df_imports || c->edges_lost) return;
    if (c->n_edge == c->cap_edge) {
        uint32_t nc = c->cap_edge ? c->cap_edge * 2 : 4096;
        edge *n = nc <= EDGES_MAX ? (edge *)realloc(c->edge, (size_t)nc * sizeof *n) : NULL;
        if (!n) { c->edges_lost = 1; return; } /* then no value is followed: only the straight runs count */
        c->edge = n;
        c->cap_edge = nc;
    }
    c->edge[c->n_edge++] = (edge){to, from};
}

static void push_work(ctx *c, uint32_t rva) {
    mark_leader(c, rva);
    if (c->n_work == c->cap_work) {
        uint32_t nc = c->cap_work ? c->cap_work * 2 : 1024;
        uint32_t *nw = (uint32_t *)realloc(c->work, (size_t)nc * sizeof *nw);
        if (!nw) { c->nomem = 1; return; }
        c->work = nw;
        c->cap_work = nc;
    }
    c->work[c->n_work++] = rva;
}

static void add_imm(ctx *c, uint32_t rva, uint32_t w, int reachable, uint8_t ilen, uint8_t imm_off, uint8_t imm_size) {
    qs_code_result *o = c->out;
    if (o->n_imms >= QS_CODE_MAX_IMM_HITS) { o->imm_budget_hit = 1; return; }
    if (o->n_imms == o->cap_imms) {
        uint32_t nc = o->cap_imms ? o->cap_imms * 2 : 64;
        qs_code_imm *ni = (qs_code_imm *)realloc(o->imms, (size_t)nc * sizeof *ni);
        if (!ni) { c->nomem = 1; return; }
        o->imms = ni;
        o->cap_imms = nc;
    }
    o->imms[o->n_imms++] = (qs_code_imm){rva, w, (uint8_t)reachable, ilen, imm_off, imm_size};
}

static void check_imm(ctx *c, const qs_x86_job *j, const uint8_t *base, uint32_t off, uint32_t rva, int reachable) {
    const qs_code_limits *l = c->lim;
    if (!l->imm_watch || !l->n_imm_watch || j->rel_size || (j->imm_size != 4 && j->imm_size != 8)) return;
    uint64_t v = 0;
    for (uint32_t k = 0; k < j->imm_size; k++) v |= (uint64_t)base[off + j->imm_off + k] << (8 * k);
    for (uint32_t w = 0; w < l->n_imm_watch && w < 64; w++) {
        if (l->imm_watch[w] != v) continue;
        add_imm(c, rva, w, reachable, j->ilen, j->imm_off, j->imm_size);
        return;
    }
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

static int va_to_rva(const qs_pe *pe, uint64_t va, uint32_t *rva) {
    if (va < pe->image_base || va - pe->image_base >= pe->size_of_image) return 0;
    *rva = (uint32_t)(va - pe->image_base);
    return 1;
}

static uint32_t rl_lower(const ctx *c, uint32_t slot) { /* first index with rl[i].slot >= slot */
    uint32_t lo = 0, hi = c->n_rl;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (c->rl[mid].slot < slot) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int push_u32(uint32_t **v, uint32_t *n, uint32_t *cap, uint32_t x) {
    if (*n == *cap) {
        uint32_t nc = *cap ? *cap * 2 : 256;
        uint32_t *nv = (uint32_t *)realloc(*v, (size_t)nc * sizeof *nv);
        if (!nv) return 0;
        *v = nv;
        *cap = nc;
    }
    (*v)[(*n)++] = x;
    return 1;
}

static int in_some_section(const qs_pe *pe, uint32_t rva) {
    for (uint32_t i = 0; i < pe->num_sections; i++)
        if (rva >= pe->sections[i].va && rva - pe->sections[i].va < pe->sections[i].vext) return 1;
    return 0;
}

/* 32-bit: the references of one decoded instruction, its import slot and its switch table */
static void operands32(ctx *c, const qs_x86_job *j, const uint8_t *ins, uint32_t rva, int reachable) {
    uint32_t t = 0, disp_t = 0;
    int have_disp = 0;
    int abs_ok = j->disp_off && va_to_rva(c->pe, (uint32_t)j->disp, &t);
    if (!c->out->relocs_stripped) {
        for (uint32_t i = rl_lower(c, rva); i < c->n_rl && c->rl[i].slot < rva + j->ilen; i++) {
            uint32_t at = c->rl[i].slot - rva;
            add_ref(c, c->rl[i].target, rva, QS_CREF_CODE_RIP, (uint8_t)reachable, j->ilen);
            if (j->disp_off && at == j->disp_off) have_disp = 1, disp_t = c->rl[i].target;
            else if (j->imm_off && at == j->imm_off && !j->rel_size &&
                     !push_u32(&c->imm_ptr, &c->n_imm_ptr, &c->cap_imm_ptr, c->rl[i].target))
                c->nomem = 1;
        }
    } else {
        if (abs_ok && in_some_section(c->pe, t)) {
            add_ref(c, t, rva, QS_CREF_CODE_RIP, (uint8_t)reachable, j->ilen);
            have_disp = 1, disp_t = t;
        }
        if (j->imm_size == 4 && !j->rel_size && va_to_rva(c->pe, rd32(ins + j->imm_off), &t) && in_some_section(c->pe, t)) {
            add_ref(c, t, rva, QS_CREF_CODE_RIP, (uint8_t)reachable, j->ilen);
            if (!push_u32(&c->imm_ptr, &c->n_imm_ptr, &c->cap_imm_ptr, t)) c->nomem = 1;
        }
    }
    if ((j->kind != QS_X86_K_CALL_IND && j->kind != QS_X86_K_JMP_IND) || !have_disp) return;
    if (j->flags & QS_X86_F_ABS32) {
        add_call(c, rva, disp_t, j->kind == QS_X86_K_CALL_IND ? QS_CCALL_CALL_MEM : QS_CCALL_JMP_MEM, reachable);
    } else if (j->kind == QS_X86_K_JMP_IND) {
        if (c->n_tabs == c->cap_tabs) {
            uint32_t nc = c->cap_tabs ? c->cap_tabs * 2 : 128;
            tab32 *nt = (tab32 *)realloc(c->tabs, (size_t)nc * sizeof *nt);
            if (!nt) { c->nomem = 1; return; }
            c->tabs = nt;
            c->cap_tabs = nc;
        }
        c->tabs[c->n_tabs++] = (tab32){disp_t};
        uint32_t i = c->out->relocs_stripped ? c->n_rl : rl_lower(c, disp_t);
        if (i < c->n_rl && c->rl[i].slot == disp_t) c->rl[i].tab_start = 1;
    }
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
            check_imm(c, &j, base, off, rva, reachable);
            uint64_t next = (uint64_t)rva + j.ilen;
            if (j.flags & QS_X86_F_RIPREL) {
                int64_t t = (int64_t)next + j.disp;
                if (t >= 0 && (uint64_t)t < c->pe->size_of_image)
                    add_ref(c, (uint32_t)t, rva, QS_CREF_CODE_RIP, (uint8_t)reachable, j.ilen);
            }
            /* rel16 (32-bit code with a 66 prefix) cuts the target to 16 bits: not followed */
            int64_t tgt = j.rel_size == 2 ? -1 : (int64_t)next + j.rel;
            if (c->lim->find_bignum && qs_bn_add(&o->bn, &j, base + off, rva, tgt, c->is32, reachable) != QS_RC_OK) c->nomem = 1;
            int64_t back = (j.kind == QS_X86_K_JCC || j.kind == QS_X86_K_JMP) && tgt >= 0 && tgt < rva ? tgt : -1;
            if (c->lim->find_bignum && qs_rp_add(&o->rp, base + off, j.ilen, rva, back, c->is32, reachable) != QS_RC_OK) c->nomem = 1;
            if (c->is32) operands32(c, &j, base + off, rva, reachable);
            int stop = 0;
            if ((j.kind == QS_X86_K_CALL || j.kind == QS_X86_K_JMP) && tgt >= 0 && tgt <= 0xFFFFFFFFll)
                add_call(c, rva, (uint32_t)tgt, j.kind == QS_X86_K_CALL ? QS_CCALL_CALL : QS_CCALL_JMP, reachable);
            if ((j.kind == QS_X86_K_CALL_IND || j.kind == QS_X86_K_JMP_IND) && (j.flags & QS_X86_F_RIPREL)) {
                int64_t slot = (int64_t)next + j.disp;
                if (slot >= 0 && (uint64_t)slot < c->pe->size_of_image)
                    add_call(c, rva, (uint32_t)slot, j.kind == QS_X86_K_CALL_IND ? QS_CCALL_CALL_MEM : QS_CCALL_JMP_MEM,
                             reachable);
            }
            switch (j.kind) {
            case QS_X86_K_JMP: stop = 1; /* fall into the target push */
            /* fallthrough */
            case QS_X86_K_JCC:
            case QS_X86_K_CALL:
                if (tgt >= 0 && tgt <= 0xFFFFFFFFll) push_work(c, (uint32_t)tgt), add_edge(c, rva, (uint32_t)tgt);
                break;
            case QS_X86_K_JMP_IND:
                o->indirect++;
                stop = 1;
                if (reachable) {
                    if (c->n_ind == c->cap_ind) {
                        uint32_t nc = c->cap_ind ? c->cap_ind * 2 : 256;
                        uint32_t *ni = (uint32_t *)realloc(c->ind, (size_t)nc * sizeof *ni);
                        if (!ni) { c->nomem = 1; break; }
                        c->ind = ni;
                        c->cap_ind = nc;
                    }
                    c->ind[c->n_ind++] = rva;
                }
                break;
            case QS_X86_K_CALL_IND: o->indirect++; break;
            case QS_X86_K_RET:
            case QS_X86_K_STOP: stop = 1; break;
            default: break;
            }
            if (stop && s->ends) bit_set(s->ends, off + j.ilen - 1u);
            if (stop || next > 0xFFFFFFFFull) break;
            rva = (uint32_t)next;
        }
    }
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

/* A function, for jump tables, is every .pdata fragment that resolves to one primary entry
 * (/O2 splits functions into chained fragments; case blocks can sit in any of them). */
typedef struct frag {
    uint32_t b, e, prim; /* fragment [b, e) and its primary function's begin */
} frag;

static int frag_cmp(const void *a, const void *b) {
    const frag *x = (const frag *)a, *y = (const frag *)b;
    return x->b < y->b ? -1 : x->b > y->b;
}

/* the fragment holding rva, or NULL (f sorted by b; fragments do not overlap in valid files,
 * and for overlapping hostile ones this returns the last fragment starting at or before rva) */
static const frag *frag_of(const frag *f, uint32_t n, uint32_t rva) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (f[mid].b <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    return rva < f[lo - 1].e ? &f[lo - 1] : NULL;
}

static int in_sorted(const uint32_t *v, uint32_t n, uint32_t x) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (v[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && v[lo] == x;
}

/* SPEC D27: decoded bytes per file bin; a file byte mapped by several executable sections counts
   once (it is skipped in section i if an earlier section j < i maps it and covers it) */
static void heat_decoded(const ctx *c) {
    const qs_code_limits *l = c->lim;
    for (uint32_t i = 0; i < c->nxs; i++) {
        const exec_sec *s = &c->xs[i];
        int overlap = 0;
        for (uint32_t j = 0; j < i; j++)
            if (c->xs[j].file_lo < s->file_lo + s->backed && s->file_lo < c->xs[j].file_lo + c->xs[j].backed) overlap = 1;
        for (uint32_t off = 0; off < s->backed; off++) {
            if (!(off & 7u) && s->covered[off >> 3] == 0) { off += 7; continue; }
            if (!bit_get(s->covered, off)) continue;
            uint64_t fo = s->file_lo + off;
            int dup = 0;
            for (uint32_t j = 0; overlap && j < i && !dup; j++) {
                const exec_sec *t = &c->xs[j];
                dup = fo >= t->file_lo && fo < t->file_lo + t->backed && bit_get(t->covered, (uint32_t)(fo - t->file_lo));
            }
            uint64_t b = fo / l->heat_bin_size;
            if (!dup && b < l->heat_bins) l->heat_decoded[b]++;
        }
    }
}

static int uncovered4(const exec_sec *s, uint32_t off) {
    for (uint32_t k = 0; k < 4; k++)
        if (bit_get(s->covered, off + k)) return 0;
    return 1;
}

/* One round of jump-table discovery. For each fragment, the bytes from its start up to the
 * next fragment's start (a table may follow the code, past the fragment's end) are searched for
 * runs of >= QS_CODE_JT_MIN 4-byte-aligned values, in bytes no decoded instruction covers, each
 * an RVA inside a fragment of the SAME primary function, none inside the run itself and none in
 * the middle of a decoded instruction. Targets of functions holding an indirect JMP decoded from
 * an entry root (reach_prim, sorted) go to c->work; the others to *other. Fragments are sorted
 * by start and no byte is searched twice in a round (overlapping fragments, possible only in a
 * hostile file, would otherwise cost entries x bytes). */
static void jump_tables(ctx *c, const frag *fr, uint32_t nf, const uint32_t *reach_prim, uint32_t n_reach,
                        uint32_t **other, uint32_t *n_other, uint32_t *cap_other) {
    uint64_t done = 0; /* RVAs below this were already searched this round */
    for (uint32_t i = 0; i < nf && !c->nomem; i++) {
        uint32_t b = fr[i].b, prim = fr[i].prim;
        exec_sec *s = sec_of(c, b);
        if (!s) continue;
        uint64_t sec_end = (uint64_t)s->va + s->backed, lim = fr[i].e;
        if (i + 1 < nf && fr[i + 1].b > lim) lim = fr[i + 1].b; /* include the gap after the code */
        if (i + 1 == nf || fr[i + 1].b <= fr[i].e) lim = fr[i].e;
        if (lim > sec_end) lim = sec_end;
        uint64_t from = b > done ? b : done;
        if (lim <= from) continue;
        done = lim;
        const uint8_t *base = c->f.ptr + s->file_lo;
        uint32_t off = (uint32_t)((from - s->va) + 3u) & ~3u, end_off = (uint32_t)(lim - s->va);
        while (off + 4 <= end_off) {
            uint32_t n = 0;
            while (off + 4 * (n + 1) <= end_off && uncovered4(s, off + 4 * n)) {
                uint32_t t = rd32(base + off + 4 * n);
                const frag *tf = frag_of(fr, nf, t);
                if (!tf || tf->prim != prim || !sec_of(c, t)) break;
                n++;
            }
            if (n < QS_CODE_JT_MIN) { off += 4; continue; }
            uint32_t run_lo = s->va + off, run_hi = run_lo + 4 * n;
            int ok = 1;
            uint32_t fresh = 0; /* targets not decoded yet: a table seen in an earlier round has none */
            for (uint32_t k = 0; k < n && ok; k++) {
                uint32_t t = rd32(base + off + 4 * k);
                exec_sec *ts = sec_of(c, t);
                uint32_t to = t - ts->va;
                if (t >= run_lo && t < run_hi) ok = 0;                                 /* into the table */
                else if (bit_get(ts->covered, to) && !bit_get(ts->seen, to)) ok = 0;   /* mid-instruction */
                else if (!bit_get(ts->seen, to)) fresh++;
            }
            if (ok && fresh && c->out->jump_tables >= QS_CODE_JT_MAX) {
                c->out->budget_hit = 1;
                return;
            }
            if (ok && fresh) {
                int reach = in_sorted(reach_prim, n_reach, prim);
                if (c->out->jump_tables % 256 == 0) {
                    uint32_t *nt = (uint32_t *)realloc(c->out->table_rva, ((size_t)c->out->jump_tables + 256) * sizeof *nt);
                    if (!nt) { c->nomem = 1; return; }
                    c->out->table_rva = nt;
                }
                c->out->table_rva[c->out->jump_tables++] = run_lo;
                for (uint32_t k = 0; k < n; k++) {
                    uint32_t t = rd32(base + off + 4 * k);
                    exec_sec *ts = sec_of(c, t);
                    if (bit_get(ts->seen, t - ts->va)) continue; /* already decoded */
                    c->out->jump_targets++;
                    if (reach) {
                        push_work(c, t), mark_entry(c, t);
                    } else {
                        if (*n_other == *cap_other) {
                            uint32_t nc = *cap_other ? *cap_other * 2 : 256;
                            uint32_t *no = (uint32_t *)realloc(*other, (size_t)nc * sizeof *no);
                            if (!no) { c->nomem = 1; return; }
                            *other = no;
                            *cap_other = nc;
                        }
                        (*other)[(*n_other)++] = t;
                    }
                }
            }
            off += 4 * n; /* past the run (a rejected run is not re-read entry by entry) */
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

static int read_u32(ctx *c, uint32_t rva, uint64_t *v) {
    uint64_t off;
    if (qs_pe_rva_span(c->pe, rva, 4, &off) != QS_RC_OK) return 0;
    *v = rd32(c->f.ptr + off);
    return 1;
}

static void tls_roots(ctx *c) {
    const qs_pe *pe = c->pe;
    if (pe->num_dirs <= DIR_TLS || pe->dirs[DIR_TLS].va == 0) return;
    uint64_t cb_va;
    uint32_t arr;
    uint32_t w = c->is32 ? 4u : 8u, at = c->is32 ? 12u : 24u;
    int (*rd)(ctx *, uint32_t, uint64_t *) = c->is32 ? read_u32 : read_u64;
    if (pe->dirs[DIR_TLS].va > 0xFFFFFFFFu - at) return;
    if (!rd(c, pe->dirs[DIR_TLS].va + at, &cb_va) || !va_to_rva(pe, cb_va, &arr)) return;
    for (uint32_t k = 0; k < MAX_TLS_CALLBACKS; k++) {
        uint64_t v;
        uint32_t r;
        if (arr > 0xFFFFFFFFu - w * (k + 1)) return;
        if (!rd(c, arr + w * k, &v) || v == 0) return;
        if (va_to_rva(pe, v, &r)) push_work(c, r), mark_entry(c, r), add_root(c, r, QS_CROOT_TLS), c->out->roots_entry++;
    }
}

static void relocations(ctx *c) {
    const qs_pe *pe = c->pe;
    qs_code_result *o = c->out;
    if (pe->num_dirs <= DIR_BASERELOC || pe->dirs[DIR_BASERELOC].va == 0 || pe->dirs[DIR_BASERELOC].size == 0) {
        o->reloc_status = QS_TBL_ABSENT;
        return;
    }
    uint32_t rva = pe->dirs[DIR_BASERELOC].va, left = pe->dirs[DIR_BASERELOC].size, cap_rl = 0;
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
            if (type != (c->is32 ? REL_HIGHLOW : REL_DIR64)) { o->relocs_other++; continue; }
            if (o->relocs_dir64 >= c->lim->max_relocs) { o->reloc_status = QS_TBL_PARTIAL; return; }
            o->relocs_dir64++;
            uint64_t v;
            uint32_t t;
            if (c->is32) {
                if (slot < page || !read_u32(c, slot, &v) || !va_to_rva(pe, v, &t)) continue;
                if (c->n_rl == cap_rl) {
                    uint32_t nc = cap_rl ? cap_rl * 2 : 4096;
                    rel32 *nr = (rel32 *)realloc(c->rl, (size_t)nc * sizeof *nr);
                    if (!nr) { c->nomem = 1; return; }
                    c->rl = nr;
                    cap_rl = nc;
                }
                c->rl[c->n_rl++] = (rel32){slot, t, 0, 0};
                continue;
            }
            if (slot >= page && read_u64(c, slot, &v) && va_to_rva(pe, v, &t))
                add_ref(c, t, slot, QS_CREF_DATA_PTR, 0, 0);
            if (c->nomem || o->budget_hit) return;
        }
        rva += bsz;
        left -= bsz;
    }
}

/* ---- 32-bit images (SPEC D32) ---- */
static int rel32_cmp(const void *a, const void *b) {
    const rel32 *x = (const rel32 *)a, *y = (const rel32 *)b;
    return x->slot < y->slot ? -1 : x->slot > y->slot;
}

/* Queues the targets of every switch table found since the last call. A table is the
 * run of code pointers from the address its JMP indexes to the next table's start: relocated slots,
 * or without relocations any addresses inside executable sections. */
static int tables32(ctx *c) {
    qs_code_result *o = c->out;
    int found = 0;
    for (; c->next_tab < c->n_tabs && !c->nomem; c->next_tab++) {
        const tab32 *tb = &c->tabs[c->next_tab];
        uint32_t ri = o->relocs_stripped ? 0 : rl_lower(c, tb->rva), n = 0;
        for (uint64_t a = tb->rva; a + 4 <= UINT64_C(0x100000000); a += 4, n++) {
            uint32_t t;
            uint64_t v;
            if (o->relocs_stripped) {
                if (!read_u32(c, (uint32_t)a, &v) || !va_to_rva(c->pe, v, &t)) break;
            } else {
                if (ri + n >= c->n_rl || c->rl[ri + n].slot != a || (n && c->rl[ri + n].tab_start)) break;
                t = c->rl[ri + n].target;
            }
            exec_sec *ts = sec_of(c, t);
            if (!ts) break;
            if (o->relocs_stripped) bit_set(ts->label, t - ts->va);
            else c->rl[ri + n].in_table = 1;
            if (bit_get(ts->seen, t - ts->va)) continue;
            o->jump_targets++;
            found = 1;
            push_work(c, t), mark_entry(c, t);
        }
        if (n && o->jump_tables < QS_CODE_JT_MAX) {
            if (o->jump_tables % 256 == 0) {
                uint32_t *nt = (uint32_t *)realloc(o->table_rva, ((size_t)o->jump_tables + 256) * sizeof *nt);
                if (!nt) { c->nomem = 1; break; }
                o->table_rva = nt;
            }
            o->table_rva[o->jump_tables++] = tb->rva;
        }
    }
    return found;
}

/* SPEC D69: decode, then go on at the code addresses the new instructions name, until there are no more */
static void descend_addresses(ctx *c, int reachable) {
    qs_code_result *o = c->out;
    uint32_t k = o->n_refs;
    do {
        descend(c, reachable);
        for (; k < o->n_refs && !c->nomem; k++) {
            const exec_sec *s = sec_of(c, o->refs[k].target_rva);
            if (s && !bit_get(s->covered, o->refs[k].target_rva - s->va)) push_work(c, o->refs[k].target_rva), mark_entry(c, o->refs[k].target_rva);
        }
    } while (c->n_work && !c->nomem && !o->budget_hit);
}

static void sweep(ctx *c, const qs_pe_pdata *pd) {
    for (uint32_t i = 0; i < pd->n && !c->nomem && !c->out->budget_hit; i++) {
        const exec_sec *s = sec_of(c, pd->v[i].begin);
        if (!s) continue;
        uint32_t o = pd->v[i].begin - s->va, end = pd->v[i].end - s->va;
        if (end > s->backed) end = s->backed;
        for (; o < end; o++) {
            if (bit_get(s->covered, o)) continue;
            push_work(c, s->va + o), mark_entry(c, s->va + o);
            descend_addresses(c, 0);
            if (!bit_get(s->covered, o)) break; /* not an instruction: data, or a wrong range */
        }
    }
}

static void descend32(ctx *c, int reachable) {
    do descend(c, reachable);
    while (!c->nomem && !c->out->budget_hit && tables32(c));
}

/* can a function start at off? Decoded code before it must end there (JMP, RET, INT3) or be padding;
 * bytes nothing decoded must look like padding or a RET */
static int after_function_end(const ctx *c, const exec_sec *s, uint32_t off) {
    if (off == 0) return 1;
    const uint8_t *p = c->f.ptr + s->file_lo + off;
    if (bit_get(s->covered, off - 1)) return bit_get(s->ends, off - 1) || p[-1] == 0x90;
    return p[-1] == 0xCC || p[-1] == 0x90 || p[-1] == 0xC3 || (off >= 3 && p[-3] == 0xC2);
}

/* A pointer to executable bytes: queue it if it can be a function or label start. It is not if the
 * target is itself a relocated slot (a table) or lies in the middle of a decoded instruction. */
static int code_pointer32(ctx *c, uint32_t t) {
    exec_sec *s = sec_of(c, t);
    if (!s) return 0;
    uint32_t off = t - s->va, i = rl_lower(c, t);
    if (i < c->n_rl && c->rl[i].slot == t) return 0;
    if (bit_get(s->label, off)) return 0;
    int seen = bit_get(s->seen, off), strict = after_function_end(c, s, off);
    if (!seen && bit_get(s->covered, off)) return 0;
    if (!strict && (seen || !bit_get(s->covered, off - 1))) return 0;
    if (strict && !push_u32(&c->out->code_ptrs, &c->out->n_code_ptrs, &c->out->cap_code_ptrs, t)) c->nomem = 1;
    if (seen) return 0;
    c->out->roots_pdata++; /* roots that do not come from the entry side */
    push_work(c, t), mark_entry(c, t);
    return 1;
}

static int slot_covered(ctx *c, uint32_t slot) {
    exec_sec *s = sec_of(c, slot);
    return s && bit_get(s->covered, slot - s->va);
}

/* No relocation table: aligned words of non-executable sections whose value is an address of
 * executable bytes are taken as possible function pointers. Only code is found this way (and only
 * where a function can start, code_pointer32); no reference is ever reported from such a word. */
#define GUESSES32_MAX (1u << 20)
static void guess_pointers32(ctx *c) {
    const qs_pe *pe = c->pe;
    for (uint32_t i = 0; i < pe->num_sections && !c->nomem; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (s->characteristics & SCN_EXEC) continue;
        for (uint64_t k = 0; k + 4 <= s->backed && c->n_imm_ptr < GUESSES32_MAX; k += 4) {
            uint32_t t;
            if (!va_to_rva(pe, rd32(c->f.ptr + s->file_lo + k), &t) || !sec_of(c, t)) continue;
            if (!push_u32(&c->imm_ptr, &c->n_imm_ptr, &c->cap_imm_ptr, t)) { c->nomem = 1; return; }
        }
    }
}

#define ROUNDS32 8u
static void analyze32(ctx *c) {
    qs_code_result *o = c->out;
    descend32(c, 1);
    if (o->relocs_stripped) guess_pointers32(c);
    /* code no entry root reaches: pointers in data first, then pointers in executable sections
       (tables and constants that the linker merged into .text), until nothing new is decoded */
    for (uint32_t phase = 0; phase < 2; phase++)
        for (uint32_t round = 0; round < ROUNDS32 && !c->nomem && !o->budget_hit; round++) {
            uint64_t before = o->insns;
            o->n_code_ptrs = 0; /* rebuilt every round: the last one sees the final decoding */
            for (uint32_t i = 0; i < c->n_imm_ptr && !c->nomem; i++) {
                int queued = code_pointer32(c, c->imm_ptr[i]);
                if (queued) descend32(c, 0); /* at once: the next pointer may lie in what this decodes */
            }
            for (uint32_t i = 0; i < c->n_rl && !c->nomem && !o->budget_hit; i++) {
                const rel32 *r = &c->rl[i];
                if (r->in_table || (phase == 0 && sec_of(c, r->slot)) || slot_covered(c, r->slot)) continue;
                if (code_pointer32(c, r->target)) descend32(c, 0);
            }
            if (o->insns == before) break;
        }
    if (o->n_code_ptrs > 1) {
        qsort(o->code_ptrs, o->n_code_ptrs, sizeof *o->code_ptrs, u32_cmp);
        uint32_t m = 0;
        for (uint32_t i = 0; i < o->n_code_ptrs; i++)
            if (!m || o->code_ptrs[m - 1] != o->code_ptrs[i]) o->code_ptrs[m++] = o->code_ptrs[i];
        o->n_code_ptrs = m;
    }
    for (uint32_t i = 0; i < c->n_rl && !c->nomem && !o->budget_hit; i++)
        if (!slot_covered(c, c->rl[i].slot)) add_ref(c, c->rl[i].target, c->rl[i].slot, QS_CREF_DATA_PTR, 0, 0);
}

/* ---- arguments of watched calls (SPEC D42) ---- */
static int df_cmp(const void *a, const void *b) {
    uint32_t x = ((const qs_df_call *)a)->rva, y = ((const qs_df_call *)b)->rva;
    if (x == y) return (int)((const qs_df_call *)a)->alt - (int)((const qs_df_call *)b)->alt;
    return x < y ? -1 : 1;
}
static int edge_cmp(const void *a, const void *b) {
    const edge *x = (const edge *)a, *y = (const edge *)b;
    if (x->to != y->to) return x->to < y->to ? -1 : 1;
    return x->from < y->from ? -1 : x->from > y->from;
}
static int thunk_cmp(const void *a, const void *b) {
    uint32_t x = ((const qs_df_import *)a)->slot_rva, y = ((const qs_df_import *)b)->slot_rva;
    return x < y ? -1 : x > y;
}

static int decode_at(const ctx *c, const exec_sec *s, uint32_t off, qs_x86_job *j) {
    memset(j, 0, sizeof *j);
    j->p = c->f.ptr + s->file_lo, j->len = s->backed, j->pos = off;
    return c->decode(j) == QS_X86_OK;
}

/* Length of the one decoded instruction that ends at off and falls through; 0 = none, -1 = not clear. */
static int before(const ctx *c, const exec_sec *s, uint32_t off) {
    qs_x86_job j;
    int found = 0;
    for (uint32_t l = 1; l <= 15 && l <= off; l++) {
        if (!bit_get(s->seen, off - l) || !decode_at(c, s, off - l, &j) || j.ilen != l) continue;
        if (found) return -1;
        found = j.kind == QS_X86_K_JMP || j.kind == QS_X86_K_JMP_IND || j.kind == QS_X86_K_RET || j.kind == QS_X86_K_STOP ? 16 : (int)l;
    }
    return found == 16 ? 0 : found;
}

static const struct open_call *open_at(const ctx *c, uint32_t rva) {
    uint32_t lo = 0, hi = c->n_open;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (c->open[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < c->n_open && c->open[lo].rva == rva ? &c->open[lo] : NULL;
}

/* ---- what a function does with its frame (SPEC D87) ----
 * The function is every instruction connected by falling through and direct jumps. It must have one entry, and the
 * tracker must know RSP (64-bit) or RBP (32-bit) as entry + constant at the end of every run. An address inside the
 * frame that lands in another register or in memory, or that gets an unknown index, is noted, and passed on to every run
 * that can follow, until nothing changes: from the lowest such address on, the frame may be written through pointers.
 * What is below it is written only by the function's own instructions. */
#define FRAME_INSNS 6000u
#define FRAME_MAP (1u << 17)
#define FRAMES_MAX 8192u
static struct frame_at *frame_slot(ctx *c, uint32_t rva) {
    uint32_t h = (rva * 2654435761u) >> 15;
    while (c->fr_map[h].rva && c->fr_map[h].rva != rva) h = (h + 1) & (FRAME_MAP - 1);
    return &c->fr_map[h];
}
static uint32_t first_edge(const ctx *c, uint32_t to) {
    uint32_t lo = 0, hi = c->n_edge;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (c->edge[mid].to < to) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}
/* a direct call goes to rva */
static int is_called(ctx *c, uint32_t rva) {
    qs_x86_job j;
    for (uint32_t e = first_edge(c, rva), n = 0; e < c->n_edge && c->edge[e].to == rva; e++, n++) {
        const exec_sec *s = sec_of(c, c->edge[e].from);
        if (n == 64) return 1;
        if (s && decode_at(c, s, c->edge[e].from - s->va, &j) && j.kind == QS_X86_K_CALL) return 1;
    }
    return 0;
}

/* Collects the function around rva into v (n of them) and *entry; 0: not one clear function. */
static int function_of(ctx *c, uint32_t rva, uint32_t idx, uint32_t *v, uint32_t *n, uint32_t *entry) {
    uint32_t next = 0, roots = 0;
    int ok = 1;
#define VISIT(a) do { struct frame_at *q_ = frame_slot(c, a); \
        if (q_->rva) { if (q_->frame != idx) ok = 0; } \
        else if (*n == FRAME_INSNS) ok = 0; \
        else q_->rva = (a), q_->frame = idx, q_->esc[0] = q_->esc[1] = INT64_MAX, c->n_fr_map++, v[(*n)++] = (a); } while (0)
    *n = 0;
    VISIT(rva);
    while (ok && next < *n) {
        const uint32_t a = v[next++];
        exec_sec *s = sec_of(c, a);
        qs_x86_job j;
        if (!s || !a || !bit_get(s->seen, a - s->va) || c->df_steps == 0 || !decode_at(c, s, a - s->va, &j)) return 0;
        c->df_steps--;
        const uint32_t after = a + j.ilen;
        if (j.kind == QS_X86_K_JMP || j.kind == QS_X86_K_JCC) {
            const uint32_t t = after + (uint32_t)j.rel;
            if (!is_called(c, t)) VISIT(t); /* else a tail call */
        }
        if (j.kind != QS_X86_K_JMP && j.kind != QS_X86_K_JMP_IND && j.kind != QS_X86_K_RET && j.kind != QS_X86_K_STOP && !is_called(c, after)) VISIT(after);
        if (is_called(c, a)) { roots++, *entry = a; continue; }
        const int l = before(c, s, a - s->va);
        if (l < 0) return 0;
        uint32_t ways = l > 0;
        if (l > 0) VISIT(a - (uint32_t)l);
        for (uint32_t e = first_edge(c, a); ok && e < c->n_edge && c->edge[e].to == a; e++, ways++) VISIT(c->edge[e].from);
        if (!ways) roots++, *entry = a;
        else if (bit_get(s->entry, a - s->va)) return 0; /* also entered from an unknown place */
    }
#undef VISIT
    return ok && roots == 1;
}

static int old_rsp(const qs_df_frame *w, qs_df_val x) { return (x.base == 1 || x.base == 12) && (w->alias >> (x.base - 1) & 1) && (int64_t)x.v < 0; }

/* the ways to `to` carry esc; 1: that is new there */
static int frame_pass(ctx *c, uint32_t to, const int64_t esc[2]) {
    struct frame_at *q = frame_slot(c, to);
    int new_ = 0;
    for (int i = 0; q->rva && i < 2; i++)
        if (esc[i] < q->esc[i]) q->esc[i] = esc[i], new_ = 1;
    return new_;
}

/* Steps the run that starts at `at`; 0: the frame is not understood; 2: something new for another run. The entry's run
 * sets w->sp, w->bp (first: they are not set yet). */
static int frame_run(ctx *c, uint32_t at, qs_df_frame *w, int first) {
    exec_sec *s = sec_of(c, at);
    const int entry = at == w->entry;
    int res = 1;
    qs_df d;
    qs_df_init(&d, c->is32, c->f, c->pe);
    qs_df_set_frame(&d, w, entry, frame_slot(c, at)->esc);
    const qs_df_val *sp = &d.r[4], *bp = &d.r[5];
    const int64_t so = entry ? 0 : w->sp;
    for (uint32_t off = at - s->va;;) {
        qs_x86_job j;
        if (c->df_steps == 0 || !decode_at(c, s, off, &j)) return 0;
        c->df_steps--;
        const uint32_t to = s->va + off + j.ilen;
        const int jumps = j.kind == QS_X86_K_JMP || j.kind == QS_X86_K_JCC, gone = jumps && is_called(c, to + (uint32_t)j.rel);
        if (j.kind == QS_X86_K_RET || j.kind == QS_X86_K_STOP) return res;
        if (j.kind == QS_X86_K_JMP_IND || (j.kind == QS_X86_K_JMP && gone)) { /* a tail call has taken its frame down; a switch has not */
            if (c->is32 ? (entry ? bp->base == 6 && !bp->v : bp->base != 6) : sp->base == 5 && (int64_t)sp->v + so == 0) return res;
            return 0;
        }
        if (!jumps) {
            const qs_df_val was = *bp;
            const uint8_t *ins = c->f.ptr + s->file_lo + off;
            qs_df_step(&d, &j, ins, c->pe->image_base + to);
            if (!c->is32 && sp->base != 5) return 0;
            if (!entry && (c->is32 || w->has_bp) && (was.base != bp->base || was.v != bp->v) && ins[0] != 0x5D && ins[0] != 0xC9) return 0; /* RBP is only given back */
            if (!entry && w->alias) { /* below the entry's RSP through a register that held it */
                for (uint32_t i = 0; i < d.nm; i++)
                    if (old_rsp(w, d.m[i].at)) return 0;
                for (uint32_t i = 0; i < 16; i++)
                    if (old_rsp(w, d.r[i])) return 0;
            }
        }
        const int on = bit_get(s->leader, off + j.ilen) || j.kind == QS_X86_K_JMP; /* the run ends */
        if (on || j.kind == QS_X86_K_JCC) { /* the next run counts on the same registers */
            const int64_t b = c->is32 ? (int32_t)(uint32_t)bp->v : (int64_t)bp->v;
            if (first) {
                w->sp = (int64_t)sp->v, w->bp = b, w->has_bp = bp->base == 5, first = 0;
                if (c->is32 && !w->has_bp) return 0;
                for (uint32_t i = 0; i < 16; i++)
                    if (i != 4 && i != 5 && d.r[i].base == 5 && d.r[i].v == 0) {
                        if (i != 0 && i != 11) return 0;
                        w->alias |= (uint16_t)(1u << i);
                    }
            }
            if (!c->is32 && (int64_t)sp->v + so != w->sp) return 0;
            if (c->is32 && !entry ? bp->base != 6 || bp->v : w->has_bp && (bp->base != 5 || b + (c->is32 ? 0 : so) != w->bp)) return 0;
            if (jumps && !gone && frame_pass(c, to + (uint32_t)j.rel, d.fr.esc)) res = 2;
            if (j.kind != QS_X86_K_JMP && on && frame_pass(c, to, d.fr.esc)) res = 2;
        }
        if (on) return res;
        off += j.ilen;
    }
}

static const qs_df_frame *frame_of(ctx *c, uint32_t rva) {
    if (c->edges_lost) return NULL;
    if (!c->fr_map) {
        c->fr_map = (struct frame_at *)calloc(FRAME_MAP, sizeof *c->fr_map);
        c->frames = (qs_df_frame *)malloc(FRAMES_MAX * sizeof *c->frames);
        if (!c->fr_map || !c->frames) { c->nomem = 1; return NULL; }
    }
    struct frame_at *q = frame_slot(c, rva);
    if (q->rva) return &c->frames[q->frame];
    if (c->n_frames == FRAMES_MAX || c->n_fr_map + FRAME_INSNS > FRAME_MAP / 2) { /* start again */
        memset(c->fr_map, 0, FRAME_MAP * sizeof *c->fr_map);
        c->n_fr_map = c->n_frames = 0;
    }
    uint32_t *v = (uint32_t *)malloc(FRAME_INSNS * sizeof *v), n = 0;
    if (!v) { c->nomem = 1; return NULL; }
    const uint32_t idx = c->n_frames++;
    qs_df_frame w;
    memset(&w, 0, sizeof w);
    int ok = function_of(c, rva, idx, v, &n, &w.entry) && frame_run(c, w.entry, &w, 1);
    uint32_t runs = 0;
    for (uint32_t i = 0; ok && i < n; i++) /* v: the starts of runs only */
        if (v[i] == w.entry || bit_get(sec_of(c, v[i])->leader, v[i] - sec_of(c, v[i])->va)) v[runs++] = v[i];
    for (int again = 1, round = 0; ok && again; round++) {
        again = 0;
        for (uint32_t i = 0; ok && i < runs; i++) {
            const int got = frame_run(c, v[i], &w, 0);
            if (!got || round == 40) ok = 0;
            again |= got == 2;
        }
    }
    free(v);
    w.ok = (uint8_t)ok;
    c->frames[idx] = w;
    return &c->frames[idx];
}

/* The state just before off, from the start of its straight run (*start). across: off itself may be entered
 * from elsewhere, look at the way that falls through. Returns the instructions followed, or -1. */
static int run_to(ctx *c, const exec_sec *s, uint32_t off, int across, qs_df *d, uint32_t *start) {
    uint8_t len[QS_DF_MAX_BACK];
    uint32_t at = off, n = 0;
    qs_x86_job j;
    while (n < QS_DF_MAX_BACK && ((across && n == 0) || !bit_get(s->leader, at))) {
        int l = before(c, s, at);
        if (l <= 0) break;
        len[n++] = (uint8_t)l;
        at -= (uint32_t)l;
    }
    int ran = (int)n;
    *start = at;
    qs_df_init(d, c->is32, c->f, c->pe);
    if (n) {
        const qs_df_frame *w = frame_of(c, s->va + at);
        if (w && w->ok && (w->entry == s->va + at || bit_get(s->leader, at))) qs_df_set_frame(d, w, w->entry == s->va + at, frame_slot(c, s->va + at)->esc);
    }
    while (n) {
        if (!decode_at(c, s, at, &j)) return -1;
        const int opens = (j.kind == QS_X86_K_CALL || j.kind == QS_X86_K_CALL_IND) && open_at(c, s->va + at);
        const qs_df_val var = opens ? qs_df_first_arg(d, 0) : (qs_df_val){0, 0};
        qs_df_step(d, &j, c->f.ptr + s->file_lo + at, c->pe->image_base + s->va + at + j.ilen);
        if (opens) qs_df_opened(d, var, s->va + at);
        else if (j.kind == QS_X86_K_CALL && j.rel_size) qs_df_returned(d, s->va + at + j.ilen + (uint32_t)j.rel);
        at += len[--n];
    }
    return ran;
}

/* SPEC D45: the constants that place `loc` can hold at `at`, over every way there */
#define DF_NODES 64u
#define DF_VALUES 6u
typedef struct df_set { uint64_t v[DF_VALUES]; uint8_t tag[DF_VALUES]; uint32_t n; int partial; } df_set; /* tag: 0 a constant, else 4 or 5 of qs_df_trace */
typedef struct df_node { uint32_t at, fn; qs_df_loc l; } df_node; /* fn: inside this called function (SPEC D81), 0 = none */

static void value_add(df_set *r, uint64_t v, uint8_t tag) {
    for (uint32_t i = 0; i < r->n; i++)
        if (r->v[i] == v && r->tag[i] == tag) return;
    if (r->n == DF_VALUES) r->partial = 1;
    else r->v[r->n] = v, r->tag[r->n++] = tag;
}

static void node_add(df_node *q, uint32_t *n, df_set *r, uint32_t at, uint32_t fn, const qs_df_loc *l) {
    for (uint32_t i = 0; i < *n; i++) /* a loop: what comes round it is covered by the other ways in */
        if (q[i].at == at && q[i].fn == fn && q[i].l.slot == l->slot && q[i].l.reg == l->reg && q[i].l.low == l->low && q[i].l.off == l->off &&
            q[i].l.add == l->add && q[i].l.size == l->size) return;
    if (*n == DF_NODES) r->partial = 1;
    else q[(*n)++] = (df_node){at, fn, *l};
}

/* The function at RVA fn: a node at each of its RETs. A jump to another function goes on there: what that one returns is returned. */
#define DF_FN_BLOCKS 256u
#define DF_FN_INSNS 4096u
static void returns_of(ctx *c, uint32_t fn, const qs_df_loc *l, df_node *q, uint32_t *n, df_set *r) {
    uint32_t block[DF_FN_BLOCKS], nb = 1, insns = 0, found = 0;
    block[0] = fn;
    for (uint32_t b = 0; b < nb; b++) {
        exec_sec *s = sec_of(c, block[b]);
        for (uint32_t at = block[b];;) {
            qs_x86_job j;
            if (!s || at - s->va >= s->backed || !bit_get(s->seen, at - s->va) || insns++ == DF_FN_INSNS || c->df_steps == 0 || !decode_at(c, s, at - s->va, &j)) {
                r->partial = 1;
                break;
            }
            c->df_steps--;
            if (j.kind == QS_X86_K_RET) { node_add(q, n, r, at, fn, l), found = 1; break; }
            if (j.kind == QS_X86_K_STOP) break;
            if (j.kind == QS_X86_K_JMP_IND) { r->partial = 1; break; }
            uint32_t to = at + j.ilen;
            if (j.kind == QS_X86_K_JMP || j.kind == QS_X86_K_JCC) {
                uint32_t t = to + (uint32_t)j.rel, k = 0;
                while (k < nb && block[k] != t) k++;
                if (k == nb && nb == DF_FN_BLOCKS) r->partial = 1;
                else if (k == nb) block[nb++] = t;
                if (j.kind == QS_X86_K_JMP) break;
            }
            uint32_t k = 0;
            while (k < nb && block[k] != to) k++;
            if (k < nb) break; /* goes on in a block of its own */
            at = to;
        }
    }
    if (!found) r->partial = 1;
}

/* what qs_df_trace said about a run that starts at `start` */
static void take(ctx *c, const qs_df *d, int got, uint64_t v, uint32_t start, uint32_t fn, const qs_df_loc *next, df_node *q, uint32_t *n, df_set *r, int depth) {
    if (got == 6) { /* one of two values (SPEC D87) */
        for (int half = 0; half < 2; half++) {
            qs_df_loc after;
            uint64_t x = 0;
            const int g = depth < 4 ? qs_df_trace_half(d, v, next, half, &x, &after) : 0;
            take(c, d, g, x, start, fn, &after, q, n, r, depth + 1);
        }
        return;
    }
    if (got == 1) value_add(r, v, 0);
    else if (got == 2) node_add(q, n, r, start, fn, next);
    else if (got == 3) returns_of(c, (uint32_t)v, next, q, n, r);
    else if (got) value_add(r, v, (uint8_t)got);
    else r->partial = 1;
}

static void follow(ctx *c, const qs_df *d0, int first, uint64_t first_v, uint32_t at, const qs_df_loc *loc, df_set *r) {
    df_node q[DF_NODES];
    uint32_t n = 0;
    memset(r, 0, sizeof *r);
    if (c->edges_lost) { r->partial = 1; return; }
    take(c, d0, first, first_v, at, 0, loc, q, &n, r, 0);
    for (uint32_t i = 0; i < n; i++) {
        const df_node k = q[i];
        exec_sec *s = sec_of(c, k.at);
        uint32_t ways = 0, lo = 0, hi = c->n_edge;
        if (!s || (k.fn && k.at == k.fn)) { r->partial = 1; continue; } /* a parameter of the called function: which caller's is not kept */
        if (bit_get(s->entry, k.at - s->va)) r->partial = 1;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (c->edge[mid].to < k.at) lo = mid + 1;
            else hi = mid;
        }
        int fall = before(c, s, k.at - s->va);
        if (fall < 0) r->partial = 1;
        for (uint32_t e = lo; fall > 0 || (e < c->n_edge && c->edge[e].to == k.at);) {
            exec_sec *p = s;
            uint32_t off = k.at - s->va, start;
            qs_df_loc l = k.l, next;
            int across = fall > 0, call = 0;
            fall = 0, ways++;
            if (!across) {
                uint32_t from = c->edge[e++].from;
                qs_x86_job j;
                p = sec_of(c, from);
                if (!p || !decode_at(c, p, from - p->va, &j)) { r->partial = 1; continue; }
                off = from - p->va, call = j.kind == QS_X86_K_CALL;
                if (call && k.fn) { r->partial = 1; continue; }
                if (call && l.reg == 4) { /* the callee's stack pointer is at the return address */
                    uint32_t w = c->is32 ? 4 : 8;
                    if (!l.slot || l.off < w || l.off > 0x1000) { r->partial = 1; continue; }
                    l.off -= w;
                }
            }
            qs_df d;
            if (c->df_steps == 0) { r->partial = 1; return; }
            int ran = run_to(c, p, off, across, &d, &start);
            c->df_steps -= ran < 0 || (uint32_t)ran + 1 > c->df_steps ? c->df_steps : (uint32_t)ran + 1;
            uint64_t v = 0;
            int got = ran < 0 ? 0 : qs_df_trace(&d, &l, call, &v, &next);
            take(c, &d, got, v, p->va + start, k.fn, &next, q, &n, r, 0);
        }
        if (!ways) r->partial = 1;
    }
}

static void df_put(ctx *c, const qs_df_call *k) {
    if (c->out->n_df == QS_DF_MAX_CALLS) c->out->df_truncated = 1;
    else c->out->df[c->out->n_df++] = *k;
}

/* SPEC D81: handles become the addresses of the algorithm names they were opened with (the calls of c->open are done, in o->df) */
static void handle_names(ctx *c, const df_set *h, uint32_t n_opened, df_set *names) {
    memset(names, 0, sizeof *names);
    names->partial = h->partial;
    for (uint32_t i = 0; i < h->n; i++) {
        uint32_t hit = 0;
        if (h->tag[i] == 5) names->partial = 1; /* a global variable: other code may write it too */
        if (!h->tag[i]) { names->partial = 1; continue; }
        for (uint32_t k = 0; k < c->n_open; k++) {
            if (h->tag[i] == 4 ? c->open[k].rva != h->v[i] : c->open[k].global != h->v[i]) continue;
            for (uint32_t e = 0; e < n_opened; e++) {
                const qs_df_call *x = &c->out->df[e];
                if (x->rva != c->open[k].rva) continue;
                if (x->a[1].known) value_add(names, x->a[1].v, 0), hit = 1;
                if (!x->a[1].known || x->partial) names->partial = 1;
            }
        }
        if (!hit) names->partial = 1;
    }
}

/* With no name or handle at all the call fails: it is not one of the algorithms. */
static void drop_null(df_set *r) {
    for (uint32_t i = 0; i < r->n && r->n > 1; i++)
        if (!r->v[i] && !r->tag[i]) {
            r->n--;
            for (uint32_t k = i; k < r->n; k++) r->v[k] = r->v[k + 1], r->tag[k] = r->tag[k + 1];
            return;
        }
}

static void one_call(ctx *c, const qs_code_call *k, uint8_t api, uint32_t n_opened) {
    exec_sec *s = sec_of(c, k->from);
    qs_x86_job j;
    qs_df d;
    uint32_t start;
    if (!s || !decode_at(c, s, k->from - s->va, &j)) return;
    qs_df_call call;
    memset(&call, 0, sizeof call);
    call.rva = k->from, call.api = api, call.reachable = k->reachable, call.ilen = j.ilen;
    int tail = k->kind == QS_CCALL_JMP || k->kind == QS_CCALL_JMP_MEM;
    int ran = run_to(c, s, k->from - s->va, 0, &d, &start);
    if (ran < 0 || (tail && ran == 0)) return; /* 0: an import thunk */
    qs_df_args(&d, tail, &call);

    df_set set[QS_DF_ARGS];
    uint8_t prim[2];
    uint32_t want = qs_df_wanted(api, prim);
    memset(set, 0, sizeof set);
    for (uint32_t i = 0; i < QS_DF_ARGS; i++) {
        if (!(want >> i & 1) || call.a[i].known) continue;
        qs_df_loc l = qs_df_arg_loc(c->is32, i, tail), next = {0};
        uint64_t v = 0;
        int got = qs_df_trace(&d, &l, 1, &v, &next);
        if (got < 2) continue;
        follow(c, &d, got, v, s->va + start, &next, &set[i]);
        if (i == prim[0] || i == prim[1]) drop_null(&set[i]);
        if (i == 0 && qs_df_takes_handle(api) && set[i].n == 1 && !set[i].tag[0]) { /* a handle constant that names nothing new */
            qs_df_call with = call;
            with.a[0].known = 1, with.a[0].v = set[i].v[0];
            if (qs_df_meaning(c->f, c->pe, &with).algorithm == qs_df_meaning(c->f, c->pe, &call).algorithm) { set[i].n = 0; continue; }
        }
        if (set[i].n == 1 && !set[i].partial && !set[i].tag[0]) call.a[i].known = 1, call.a[i].v = set[i].v[0], call.followed = 1, set[i].n = 0;
    }
    const int behind = qs_df_size_behind(api);
    if (behind >= 0 && !call.a[behind].known && !call.a[behind].pointee_known) {
        qs_df_loc next = {0};
        uint64_t v = 0;
        df_set size;
        int got = qs_df_trace_pointee(&d, (uint32_t)behind, tail, &v, &next);
        if (got == 2 || got == 6) {
            follow(c, &d, got, v, s->va + start, &next, &size);
            if (size.n == 1 && !size.partial && !size.tag[0]) call.a[behind].pointee_known = 1, call.a[behind].pointee = (uint32_t)size.v[0], call.followed = 1;
        }
    }
    if (qs_df_takes_handle(api) && !call.a[0].known && set[0].n) {
        df_set names;
        handle_names(c, &set[0], n_opened, &names);
        const qs_df_fact f = qs_df_meaning(c->f, c->pe, &call); /* what the format of the key says alone */
        if (names.n && (f.cls != QS_DF_PUBLIC_KEY || (f.algorithm == QS_ALG_EC_UNSPECIFIED && !names.partial))) {
            if (names.n > 1) qs_df_drop_size(&call);
            call.followed = 1, call.partial = (uint8_t)names.partial, call.by_name = 1, call.a[0].known = 1;
            for (uint32_t i = 0; i < names.n; i++) {
                call.alt = (uint8_t)i, call.a[0].v = names.v[i];
                df_put(c, &call);
            }
            return;
        }
    }
    for (uint32_t p = 0; p < 2; p++) {
        if (prim[p] >= QS_DF_ARGS || call.a[prim[p]].known || !set[prim[p]].n) continue;
        const df_set *r = &set[prim[p]];
        uint32_t plain = 0;
        for (uint32_t i = 0; i < r->n; i++) plain += !r->tag[i];
        if (!plain) continue;
        qs_df_drop_size(&call);
        call.followed = 1, call.partial = (uint8_t)(r->partial || plain < r->n);
        call.a[prim[p]].known = 1;
        for (uint32_t i = 0, k2 = 0; i < r->n; i++) {
            if (r->tag[i]) continue;
            call.alt = (uint8_t)k2++, call.a[prim[p]].v = r->v[i];
            df_put(c, &call);
        }
        return;
    }
    df_put(c, &call);
}

static int open_cmp(const void *a, const void *b) {
    uint32_t x = ((const struct open_call *)a)->rva, y = ((const struct open_call *)b)->rva;
    return x < y ? -1 : x > y;
}
#define DF_OPEN_MAX 1024u
static void note_open(ctx *c, const qs_code_call *k) {
    exec_sec *s = sec_of(c, k->from);
    qs_df d;
    uint32_t start;
    if (k->kind == QS_CCALL_JMP || k->kind == QS_CCALL_JMP_MEM || !s || c->n_open == DF_OPEN_MAX) return;
    if (!c->open) c->open = (struct open_call *)malloc(DF_OPEN_MAX * sizeof *c->open);
    if (!c->open) { c->nomem = 1; return; }
    if (run_to(c, s, k->from - s->va, 0, &d, &start) < 0) return;
    const qs_df_val p = qs_df_first_arg(&d, 0);
    c->open[c->n_open++] = (struct open_call){k->from, p.base ? 0 : p.v};
}

static void watched_calls(ctx *c) {
    qs_code_result *o = c->out;
    const qs_code_limits *l = c->lim;
    /* every address that some pointer or operand names may be a label */
    for (uint32_t i = 0; i < o->n_refs; i++) mark_entry(c, o->refs[i].target_rva);
    for (uint32_t i = 0; i < o->n_code_ptrs; i++) mark_entry(c, o->code_ptrs[i]);
    if (c->n_edge > 1 && !c->edges_lost) qsort(c->edge, c->n_edge, sizeof *c->edge, edge_cmp);
    c->df_steps = DF_STEPS_MAX;
    uint32_t nt = 0;
    qs_df_import *th = (qs_df_import *)malloc(((size_t)o->n_calls + 1) * sizeof *th); /* thunks: JMP [slot] */
    o->df = (qs_df_call *)malloc(QS_DF_MAX_CALLS * sizeof *o->df);
    if (!th || !o->df) { free(th); c->nomem = 1; return; }
    uint32_t n_opened = 0;
    for (int pass = 0; pass < 3; pass++) { /* import thunks; calls that open a handle; the others */
        for (uint32_t i = 0; i < o->n_calls; i++) {
            const qs_code_call *k = &o->calls[i];
            int mem = k->kind == QS_CCALL_CALL_MEM || k->kind == QS_CCALL_JMP_MEM;
            if (!pass && k->kind != QS_CCALL_JMP_MEM) continue;
            qs_df_import key = {k->target, 0};
            const qs_df_import *h = mem ? (const qs_df_import *)bsearch(&key, l->df_imports, l->n_df_imports, sizeof key, thunk_cmp)
                                  : nt ? (const qs_df_import *)bsearch(&key, th, nt, sizeof key, thunk_cmp) : NULL;
            if (!h) continue;
            if (!pass) th[nt++] = (qs_df_import){k->from, h->api};
            else if (qs_df_opens(h->api) == (pass == 1)) {
                if (pass == 1) note_open(c, k);
                one_call(c, k, h->api, n_opened);
            }
        }
        if (pass == 1) {
            n_opened = o->n_df;
            if (c->n_open > 1) qsort(c->open, c->n_open, sizeof *c->open, open_cmp);
        }
        if (!pass && nt > 1) qsort(th, nt, sizeof *th, thunk_cmp);
    }
    free(th);
    if (o->calls_budget_hit || o->budget_hit) o->df_truncated = 1;
    if (o->n_df > 1) qsort(o->df, o->n_df, sizeof *o->df, df_cmp);
}

#include "code_arm64.h"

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
    if (!out || !pe || (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) ||
        (pe->machine != QS_PE_MACHINE_AMD64 && pe->machine != QS_PE_MACHINE_I386 && pe->machine != QS_PE_MACHINE_ARM64) ||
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
    c.is32 = out->is32 = qs_pe_is32(pe);
    c.decode = c.is32 ? qs_x86_decode32_c : use_asm ? qs_x86_decode_asm : qs_x86_decode_c;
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
        if (c.lim->n_df_imports) x->leader = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1), x->entry = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1);
        c.nxs++;
        if (c.is32) x->ends = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1);
        if (c.is32) x->label = (uint8_t *)calloc((size_t)s->backed / 8 + 1, 1);
        if (!x->seen || !x->covered || (c.lim->n_df_imports && (!x->leader || !x->entry)) || (c.is32 && (!x->ends || !x->label))) { c.nomem = 1; break; }
        out->code_bytes += s->backed;
    }
    if (!c.nomem && c.is32) { /* references are found through the relocations: read them first */
        relocations(&c);
        out->relocs_stripped = out->reloc_status == QS_TBL_ABSENT;
        if (c.n_rl > 1) qsort(c.rl, c.n_rl, sizeof *c.rl, rel32_cmp);
    }
    if (!c.nomem) {
        /* pass 1: entry roots (entry point, exported code, TLS callbacks) */
        if (pe->entry_rva) push_work(&c, pe->entry_rva), mark_entry(&c, pe->entry_rva), add_root(&c, pe->entry_rva, QS_CROOT_ENTRY), out->roots_entry++;
        if (t)
            for (uint32_t i = 0; i < t->num_exports; i++)
                if (t->exports_v[i].kind == QS_EXPK_CODE)
                    push_work(&c, t->exports_v[i].rva), mark_entry(&c, t->exports_v[i].rva), add_root(&c, t->exports_v[i].rva, QS_CROOT_EXPORT),
                        out->roots_entry++;
        for (uint32_t i = 0; i < c.lim->n_roots; i++) push_work(&c, c.lim->roots[i]), mark_entry(&c, c.lim->roots[i]), out->roots_entry++;
        const int arm = pe->machine == QS_PE_MACHINE_ARM64;
        if (arm) pd = NULL;
        if (c.lim->follow_addresses && !arm) {
            descend_addresses(&c, 1);
            for (uint32_t i = pd ? pd->n : 0; i-- > 0;) push_work(&c, pd->v[i].begin), out->roots_pdata++;
            descend_addresses(&c, 0);
            if (pd) sweep(&c, pd);
            pd = NULL;
        }
        tls_roots(&c);
        if (c.is32) {
            analyze32(&c);
            pd = NULL; /* passes 2 and 3 work on .pdata, which x86 does not have */
        }
        if (arm) analyze_arm64(&c);
        else descend(&c, 1);
        /* pass 2: every .pdata function start not reached yet */
        if (pd)
            for (uint32_t i = pd->n; i-- > 0;)
                if (!(pd->v[i].flags & QS_RF_NOT_EXEC)) push_work(&c, pd->v[i].begin), out->roots_pdata++;
        if (!arm) descend(&c, 0);
        /* pass 3: switch jump tables, a few rounds (case code may hold nested switches) */
        if (pd && pd->n && !c.nomem && !out->budget_hit) {
            frag *fr = (frag *)malloc((size_t)pd->n * sizeof *fr);
            uint32_t nf = 0, *reach_prim = NULL, *other = NULL, n_other = 0, cap_other = 0;
            if (!fr) c.nomem = 1;
            for (uint32_t i = 0; fr && i < pd->n; i++) {
                const qs_rf_entry *r = &pd->v[i];
                if ((r->flags & QS_RF_NOT_EXEC) || r->end <= r->begin) continue;
                fr[nf].b = r->begin, fr[nf].e = r->end;
                fr[nf].prim = (r->flags & QS_RF_CHAINED) ? r->primary_begin : r->begin;
                nf++;
            }
            if (nf > 1) qsort(fr, nf, sizeof *fr, frag_cmp);
            for (uint32_t round = 0; round < QS_CODE_JT_ROUNDS && !c.nomem && !out->budget_hit; round++) {
                /* functions holding an indirect JMP decoded from an entry root */
                free(reach_prim);
                reach_prim = (uint32_t *)malloc(((size_t)c.n_ind + 1) * sizeof *reach_prim);
                if (!reach_prim) { c.nomem = 1; break; }
                uint32_t n_reach = 0;
                for (uint32_t k = 0; k < c.n_ind; k++) {
                    const frag *fk = frag_of(fr, nf, c.ind[k]);
                    if (fk) reach_prim[n_reach++] = fk->prim;
                }
                if (n_reach > 1) qsort(reach_prim, n_reach, sizeof *reach_prim, u32_cmp);
                n_other = 0;
                uint32_t before = out->jump_targets;
                jump_tables(&c, fr, nf, reach_prim, n_reach, &other, &n_other, &cap_other);
                if (out->jump_targets == before) break;
                descend(&c, 1); /* entry-reachable targets first: they may add reachable indirect JMPs */
                for (uint32_t k = 0; k < n_other; k++) push_work(&c, other[k]), mark_entry(&c, other[k]);
                descend(&c, 0);
            }
            free(reach_prim);
            free(other);
            free(fr);
        }
        if (!c.nomem && !out->budget_hit && !c.is32 && !arm && !c.lim->follow_addresses) relocations(&c);
    }
    if (!c.nomem && c.lim->find_bignum && qs_bn_finish(&out->bn, c.is32, c.lim->find_bignum == 2) != QS_RC_OK) c.nomem = 1;
    if (!c.nomem && c.lim->find_bignum && qs_rp_finish(&out->rp) != QS_RC_OK) c.nomem = 1;
    if (!c.nomem && c.lim->n_df_imports && pe->machine != QS_PE_MACHINE_ARM64) watched_calls(&c);
    if (!c.nomem && c.lim->heat_decoded && c.lim->heat_bin_size) heat_decoded(&c);
    for (uint32_t i = 0; i < c.nxs; i++) free(c.xs[i].seen), free(c.xs[i].covered), free(c.xs[i].ends), free(c.xs[i].label), free(c.xs[i].leader), free(c.xs[i].entry);
    free(c.xs);
    free(c.work);
    free(c.ind);
    free(c.rl);
    free(c.tabs);
    free(c.imm_ptr);
    free(c.edge);
    free(c.open);
    free(c.fr_map);
    free(c.frames);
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
    free(r->table_rva);
    free(r->imms);
    free(r->calls);
    free(r->roots);
    free(r->code_ptrs);
    free(r->df);
    qs_bn_free(&r->bn);
    qs_rp_free(&r->rp);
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
