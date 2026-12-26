/* See dataflow.h. */
#include "qs/model.h" /* before pe_tables.h: both define QS_STR_NONE */
#include "qs/dataflow.h"

#include <stdlib.h>
#include <string.h>

enum { AX, CX, DX, BX, SP, BP, SI, DI };
#define SCN_WRITE 0x80000000u

/* ---- values ---- */
static qs_df_val fresh(qs_df *d) { return (qs_df_val){d->next++, 0}; }
static qs_df_val konst(uint64_t v) { return (qs_df_val){0, v}; }
static void kill_reg(qs_df *d, uint32_t r) { d->r[r & 15] = fresh(d); }
static uint64_t mask(const qs_df *d, uint64_t v) { return d->is32 ? (uint32_t)v : v; }
static qs_df_val plus(const qs_df *d, qs_df_val a, uint64_t k) { a.v = mask(d, a.v + k); return a; }

static void reset(qs_df *d) {
    for (uint32_t i = 0; i < 16; i++) kill_reg(d, i);
    d->nm = 0, d->lost = 1;
}

void qs_df_set_frame(qs_df *d, const qs_df_frame *w, int at_entry, const int64_t esc[2]) {
    d->fr.on = 1, d->fr.esc[0] = esc[0], d->fr.esc[1] = esc[1];
    d->fr.bp = (uint8_t)(at_entry || d->is32 || w->has_bp);
    d->fr.low = d->is32 ? INT64_MIN : w->sp + 0x20; /* below: the area that called functions own */
    if (at_entry) { d->fr.known[0] = 1; return; }
    if (d->is32) { d->fr.known[1] = 1, d->fr.at[1] = w->bp; return; }
    d->fr.known[0] = 1, d->fr.at[0] = w->sp;
    if (w->has_bp) d->r[BP] = (qs_df_val){SP + 1, (uint64_t)(w->bp - w->sp)}; /* one name for the frame */
}

/* only this function's direct accesses can reach these w bytes */
static int is_private(const qs_df *d, qs_df_val at, uint32_t w, const int64_t esc[2]) {
    if (!d->fr.on || (at.base != SP + 1 && at.base != BP + 1) || !d->fr.known[at.base == BP + 1]) return 0;
    const int64_t v = d->is32 ? (int32_t)(uint32_t)at.v : (int64_t)at.v;
    if (v > INT32_MAX || v < INT32_MIN) return 0;
    const int64_t s = d->fr.at[at.base == BP + 1] + v;
    if (s >= 0) return s >= (d->is32 ? 4 : 8) && esc[1] >= s + w;
    return s >= d->fr.low && s + w <= 0 && esc[0] >= s + w;
}
/* x is now where other code can find it */
static void note_address(qs_df *d, qs_df_val x) {
    if (!d->fr.on || !x.base) return;
    if ((x.base == SP + 1 || x.base == BP + 1) && d->fr.known[x.base == BP + 1]) {
        const int64_t v = (d->is32 ? (int32_t)(uint32_t)x.v : (int64_t)x.v), s = v > INT32_MAX || v < INT32_MIN ? INT32_MIN : d->fr.at[x.base == BP + 1] + v;
        if (s < d->fr.esc[s >= 0]) d->fr.esc[s >= 0] = s;
    } else if (d->is32 && x.base == d->r[SP].base) d->fr.esc[0] = INT64_MIN; /* ESP + something: anywhere */
}
static void set_soft(qs_df *d) { d->soft = 1, d->fr.soft_esc[0] = d->fr.esc[0], d->fr.soft_esc[1] = d->fr.esc[1]; }

void qs_df_init(qs_df *d, int is32, qs_buf f, const qs_pe *pe) {
    memset(d, 0, sizeof *d);
    d->is32 = is32, d->f = f, d->pe = pe, d->next = 1;
    reset(d);        /* unknown #1..#16: the registers at the start */
    d->lost = 0;
}

/* n file-backed bytes at va; writable NULL: only in sections that are not writable */
static const uint8_t *bytes_at(qs_buf f, const qs_pe *pe, uint64_t va, uint32_t n, uint8_t *writable) {
    if (!pe || va < pe->image_base || va - pe->image_base > 0xFFFFFFFFu) return NULL;
    uint32_t rva = (uint32_t)(va - pe->image_base);
    for (uint32_t i = 0; i < pe->num_sections && i < QS_PE_MAX_SECTIONS; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (rva < s->va || rva - s->va >= s->backed) continue;
        if (((s->characteristics & SCN_WRITE) && !writable) || s->backed - (rva - s->va) < n) return NULL;
        if (s->characteristics & SCN_WRITE) *writable = 1;
        uint64_t o = s->file_lo + (rva - s->va);
        return o <= f.len && f.len - o >= n ? f.ptr + o : NULL;
    }
    return NULL;
}

static uint64_t rd(const uint8_t *p, uint32_t n) {
    uint64_t v = 0;
    for (uint32_t i = 0; i < n; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

/* ---- stack slots ---- */
int qs_df_load(const qs_df *d, qs_df_val at, uint8_t size, int weak_ok, qs_df_val *out) {
    for (uint32_t i = 0; i < d->nm; i++) {
        const qs_df_slot *s = &d->m[i];
        if (s->at.base != at.base || s->at.v != at.v || s->size != size || (s->weak && !weak_ok)) continue;
        *out = s->val;
        return 1;
    }
    return 0;
}

/* n bytes at `at` change; push: below the stack pointer, where nothing else is live */
static void clobber(qs_df *d, qs_df_val at, uint32_t n, int push) {
    uint32_t k = 0;
    for (uint32_t i = 0; i < d->nm; i++) {
        qs_df_slot s = d->m[i];
        if (s.at.base != at.base) {
            if (!push && !(is_private(d, s.at, s.size, d->fr.esc) && at.base != SP + 1 && at.base != BP + 1)) s.weak = 1;
        } else if (mask(d, at.v - s.at.v) < s.size || mask(d, s.at.v - at.v) < n) {
            if (at.v == s.at.v && n == s.size) continue;
            s.val = fresh(d); /* a part of the old slot */
        }
        d->m[k++] = s;
    }
    d->nm = k;
}

static void store(qs_df *d, qs_df_val at, uint8_t size, const qs_df_val *val, int push) {
    clobber(d, at, size, push);
    if (!push) {
        if (d->fr.on ? !(at.base == SP + 1 && d->fr.known[0]) && !(at.base == BP + 1 && d->fr.known[1]) : d->wrote && d->wbase != at.base) set_soft(d);
        d->wrote = 1, d->wbase = at.base;
    }
    if (!at.base) return; /* globals are not tracked */
    const qs_df_val unknown = val ? *val : fresh(d);
    if (val) note_address(d, *val);
    if (d->nm == QS_DF_SLOTS) {   /* forget the oldest */
        d->lost = 1;
        memmove(d->m, d->m + 1, (QS_DF_SLOTS - 1) * sizeof d->m[0]);
        d->nm--;
    }
    d->m[d->nm++] = (qs_df_slot){at, unknown, size, 0};
}

static void forget_memory(qs_df *d) { d->nm = 0, d->lost = 1; }
/* something else may write through any pointer it has */
static void others_write(qs_df *d) {
    uint32_t k = 0;
    for (uint32_t i = 0; i < d->nm; i++)
        if (is_private(d, d->m[i].at, d->m[i].size, d->fr.esc)) d->m[k++] = d->m[i];
    d->nm = k;
    set_soft(d);
}

/* the w bytes at `at` hold what they held at the start of the run */
static int untouched(const qs_df *d, qs_df_val at, uint32_t w) {
    if (d->lost || at.base == 0 || at.base > 16) return 0;
    if ((d->soft || (d->wrote && d->wbase != at.base)) && !is_private(d, at, w, d->fr.soft_esc)) return 0;
    for (uint32_t i = 0; i < d->nm; i++)
        if (d->m[i].at.base == at.base && (mask(d, at.v - d->m[i].at.v) < d->m[i].size || mask(d, d->m[i].at.v - at.v) < w)) return 0;
    return 1;
}

static void origin(qs_df *d, qs_df_val x, uint8_t kind, qs_df_val at) {
    const uint32_t n = sizeof d->org / sizeof d->org[0], i = d->norg++ % n;
    d->org[i].id = x.base, d->org[i].kind = kind, d->org[i].at = at, d->org[i].or_ = at;
}
static qs_df_val either(qs_df *d, qs_df_val a, qs_df_val b) {
    if (a.base == b.base && a.v == b.v) return a;
    const uint32_t n = sizeof d->org / sizeof d->org[0], i = d->norg % n;
    const qs_df_val x = fresh(d);
    origin(d, x, QS_DF_O_EITHER, a);
    d->org[i].or_ = b;
    return x;
}
static uint32_t origins(const qs_df *d) {
    const uint32_t n = sizeof d->org / sizeof d->org[0];
    return d->norg < n ? d->norg : n;
}

static int trace_value(const qs_df *d, const qs_df_loc *l, qs_df_val x, uint64_t *v, qs_df_loc *next);
static int trace_slot(const qs_df *d, const qs_df_loc *l, qs_df_val at, int weak_ok, uint64_t *v, qs_df_loc *next) {
    const uint8_t w = l->size ? l->size : d->is32 ? 4 : 8;
    qs_df_val x;
    if (qs_df_load(d, at, w, weak_ok, &x)) return trace_value(d, l, x, v, next);
    if (!untouched(d, at, w)) return 0;
    *next = (qs_df_loc){1, (uint8_t)(at.base - 1), l->low, at.v, l->add, l->size};
    return 2;
}
int qs_df_trace(const qs_df *d, const qs_df_loc *l, int weak_ok, uint64_t *v, qs_df_loc *next) {
    qs_df_val x = d->r[l->reg & 15];
    return l->slot ? trace_slot(d, l, plus(d, x, l->off), weak_ok, v, next) : trace_value(d, l, x, v, next);
}
int qs_df_trace_pointee(const qs_df *d, uint32_t arg, int tail, uint64_t *v, qs_df_loc *next) {
    const qs_df_loc a = qs_df_arg_loc(d->is32, arg, tail), l = {1, 0, 1, 0, 0, 4};
    qs_df_val p = d->r[a.reg];
    if (a.slot && !qs_df_load(d, plus(d, p, a.off), d->is32 ? 4 : 8, 1, &p)) return 0;
    return p.base ? trace_slot(d, &l, p, 0, v, next) : 0;
}

static int trace_value(const qs_df *d, const qs_df_loc *l, qs_df_val x, uint64_t *v, qs_df_loc *next) {
    x = plus(d, x, l->add);
    if (!x.base) { *v = l->low ? (uint32_t)x.v : x.v; return 1; }
    if (x.base <= 16) { *next = (qs_df_loc){0, (uint8_t)(x.base - 1), l->low, 0, x.v, 0}; return 2; }
    for (uint32_t i = 0; i < origins(d); i++)
        if (d->org[i].id == x.base) {
            const qs_df_val at = d->org[i].at;
            switch (d->org[i].kind) {
            case QS_DF_O_EITHER: *next = (qs_df_loc){0, 0, l->low, 0, x.v, 0}, *v = i; return 6;
            case QS_DF_O_SLOT: *next = (qs_df_loc){1, (uint8_t)(at.base - 1), l->low, at.v, x.v, 0}; return 2;
            case QS_DF_O_RETURN: *next = (qs_df_loc){0, AX, l->low, 0, x.v, 0}, *v = at.v; return 3;
            default: break;
            }
            if (x.v) return 0; /* a sum after the cut; a part of a handle */
            if (d->org[i].kind == QS_DF_O_LOW) { *next = (qs_df_loc){0, (uint8_t)(at.base - 1), 1, 0, at.v, 0}; return 2; }
            if (l->low) return 0;
            *v = at.v;
            return d->org[i].kind == QS_DF_O_HANDLE ? 4 : 5;
        }
    return 0;
}

int qs_df_trace_half(const qs_df *d, uint64_t v6, const qs_df_loc *next6, int half, uint64_t *v, qs_df_loc *next) {
    const uint32_t i = (uint32_t)v6 % (sizeof d->org / sizeof d->org[0]);
    const qs_df_loc l = *next6;
    return trace_value(d, &l, half ? d->org[i].or_ : d->org[i].at, v, next);
}

qs_df_loc qs_df_arg_loc(int is32, uint32_t arg, int tail) {
    static const uint8_t reg[4] = {CX, DX, 8, 9};
    if (!is32 && arg < 4) return (qs_df_loc){0, reg[arg], 0, 0, 0, 0};
    return (qs_df_loc){1, SP, 0, (uint64_t)(is32 ? 4 : 8) * (arg + (tail ? 1u : 0u)), 0, 0};
}

void qs_df_returned(qs_df *d, uint32_t fn) {
    d->r[AX] = fresh(d);
    origin(d, d->r[AX], QS_DF_O_RETURN, konst(fn));
}
qs_df_val qs_df_first_arg(const qs_df *d, int tail) {
    const qs_df_loc a = qs_df_arg_loc(d->is32, 0, tail);
    qs_df_val v = d->r[a.reg];
    if (a.slot && !qs_df_load(d, plus(d, v, a.off), d->is32 ? 4 : 8, 1, &v)) return konst(0);
    return v;
}
void qs_df_opened(qs_df *d, qs_df_val var, uint32_t site) {
    if (!var.base) return;
    qs_df_val h = fresh(d);
    origin(d, h, QS_DF_O_HANDLE, konst(site));
    store(d, var, d->is32 ? 4 : 8, &h, 0);
}

/* ---- one instruction ---- */
typedef struct op {
    const uint8_t *p;
    uint32_t n, i;       /* bytes, position after the ModRM operand */
    uint32_t rex, osz, rep, seg;
    uint32_t mod, reg, rm;
    qs_df_val ea;
    uint32_t os;         /* operand size 2, 4, 8 */
} op;

static uint8_t at(const op *o, uint32_t i) { return i < o->n ? o->p[i] : 0; }

/* ModRM operand at o->i; ea is a fresh unknown when it is not base + constant */
static void modrm(qs_df *d, op *o, uint64_t next_va) {
    uint8_t m = at(o, o->i++);
    o->mod = m >> 6, o->reg = (m >> 3 & 7) | (o->rex & 4) << 1, o->rm = m & 7;
    if (o->mod == 3) { o->rm |= (o->rex & 1) << 3; return; }
    qs_df_val b = konst(0);
    int no_base = 0, known = 1;
    uint32_t disp = o->mod == 1 ? 1 : o->mod == 2 ? 4 : 0;
    if (o->rm == 4) {
        uint8_t s = at(o, o->i++);
        uint32_t x = (s >> 3 & 7) | (o->rex & 2) << 2, bs = s & 7;
        if (bs == 5 && o->mod == 0) no_base = 1, disp = 4;
        else b = d->r[bs | (o->rex & 1) << 3];
        if (x != 4) {
            if (d->r[x].base) {
                known = 0;
                const uint32_t dn = no_base || o->mod == 2 ? 4 : o->mod == 1 ? 1 : 0;
                const uint64_t dd = dn == 4 ? (uint64_t)(int64_t)(int32_t)((uint32_t)at(o, o->i) | (uint32_t)at(o, o->i + 1) << 8 |
                                    (uint32_t)at(o, o->i + 2) << 16 | (uint32_t)at(o, o->i + 3) << 24) : dn ? (uint64_t)(int64_t)(int8_t)at(o, o->i) : 0;
                { /* noted now: the instruction itself may write anywhere in that array */
                    note_address(d, plus(d, b, dd));
                    if (!(s >> 6)) note_address(d, plus(d, d->r[x], dd));
                }
            }
            else b = plus(d, b, d->r[x].v << (s >> 6));
        }
    } else if (o->rm == 5 && o->mod == 0) {
        no_base = 1, disp = 4;
        if (!d->is32) b = konst(next_va);
    } else b = d->r[o->rm | (o->rex & 1) << 3];
    (void)no_base;
    int64_t dv = disp == 1 ? (int8_t)at(o, o->i) : disp == 4 ? (int32_t)((uint32_t)at(o, o->i) | (uint32_t)at(o, o->i + 1) << 8 |
                 (uint32_t)at(o, o->i + 2) << 16 | (uint32_t)at(o, o->i + 3) << 24) : 0;
    o->i += disp;
    o->ea = known && !o->seg ? plus(d, b, (uint64_t)dv) : fresh(d);
}

/* the constants a and b if v is one of them */
static int is_pair(const qs_df *d, qs_df_val v, uint64_t *a, uint64_t *b) {
    for (uint32_t i = 0; v.base && i < origins(d); i++)
        if (d->org[i].id == v.base && d->org[i].kind == QS_DF_O_EITHER && !d->org[i].at.base && !d->org[i].or_.base) {
            *a = mask(d, d->org[i].at.v + v.v), *b = mask(d, d->org[i].or_.v + v.v);
            return 1;
        }
    return 0;
}
/* zero-extended from 32 bits */
static int is_low(const qs_df *d, qs_df_val v) {
    uint64_t a, b;
    if (is_pair(d, v, &a, &b)) return a <= 0xFFFFFFFFu && b <= 0xFFFFFFFFu;
    for (uint32_t i = 0; i < origins(d); i++)
        if (d->org[i].id == v.base) return d->org[i].kind == QS_DF_O_LOW && v.v == 0;
    return 0;
}
static void setr(qs_df *d, uint32_t r, uint32_t size, qs_df_val v) {
    if (size == 8 || (size == 4 && d->is32)) d->r[r & 15] = v;
    else if (size == 4 && !v.base) d->r[r & 15] = konst((uint32_t)v.v);
    else if (size == 4 && is_low(d, v)) d->r[r & 15] = v; /* already zero-extended */
    else kill_reg(d, r);
}
static qs_df_val getr(qs_df *d, uint32_t r, uint32_t size) {
    qs_df_val v = d->r[r & 15];
    if (size == 8 || (size == 4 && d->is32)) return v;
    if (size == 4 && !v.base) return konst((uint32_t)v.v);
    if (size == 4 && is_low(d, v)) return v;
    if (size == 4 && v.base <= 16) {
        qs_df_val x = fresh(d);
        origin(d, x, QS_DF_O_LOW, v);
        return x;
    }
    return fresh(d);
}
static uint32_t reg8(const op *o, uint32_t r) { return o->rex || r < 4 ? r : r & 3; } /* AH..BH are part of AX..BX */

static void write_rm(qs_df *d, const op *o, uint32_t size, const qs_df_val *v) {
    if (o->mod != 3) store(d, o->ea, (uint8_t)size, v, 0);
    else if (size == 1) kill_reg(d, reg8(o, o->rm));
    else setr(d, o->rm, size, v ? *v : fresh(d));
}
static qs_df_val read_rm(qs_df *d, const op *o, uint32_t size) {
    if (o->mod == 3) return getr(d, o->rm, size);
    qs_df_val v;
    if (qs_df_load(d, o->ea, (uint8_t)size, 0, &v)) return v;
    if (!o->ea.base && !o->seg && size == (d->is32 ? 4u : 8u) && d->pe) { /* a pointer constant */
        const uint8_t *p = bytes_at(d->f, d->pe, o->ea.v, size, NULL);
        uint64_t x = p ? rd(p, size) : 0;
        if (p && x >= d->pe->image_base && x - d->pe->image_base < d->pe->size_of_image) return konst(x);
    }
    v = fresh(d);
    if (size == (d->is32 ? 4u : 8u) && !o->seg) {
        if (!o->ea.base) origin(d, v, QS_DF_O_GLOBAL, o->ea);
        else if (untouched(d, o->ea, size)) origin(d, v, QS_DF_O_SLOT, o->ea);
    }
    return v;
}
static uint64_t imm(const op *o, uint32_t at_, uint32_t n) { /* sign-extended */
    uint64_t v = 0;
    for (uint32_t i = 0; i < n; i++) v |= (uint64_t)at(o, at_ + i) << (8 * i);
    return n == 8 ? v : (v ^ (UINT64_C(1) << (8 * n - 1))) - (UINT64_C(1) << (8 * n - 1));
}
static uint64_t cut(uint64_t v, uint32_t n) { return n == 8 ? v : v & ((UINT64_C(1) << (8 * n)) - 1); }

static void push(qs_df *d, const qs_df_val *v) {
    uint32_t w = d->is32 ? 4 : 8;
    d->r[SP] = plus(d, d->r[SP], 0u - (uint64_t)w);
    store(d, d->r[SP], (uint8_t)w, v, 1);
}

/* ADD OR ADC SBB AND SUB XOR CMP: 1 and *r if known */
static int alu(const qs_df *d, uint32_t k, qs_df_val a, qs_df_val b, uint32_t size, qs_df_val *r) {
    int wide = size == 8 || d->is32;
    if (k == 0 && !b.base && (!a.base || wide)) *r = plus(d, a, b.v);
    else if (k == 0 && !a.base && wide) *r = plus(d, b, a.v);
    else if (k == 5 && !b.base && (!a.base || wide)) *r = plus(d, a, 0u - b.v);
    else if (!a.base && !b.base && (k == 1 || k == 4 || k == 6)) *r = konst(k == 1 ? a.v | b.v : k == 4 ? a.v & b.v : a.v ^ b.v);
    else return 0;
    if (!r->base) r->v = cut(r->v, size);
    return 1;
}

/* alu, also where one side is one of two constants */
static int alu2(qs_df *d, uint32_t k, qs_df_val a, qs_df_val b, uint32_t size, qs_df_val *r) {
    uint64_t x, y;
    qs_df_val p, q;
    if (!b.base && is_pair(d, a, &x, &y)) {
        if (!alu(d, k, konst(cut(x, size)), b, size, &p) || !alu(d, k, konst(cut(y, size)), b, size, &q)) return 0;
    } else if (!a.base && is_pair(d, b, &x, &y)) {
        if (!alu(d, k, a, konst(cut(x, size)), size, &p) || !alu(d, k, a, konst(cut(y, size)), size, &q)) return 0;
    } else if (alu(d, k, a, b, size, r)) return 1;
    else if (k == 4 && !b.base && b.v && !(b.v & (b.v - 1))) p = konst(0), q = b; /* one bit */
    else return 0;
    *r = either(d, p, q);
    return 1;
}

static void two_byte(qs_df *d, op *o, uint64_t next_va) {
    uint8_t b = at(o, o->i++);
    if ((b >= 0x80 && b <= 0x8F) || b == 0x0B) return;
    if (b == 0xA2) { kill_reg(d, AX), kill_reg(d, CX), kill_reg(d, DX), kill_reg(d, BX); return; }
    if (b == 0x31) { kill_reg(d, AX), kill_reg(d, DX); return; }
    if (b >= 0xC8 && b <= 0xCF) { kill_reg(d, (b & 7) | (o->rex & 1) << 3); return; }
    static const uint8_t modelled[] = {0x0D, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1E, 0x1F, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x51, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61, 0x62, 0x6C, 0x6E, 0x6F, 0x70, 0x7E, 0x7F,
        0xA3, 0xA4, 0xA5, 0xAB, 0xAC, 0xAD, 0xAF, 0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xB8, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF, 0xC0, 0xC1,
        0xC6, 0xD4, 0xD6, 0xE6, 0xE7, 0xEB, 0xEF, 0xFE};
    if (!((b >= 0x40 && b <= 0x4F) || (b >= 0x90 && b <= 0x9F) || memchr(modelled, b, sizeof modelled))) { reset(d); return; }
    modrm(d, o, next_va);
    if (b >= 0x40 && b <= 0x4F && o->os >= 4) { /* CMOVcc; the 32-bit form clears the upper half either way */
        const qs_df_val a = getr(d, o->reg, o->os), c = read_rm(d, o, o->os);
        setr(d, o->reg, o->os, either(d, a, c));
        return;
    }
    if (b >= 0x90 && b <= 0x9F && o->mod == 3 && (o->rex || o->rm < 4) && !d->r[o->rm].base) { /* SETcc on a constant */
        const uint64_t v = d->r[o->rm].v & ~UINT64_C(0xFF);
        d->r[o->rm] = either(d, konst(v), konst(v | 1));
        return;
    }
    if ((b >= 0x40 && b <= 0x4F) || b == 0xAF || b == 0xB6 || b == 0xB7 || b == 0xB8 || b == 0xBE || b == 0xBF || b == 0x2C || b == 0x2D ||
        b == 0xBC || b == 0xBD) {
        kill_reg(d, o->reg);
        return;
    }
    if (b >= 0x90 && b <= 0x9F) { write_rm(d, o, 1, NULL); return; }
    switch (b) {
    case 0x11: case 0x13: case 0x17: case 0x29: case 0x2B: case 0x7F: case 0xD6: case 0xE7:
        if (o->mod != 3) store(d, o->ea, 16, NULL, 0);
        return;
    case 0x1E: if (o->mod == 3) kill_reg(d, o->rm); return; /* ENDBR, RDSSP */
    case 0x7E:
        if (o->rep == 0xF3) return; /* MOVQ xmm, xmm/m64 */
        if (o->mod == 3) kill_reg(d, o->rm);
        else store(d, o->ea, 8, NULL, 0);
        return;
    case 0xA4: case 0xA5: case 0xAC: case 0xAD: write_rm(d, o, o->os, NULL); return;
    case 0xB0: case 0xB1:
        kill_reg(d, AX);
        write_rm(d, o, b & 1 ? o->os : 1, NULL);
        return;
    case 0xC0: case 0xC1:
        kill_reg(d, b & 1 ? o->reg : reg8(o, o->reg));
        write_rm(d, o, b & 1 ? o->os : 1, NULL);
        return;
    case 0xAB: case 0xB3: case 0xBB: /* a register bit number reaches past the operand */
        if (o->mod == 3) kill_reg(d, o->rm);
        else forget_memory(d);
        return;
    case 0xBA:
        if ((o->reg & 7) > 4) write_rm(d, o, o->os, NULL);
        return;
    default: return; /* only XMM registers, flags or nothing written */
    }
}

static void step(qs_df *d, const qs_x86_job *j, const uint8_t *ins, uint64_t next_va) {
    op o;
    memset(&o, 0, sizeof o);
    o.p = ins, o.n = j->ilen;
    for (;; o.i++) {
        uint8_t b = at(&o, o.i);
        if (b == 0x66) o.osz = 1;
        else if (b == 0xF2 || b == 0xF3) o.rep = b;
        else if (b == 0x64 || b == 0x65) o.seg = 1;
        else if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0xF0) continue;
        else if (b == 0x67) { reset(d); return; }
        else break;
        if (o.i >= o.n) break;
    }
    while (!d->is32 && (at(&o, o.i) & 0xF0) == 0x40) o.rex = at(&o, o.i++); /* the last one counts */
    o.os = o.rex & 8 ? 8 : o.osz ? 2 : 4;
    uint32_t b = at(&o, o.i++), ptr = d->is32 ? 4 : 8, rb = (o.rex & 1) << 3;
    uint32_t iz = o.os == 2 ? 2 : 4;

    if (j->kind == QS_X86_K_CALL || j->kind == QS_X86_K_CALL_IND) {
        kill_reg(d, AX), kill_reg(d, CX), kill_reg(d, DX);
        if (d->is32) kill_reg(d, SP); /* the callee may remove its arguments */
        else for (uint32_t r = 8; r < 12; r++) kill_reg(d, r);
        others_write(d);
        return;
    }
    if (b < 0x40 && (b & 7) < 6) {
        uint32_t k = b >> 3, size = b & 1 ? o.os : 1;
        if ((b & 7) < 4) modrm(d, &o, next_va);
        if (k == 7) return;
        if ((b & 7) >= 4) {
            qs_df_val r;
            if (size > 1 && alu2(d, k, getr(d, AX, size), konst(cut(imm(&o, o.i, iz), size)), size, &r)) setr(d, AX, size, r);
            else kill_reg(d, AX);
            return;
        }
        int to_reg = b & 2;
        if (size == 1) {
            if (to_reg) kill_reg(d, reg8(&o, o.reg));
            else write_rm(d, &o, 1, NULL);
            return;
        }
        if ((k == 6 || k == 5) && o.mod == 3 && o.reg == o.rm && size >= 4) { setr(d, o.rm, size, konst(0)); return; }
        if (k == 3 && o.mod == 3 && o.reg == o.rm && size >= 4) { setr(d, o.rm, size, either(d, konst(0), konst(cut(~UINT64_C(0), size)))); return; }
        qs_df_val a = to_reg ? getr(d, o.reg, size) : read_rm(d, &o, size), c = to_reg ? read_rm(d, &o, size) : getr(d, o.reg, size), r;
        int ok = alu2(d, k, a, c, size, &r);
        if (to_reg) setr(d, o.reg, size, ok ? r : fresh(d));
        else write_rm(d, &o, size, ok ? &r : NULL);
        return;
    }
    if (b >= 0x40 && b <= 0x4F) { kill_reg(d, b & 7); return; } /* 32-bit INC/DEC */
    if (b >= 0x50 && b <= 0x57 && !o.osz) { qs_df_val v = d->r[(b & 7) | rb]; push(d, &v); return; }
    if (b >= 0x58 && b <= 0x5F && !o.osz) {
        qs_df_val v;
        if (!qs_df_load(d, d->r[SP], (uint8_t)ptr, 0, &v)) v = fresh(d);
        d->r[SP] = plus(d, d->r[SP], ptr);
        d->r[(b & 7) | rb] = v;
        return;
    }
    if (b >= 0x70 && b <= 0x7F) return;
    if (b >= 0xB0 && b <= 0xB7) { kill_reg(d, reg8(&o, (b & 7) | rb)); return; }
    if (b >= 0xB8 && b <= 0xBF) { setr(d, (b & 7) | rb, o.os, konst(cut(imm(&o, o.i, o.os), o.os))); return; }
    if (b == 0x90 && !o.rex) return;
    if (b >= 0x90 && b <= 0x97) { kill_reg(d, AX), kill_reg(d, (b & 7) | rb); return; }
    switch (b) {
    case 0x0F: two_byte(d, &o, next_va); return;
    case 0x63:
        if (d->is32) break;
        modrm(d, &o, next_va);
        {
            qs_df_val v = read_rm(d, &o, 4);
            setr(d, o.reg, o.os, v.base ? fresh(d) : konst(cut((uint64_t)(int64_t)(int32_t)v.v, o.os)));
        }
        return;
    case 0x68: case 0x6A:
        if (o.osz) break;
        {
            qs_df_val v = konst(mask(d, imm(&o, o.i, b == 0x68 ? 4 : 1)));
            push(d, &v);
        }
        return;
    case 0x69: case 0x6B: modrm(d, &o, next_va); kill_reg(d, o.reg); return;
    case 0x80: case 0x81: case 0x83: case 0x82: {
        modrm(d, &o, next_va);
        uint32_t k = o.reg & 7, size = b & 1 ? o.os : 1;
        if (k == 7) return;
        qs_df_val r;
        int ok = size > 1 && alu2(d, k, read_rm(d, &o, size), konst(cut(imm(&o, o.i, b == 0x81 ? iz : 1), size)), size, &r);
        write_rm(d, &o, size, ok ? &r : NULL);
        return;
    }
    case 0x84: case 0x85: case 0xA8: case 0xA9: return;
    case 0x86: case 0x87:
        modrm(d, &o, next_va);
        kill_reg(d, b & 1 ? o.reg : reg8(&o, o.reg));
        write_rm(d, &o, b & 1 ? o.os : 1, NULL);
        return;
    case 0x88: modrm(d, &o, next_va); write_rm(d, &o, 1, NULL); return;
    case 0x89: {
        modrm(d, &o, next_va);
        qs_df_val v = getr(d, o.reg, o.os);
        write_rm(d, &o, o.os, &v);
        return;
    }
    case 0x8A: modrm(d, &o, next_va); kill_reg(d, reg8(&o, o.reg)); return;
    case 0x8B: {
        modrm(d, &o, next_va);
        qs_df_val v = read_rm(d, &o, o.os);
        setr(d, o.reg, o.os, v);
        return;
    }
    case 0x8D: { /* LEA ignores segments */
        o.seg = 0;
        modrm(d, &o, next_va);
        setr(d, o.reg, o.os, o.ea);
        return;
    }
    case 0xA0: case 0xA1: kill_reg(d, AX); return;
    case 0xA2: case 0xA3: store(d, fresh(d), 8, NULL, 0); return;
    case 0x98: kill_reg(d, AX); return;
    case 0x99: kill_reg(d, DX); return;
    case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3:
        modrm(d, &o, next_va);
        if (b == 0xC1 && (o.reg & 7) == 4 && o.mod == 3 && o.os >= 4) { /* SHL r, imm8 */
            const uint32_t n = at(&o, o.i) & (o.os == 8 ? 63 : 31);
            const qs_df_val v = getr(d, o.rm, o.os);
            uint64_t x, y;
            if (!v.base) { setr(d, o.rm, o.os, konst(cut(v.v << n, o.os))); return; }
            if (is_pair(d, v, &x, &y)) { setr(d, o.rm, o.os, either(d, konst(cut(x << n, o.os)), konst(cut(y << n, o.os)))); return; }
        }
        write_rm(d, &o, b & 1 ? o.os : 1, NULL);
        return;
    case 0xA4: case 0xA5: case 0xAA: case 0xAB: /* MOVS, STOS through RDI */
        if (o.seg) break;
        kill_reg(d, DI);
        if (b < 0xA8) kill_reg(d, SI);
        if (o.rep) kill_reg(d, CX);
        others_write(d);
        return;
    case 0xC6: case 0xC7: {
        modrm(d, &o, next_va);
        if (o.reg & 7) break;
        qs_df_val v = konst(cut(imm(&o, o.i, b == 0xC6 ? 1 : iz), b == 0xC6 ? 1 : o.os));
        write_rm(d, &o, b == 0xC6 ? 1 : o.os, &v);
        return;
    }
    case 0xF6: case 0xF7:
        modrm(d, &o, next_va);
        if ((o.reg & 7) < 2) return;
        if ((o.reg & 7) < 4) write_rm(d, &o, b & 1 ? o.os : 1, NULL);
        else kill_reg(d, AX), kill_reg(d, DX);
        return;
    case 0xFE: case 0xFF:
        modrm(d, &o, next_va);
        if ((o.reg & 7) < 2) { write_rm(d, &o, b & 1 ? o.os : 1, NULL); return; }
        if (b == 0xFF && (o.reg & 7) == 6 && !o.osz) {
            qs_df_val v = read_rm(d, &o, ptr);
            push(d, &v);
            return;
        }
        break;
    default: break;
    }
    reset(d);
}

void qs_df_step(qs_df *d, const qs_x86_job *j, const uint8_t *ins, uint64_t next_va) {
    uint32_t stack = d->r[SP].base;
    qs_df_val old[16];
    memcpy(old, d->r, sizeof old);
    step(d, j, ins, next_va);
    if (d->fr.on) {
        for (uint32_t i = 0; i < 16; i++)
            if (i != SP && !(i == BP && d->fr.bp) && (old[i].base != d->r[i].base || old[i].v != d->r[i].v)) note_address(d, d->r[i]);
    }
    if (d->r[SP].base != stack) /* the stack moved: pushes may now hit any older slot */
        for (uint32_t i = 0; i < d->nm; i++)
            if (!is_private(d, d->m[i].at, d->m[i].size, d->fr.esc)) d->m[i].weak = 1;
}

/* ---- APIs: parameter positions from Windows SDK 10.0.26100.0 (docs/sources.md S33) and OpenSSL 3.0.0 (S102) ---- */
enum { P_NONE = 15 };
enum { ID_STRING, ID_HANDLE, ID_BLOB, ID_CAPI, ID_PROPERTY, ID_FIXED, ID_PKEY, ID_CURVE, ID_NAME }; /* FIXED: the function stands for one algorithm */
static const struct api {
    const char *name, *dll; /* dll: prefix of the DLL names that export it */
    uint8_t how, id, size;  /* id: algorithm argument; size: key size argument */
    uint8_t blob;           /* ID_HANDLE: blob type argument, else P_NONE */
    uint16_t alg;           /* ID_FIXED */
} k_api[] = {
    {"BCryptOpenAlgorithmProvider", "bcrypt", ID_STRING, 1, P_NONE, P_NONE}, /* bcrypt.h:1101 */
    {"BCryptGenerateKeyPair", "bcrypt", ID_HANDLE, 0, 2, P_NONE},            /* bcrypt.h:1217 */
    {"BCryptImportKeyPair", "bcrypt", ID_HANDLE, 0, P_NONE, 2},              /* bcrypt.h:1295 */
    {"BCryptSetProperty", "bcrypt", ID_PROPERTY, 1, 2, P_NONE},              /* bcrypt.h:1177 */
    {"NCryptCreatePersistedKey", "ncrypt", ID_STRING, 2, P_NONE, P_NONE},    /* ncrypt.h:789 */
    {"NCryptImportKey", "ncrypt", ID_BLOB, 2, P_NONE, P_NONE},               /* ncrypt.h:1330 */
    {"NCryptSetProperty", "ncrypt", ID_PROPERTY, 1, 2, P_NONE},              /* ncrypt.h:1219 */
    {"CryptGenKey", "advapi32", ID_CAPI, 1, 2, P_NONE},                      /* wincrypt.h:1133 */
    {"CryptGenKey", "cryptsp", ID_CAPI, 1, 2, P_NONE},
    {"CryptGenKey", "api-ms-win-security-cryptoapi-", ID_CAPI, 1, 2, P_NONE},
    /* OpenSSL: exported by the DLLs of k_openssl */
    {"RSA_generate_key_ex", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_RSA},                    /* rsa.h:260 */
    {"RSA_generate_key", NULL, ID_FIXED, P_NONE, 0, P_NONE, QS_ALG_RSA},                       /* rsa.h:253 */
    {"RSA_generate_multi_prime_key", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_RSA},           /* rsa.h:263 */
    {"EVP_PKEY_CTX_set_rsa_keygen_bits", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_RSA},       /* rsa.h:125 */
    {"DH_generate_parameters_ex", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_FFDH},             /* dh.h:212 */
    {"EVP_PKEY_CTX_set_dh_paramgen_prime_len", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_FFDH}, /* dh.h:39 */
    {"DSA_generate_parameters_ex", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_DSA},             /* dsa.h:167 */
    {"EVP_PKEY_CTX_set_dsa_paramgen_bits", NULL, ID_FIXED, P_NONE, 1, P_NONE, QS_ALG_DSA},     /* dsa.h:28 */
    {"EC_KEY_new_by_curve_name", NULL, ID_CURVE, 0, P_NONE, P_NONE, 0},                        /* ec.h:996 */
    {"EC_KEY_new_by_curve_name_ex", NULL, ID_CURVE, 2, P_NONE, P_NONE, 0},                     /* ec.h:985 */
    {"EC_GROUP_new_by_curve_name", NULL, ID_CURVE, 0, P_NONE, P_NONE, 0},                      /* ec.h:478 */
    {"EC_GROUP_new_by_curve_name_ex", NULL, ID_CURVE, 2, P_NONE, P_NONE, 0},                   /* ec.h:467 */
    {"EVP_PKEY_CTX_set_ec_paramgen_curve_nid", NULL, ID_CURVE, 1, P_NONE, P_NONE, 0},          /* ec.h:31 */
    {"EVP_PKEY_CTX_new_id", NULL, ID_PKEY, 0, P_NONE, P_NONE, 0},                              /* evp.h:1775 */
    {"EVP_PKEY_new_raw_private_key", NULL, ID_PKEY, 0, P_NONE, P_NONE, 0},                     /* evp.h:1810 */
    {"EVP_PKEY_new_raw_public_key", NULL, ID_PKEY, 0, P_NONE, P_NONE, 0},                      /* evp.h:1816 */
    {"EVP_PKEY_CTX_new_from_name", NULL, ID_NAME, 1, P_NONE, P_NONE, 0},                       /* evp.h:1776 */
    {"EVP_PKEY_Q_keygen", NULL, ID_NAME, 2, 3, P_NONE, 0},                                     /* evp.h:1972, rsa.h:249 */
};
static const char *const k_openssl[] = {"libcrypto", "libeay32", "msys-crypto", "cygcrypto"};
/* EVP_PKEY_* and curves: numbers of obj_mac.h */
static const struct { uint16_t v, alg; } k_pkey[] = {{6, QS_ALG_RSA}, {19, QS_ALG_RSA}, {912, QS_ALG_RSA}, {116, QS_ALG_DSA}, {28, QS_ALG_FFDH}, {920, QS_ALG_FFDH},
    {408, QS_ALG_EC_UNSPECIFIED}, {1172, QS_ALG_EC_UNSPECIFIED}, {1034, QS_ALG_X25519}, {1035, QS_ALG_X448}, {1087, QS_ALG_ED25519}, {1088, QS_ALG_ED448}};
static const struct { uint16_t v, bits; } k_nid[] = {{409, 192}, {713, 224}, {415, 256}, {715, 384}, {716, 521}, {714, 256}, {927, 256}, {931, 384}, {933, 512}, {1172, 256}};
/* names of providers/implementations/include/prov/names.h of OpenSSL 3.5.0; compared without regard to case */
static const struct { const char *s; uint16_t alg; } k_name[] = {{"RSA", QS_ALG_RSA}, {"RSA-PSS", QS_ALG_RSA}, {"DSA", QS_ALG_DSA}, {"DH", QS_ALG_FFDH}, {"DHX", QS_ALG_FFDH},
    {"EC", QS_ALG_EC_UNSPECIFIED}, {"SM2", QS_ALG_EC_UNSPECIFIED}, {"X25519", QS_ALG_X25519}, {"X448", QS_ALG_X448}, {"ED25519", QS_ALG_ED25519}, {"ED448", QS_ALG_ED448}};

static int exports_it(const struct api *a, const char *dll) {
    if (a->dll) return _strnicmp(dll, a->dll, strlen(a->dll)) == 0;
    for (uint32_t i = 0; i < sizeof k_openssl / sizeof *k_openssl; i++)
        if (_strnicmp(dll, k_openssl[i], strlen(k_openssl[i])) == 0) return 1;
    return 0;
}
#define N_API (sizeof k_api / sizeof k_api[0])

static const struct { const char *s; uint16_t alg; uint16_t bits; } k_alg[] = { /* bcrypt.h:828-869 */
    {"RSA", QS_ALG_RSA, 0}, {"RSA_SIGN", QS_ALG_RSA, 0}, {"DH", QS_ALG_FFDH, 0}, {"DSA", QS_ALG_DSA, 0},
    {"ECDSA_P256", QS_ALG_ECDSA, 256}, {"ECDSA_P384", QS_ALG_ECDSA, 384}, {"ECDSA_P521", QS_ALG_ECDSA, 521},
    {"ECDH_P256", QS_ALG_ECDH, 256}, {"ECDH_P384", QS_ALG_ECDH, 384}, {"ECDH_P521", QS_ALG_ECDH, 521},
    {"ECDSA", QS_ALG_ECDSA, 0}, {"ECDH", QS_ALG_ECDH, 0}};
static const struct { const char *s; uint16_t alg; } k_blob[] = { /* bcrypt.h:462-465, 490, 595-596, 625-626 */
    {"RSAPUBLICBLOB", QS_ALG_RSA}, {"RSAPRIVATEBLOB", QS_ALG_RSA}, {"RSAFULLPRIVATEBLOB", QS_ALG_RSA}, {"CAPIPUBLICBLOB", QS_ALG_RSA},
    {"CAPIPRIVATEBLOB", QS_ALG_RSA}, {"DHPUBLICBLOB", QS_ALG_FFDH}, {"DHPRIVATEBLOB", QS_ALG_FFDH}, {"DSAPUBLICBLOB", QS_ALG_DSA},
    {"DSAPRIVATEBLOB", QS_ALG_DSA},
    {"ECCPUBLICBLOB", QS_ALG_EC_UNSPECIFIED}, {"ECCPRIVATEBLOB", QS_ALG_EC_UNSPECIFIED}, {"ECCFULLPUBLICBLOB", QS_ALG_EC_UNSPECIFIED}, /* :503-509 */
    {"ECCFULLPRIVATEBLOB", QS_ALG_EC_UNSPECIFIED}, {"SSLECCPUBLICBLOB", QS_ALG_EC_UNSPECIFIED},
    {"CAPIDHPUBLICBLOB", QS_ALG_FFDH}, {"CAPIDHPRIVATEBLOB", QS_ALG_FFDH}, {"CAPIDSAPUBLICBLOB", QS_ALG_DSA}, /* :597-598, 627-630 */
    {"CAPIDSAPRIVATEBLOB", QS_ALG_DSA}, {"V2CAPIDSAPUBLICBLOB", QS_ALG_DSA}, {"V2CAPIDSAPRIVATEBLOB", QS_ALG_DSA}};
/* formats that do not say which algorithm: bcrypt.h:267, 445-446; ncrypt.h:1300, 1311, 1314-1316 */
static const char *const k_any_blob[] = {"PUBLICBLOB", "PRIVATEBLOB", "OpaqueKeyBlob", "PcpTpmProtectedKeyBlob", "PcpTpmPersistentKeyBlob", "PKCS7_ENVELOPE",
    "PKCS8_PRIVATEKEY", "OpaqueTransport"};
static const struct { uint32_t v; uint16_t alg; uint16_t bits; } k_handle[] = { /* bcrypt.h:926-964 */
    {0xE1, QS_ALG_RSA, 0}, {0xF1, QS_ALG_ECDSA, 0}, {0x281, QS_ALG_FFDH, 0}, {0x291, QS_ALG_ECDH, 0}, {0x2A1, QS_ALG_ECDH, 256},
    {0x2B1, QS_ALG_ECDH, 384}, {0x2C1, QS_ALG_ECDH, 521}, {0x2D1, QS_ALG_DSA, 0}, {0x2E1, QS_ALG_ECDSA, 256}, {0x2F1, QS_ALG_ECDSA, 384},
    {0x301, QS_ALG_ECDSA, 521}, {0x311, QS_ALG_RSA, 0}};
static const struct { uint32_t v; uint16_t alg; } k_capi[] = { /* wincrypt.h:302-350 */
    {0x2400, QS_ALG_RSA}, {0xA400, QS_ALG_RSA}, {0x2200, QS_ALG_DSA}, {0xAA01, QS_ALG_FFDH}, {0xAA02, QS_ALG_FFDH}, {0xAA05, QS_ALG_ECDH},
    {0xAE06, QS_ALG_ECDH}, {0x2203, QS_ALG_ECDSA}};

int qs_df_named(const char *s, uint16_t *alg, uint16_t *bits) {
    for (uint32_t i = 0; i < sizeof k_alg / sizeof k_alg[0]; i++)
        if (strcmp(s, k_alg[i].s) == 0) return *alg = k_alg[i].alg, *bits = k_alg[i].bits, 1;
    return 0;
}

const char *qs_df_api_name(uint32_t api) { return api < N_API ? k_api[api].name : NULL; }

static int import_cmp(const void *a, const void *b) {
    uint32_t x = ((const qs_df_import *)a)->slot_rva, y = ((const qs_df_import *)b)->slot_rva;
    return x < y ? -1 : x > y;
}

qs_rc qs_df_imports(const qs_pe_tables *t, qs_df_import **v, uint32_t *n) {
    *v = NULL, *n = 0;
    for (int pass = 0; t && pass < 2; pass++) {
        uint32_t k = 0;
        for (uint32_t i = 0; i < t->num_entries; i++) {
            const qs_imp_entry *e = &t->entries[i];
            const char *fn = qs_pe_str(t, e->name), *dll = qs_pe_str(t, t->modules[e->module].name);
            if (!fn || !dll || !(e->slot_loc.validity & QS_LOC_HAS_RVA)) continue;
            for (uint32_t a = 0; a < N_API; a++) {
                if (strcmp(fn, k_api[a].name) != 0 || !exports_it(&k_api[a], dll)) continue;
                if (pass) (*v)[k] = (qs_df_import){e->slot_loc.rva, (uint8_t)a};
                k++;
                break;
            }
        }
        if (!pass) {
            if (!k) return QS_RC_OK;
            *v = (qs_df_import *)malloc((size_t)k * sizeof **v);
            if (!*v) return QS_RC_NO_MEMORY;
        }
        *n = k;
    }
    if (*n > 1) qsort(*v, *n, sizeof **v, import_cmp);
    return QS_RC_OK;
}

uint32_t qs_df_wanted(uint32_t api, uint8_t primary[2]) {
    primary[0] = primary[1] = P_NONE;
    if (api >= N_API) return 0;
    const struct api *a = &k_api[api];
    if (a->how == ID_FIXED) return primary[0] = a->size, 1u << a->size; /* several sizes: one entry for each */
    if (a->how != ID_PROPERTY) primary[0] = a->id, primary[1] = a->blob;
    uint32_t m = 1u << a->id;
    if (a->how == ID_PROPERTY) return m; /* the size is behind a pointer: not followed */
    if (a->size != P_NONE) m |= 1u << a->size;
    if (a->blob != P_NONE) m |= 1u << a->blob;
    return m;
}
int qs_df_opens(uint32_t api) { return api < N_API && strcmp(k_api[api].name, "BCryptOpenAlgorithmProvider") == 0; }
int qs_df_takes_handle(uint32_t api) { return api < N_API && k_api[api].how == ID_HANDLE; }
int qs_df_size_behind(uint32_t api) { return api < N_API && k_api[api].how == ID_PROPERTY ? k_api[api].size : -1; }
void qs_df_drop_size(qs_df_call *c) {
    if (c->api < N_API && k_api[c->api].size != P_NONE) c->a[k_api[c->api].size].known = 0;
}

void qs_df_args(const qs_df *d, int tail, qs_df_call *c) {
    static const uint8_t reg[4] = {CX, DX, 8, 9};
    uint32_t w = d->is32 ? 4 : 8;
    memset(c->a, 0, sizeof c->a);
    for (uint32_t i = 0; i < QS_DF_ARGS; i++) {
        qs_df_val v, p;
        if (!d->is32 && i < 4) v = d->r[reg[i]];
        else if (!qs_df_load(d, plus(d, d->r[SP], (uint64_t)w * (i + (tail ? 1u : 0u))), (uint8_t)w, 1, &v)) continue;
        if (!v.base) c->a[i].known = 1, c->a[i].v = v.v;
        else if (qs_df_load(d, v, 4, 0, &p) && !p.base) c->a[i].pointee_known = 1, c->a[i].pointee = (uint32_t)p.v;
    }
}

/* NUL-terminated string of printable ASCII at va, w = 2: in UTF-16LE; its length, or 0 */
static uint32_t text_at(qs_buf f, const qs_pe *pe, uint64_t va, uint32_t w, char *out, uint32_t cap, uint8_t *writable) {
    for (uint32_t i = 0; i < cap; i++) {
        const uint8_t *p = bytes_at(f, pe, va + (uint64_t)w * i, w, writable);
        if (!p || (w == 2 && p[1])) return 0;
        out[i] = (char)p[0];
        if (!p[0]) return i;
        if (p[0] < 0x21 || p[0] > 0x7E) return 0;
    }
    return 0;
}

static uint32_t wide(qs_buf f, const qs_pe *pe, uint64_t va, char *out, uint32_t cap, uint8_t *writable) { return text_at(f, pe, va, 2, out, cap, writable); }
static uint32_t size_ok(uint64_t v) { return v >= 128 && v <= 65535 ? (uint32_t)v : 0; }

qs_df_fact qs_df_meaning(qs_buf f, const qs_pe *pe, const qs_df_call *c) {
    qs_df_fact r = {QS_DF_UNDETERMINED, 0, 0, 0};
    uint8_t wr = 0;
    if (c->api >= N_API) return r;
    const struct api *a = &k_api[c->api];
    if (a->how == ID_FIXED) return (qs_df_fact){QS_DF_PUBLIC_KEY, a->alg, 0, c->a[a->size].known ? size_ok((uint32_t)c->a[a->size].v) : 0};
    const qs_df_arg *id = &c->a[a->id];
    char s[64] = "";
    if (a->how == ID_CURVE) { /* whatever the number: a curve */
        r = (qs_df_fact){QS_DF_PUBLIC_KEY, QS_ALG_EC_UNSPECIFIED, 0, 0};
        for (uint32_t i = 0; id->known && i < sizeof k_nid / sizeof *k_nid; i++)
            if ((uint32_t)id->v == k_nid[i].v) r.bits = k_nid[i].bits;
        return r;
    }
    if (a->how == ID_PKEY) {
        if (id->known) r.cls = QS_DF_OTHER;
        for (uint32_t i = 0; id->known && i < sizeof k_pkey / sizeof *k_pkey; i++)
            if ((uint32_t)id->v == k_pkey[i].v) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_pkey[i].alg, 0, 0};
        return r;
    }
    if (a->how == ID_NAME) {
        if (!id->known || !text_at(f, pe, id->v, 1, s, sizeof s, &wr)) return r;
        r.cls = QS_DF_OTHER;
        for (uint32_t i = 0; i < sizeof k_name / sizeof *k_name; i++)
            if (_stricmp(s, k_name[i].s) == 0) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_name[i].alg, wr, 0};
        if (r.algorithm == QS_ALG_RSA && a->size != P_NONE && c->a[a->size].known) r.bits = size_ok(c->a[a->size].v); /* for "EC" that argument is a text */
        return r;
    }
    /* CNG strings are pointers of the image's own address width; CryptGenKey and handles are 32-bit values */
    if (a->how == ID_STRING || a->how == ID_BLOB || a->how == ID_PROPERTY) {
        if (!id->known || !wide(f, pe, id->v, s, sizeof s, &wr)) {
            if (a->how == ID_PROPERTY) r.cls = QS_DF_SKIP;
            return r;
        }
    }
    switch (a->how) {
    case ID_STRING:
        r.cls = QS_DF_OTHER;
        for (uint32_t i = 0; i < sizeof k_alg / sizeof k_alg[0]; i++)
            if (strcmp(s, k_alg[i].s) == 0) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_alg[i].alg, wr, k_alg[i].bits};
        return r;
    case ID_HANDLE:
        if (c->by_name) {
            if (!id->known || !wide(f, pe, id->v, s, sizeof s, &wr)) return r;
            r.cls = QS_DF_OTHER;
            for (uint32_t i = 0; i < sizeof k_alg / sizeof k_alg[0]; i++)
                if (strcmp(s, k_alg[i].s) == 0) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_alg[i].alg, wr, k_alg[i].bits};
            if (r.cls == QS_DF_PUBLIC_KEY && a->blob == P_NONE && !r.bits && c->a[a->size].known) r.bits = size_ok(c->a[a->size].v);
            return r;
        }
        for (uint32_t i = 0; id->known && i < sizeof k_handle / sizeof k_handle[0]; i++)
            if (id->v == k_handle[i].v) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_handle[i].alg, 0, k_handle[i].bits};
        if (a->blob != P_NONE) {
            if (r.cls == QS_DF_PUBLIC_KEY || !c->a[a->blob].known || !wide(f, pe, c->a[a->blob].v, s, sizeof s, &wr)) return r;
        } else {
            uint32_t bits = c->a[a->size].known ? size_ok(c->a[a->size].v) : 0;
            if (bits) r.bits = bits;
            if (r.cls != QS_DF_PUBLIC_KEY && bits) r.cls = QS_DF_KEY_SIZE_ONLY;
            return r;
        }
    /* fallthrough */
    case ID_BLOB:
        for (uint32_t i = 0; i < sizeof k_blob / sizeof k_blob[0]; i++)
            if (strcmp(s, k_blob[i].s) == 0) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_blob[i].alg, wr, 0, 0};
        for (uint32_t i = 0; i < sizeof k_any_blob / sizeof k_any_blob[0]; i++)
            if (strcmp(s, k_any_blob[i]) == 0) r.any_format = 1;
        return r;
    case ID_CAPI: {
        /* the upper 16 bits of dwFlags are the key size (KEY_LENGTH_MASK, RSA1024BIT_KEY) */
        uint32_t bits = c->a[a->size].known ? size_ok((uint32_t)c->a[a->size].v >> 16) : 0;
        if (id->known && (uint32_t)id->v > 2) { /* 1, 2: AT_KEYEXCHANGE, AT_SIGNATURE: the provider decides */
            r.cls = QS_DF_OTHER;
            for (uint32_t i = 0; i < sizeof k_capi / sizeof k_capi[0]; i++)
                if ((uint32_t)id->v == k_capi[i].v) r = (qs_df_fact){QS_DF_PUBLIC_KEY, k_capi[i].alg, 0, bits};
        } else if (id->known && bits) r = (qs_df_fact){QS_DF_KEY_SIZE_ONLY, 0, 0, bits};
        return r;
    }
    default: { /* ID_PROPERTY: NCRYPT_LENGTH_PROPERTY (ncrypt.h:804), BCRYPT_KEY_LENGTH (bcrypt.h:296) */
        r.cls = QS_DF_SKIP;
        if (strcmp(s, a->dll[0] == 'n' ? "Length" : "KeyLength") != 0) return r;
        r.cls = QS_DF_UNDETERMINED;
        const qs_df_arg *v = &c->a[a->size];
        const uint8_t *p = v->known ? bytes_at(f, pe, v->v, 4, NULL) : NULL;
        uint32_t bits = !c->a[3].known || (uint32_t)c->a[3].v != 4 ? 0 : size_ok(p ? rd(p, 4) : v->pointee_known ? v->pointee : 0);
        if (bits) r.cls = QS_DF_KEY_SIZE_ONLY, r.bits = bits;
        return r;
    }
    }
}

qs_rc qs_df_write(qs_json *j, qs_buf f, const qs_pe *pe, const qs_df_call *v, uint32_t n, int truncated) {
    uint32_t cnt[QS_DF_UNDETERMINED + 1] = {0}, listed = 0, calls = 0, any = 0;
    for (uint32_t i = 0, e; i < n; i = e) { /* one call: entry i and its alternatives */
        int cls = -1, partial = 0, format = 0;
        for (e = i; e < n && (e == i || v[e].alt); e++) {
            const qs_df_fact m = qs_df_meaning(f, pe, &v[e]);
            const int k = m.cls;
            format |= m.any_format;
            partial |= v[e].partial;
            cls = cls < 0 || cls == k ? k : cls == QS_DF_PUBLIC_KEY || k == QS_DF_PUBLIC_KEY ? QS_DF_PUBLIC_KEY : QS_DF_UNDETERMINED;
        }
        if (partial && cls != QS_DF_PUBLIC_KEY) cls = QS_DF_UNDETERMINED;
        any += cls == QS_DF_UNDETERMINED && format;
        cnt[cls]++;
        calls++;
    }
    qs_json_obj_begin(j);
    qs_json_ku64(j, "calls", calls - cnt[QS_DF_SKIP]);
    qs_json_ku64(j, "public_key", cnt[QS_DF_PUBLIC_KEY]);
    qs_json_ku64(j, "key_size_only", cnt[QS_DF_KEY_SIZE_ONLY]);
    qs_json_ku64(j, "other_algorithm", cnt[QS_DF_OTHER]);
    qs_json_ku64(j, "undetermined", cnt[QS_DF_UNDETERMINED]);
    qs_json_ku64(j, "any_format", any); /* of the undetermined */
    qs_json_kbool(j, "truncated", truncated);
    qs_json_key(j, "listed"); /* in address order; calls that pass another algorithm (AES, SHA-256 ...) are only counted */
    qs_json_arr_begin(j);
    for (uint32_t i = 0, first = 0, pk = 0; i < n && listed < QS_DF_MAX_LISTED; i++) {
        qs_df_fact m = qs_df_meaning(f, pe, &v[i]);
        if (!v[i].alt) { /* does any alternative name a public-key algorithm? then only those are listed */
            first = i, pk = 0;
            for (uint32_t e = i; e < n && (e == i || v[e].alt); e++) pk |= qs_df_meaning(f, pe, &v[e]).cls == QS_DF_PUBLIC_KEY;
        }
        int again = 0, all_other = 1, partial = 0;
        if (pk) {
            for (uint32_t e = first; e < i; e++) {
                qs_df_fact q = qs_df_meaning(f, pe, &v[e]);
                again |= q.cls == QS_DF_PUBLIC_KEY && q.algorithm == m.algorithm && q.bits == m.bits;
            }
            if (m.cls != QS_DF_PUBLIC_KEY || again) continue;
        } else {
            if (v[i].alt || m.cls == QS_DF_SKIP) continue;
            for (uint32_t e = i; e < n && (e == i || v[e].alt); e++)
                all_other &= qs_df_meaning(f, pe, &v[e]).cls == QS_DF_OTHER, partial |= v[e].partial;
            if (all_other && !partial) continue;
            if (all_other || partial || (i + 1 < n && v[i + 1].alt)) m = (qs_df_fact){QS_DF_UNDETERMINED, 0, 0, 0};
        }
        listed++;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "rva", v[i].rva);
        qs_json_kstr(j, "api", qs_df_api_name(v[i].api));
        if (m.cls == QS_DF_PUBLIC_KEY) qs_json_kstr(j, "algorithm", qs_algorithm_name(m.algorithm));
        if (m.bits) qs_json_ku64(j, "key_bits", m.bits);
        if (v[i].followed && m.cls != QS_DF_UNDETERMINED) qs_json_kbool(j, "followed", 1);
        qs_json_kbool(j, "reachable", v[i].reachable);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return j->err;
}
