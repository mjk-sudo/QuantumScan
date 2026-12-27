/* See cpu.h. Checked against the real CPU by tools/emucheck. */
#include "emu/cpu.h"

#include <string.h>
#if defined(_M_X64)
#include <intrin.h>
#endif

typedef struct insn {
    const uint8_t *p;
    int avail, n;    /* bytes that may be read, bytes consumed */
    int bad;         /* ran out of bytes or an encoding that is not handled */
    int p66, p67, rep, repne, lock, seg, rex;
    int os;          /* operand size 2, 4, 8 */
    int mod, reg, rm;
    uint64_t ea;
} insn;

static __forceinline uint64_t mask_of(int n) { return n == 8 ? ~UINT64_C(0) : (UINT64_C(1) << (8 * n)) - 1; }
static __forceinline uint64_t top_of(int n) { return UINT64_C(1) << (8 * n - 1); }
static __forceinline uint64_t sx(uint64_t v, int n) { return n == 8 ? v : ((v & mask_of(n)) ^ top_of(n)) - top_of(n); }

/* ---- memory ---- */

static __forceinline qs_cpu_region *find(qs_cpu *c, uint64_t a, uint64_t n) {
    for (uint32_t i = 0; i < c->n_regions; i++) {
        qs_cpu_region *g = &c->reg[i];
        uint64_t o = a - g->base; /* wraps to a large value below the base */
        if (o < g->size && n <= g->size - o) return g;
    }
    return NULL;
}

uint8_t *qs_cpu_ptr(qs_cpu *c, uint64_t a, uint64_t n) {
    qs_cpu_region *g = find(c, a, n);
    return g ? g->p + (a - g->base) : NULL;
}

int qs_cpu_is_dirty(qs_cpu *c, uint64_t a) {
    qs_cpu_region *g = find(c, a, 1);
    if (g == NULL || g->dirty == NULL) return 0;
    a -= g->base;
    return g->dirty[a >> 3] >> (a & 7) & 1;
}

static __forceinline void mark(qs_cpu_region *g, uint64_t o, int n) {
    if (g->dirty == NULL) return;
    if (o < g->lo) g->lo = o;
    if (o + (uint64_t)n > g->hi) g->hi = o + (uint64_t)n;
    if ((o & 7) + (uint64_t)n <= 8) {
        g->dirty[o >> 3] |= (uint8_t)(((1u << n) - 1) << (o & 7));
        return;
    }
    for (int i = 0; i < n; i++) g->dirty[(o + (uint64_t)i) >> 3] |= (uint8_t)(1u << ((o + (uint64_t)i) & 7));
}

void qs_cpu_touch(qs_cpu *c, uint64_t a, uint64_t n) {
    qs_cpu_region *g = find(c, a, n);
    for (uint64_t i = 0; g && i < n; i++) mark(g, a - g->base + i, 1);
}

static int raise(qs_cpu *c, int fault, uint32_t code) {
    c->xcode = code, c->xparams = 0, c->xskip = 0;
    return c->fault = fault;
}
static int bad_access(qs_cpu *c, uint32_t write, uint64_t a) {
    raise(c, QS_CPU_BAD_MEMORY, 0xC0000005u);
    c->xparams = 2, c->xinfo[0] = write, c->xinfo[1] = (uint32_t)a;
    return QS_CPU_BAD_MEMORY;
}

int qs_cpu_read(qs_cpu *c, uint64_t a, int n, uint64_t *v) {
    const uint8_t *p = qs_cpu_ptr(c, a, (uint64_t)n);
    *v = 0;
    if (p == NULL) return bad_access(c, 0, a);
    switch (n) { /* fixed sizes compile to single moves */
    case 1: *v = *p; break;
    case 2: memcpy(v, p, 2); break;
    case 4: memcpy(v, p, 4); break;
    default: memcpy(v, p, (size_t)n);
    }
    return QS_CPU_OK;
}

int qs_cpu_write(qs_cpu *c, uint64_t a, int n, uint64_t v) {
    qs_cpu_region *g = find(c, a, (uint64_t)n);
    if (g == NULL) return bad_access(c, 1, a);
    memcpy(g->p + (a - g->base), &v, (size_t)n);
    mark(g, a - g->base, n);
    return QS_CPU_OK;
}

static __forceinline uint64_t rd(qs_cpu *c, uint64_t a, int n) {
    uint64_t v;
    qs_cpu_read(c, a, n, &v);
    return v;
}
static __forceinline void wr(qs_cpu *c, uint64_t a, int n, uint64_t v) { qs_cpu_write(c, a, n, v); }

/* ---- decoding ---- */

static __forceinline uint32_t u8(insn *d) {
    if (d->n >= d->avail) {
        d->bad = 1;
        return 0;
    }
    return d->p[d->n++];
}
static __forceinline uint64_t imm(insn *d, int n) { /* zero-extended */
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v |= (uint64_t)u8(d) << (8 * i);
    return v;
}
static uint64_t simm(insn *d, int n) { return sx(imm(d, n), n); }
static int immz(const insn *d) { return d->os == 2 ? 2 : 4; }

/* imm_len: immediate bytes after the operand, needed for RIP-relative addresses */
static void modrm(qs_cpu *c, insn *d, int imm_len) {
    uint32_t m = u8(d);
    d->mod = (int)(m >> 6), d->reg = (int)(m >> 3 & 7) | (d->rex & 4) << 1, d->rm = (int)(m & 7);
    if (d->mod == 3) {
        d->rm |= (d->rex & 1) << 3;
        return;
    }
    if (!c->is64 && d->p67) { /* 16-bit addressing: BX or BP, SI or DI, a displacement */
        static const int8_t b16[8] = {3, 3, 5, 5, -1, -1, 5, 3}, i16[8] = {6, 7, 6, 7, 6, 7, -1, -1};
        uint64_t o = 0;
        int abs16 = d->mod == 0 && d->rm == 6;
        if (b16[d->rm] >= 0 && !abs16) o += c->r[b16[d->rm]];
        if (i16[d->rm] >= 0) o += c->r[i16[d->rm]];
        if (d->mod == 1) o += simm(d, 1);
        else if (d->mod == 2 || abs16) o += imm(d, 2);
        d->ea = (o & 0xFFFF) + (d->seg ? c->seg_base : 0);
        return;
    }
    uint64_t a = 0;
    int base = d->rm, disp = d->mod == 1 ? 1 : d->mod == 2 ? 4 : 0, rip = 0;
    if (base == 4) {
        uint32_t s = u8(d);
        int idx = (int)(s >> 3 & 7) | (d->rex & 2) << 2;
        base = (int)(s & 7);
        if (idx != 4) a = c->r[idx] << (s >> 6);
        if (base == 5 && d->mod == 0) disp = 4;
        else a += c->r[base | (d->rex & 1) << 3];
    } else if (base == 5 && d->mod == 0) {
        disp = 4, rip = c->is64;
    } else {
        a = c->r[base | (d->rex & 1) << 3];
    }
    if (disp) a += simm(d, disp);
    if (rip) a += c->ip + (uint64_t)d->n + (uint64_t)imm_len;
    if (!c->is64 || d->p67) a &= 0xFFFFFFFFu;
    d->ea = a;
    if (d->seg) d->ea += c->seg_base;
    if (!c->is64) d->ea &= 0xFFFFFFFFu;
}

/* ---- operands ---- */

static __forceinline uint64_t getr(const qs_cpu *c, const insn *d, int i, int n) {
    if (n == 1 && !d->rex && i >= 4 && i < 8) return c->r[i - 4] >> 8 & 0xFF;
    return c->r[i] & mask_of(n);
}
static __forceinline void setr(qs_cpu *c, const insn *d, int i, int n, uint64_t v) {
    if (n == 1 && !d->rex && i >= 4 && i < 8) c->r[i - 4] = (c->r[i - 4] & ~UINT64_C(0xFF00)) | (v & 0xFF) << 8;
    else if (n >= 4) c->r[i] = v & mask_of(n);
    else c->r[i] = (c->r[i] & ~mask_of(n)) | (v & mask_of(n));
}
static __forceinline uint64_t getm(qs_cpu *c, const insn *d, int n) { return d->mod == 3 ? getr(c, d, d->rm, n) : rd(c, d->ea, n); }
static __forceinline void setm(qs_cpu *c, const insn *d, int n, uint64_t v) {
    if (d->mod == 3) setr(c, d, d->rm, n, v);
    else wr(c, d->ea, n, v);
}

static void push(qs_cpu *c, int n, uint64_t v) {
    uint64_t sp = c->r[4] - (uint64_t)n;
    if (!c->is64) sp &= 0xFFFFFFFFu;
    wr(c, sp, n, v);
    if (!c->fault) c->r[4] = sp;
}
static uint64_t pop(qs_cpu *c, int n) {
    uint64_t v = rd(c, c->r[4], n);
    if (!c->fault) {
        c->r[4] += (uint64_t)n;
        if (!c->is64) c->r[4] &= 0xFFFFFFFFu;
    }
    return v;
}

/* ---- flags ---- */

static __forceinline void put(qs_cpu *c, uint32_t bit, int on) { c->fl = on ? c->fl | bit : c->fl & ~bit; }

static __forceinline void flags_szp(qs_cpu *c, uint64_t v, int n) {
    uint32_t b = (uint32_t)(v & 0xFF);
    b ^= b >> 4, b ^= b >> 2, b ^= b >> 1;
    put(c, QS_FL_PF, !(b & 1));
    put(c, QS_FL_ZF, (v & mask_of(n)) == 0);
    put(c, QS_FL_SF, (v & top_of(n)) != 0);
}

static uint64_t f_add(qs_cpu *c, uint64_t a, uint64_t b, uint64_t cin, int n) {
    uint64_t m = mask_of(n), v = (a + b + cin) & m;
    uint64_t carry = (a & b) | ((a | b) & ~v);
    put(c, QS_FL_CF, (carry & top_of(n)) != 0);
    put(c, QS_FL_OF, ((a ^ v) & (b ^ v) & top_of(n)) != 0);
    put(c, QS_FL_AF, ((a ^ b ^ v) & 0x10) != 0);
    flags_szp(c, v, n);
    return v;
}
static uint64_t f_sub(qs_cpu *c, uint64_t a, uint64_t b, uint64_t bin, int n) {
    uint64_t v = (a - b - bin) & mask_of(n);
    uint64_t borrow = (~a & b) | ((~a | b) & v);
    put(c, QS_FL_CF, (borrow & top_of(n)) != 0);
    put(c, QS_FL_OF, ((a ^ b) & (a ^ v) & top_of(n)) != 0);
    put(c, QS_FL_AF, ((a ^ b ^ v) & 0x10) != 0);
    flags_szp(c, v, n);
    return v;
}
static uint64_t f_logic(qs_cpu *c, uint64_t v, int n) {
    c->fl &= ~(QS_FL_CF | QS_FL_OF | QS_FL_AF); /* AF is undefined */
    flags_szp(c, v, n);
    return v & mask_of(n);
}

/* 0 ADD, 1 OR, 2 ADC, 3 SBB, 4 AND, 5 SUB, 6 XOR, 7 CMP (result not stored by the caller) */
static uint64_t alu(qs_cpu *c, int op, uint64_t a, uint64_t b, int n) {
    a &= mask_of(n), b &= mask_of(n);
    switch (op) {
    case 0: return f_add(c, a, b, 0, n);
    case 1: return f_logic(c, a | b, n);
    case 2: return f_add(c, a, b, c->fl & 1, n);
    case 3: return f_sub(c, a, b, c->fl & 1, n);
    case 4: return f_logic(c, a & b, n);
    case 6: return f_logic(c, a ^ b, n);
    default: return f_sub(c, a, b, 0, n);
    }
}

static uint64_t incdec(qs_cpu *c, uint64_t a, int dec, int n) {
    uint32_t cf = c->fl & QS_FL_CF;
    a = dec ? f_sub(c, a & mask_of(n), 1, 0, n) : f_add(c, a & mask_of(n), 1, 0, n);
    c->fl = (c->fl & ~QS_FL_CF) | cf;
    return a;
}

/* 0 ROL, 1 ROR, 2 RCL, 3 RCR, 4 SHL, 5 SHR, 6 SAL, 7 SAR. OF is defined for a count of 1 only. */
static uint64_t shift(qs_cpu *c, int op, uint64_t a, uint32_t cnt, int n) {
    uint32_t bits = (uint32_t)n * 8;
    uint64_t m = mask_of(n), top = top_of(n);
    a &= m;
    cnt &= n == 8 ? 63 : 31;
    if (cnt == 0) return a;
    uint64_t v = a;
    if (op < 4) {
        int cf = (int)(c->fl & 1);
        uint32_t k = op < 2 ? cnt % bits : cnt % (bits + 1);
        for (uint32_t i = 0; i < k; i++) {
            int out = op & 1 ? (int)(v & 1) : (v & top) != 0;
            int in = op < 2 ? out : cf;
            v = op & 1 ? v >> 1 | (in ? top : 0) : (v << 1 | (uint64_t)in) & m;
            cf = out;
        }
        if (op < 2) cf = op == 0 ? (int)(v & 1) : (v & top) != 0;
        put(c, QS_FL_CF, cf);
        put(c, QS_FL_OF, op & 1 ? ((v ^ v << 1) & top) != 0 : ((v & top) != 0) != cf);
        return v;
    }
    int cf;
    if (op == 4 || op == 6) {
        cf = cnt <= bits && (a >> (bits - cnt) & 1);
        v = cnt < bits ? a << cnt & m : 0;
        put(c, QS_FL_OF, ((v & top) != 0) != cf);
    } else if (op == 5) {
        cf = cnt <= bits && (a >> (cnt - 1) & 1);
        v = cnt < bits ? a >> cnt : 0;
        put(c, QS_FL_OF, (a & top) != 0);
    } else {
        int64_t s = (int64_t)sx(a, n);
        cf = (int)(s >> (cnt - 1) & 1);
        v = (uint64_t)(s >> cnt) & m;
        put(c, QS_FL_OF, 0);
    }
    put(c, QS_FL_CF, cf);
    put(c, QS_FL_AF, 0); /* undefined */
    flags_szp(c, v, n);
    return v;
}

static int cond(const qs_cpu *c, uint32_t cc) {
    uint32_t f = c->fl;
    int r, sf = (f & QS_FL_SF) != 0, of = (f & QS_FL_OF) != 0;
    switch (cc >> 1 & 7) {
    case 0: r = of; break;
    case 1: r = (f & QS_FL_CF) != 0; break;
    case 2: r = (f & QS_FL_ZF) != 0; break;
    case 3: r = (f & (QS_FL_CF | QS_FL_ZF)) != 0; break;
    case 4: r = sf; break;
    case 5: r = (f & QS_FL_PF) != 0; break;
    case 6: r = sf != of; break;
    default: r = (f & QS_FL_ZF) || sf != of; break;
    }
    return r ^ (int)(cc & 1);
}

/* ---- multiply and divide ---- */

static uint64_t mul64(uint64_t a, uint64_t b, uint64_t *hi) {
#if defined(_M_X64)
    return _umul128(a, b, hi);
#else
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t t = al * bl, u = ah * bl + (t >> 32), w = al * bh + (uint32_t)u;
    *hi = ah * bh + (u >> 32) + (w >> 32);
    return w << 32 | (uint32_t)t;
#endif
}
static uint64_t imul64(uint64_t a, uint64_t b, uint64_t *hi) {
    uint64_t lo = mul64(a, b, hi);
    if (a >> 63) *hi -= b;
    if (b >> 63) *hi -= a;
    return lo;
}

/* signed product cut to n bytes; CF = OF = it did not fit */
static uint64_t imul_n(qs_cpu *c, uint64_t a, uint64_t b, int n) {
    uint64_t hi, lo = imul64(sx(a, n), sx(b, n), &hi);
    int over = n == 8 ? hi != (lo >> 63 ? ~UINT64_C(0) : 0) : sx(lo, n) != lo;
    c->fl &= ~(QS_FL_CF | QS_FL_OF);
    if (over) c->fl |= QS_FL_CF | QS_FL_OF;
    return lo & mask_of(n);
}

/* hi:lo / d for n = 8, bit by bit; 0 = overflow or zero divisor */
static int div128(uint64_t hi, uint64_t lo, uint64_t d, uint64_t *q, uint64_t *r) {
    if (hi >= d) return 0;
    for (int i = 0; i < 64; i++) {
        uint64_t carry = hi >> 63;
        hi = hi << 1 | lo >> 63, lo <<= 1;
        if (carry || hi >= d) hi -= d, lo |= 1;
    }
    *q = lo, *r = hi;
    return 1;
}

static void group3(qs_cpu *c, insn *d, int op, int n) { /* MUL, IMUL, DIV, IDIV of rm */
    uint64_t v = getm(c, d, n), lo, hi, q, r;
    if (c->fault) return;
    if (n == 1) lo = c->r[0] & 0xFFFF, hi = 0;
    else lo = c->r[0] & mask_of(n), hi = c->r[2] & mask_of(n);
    if (op == 4 || op == 5) {
        uint64_t a = lo & mask_of(n);
        if (op == 5) imul_n(c, a, v, n);
        if (n == 8) {
            lo = op == 4 ? mul64(a, v, &hi) : imul64(a, v, &hi);
        } else {
            lo = op == 4 ? a * v : sx(a, n) * sx(v, n);
            hi = lo >> 8 * n & mask_of(n);
        }
        if (n == 1) {
            c->r[0] = (c->r[0] & ~UINT64_C(0xFFFF)) | (lo & 0xFFFF);
        } else {
            setr(c, d, 0, n, lo);
            setr(c, d, 2, n, hi);
        }
        if (op == 4) {
            c->fl &= ~(QS_FL_CF | QS_FL_OF);
            if (hi) c->fl |= QS_FL_CF | QS_FL_OF;
        }
        return;
    }
    if (n < 8) {
        uint64_t w = n == 1 ? lo : hi << 8 * n | lo;
        if (v == 0) goto trap;
        if (op == 6) {
            q = w / v, r = w % v;
            if (q > mask_of(n)) goto trap;
        } else {
            int64_t sw = (int64_t)sx(w, 2 * n), sv = (int64_t)sx(v, n);
            if (sw == INT64_MIN && sv == -1) goto trap;
            q = (uint64_t)(sw / sv), r = (uint64_t)(sw % sv);
            if (sx(q, n) != q) goto trap;
        }
    } else {
        int neg = op == 7 && hi >> 63, vneg = op == 7 && v >> 63;
        if (neg) lo = 0 - lo, hi = ~hi + (lo == 0);
        if (vneg) v = 0 - v;
        if (!div128(hi, lo, v, &q, &r)) goto trap;
        if (op == 7) {
            if (q > (UINT64_C(1) << 63) - (neg == vneg)) goto trap;
            if (neg != vneg) q = 0 - q;
            if (neg) r = 0 - r;
        }
    }
    if (n == 1) {
        c->r[0] = (c->r[0] & ~UINT64_C(0xFFFF)) | (q & 0xFF) | (r & 0xFF) << 8;
    } else {
        setr(c, d, 0, n, q);
        setr(c, d, 2, n, r);
    }
    return;
trap:
    raise(c, QS_CPU_TRAP, 0xC0000094u);
}

/* ---- string instructions ---- */

static void string_op(qs_cpu *c, insn *d, uint32_t op) {
    int n = op & 1 ? d->os : 1, wide = c->is64 && !d->p67;
    uint64_t am = wide ? ~UINT64_C(0) : 0xFFFFFFFFu, step = c->fl & QS_FL_DF ? 0 - (uint64_t)n : (uint64_t)n;
    int rep = d->rep || d->repne, kind = (int)(op >> 1);
    uint64_t seg = d->seg ? c->seg_base : 0;
    for (;;) {
        if (rep && (c->r[1] & am) == 0) return;
        uint64_t s = (c->r[6] & am) + seg, t = c->r[7] & am, v, w;
        int si = 0, di = 0, stop = 0;
        switch (kind) {
        case 0xA4 >> 1: v = rd(c, s, n); if (!c->fault) wr(c, t, n, v); si = di = 1; break;
        case 0xAA >> 1: wr(c, t, n, c->r[0]); di = 1; break;
        case 0xAC >> 1: v = rd(c, s, n); if (!c->fault) setr(c, d, 0, n, v); si = 1; break;
        default: /* CMPS, SCAS */
            v = kind == 0xA6 >> 1 ? rd(c, s, n) : c->r[0] & mask_of(n);
            w = c->fault ? 0 : rd(c, t, n);
            if (!c->fault) f_sub(c, v, w, 0, n);
            si = kind == 0xA6 >> 1, di = 1;
            stop = ((c->fl & QS_FL_ZF) != 0) != d->rep;
        }
        if (c->fault) return; /* registers show the repetitions already done, as on a CPU */
        if (si) c->r[6] = ((c->r[6] + step) & am);
        if (di) c->r[7] = ((c->r[7] + step) & am);
        if (!rep) return;
        c->r[1] = (c->r[1] - 1) & am;
        c->insns++;
        if (stop) return;
        if (c->insns >= c->limit) { /* leave ip here: the rest repeats on the next step */
            if ((c->r[1] & am) != 0) d->n = 0;
            return;
        }
    }
}

/* ---- 0F xx ---- */

static void xmm_rm(qs_cpu *c, insn *d, int n, int store) { /* move n bytes; a load clears the rest */
    if (d->mod == 3) {
        uint8_t t[16] = {0};
        memcpy(t, c->x[store ? d->reg : d->rm], (size_t)n);
        memcpy(c->x[store ? d->rm : d->reg], t, 16);
        return;
    }
    uint64_t lo = 0, hi = 0;
    if (qs_cpu_ptr(c, d->ea, (uint64_t)n) == NULL) {
        c->fault = QS_CPU_BAD_MEMORY;
        return;
    }
    if (store) {
        memcpy(&lo, c->x[d->reg], 8), memcpy(&hi, c->x[d->reg] + 8, 8);
        wr(c, d->ea, 8, lo);
        if (n == 16) wr(c, d->ea + 8, 8, hi);
    } else {
        lo = rd(c, d->ea, 8);
        if (n == 16) hi = rd(c, d->ea + 8, 8);
        memcpy(c->x[d->reg], &lo, 8), memcpy(c->x[d->reg] + 8, &hi, 8);
    }
}

static uint64_t bits_op(qs_cpu *c, insn *d, uint32_t b, int n) { /* TZCNT, LZCNT, POPCNT, BSF, BSR */
    uint64_t v = getm(c, d, n);
    int bits = 8 * n, k = 0;
    if (b == 0xB8) {
        for (uint64_t t = v; t; t &= t - 1) k++;
        c->fl &= ~(QS_FL_CF | QS_FL_PF | QS_FL_AF | QS_FL_ZF | QS_FL_SF | QS_FL_OF);
        put(c, QS_FL_ZF, v == 0);
        return (uint64_t)k;
    }
    if (b == 0xBC) while (k < bits && !(v >> k & 1)) k++;
    else while (k < bits && !(v >> (bits - 1 - k) & 1)) k++;
    if (d->rep) {
        put(c, QS_FL_CF, v == 0);
        put(c, QS_FL_ZF, k == 0);
        return (uint64_t)k;
    }
    put(c, QS_FL_ZF, v == 0);
    return (uint64_t)(b == 0xBC ? k : bits - 1 - k);
}

/* SSE2 integer instructions on XMM registers (compilers turn decoding loops into these). Source: Intel SDM vol. 2;
 * every one is compared with the real CPU by tools/emucheck. */
static int is_sse2(const insn *d, uint32_t b) {
    if (d->rep || d->repne) return b == 0x70 && !(d->rep && d->repne);
    if (!d->p66) return b >= 0x54 && b <= 0x56;
    return (b >= 0x54 && b <= 0x56) || (b >= 0x60 && b <= 0x6D) || (b >= 0x70 && b <= 0x76) || b == 0xC4 || b == 0xC5 ||
           (b >= 0xD1 && b <= 0xD5) || (b >= 0xD7 && b <= 0xDF) || b == 0xE1 || b == 0xE2 || b == 0xE4 || b == 0xE5 || b == 0xEB ||
           (b >= 0xF1 && b <= 0xF4) || (b >= 0xF8 && b <= 0xFE);
}
static uint64_t lane(const uint8_t *p, int i, int n) {
    uint64_t v = 0;
    memcpy(&v, p + i * n, (size_t)n);
    return v;
}
static int64_t clip(int64_t v, int64_t lo, int64_t hi) { return v < lo ? lo : v > hi ? hi : v; }
static int64_t slane(const uint8_t *p, int i, int n) { return (int64_t)sx(lane(p, i, n), n); }

static void sse2(qs_cpu *c, insn *d, uint32_t b) {
    uint8_t a[16], s[16], o[16];
    if (b == 0xC4) { /* PINSRW: a 16-bit source */
        uint64_t v = getm(c, d, 2);
        uint32_t k = u8(d) & 7;
        if (!c->fault && !d->bad) memcpy(c->x[d->reg] + 2 * k, &v, 2);
        return;
    }
    if (d->mod != 3 && (b == 0xC5 || b == 0xD7 || (b >= 0x71 && b <= 0x73))) {
        d->bad = 1;
        return;
    }
    if (d->mod == 3) {
        memcpy(s, c->x[d->rm], 16);
    } else {
        if (d->ea & 15) {
            raise(c, QS_CPU_TRAP, 0);
            return;
        }
        const uint8_t *p = qs_cpu_ptr(c, d->ea, 16);
        if (p == NULL) {
            c->fault = QS_CPU_BAD_MEMORY;
            return;
        }
        memcpy(s, p, 16);
    }
    memcpy(a, c->x[d->reg], 16);
    memset(o, 0, 16);
    uint8_t *dst = c->x[d->reg];
#define EACH(n, e) for (int i = 0; i < 16 / (n); i++) { uint64_t r_ = (uint64_t)(e); memcpy(o + i * (n), &r_, (n)); }
#define U(n) lane(a, i, n)
#define V(n) lane(s, i, n)
#define SA(n) slane(a, i, n)
#define SV(n) slane(s, i, n)
    switch (b) {
    case 0x54: case 0xDB: EACH(8, U(8) & V(8)) break;
    case 0x55: case 0xDF: EACH(8, ~U(8) & V(8)) break;
    case 0x56: case 0xEB: EACH(8, U(8) | V(8)) break;
    case 0x60: case 0x61: case 0x62: case 0x6C: case 0x68: case 0x69: case 0x6A: case 0x6D: {
        int n = b >= 0x6C ? 8 : 1 << (b & 3), hi = b >= 0x68 && b != 0x6C ? 8 / n : 0;
        if (b >= 0x68 && b <= 0x6A) n = 1 << (b - 0x68), hi = 8 / n;
        EACH(n, lane(i & 1 ? s : a, hi + i / 2, n)) break;
    }
    case 0x63: EACH(1, clip(slane(i < 8 ? a : s, i & 7, 2), -128, 127)) break;
    case 0x67: EACH(1, clip(slane(i < 8 ? a : s, i & 7, 2), 0, 255)) break;
    case 0x6B: EACH(2, clip(slane(i < 4 ? a : s, i & 3, 4), -32768, 32767)) break;
    case 0x64: EACH(1, SA(1) > SV(1) ? -1 : 0) break;
    case 0x65: EACH(2, SA(2) > SV(2) ? -1 : 0) break;
    case 0x66: EACH(4, SA(4) > SV(4) ? -1 : 0) break;
    case 0x74: EACH(1, U(1) == V(1) ? -1 : 0) break;
    case 0x75: EACH(2, U(2) == V(2) ? -1 : 0) break;
    case 0x76: EACH(4, U(4) == V(4) ? -1 : 0) break;
    case 0x70: {
        uint32_t m = u8(d);
        if (d->bad) return;
        if (d->p66 && !d->rep && !d->repne) { EACH(4, lane(s, (int)(m >> 2 * i & 3), 4)) }
        else {
            int h = d->rep ? 4 : 0;
            EACH(2, lane(s, (i & 4) == h ? h + (int)(m >> 2 * (i & 3) & 3) : i, 2))
        }
        break;
    }
    case 0x71: case 0x72: case 0x73: case 0xD1: case 0xD2: case 0xD3: case 0xE1: case 0xE2: case 0xF1: case 0xF2: case 0xF3: {
        int imm = b <= 0x73, n = 1 << (b & 3), op = b >> 4 == 0xD ? 2 : b >> 4 == 0xE ? 4 : 6;
        uint64_t k = imm ? u8(d) : lane(s, 0, 8), w = 8u * (uint64_t)n;
        if (imm) op = (int)(d->reg & 7), dst = c->x[d->rm], memcpy(a, s, 16);
        if (imm && (op == 0 || op == 1 || op == 5 || ((op & 1) && n != 8) || (op == 4 && n == 8))) d->bad = 1;
        if (d->bad) return;
        if (op == 3) { EACH(1, i + k < 16 ? a[i + k] : 0) }
        else if (op == 7) { EACH(1, (uint64_t)i >= k ? a[i - (int)k] : 0) }
        else if (op == 2) { EACH(n, k < w ? U(n) >> k : 0) }
        else if (op == 4) { EACH(n, SA(n) >> (k < w ? k : w - 1)) }
        else { EACH(n, k < w ? U(n) << k : 0) }
        break;
    }
    case 0xC5: {
        uint64_t v = lane(s, (int)(u8(d) & 7), 2);
        if (!d->bad) setr(c, d, d->reg, 4, v);
        return;
    }
    case 0xD7: {
        uint64_t v = 0;
        for (int i = 0; i < 16; i++) v |= (uint64_t)(s[i] >> 7) << i;
        setr(c, d, d->reg, 4, v);
        return;
    }
    case 0xD4: EACH(8, U(8) + V(8)) break;
    case 0xD5: EACH(2, U(2) * V(2)) break;
    case 0xE4: EACH(2, U(2) * V(2) >> 16) break;
    case 0xE5: EACH(2, SA(2) * SV(2) >> 16) break;
    case 0xF4: EACH(8, (U(8) & 0xFFFFFFFFu) * (V(8) & 0xFFFFFFFFu)) break;
    case 0xD8: EACH(1, U(1) > V(1) ? U(1) - V(1) : 0) break;
    case 0xD9: EACH(2, U(2) > V(2) ? U(2) - V(2) : 0) break;
    case 0xDA: EACH(1, U(1) < V(1) ? U(1) : V(1)) break;
    case 0xDC: EACH(1, clip((int64_t)(U(1) + V(1)), 0, 255)) break;
    case 0xDD: EACH(2, clip((int64_t)(U(2) + V(2)), 0, 65535)) break;
    case 0xDE: EACH(1, U(1) > V(1) ? U(1) : V(1)) break;
    case 0xF8: EACH(1, U(1) - V(1)) break;
    case 0xF9: EACH(2, U(2) - V(2)) break;
    case 0xFA: EACH(4, U(4) - V(4)) break;
    case 0xFB: EACH(8, U(8) - V(8)) break;
    case 0xFC: EACH(1, U(1) + V(1)) break;
    case 0xFD: EACH(2, U(2) + V(2)) break;
    case 0xFE: EACH(4, U(4) + V(4)) break;
    default: d->bad = 1; return;
    }
#undef EACH
#undef U
#undef V
#undef SA
#undef SV
    memcpy(dst, o, 16);
}

static void two_byte(qs_cpu *c, insn *d) {
    uint32_t b = u8(d);
    int n = d->os;
    uint64_t v, w;
    if (d->bad) return;
    if (b >= 0x80 && b < 0x90) {
        v = simm(d, 4);
        if (d->p66) d->bad = 1;
        if (!d->bad && cond(c, b)) c->ip += v;
        return;
    }
    if (b >= 0xC8 && b < 0xD0) {
        int i = (int)(b & 7) | (d->rex & 1) << 3;
        if (n == 2) {
            d->bad = 1;
            return;
        }
        v = getr(c, d, i, n), w = 0;
        for (int k = 0; k < n; k++) w = w << 8 | (v >> 8 * k & 0xFF);
        setr(c, d, i, n, w);
        return;
    }
    if (b == 0x05 || b == 0x0B || b == 0x34) {
        raise(c, QS_CPU_TRAP, b == 0x0B ? 0xC000001Du : 0);
        return;
    }
    if (b == 0xA2) { /* CPUID: a fixed plain processor, so that a run does not depend on this PC */
        uint32_t leaf = (uint32_t)c->r[0];
        c->r[0] = leaf == 0 ? 1 : leaf == 1 ? 0x600 : 0;
        c->r[3] = leaf == 0 ? 0x756E6547 : 0, c->r[2] = leaf == 0 ? 0x49656E69 : leaf == 1 ? 0x06808111 : 0; /* GenuineIntel; FPU TSC CX8 CMOV MMX SSE SSE2 */
        c->r[1] = leaf == 0 ? 0x6C65746E : 0;
        return;
    }
    if (b == 0x31) { /* RDTSC: a clock that only counts instructions */
        c->r[0] = c->insns & 0xFFFFFFFFu, c->r[2] = c->insns >> 32;
        return;
    }
    modrm(c, d, b == 0xBA || b == 0xA4 || b == 0xAC || (b >= 0x70 && b <= 0x73) || b == 0xC4 || b == 0xC5 ? 1 : 0);
    if (d->bad) return;
    if (d->lock && !(d->mod != 3 && (b == 0xB0 || b == 0xB1 || b == 0xC0 || b == 0xC1 || b == 0xAB || b == 0xB3 || b == 0xBB ||
                                     (b == 0xBA && (d->reg & 7) > 4)))) {
        d->bad = 1;
        return;
    }
    if (is_sse2(d, b)) {
        sse2(c, d, b);
        return;
    }
    if (b >= 0x40 && b < 0x50) {
        v = getm(c, d, n);
        if (!c->fault) setr(c, d, d->reg, n, cond(c, b) ? v : getr(c, d, d->reg, n));
        return;
    }
    if (b >= 0x90 && b < 0xA0) {
        setm(c, d, 1, (uint64_t)cond(c, b));
        return;
    }
    if (d->mod != 3 && (d->ea & 15) && (b == 0x28 || b == 0x29 || b == 0x57 || b == 0xEF || ((b == 0x6F || b == 0x7F) && d->p66 && !d->rep))) {
        raise(c, QS_CPU_TRAP, 0); /* these need 16-byte alignment */
        return;
    }
    switch (b) {
    case 0x0D: case 0x18: case 0x19: case 0x1A: case 0x1B: case 0x1C: case 0x1D: case 0x1F:
        return; /* prefetch, hint NOPs */
    case 0x1E:
        if (d->rep && d->mod == 3 && !(d->p[d->n - 1] == 0xFA || d->p[d->n - 1] == 0xFB)) d->bad = 1; /* RDSSP */
        return;
    case 0xAE:
        if (d->mod != 3 || (d->reg & 7) < 5 || d->rep || d->repne || d->p66) d->bad = 1; /* fences only */
        return;
    case 0x10: case 0x11: case 0x28: case 0x29:
        if (d->rep || d->repne) d->bad = 1;
        else xmm_rm(c, d, 16, (int)(b & 1));
        return;
    case 0x6F: case 0x7F:
        if (d->repne || !(d->p66 || d->rep)) d->bad = 1;
        else xmm_rm(c, d, 16, b == 0x7F);
        return;
    case 0xD6:
        if (!d->p66 || d->rep || d->repne) d->bad = 1;
        else xmm_rm(c, d, 8, 1);
        return;
    case 0x6E:
    case 0x7E:
        if (d->repne || !(d->p66 || d->rep) || (b == 0x6E && d->rep)) {
            d->bad = 1;
        } else if (d->rep) {
            xmm_rm(c, d, 8, 0);
        } else {
            int k = d->rex & 8 ? 8 : 4;
            if (b == 0x6E) {
                v = getm(c, d, k);
                if (c->fault) return;
                memset(c->x[d->reg], 0, 16);
                memcpy(c->x[d->reg], &v, 8);
            } else {
                v = 0;
                memcpy(&v, c->x[d->reg], (size_t)k);
                setm(c, d, k, v);
            }
        }
        return;
    case 0x57: case 0xEF: {
        uint8_t t[16];
        if (d->rep || d->repne || (b == 0xEF && !d->p66)) {
            d->bad = 1;
            return;
        }
        const uint8_t *s = d->mod == 3 ? c->x[d->rm] : qs_cpu_ptr(c, d->ea, 16);
        if (s == NULL) {
            c->fault = QS_CPU_BAD_MEMORY;
            return;
        }
        memcpy(t, s, 16);
        for (int i = 0; i < 16; i++) c->x[d->reg][i] ^= t[i];
        return;
    }
    case 0xA3: case 0xAB: case 0xB3: case 0xBB: case 0xBA: {
        int bits = 8 * n, op;
        uint64_t k;
        if (b == 0xBA) {
            op = (d->reg & 7) - 4, k = u8(d) & (uint32_t)(bits - 1);
            if (op < 0) d->bad = 1;
            if (d->bad) return;
        } else {
            op = b == 0xA3 ? 0 : b == 0xAB ? 1 : b == 0xB3 ? 2 : 3, k = sx(getr(c, d, d->reg, n), n);
            if (d->mod != 3) { /* a bit string: the index can leave the operand */
                d->ea += (uint64_t)((int64_t)k >> (n == 8 ? 6 : n == 4 ? 5 : 4)) * (uint64_t)n;
                if (!c->is64 || d->p67) d->ea &= 0xFFFFFFFFu;
            }
            k &= (uint64_t)(bits - 1);
        }
        v = getm(c, d, n);
        if (c->fault) return;
        w = UINT64_C(1) << k;
        uint64_t nv = op == 1 ? v | w : op == 2 ? v & ~w : v ^ w;
        if (op) setm(c, d, n, nv);
        if (!c->fault) put(c, QS_FL_CF, (v & w) != 0);
        return;
    }
    case 0xA4: case 0xA5: case 0xAC: case 0xAD: {
        uint32_t cnt = (b & 1 ? (uint32_t)c->r[1] : u8(d)) & (n == 8 ? 63 : 31), bits = 8 * (uint32_t)n;
        if (d->bad) return;
        v = getm(c, d, n), w = getr(c, d, d->reg, n);
        if (c->fault) return;
        if (cnt == 0) {
            setm(c, d, n, v);
            return;
        }
        if (cnt > bits) { /* 16-bit operands: undefined result */
            d->bad = 1;
            return;
        }
        uint64_t nv;
        int cf;
        if (b < 0xA8) {
            nv = cnt == bits ? w : (v << cnt | w >> (bits - cnt)) & mask_of(n);
            cf = (int)(v >> (bits - cnt) & 1);
        } else {
            nv = cnt == bits ? w : (v >> cnt | w << (bits - cnt)) & mask_of(n);
            cf = (int)(v >> (cnt - 1) & 1);
        }
        setm(c, d, n, nv);
        if (c->fault) return;
        put(c, QS_FL_CF, cf);
        put(c, QS_FL_OF, ((v ^ nv) & top_of(n)) != 0);
        put(c, QS_FL_AF, 0);
        flags_szp(c, nv, n);
        return;
    }
    case 0xAF:
        v = getm(c, d, n);
        if (!c->fault) setr(c, d, d->reg, n, imul_n(c, getr(c, d, d->reg, n), v, n));
        return;
    case 0xB0: case 0xB1:
        if (b == 0xB0) n = 1;
        v = getm(c, d, n);
        if (c->fault) return;
        w = c->r[0] & mask_of(n);
        if (v == w) setm(c, d, n, getr(c, d, d->reg, n));
        else if (d->mod != 3) setm(c, d, n, v);
        if (c->fault) return;
        f_sub(c, w, v, 0, n);
        if (v != w) setr(c, d, 0, n, v);
        return;
    case 0xB6: case 0xB7: case 0xBE: case 0xBF: {
        int k = b & 1 ? 2 : 1;
        v = getm(c, d, k);
        if (!c->fault) setr(c, d, d->reg, n, b >= 0xBE ? sx(v, k) : v);
        return;
    }
    case 0xB8: case 0xBC: case 0xBD:
        if (d->repne || (b == 0xB8 && !d->rep)) {
            d->bad = 1;
            return;
        }
        v = getm(c, d, n);
        if (c->fault) return;
        w = bits_op(c, d, b, n);
        if (d->rep || v) setr(c, d, d->reg, n, w); /* BSF/BSR of 0 leave the register alone */
        return;
    case 0xC0: case 0xC1:
        if (b == 0xC0) n = 1;
        v = getm(c, d, n), w = getr(c, d, d->reg, n);
        if (c->fault) return;
        {
            uint32_t keep = c->fl;
            uint64_t s = f_add(c, v, w, 0, n);
            if (d->mod == 3) setr(c, d, d->reg, n, v);
            setm(c, d, n, s);
            if (c->fault) c->fl = keep;
            else if (d->mod != 3) setr(c, d, d->reg, n, v);
        }
        return;
    default: d->bad = 1;
    }
}

/* ---- one-byte opcodes ---- */

static int lock_ok(const insn *d, uint32_t b) { /* only instructions that may carry LOCK */
    int g = d->reg & 7;
    if (d->mod == 3) return 0;
    if (b < 0x38) return (b & 7) < 2;
    return ((b == 0x80 || b == 0x81 || b == 0x83) && g != 7) || b == 0x86 || b == 0x87 || ((b == 0xF6 || b == 0xF7) && (g == 2 || g == 3)) ||
           ((b == 0xFE || b == 0xFF) && g < 2);
}

static void one_byte(qs_cpu *c, insn *d, uint32_t b) {
    int n = b & 1 ? d->os : 1, st = c->is64 ? 8 : 4, stk = d->os == 2 ? 2 : st; /* REX.W wins over 66 */
    int rb = (int)(b & 7) | (d->rex & 1) << 3;
    uint64_t v, w;
#define NEED_LOCK_OK() do { if (d->bad || (d->lock && !lock_ok(d, b))) { d->bad = 1; return; } } while (0)

    if (b < 0x40 && (b & 7) < 6) {
        int op = (int)(b >> 3);
        if ((b & 7) >= 4) {
            v = b & 1 ? simm(d, immz(d)) : imm(d, 1);
            if (d->bad || d->lock) { d->bad = 1; return; }
            w = alu(c, op, c->r[0], v, n);
            if (op != 7) setr(c, d, 0, n, w);
            return;
        }
        modrm(c, d, 0);
        NEED_LOCK_OK();
        v = getm(c, d, n);
        if (c->fault) return;
        w = getr(c, d, d->reg, n);
        if (b & 2) {
            w = alu(c, op, w, v, n);
            if (op != 7) setr(c, d, d->reg, n, w);
        } else {
            uint32_t keep = c->fl;
            w = alu(c, op, v, w, n);
            if (op != 7) setm(c, d, n, w);
            if (c->fault) c->fl = keep;
        }
        return;
    }
    if (b >= 0x40 && b < 0x50) { /* 32-bit only: REX was taken before */
        if (d->lock) { d->bad = 1; return; }
        setr(c, d, rb, d->os, incdec(c, c->r[rb], b >= 0x48, d->os));
        return;
    }
    if (d->lock && !(b >= 0x80 && b < 0x88) && b < 0xF6) { d->bad = 1; return; }
    if (b >= 0x50 && b < 0x58) { push(c, stk, c->r[rb]); return; }
    if (b >= 0x58 && b < 0x60) {
        v = pop(c, stk);
        if (!c->fault) setr(c, d, rb, stk, v);
        return;
    }
    if (b >= 0x70 && b < 0x80) {
        v = simm(d, 1);
        if (!d->bad && cond(c, b)) c->ip += v;
        return;
    }
    if (b >= 0x90 && b < 0x98) {
        if (rb == 0) return; /* NOP, PAUSE */
        v = getr(c, d, rb, d->os), w = c->r[0];
        setr(c, d, 0, d->os, v);
        setr(c, d, rb, d->os, w);
        return;
    }
    if (b >= 0xB0 && b < 0xB8) { v = imm(d, 1); if (!d->bad) setr(c, d, rb, 1, v); return; }
    if (b >= 0xB8 && b < 0xC0) { v = imm(d, d->os); if (!d->bad) setr(c, d, rb, d->os, v); return; }

    switch (b) {
    case 0x60: case 0x61:
        if (c->is64 || d->p66) { d->bad = 1; return; }
        if (b == 0x60) {
            uint64_t sp = c->r[4];
            if (qs_cpu_ptr(c, (sp - 32) & 0xFFFFFFFFu, 32) == NULL) { c->fault = QS_CPU_BAD_MEMORY; return; }
            for (int i = 0; i < 8; i++) push(c, 4, i == 4 ? sp : c->r[i]);
        } else {
            if (qs_cpu_ptr(c, c->r[4], 32) == NULL) { c->fault = QS_CPU_BAD_MEMORY; return; }
            for (int i = 7; i >= 0; i--) {
                v = pop(c, 4);
                if (i != 4) c->r[i] = v;
            }
        }
        return;
    case 0x63:
        if (!c->is64) { d->bad = 1; return; }
        modrm(c, d, 0);
        if (d->bad) return;
        v = getm(c, d, d->os == 2 ? 2 : 4);
        if (!c->fault) setr(c, d, d->reg, d->os, sx(v, d->os == 2 ? 2 : 4));
        return;
    case 0x68: v = simm(d, immz(d)); if (!d->bad) push(c, stk, v); return;
    case 0x6A: v = simm(d, 1); if (!d->bad) push(c, stk, v); return;
    case 0x69: case 0x6B:
        n = d->os;
        modrm(c, d, b == 0x6B ? 1 : immz(d));
        w = simm(d, b == 0x6B ? 1 : immz(d));
        if (d->bad) return;
        v = getm(c, d, n);
        if (!c->fault) setr(c, d, d->reg, n, imul_n(c, v, w, n));
        return;
    case 0x80: case 0x81: case 0x82: case 0x83: {
        if (b == 0x82 && c->is64) { d->bad = 1; return; }
        int k = b == 0x81 ? immz(d) : 1;
        uint32_t keep = c->fl;
        modrm(c, d, k);
        w = simm(d, k);
        NEED_LOCK_OK();
        v = getm(c, d, n);
        if (c->fault) return;
        w = alu(c, d->reg & 7, v, w, n);
        if ((d->reg & 7) != 7) setm(c, d, n, w);
        if (c->fault) c->fl = keep;
        return;
    }
    case 0x84: case 0x85:
        modrm(c, d, 0);
        NEED_LOCK_OK();
        v = getm(c, d, n);
        if (!c->fault) f_logic(c, v & getr(c, d, d->reg, n), n);
        return;
    case 0x86: case 0x87:
        modrm(c, d, 0);
        NEED_LOCK_OK();
        v = getm(c, d, n), w = getr(c, d, d->reg, n);
        if (c->fault) return;
        setm(c, d, n, w);
        if (!c->fault) setr(c, d, d->reg, n, v);
        return;
    case 0x88: case 0x89: modrm(c, d, 0); if (!d->bad) setm(c, d, n, getr(c, d, d->reg, n)); return;
    case 0x8A: case 0x8B:
        modrm(c, d, 0);
        if (d->bad) return;
        v = getm(c, d, n);
        if (!c->fault) setr(c, d, d->reg, n, v);
        return;
    case 0x8D: {
        int seg = d->seg;
        d->seg = 0; /* LEA ignores the segment */
        modrm(c, d, 0);
        d->seg = seg;
        if (d->mod == 3) d->bad = 1;
        if (!d->bad) setr(c, d, d->reg, d->os, d->ea);
        return;
    }
    case 0x8F: { /* the address is computed after the pop */
        uint64_t sp = c->r[4];
        v = pop(c, stk);
        if (c->fault) return;
        modrm(c, d, 0);
        if ((d->reg & 7) != 0) d->bad = 1;
        if (!d->bad) setm(c, d, stk, v);
        if (d->bad || c->fault) c->r[4] = sp;
        return;
    }
    case 0x98: setr(c, d, 0, d->os, sx(c->r[0], d->os / 2)); return;
    case 0x99: setr(c, d, 2, d->os, c->r[0] & top_of(d->os) ? ~UINT64_C(0) : 0); return;
    case 0x9C: push(c, stk, c->fl | 0x202); return;
    case 0x9D:
        v = pop(c, stk);
        if (!c->fault) c->fl = (uint32_t)v & (QS_FL_CF | QS_FL_PF | QS_FL_AF | QS_FL_ZF | QS_FL_SF | QS_FL_DF | QS_FL_OF | (c->is64 ? 0 : QS_FL_TF));
        return;
    case 0x9E: c->fl = (c->fl & ~0xD5u) | ((uint32_t)(c->r[0] >> 8) & 0xD5u); return;
    case 0x9F: c->r[0] = (c->r[0] & ~UINT64_C(0xFF00)) | (uint64_t)((c->fl & 0xD5u) | 2) << 8; return;
    case 0xA0: case 0xA1: case 0xA2: case 0xA3:
        w = imm(d, c->is64 && !d->p67 ? 8 : 4);
        if (!c->is64 && d->p67) d->bad = 1;
        if (d->bad) return;
        if (d->seg) w += c->seg_base;
        if (!c->is64) w &= 0xFFFFFFFFu;
        if (b & 2) {
            wr(c, w, n, c->r[0]);
        } else {
            v = rd(c, w, n);
            if (!c->fault) setr(c, d, 0, n, v);
        }
        return;
    case 0xA4: case 0xA5: case 0xA6: case 0xA7: case 0xAA: case 0xAB: case 0xAC: case 0xAD: case 0xAE: case 0xAF:
        if (!c->is64 && d->p67) d->bad = 1;
        else string_op(c, d, b);
        return;
    case 0xA8: case 0xA9:
        v = b & 1 ? simm(d, immz(d)) : imm(d, 1);
        if (!d->bad) f_logic(c, c->r[0] & v & mask_of(n), n);
        return;
    case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3: {
        uint32_t cnt;
        modrm(c, d, b < 0xD0 ? 1 : 0);
        cnt = b < 0xD0 ? u8(d) : b < 0xD2 ? 1 : (uint32_t)c->r[1] & 0xFF;
        if (d->bad) return;
        v = getm(c, d, n);
        if (c->fault) return;
        uint32_t keep = c->fl;
        setm(c, d, n, shift(c, d->reg & 7, v, cnt, n));
        if (c->fault) c->fl = keep;
        return;
    }
    case 0xC2: case 0xC3:
        w = b == 0xC2 ? imm(d, 2) : 0;
        if (d->p66) d->bad = 1;
        if (d->bad) return;
        v = pop(c, st);
        if (c->fault) return;
        c->r[4] += w;
        c->ip = v - (uint64_t)d->n; /* the caller adds the length */
        return;
    case 0xC6: case 0xC7:
        modrm(c, d, b == 0xC6 ? 1 : immz(d));
        v = simm(d, b == 0xC6 ? 1 : immz(d));
        if ((d->reg & 7) != 0) d->bad = 1;
        if (!d->bad) setm(c, d, n, v);
        return;
    case 0xC9: {
        uint64_t sp = c->r[4];
        c->r[4] = c->r[5];
        v = pop(c, stk);
        if (c->fault) c->r[4] = sp;
        else setr(c, d, 5, stk, v);
        return;
    }
    case 0xCD:
        v = imm(d, 1);
        if (d->bad) return;
        if (v == 3) {
            raise(c, QS_CPU_TRAP, 0x80000003u);
            c->xparams = 1, c->xinfo[0] = 0, c->xskip = 1;
        } else if (v == 0x20) {
            raise(c, QS_CPU_TRAP, 0xC0000005u);
            c->xparams = 2, c->xinfo[0] = 0, c->xinfo[1] = 0xFFFFFFFFu;
        } else {
            raise(c, QS_CPU_TRAP, 0); /* others: not measured */
        }
        return;
    case 0xCC:
        raise(c, QS_CPU_TRAP, 0x80000003u);
        c->xparams = 1, c->xinfo[0] = 0;
        return;
    case 0xF1:
        raise(c, QS_CPU_TRAP, 0x80000004u);
        c->xskip = 1;
        return;
    case 0xF4: raise(c, QS_CPU_TRAP, 0xC0000096u); return;
    case 0xCE:
        if (c->is64) d->bad = 1;
        else if (c->fl & QS_FL_OF) raise(c, QS_CPU_TRAP, 0);
        return;
    case 0xC8: { /* ENTER, without nested frames */
        w = imm(d, 2);
        if (u8(d) != 0 || d->p66) d->bad = 1;
        if (d->bad) return;
        uint64_t top = c->r[4] - (uint64_t)st;
        push(c, st, c->r[5]);
        if (c->fault) return;
        setr(c, d, 5, st, top);
        c->r[4] = top - w;
        return;
    }
    case 0xD4: case 0xD5: /* AAM, AAD */
        w = imm(d, 1);
        if (c->is64) d->bad = 1;
        if (d->bad) return;
        v = c->r[0];
        if (b == 0xD4) {
            if (w == 0) { raise(c, QS_CPU_TRAP, 0xC0000094u); return; }
            v = (v & 0xFF) / w << 8 | (v & 0xFF) % w;
        } else {
            v = ((v & 0xFF) + (v >> 8 & 0xFF) * w) & 0xFF;
        }
        c->r[0] = (c->r[0] & ~UINT64_C(0xFFFF)) | v;
        flags_szp(c, v & 0xFF, 1);
        return;
    case 0x27: case 0x2F: case 0x37: case 0x3F: { /* DAA, DAS, AAA, AAS */
        if (c->is64) { d->bad = 1; return; }
        uint32_t ax = (uint32_t)c->r[0] & 0xFFFF, al = ax & 0xFF, sub = b & 8;
        int af = (al & 15) > 9 || (c->fl & QS_FL_AF), cf;
        if (b < 0x30) {
            cf = al > 0x99 || (c->fl & QS_FL_CF);
            uint32_t k = (af ? 6u : 0u) + (cf ? 0x60u : 0u);
            if (af && sub && al < 6) cf = 1;
            al = (sub ? al - k : al + k) & 0xFF, ax = (ax & 0xFF00) | al;
            flags_szp(c, al, 1);
        } else {
            cf = af;
            if (af) ax = sub ? ax - 0x106 : ax + 0x106;
            ax &= 0xFF0F;
        }
        c->r[0] = (c->r[0] & ~UINT64_C(0xFFFF)) | ax;
        put(c, QS_FL_AF, af), put(c, QS_FL_CF, cf);
        return;
    }
    case 0xD7:
        w = c->r[3] + (c->r[0] & 0xFF);
        if (!c->is64 && d->p67) { d->bad = 1; return; }
        if (!c->is64 || d->p67) w &= 0xFFFFFFFFu;
        if (d->seg) w += c->seg_base;
        v = rd(c, w, 1);
        if (!c->fault) c->r[0] = (c->r[0] & ~UINT64_C(0xFF)) | v;
        return;
    case 0xE0: case 0xE1: case 0xE2: case 0xE3: {
        uint64_t am = c->is64 && !d->p67 ? ~UINT64_C(0) : 0xFFFFFFFFu;
        v = simm(d, 1);
        if (!c->is64 && d->p67) am = 0xFFFF; /* counts in CX and leaves the rest of ECX alone */
        if (d->bad) return;
        if (b != 0xE3) c->r[1] = (am == 0xFFFF ? c->r[1] & 0xFFFF0000u : 0) | ((c->r[1] - 1) & am);
        int go = b == 0xE3 ? (c->r[1] & am) == 0 : (c->r[1] & am) != 0;
        if (b < 0xE2 && ((c->fl & QS_FL_ZF) != 0) != (b == 0xE1)) go = 0;
        if (go) c->ip += v;
        return;
    }
    case 0xE8: case 0xE9:
        v = simm(d, 4);
        if (d->p66) d->bad = 1;
        if (d->bad) return;
        if (b == 0xE8) push(c, st, c->ip + (uint64_t)d->n);
        if (!c->fault) c->ip += v;
        return;
    case 0xEB: v = simm(d, 1); if (!d->bad) c->ip += v; return;
    case 0xF5: c->fl ^= QS_FL_CF; return;
    case 0xF6: case 0xF7: {
        int op = d->n < d->avail ? d->p[d->n] >> 3 & 7 : 0, k = op < 2 ? (b == 0xF6 ? 1 : immz(d)) : 0;
        modrm(c, d, k);
        w = k ? simm(d, k) : 0;
        NEED_LOCK_OK();
        if (op >= 4) { group3(c, d, op, n); return; }
        v = getm(c, d, n);
        if (c->fault) return;
        if (op < 2) { f_logic(c, v & w & mask_of(n), n); return; }
        if (op == 2) { setm(c, d, n, ~v); return; }
        uint32_t keep = c->fl;
        w = f_sub(c, 0, v, 0, n);
        setm(c, d, n, w);
        if (c->fault) c->fl = keep;
        return;
    }
    case 0xF8: c->fl &= ~QS_FL_CF; return;
    case 0xF9: c->fl |= QS_FL_CF; return;
    case 0xFC: c->fl &= ~QS_FL_DF; return;
    case 0xFD: c->fl |= QS_FL_DF; return;
    case 0xFE: case 0xFF: {
        modrm(c, d, 0);
        NEED_LOCK_OK();
        int op = d->reg & 7;
        if (op < 2) {
            v = getm(c, d, n);
            if (c->fault) return;
            uint32_t keep = c->fl;
            setm(c, d, n, incdec(c, v, op, n));
            if (c->fault) c->fl = keep;
            return;
        }
        if (b == 0xFE || op == 3 || op == 5 || op == 7 || (d->p66 && op != 6)) { d->bad = 1; return; }
        v = getm(c, d, op == 6 ? stk : st);
        if (c->fault) return;
        if (op == 6) { push(c, stk, v); return; }
        if (op == 2) push(c, st, c->ip + (uint64_t)d->n);
        if (!c->fault) c->ip = v - (uint64_t)d->n;
        return;
    }
    default: d->bad = 1;
    }
#undef NEED_LOCK_OK
}

int qs_cpu_step(qs_cpu *c) {
    insn d;
    d.n = d.bad = d.p66 = d.p67 = d.rep = d.repne = d.lock = d.seg = d.rex = d.mod = d.reg = d.rm = 0;
    d.ea = 0;
    qs_cpu_region *g = find(c, c->ip, 1);
    c->fault = QS_CPU_OK, c->ilen = 0, c->xcode = 0;
    if (g == NULL) {
        bad_access(c, 0, c->ip);
        c->xinfo[0] = 8; /* DEP: an instruction fetch */
        return c->fault;
    }
    uint64_t left = g->size - (c->ip - g->base), ip = c->ip;
    d.p = g->p + (c->ip - g->base), d.avail = left < 15 ? (int)left : 15;
    uint32_t b;
    for (;;) {
        b = u8(&d);
        if (d.bad) break;
        if (b == 0x66) d.p66 = 1;
        else if (b == 0x67) d.p67 = 1;
        else if (b == 0xF3) d.rep = 1, d.repne = 0;
        else if (b == 0xF2) d.repne = 1, d.rep = 0;
        else if (b == 0xF0) d.lock = 1;
        else if (b == (c->is64 ? 0x65u : 0x64u)) d.seg = 1;
        else if (b == (c->is64 ? 0x64u : 0x65u)) d.bad = 1; /* the other one: not modelled */
        else if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26) d.seg = c->is64 ? d.seg : 0;
        else break;
        if (d.bad) break;
    }
    if (!d.bad && c->is64 && b >= 0x40 && b < 0x50) {
        d.rex = (int)b;
        b = u8(&d);
    }
    d.os = d.rex & 8 ? 8 : d.p66 ? 2 : 4;
    if (!d.bad) {
        if (b == 0x0F) two_byte(c, &d);
        else one_byte(c, &d, b);
    }
    if (d.bad && !c->fault) c->fault = QS_CPU_UNSUPPORTED;
    if (c->fault) {
        c->ip = ip;
        return c->fault;
    }
    c->ilen = d.n;
    c->ip += (uint64_t)d.n;
    if (!c->is64) c->ip &= 0xFFFFFFFFu, c->r[4] &= 0xFFFFFFFFu;
    c->insns++;
    return QS_CPU_OK;
}
