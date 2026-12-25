/* Big-number multiplication code; contract: include/qs/bignum.h. Opcodes: Intel SDM / Zydis tables
 * (MUL F7 /4, IMUL 0F AF, ADC/SBB, SHR C1 /5, MULX, ADCX/ADOX, VPMADD52LUQ/HUQ). */
#include "qs/bignum.h"

#include <stdlib.h>
#include <string.h>

uint32_t qs_bn_class(const uint8_t *p, uint32_t n, int is32) {
    uint32_t i = 0;
    int p66 = 0, pf3 = 0, w = 0;
    for (; i < n; i++) {
        if (p[i] == 0x66) p66 = 1;
        else if (p[i] == 0xF3) pf3 = 1;
        else if (p[i] != 0xF2 && p[i] != 0xF0 && p[i] != 0x67 && p[i] != 0x2E && p[i] != 0x36 && p[i] != 0x3E && p[i] != 0x26 &&
                 p[i] != 0x64 && p[i] != 0x65)
            break;
    }
    if (!is32 && i < n && (p[i] & 0xF0) == 0x40) w = (p[i] >> 3) & 1, i++;
    if (i >= n) return QS_BN_NONE;
    int full = is32 ? !p66 : w; /* operands as wide as a register of the mode */
    uint8_t op = p[i], m = i + 1 < n ? p[i + 1] : 0;
    uint32_t reg = (m >> 3) & 7;
    if (op == 0x62 && i + 5 < n && !(is32 && (m & 0xC0) != 0xC0)) { /* EVEX: map 0F38 (mmm = 2), pp = 66, W = 1 */
        if ((m & 7) == 2 && (p[i + 2] & 3) == 1 && (p[i + 2] & 0x80) && (p[i + 4] == 0xB4 || p[i + 4] == 0xB5)) return QS_BN_IFMA;
        return QS_BN_NONE;
    }
    if (op == 0xC4 && i + 4 < n && !(is32 && (m & 0xC0) != 0xC0)) { /* VEX3: map 0F38 */
        if ((m & 0x1F) != 2) return QS_BN_NONE;
        uint32_t pp = p[i + 2] & 3, vw = p[i + 2] >> 7;
        if (p[i + 3] == 0xF6 && pp == 3 && (is32 || vw)) return QS_BN_MUL;                       /* MULX */
        if ((p[i + 3] == 0xB4 || p[i + 3] == 0xB5) && pp == 1 && vw) return QS_BN_IFMA;          /* AVX-IFMA */
        return QS_BN_NONE;
    }
    if (op == 0xF7) return !full || m == 0 ? QS_BN_NONE : reg == 4 ? QS_BN_MUL : QS_BN_NONE;
    if ((op & 0xF7) == 0x11 || (op & 0xF7) == 0x13 || (op & 0xF7) == 0x15) /* ADC 11 13 15, SBB 19 1B 1D */
        return full || !is32 ? QS_BN_CARRY : QS_BN_NONE;
    if ((op == 0x81 || op == 0x83) && (reg == 2 || reg == 3)) return QS_BN_CARRY;
    if (op == 0xC1 && reg == 5 && w && p[n - 1] == 0x20) return QS_BN_SPLIT; /* SHR r/m64, 32 */
    /* IMUL with a constant (69, 6B) is array indexing in unoptimised code, not a product of two numbers */
    if (op == 0x0F && i + 1 < n) {
        if (m == 0xAF && w) return QS_BN_IMUL;
        if (m == 0x38 && i + 2 < n && p[i + 2] == 0xF6 && (p66 || pf3) && (is32 || w)) return QS_BN_CARRY; /* ADCX, ADOX */
    }
    return QS_BN_NONE;
}

int qs_bn_is_limb(uint32_t b) { return (b >= 25 && b <= 31) || b == 51 || (b >= 54 && b <= 60); }

#define LIMB_NEAR 96u /* bytes between the shift and the mask of one carry step */

uint32_t qs_bn_limb(const uint8_t *p, uint32_t n, int is32, uint8_t *k) {
    uint32_t i = 0;
    int w = 0;
    if (!is32 && n && (p[0] & 0xF0) == 0x40) w = (p[0] >> 3) & 1, i = 1;
    if (i + 1 >= n) return QS_BN_NONE;
    uint8_t op = p[i], m = p[i + 1];
    uint32_t b = 0, cls = QS_BN_NONE;
    uint64_t v = 0;
    if (op == 0xC1 && (m >> 3 & 7) == 5 && w) cls = QS_BN_SHIFT, b = p[n - 1];              /* SHR r/m64, k */
    else if (op == 0x0F && m == 0xAC && (is32 || w)) cls = QS_BN_SHIFT, b = p[n - 1];       /* SHRD, k */
    else if ((op == 0x81 && (m >> 3 & 7) == 4) || op == 0x25) {                              /* AND r/m, imm32 */
        if (n < i + 5) return QS_BN_NONE;
        for (int x = 0; x < 4; x++) v |= (uint64_t)p[n - 4 + x] << 8 * x;
        cls = QS_BN_MASK;
    } else if (op == 0x0F && m == 0xBA && i + 2 < n && (p[i + 2] >> 3 & 7) == 6 && !w && p[0] != 0x66) { /* BTR r/m32, 31 */
        if (p[n - 1] != 31) return QS_BN_NONE;
        cls = QS_BN_MASK, v = 0x7FFFFFFF;
    } else if ((op & 0xF8) == 0xB8 && w && n == i + 9) {                                     /* MOV r64, imm64 */
        for (int x = 0; x < 8; x++) v |= (uint64_t)p[i + 1 + x] << 8 * x;
        cls = QS_BN_MASK;
    }
    if (cls == QS_BN_MASK) {
        if (v & (v + 1)) return QS_BN_NONE;
        while (v >> b & 1 && b < 63) b++;
    }
    if (!qs_bn_is_limb(b)) return QS_BN_NONE;
    *k = (uint8_t)b;
    return cls;
}

uint32_t qs_bn_mark_of(const uint8_t *p, uint32_t n, int is32) {
    static const uint8_t DW[4] = {0xFF, 0, 0, 0};
    if (!is32 && n == 5 && p[0] == 0xBA && memcmp(p + 1, DW, 4) == 0) return QS_BN_M_FILL;    /* mov edx, 0FFh: memset's value */
    if (!is32 && n == 2 && p[0] == 0xB2 && p[1] == 0xFF) return QS_BN_M_FILL;                 /* mov dl, 0FFh */
    if (is32 && n == 5 && p[0] == 0x68 && memcmp(p + 1, DW, 4) == 0) return QS_BN_M_FILL;     /* push 0FFh */
    uint32_t i = 0;
    int word = n > 0 && p[0] == 0x66;
    i += word;
    uint8_t rex = 0;
    if (!is32 && i < n && (p[i] & 0xF0) == 0x40) {
        rex = p[i++];
        if (rex & 8) return 0;
    }
    if (i + 2 > n || p[i] != (word ? 0xC7 : 0xC6)) return 0;
    uint8_t m = p[i + 1];
    uint32_t mod = m >> 6, rm = m & 7, at = i + 2;
    if (m & 0x38 || mod > 1 || (mod == 0 && rm == 5)) return 0;
    if (rm == 4) { /* only [r12], which needs a SIB byte; [esp] and [base + index] are something else */
        if (at >= n || p[at] != 0x24 || (rex & 3) != 1) return 0;
        at++;
    }
    if (mod == 1 && (at >= n || p[at++] != (word ? 0 : 1))) return 0; /* [r] or [r + 1]; a word at [r] */
    if (word) return at + 2 == n && p[at] == 0 && p[at + 1] == 1 ? QS_BN_M_HEAD : 0;
    return at + 1 == n && p[at] == 1 ? (mod == 1 ? QS_BN_M_HEAD : QS_BN_M_ONE) : 0;
}

qs_rc qs_bn_put(qs_bn *b, uint32_t rva, uint32_t c, uint32_t k, uint32_t ilen, int reachable) {
    if (b->n_ops >= QS_BN_MAX_OPS) { b->budget_hit = 1; return QS_RC_OK; }
    if (b->n_ops == b->cap_ops) {
        uint32_t nc = b->cap_ops ? b->cap_ops * 2 : 1024;
        qs_bn_op *q = (qs_bn_op *)realloc(b->ops, (size_t)nc * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        b->ops = q, b->cap_ops = nc;
    }
    b->ops[b->n_ops++] = (qs_bn_op){rva, (uint8_t)c, (uint8_t)ilen, (uint8_t)(reachable != 0), (uint8_t)k};
    return QS_RC_OK;
}

qs_rc qs_bn_back(qs_bn *b, uint32_t rva, uint32_t ilen, int64_t target) {
    if (target < 0 || target > rva || (uint64_t)rva + ilen - (uint64_t)target > QS_BN_MAX_LOOP) return QS_RC_OK;
    if (b->n_loops >= QS_BN_MAX_OPS) { b->budget_hit = 1; return QS_RC_OK; }
    if (b->n_loops == b->cap_loops) {
        uint32_t nc = b->cap_loops ? b->cap_loops * 2 : 1024;
        qs_bn_loop *q = (qs_bn_loop *)realloc(b->loops, (size_t)nc * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        b->loops = q, b->cap_loops = nc;
    }
    b->loops[b->n_loops++] = (qs_bn_loop){(uint32_t)target, rva + ilen};
    return QS_RC_OK;
}

static int is_push32(const uint8_t *p, uint32_t n) { /* Intel SDM: 50+r, 68 id, 6A ib, FF /6 */
    return n && ((p[0] >= 0x50 && p[0] <= 0x57) || p[0] == 0x68 || p[0] == 0x6A || (n > 1 && p[0] == 0xFF && (p[1] >> 3 & 7) == 6));
}

qs_rc qs_bn_add(qs_bn *b, const qs_x86_job *j, const uint8_t *ins, uint32_t rva, int64_t target, int is32, int reachable) {
    uint32_t c = qs_bn_class(ins, j->ilen, is32);
    uint8_t k = 0;
    if (b->fill) { /* SPEC D83 */
        int on = rva == b->fill_next && rva - b->marks[b->fill - 1].rva <= QS_BN_PAD_NEAR;
        if (on && (j->kind == QS_X86_K_CALL || j->kind == QS_X86_K_CALL_IND) && (!is32 || b->fill_pushes == 1)) b->marks[b->fill - 1].called = 1;
        if (is32 && is_push32(ins, j->ilen)) b->fill_pushes++;
        if (on && j->kind == QS_X86_K_NONE) b->fill_next = rva + j->ilen;
        else b->fill = 0;
    }
    uint32_t mk = qs_bn_mark_of(ins, j->ilen, is32);
    if (mk && b->n_marks < QS_BN_MAX_OPS) {
        if (b->n_marks == b->cap_marks) {
            uint32_t nc = b->cap_marks ? b->cap_marks * 2 : 64;
            qs_bn_mark *q = (qs_bn_mark *)realloc(b->marks, (size_t)nc * sizeof *q);
            if (!q) return QS_RC_NO_MEMORY;
            b->marks = q, b->cap_marks = nc;
        }
        b->marks[b->n_marks++] = (qs_bn_mark){rva, (uint8_t)mk, j->ilen, (uint8_t)(reachable != 0), 0, 0};
        if (mk == QS_BN_M_FILL) b->fill = b->n_marks, b->fill_next = rva + j->ilen, b->fill_pushes = 0;
    }
    if (c == QS_BN_NONE) c = qs_bn_limb(ins, j->ilen, is32, &k);
    if (c != QS_BN_NONE) {
        qs_rc rc = qs_bn_put(b, rva, c, k, j->ilen, reachable);
        if (rc != QS_RC_OK || b->budget_hit) return rc;
    }
    if (j->kind == QS_X86_K_JCC || j->kind == QS_X86_K_JMP) return qs_bn_back(b, rva, j->ilen, target);
    return QS_RC_OK;
}

/* Density separates it from ordinary code: big-number loops have a multiply every 30 to 85 bytes, loops
 * that only scale a size or a time have one in 200 or more (SPEC D37). 32-bit code multiplies 64-bit
 * values in pieces everywhere, so it needs more multiplies and two carries for each. */
uint32_t qs_bn_kind(const uint32_t n[QS_BN_NCLASS], uint32_t len, int loop, int is32) {
    uint32_t mul = n[QS_BN_MUL], cy = n[QS_BN_CARRY];
    if (n[QS_BN_IFMA] >= 8) return QS_BN_K_IFMA;
    if (loop) {
        if (mul >= (is32 ? 3u : 1u) && cy >= 2 && (!is32 || cy >= 2 * mul) && len <= 96ull * mul) return QS_BN_K_LOOP;
        if (!is32 && n[QS_BN_IMUL] >= 4 && n[QS_BN_SPLIT] >= 3 && cy >= 3 && len <= 64ull * n[QS_BN_IMUL]) return QS_BN_K_HALVES;
        return 0;
    }
    if (!is32 && n[QS_BN_IMUL] >= 24) return QS_BN_K_PRODUCTS; /* field multiplication in 26-bit limbs: no carries */
    if (is32 ? mul >= 12 && 2 * (uint64_t)cy >= 3 * (uint64_t)mul : mul >= 8 && cy >= 8) return QS_BN_K_STRAIGHT;
    return 0;
}

static int op_cmp(const void *a, const void *b) {
    const qs_bn_op *x = (const qs_bn_op *)a, *y = (const qs_bn_op *)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}
static int region_cmp(const void *a, const void *b) {
    const qs_bn_region *x = (const qs_bn_region *)a, *y = (const qs_bn_region *)b;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    if (x->len != y->len) return x->len < y->len ? -1 : 1;
    return (int)x->kind - (int)y->kind;
}

static uint32_t lower(const qs_bn *b, uint32_t rva) {
    uint32_t lo = 0, hi = b->n_ops;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (b->ops[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* operation i is a shift by k with a mask of k bits near it and a product at most a window away: [*i0, *i1) spans them */
static int limb_step(const qs_bn *b, uint32_t i, uint32_t *i0, uint32_t *i1) {
    const qs_bn_op *o = b->ops, *x = &o[i];
    if (x->cls != QS_BN_SHIFT) return 0;
    uint32_t m = UINT32_MAX, p = UINT32_MAX, from = i, to = i, products = 0;
    while (from && x->rva - o[from - 1].rva <= QS_BN_WINDOW) from--;
    while (to + 1 < b->n_ops && o[to + 1].rva - x->rva <= QS_BN_WINDOW) to++;
    for (uint32_t j = from; j <= to; j++) {
        uint32_t d = o[j].rva < x->rva ? x->rva - o[j].rva : o[j].rva - x->rva;
        if (o[j].cls == QS_BN_MASK && o[j].k == x->k && d <= LIMB_NEAR && m == UINT32_MAX) m = j;
        products += o[j].cls == QS_BN_IMUL || o[j].cls == QS_BN_MUL;
        if ((o[j].cls == QS_BN_IMUL || o[j].cls == QS_BN_MUL) && (p == UINT32_MAX || j < i)) p = j; /* the last one before it */
    }
    if (m == UINT32_MAX || p == UINT32_MAX) return 0;
    if (x->k == 31 && products < 2) return 0; /* 31 also splits off a sign: ask for the two products of a Montgomery step */
    *i0 = i < m ? i : m, *i1 = (i > m ? i : m) + 1;
    if (p < *i0) *i0 = p;
    if (p >= *i1) *i1 = p + 1;
    return 1;
}

static int mark_cmp(const void *a, const void *b) {
    const qs_bn_mark *x = (const qs_bn_mark *)a, *y = (const qs_bn_mark *)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}
/* keep each FILL that goes to a call and has a ONE at most QS_BN_PAD_NEAR bytes away */
static void pair_marks(qs_bn *b) {
    if (b->n_marks > 1) qsort(b->marks, b->n_marks, sizeof *b->marks, mark_cmp);
    uint32_t w = 0, one = UINT32_MAX, head = UINT32_MAX; /* rva of the last ONE or HEAD, of the last HEAD */
    for (uint32_t i = 0; i < b->n_marks; i++) {
        qs_bn_mark x = b->marks[i];
        if (x.kind != QS_BN_M_FILL) {
            one = x.rva;
            if (x.kind == QS_BN_M_HEAD) head = x.rva;
            continue;
        }
        if (!x.called) continue;
        int near = one != UINT32_MAX && x.rva - one <= QS_BN_PAD_NEAR;
        x.head = head != UINT32_MAX && x.rva - head <= QS_BN_PAD_NEAR;
        for (uint32_t k = i + 1; k < b->n_marks && b->marks[k].rva - x.rva <= QS_BN_PAD_NEAR; k++) {
            near |= b->marks[k].kind != QS_BN_M_FILL;
            x.head |= b->marks[k].kind == QS_BN_M_HEAD;
        }
        if (near) b->marks[w++] = x;
    }
    b->n_marks = w;
}

qs_rc qs_bn_finish(qs_bn *b, int is32, int all) {
    pair_marks(b);
    if (b->n_ops == 0) return QS_RC_OK;
    qsort(b->ops, b->n_ops, sizeof *b->ops, op_cmp);
    /* pre[i][c]: operations of class c before index i, so a loop costs two binary searches */
    uint32_t(*pre)[QS_BN_NCLASS + 1] = calloc((size_t)b->n_ops + 1, sizeof *pre);
    if (!pre) return QS_RC_NO_MEMORY;
    for (uint32_t i = 0; i < b->n_ops; i++) {
        memcpy(pre[i + 1], pre[i], sizeof *pre);
        pre[i + 1][b->ops[i].cls]++;
        pre[i + 1][QS_BN_NCLASS] += b->ops[i].reachable;
    }
    uint32_t cap = 0;
    qs_rc rc = QS_RC_OK;
    uint32_t hi = 0;
    for (uint64_t k = 0; k < (uint64_t)b->n_loops + 2ull * b->n_ops && rc == QS_RC_OK; k++) {
        int loop = k < b->n_loops;
        uint32_t s, e, i0, i1;
        if (loop) {
            s = b->loops[k].start, e = b->loops[k].end;
            i0 = lower(b, s), i1 = lower(b, e);
        } else if (k >= (uint64_t)b->n_loops + b->n_ops) { /* D62: product, shift by k, mask of k bits */
            i0 = (uint32_t)(k - b->n_loops - b->n_ops);
            if (!limb_step(b, i0, &i0, &i1)) continue;
            s = b->ops[i0].rva, e = b->ops[i1 - 1].rva + b->ops[i1 - 1].ilen;
        } else { /* window of QS_BN_WINDOW bytes starting at operation i0 */
            i0 = (uint32_t)(k - b->n_loops);
            s = b->ops[i0].rva;
            if (hi < i0) hi = i0;
            while (hi < b->n_ops && b->ops[hi].rva - s < QS_BN_WINDOW) hi++;
            i1 = hi;
            e = b->ops[i1 - 1].rva + b->ops[i1 - 1].ilen;
        }
        qs_bn_region r;
        memset(&r, 0, sizeof r);
        for (uint32_t c = 0; c < QS_BN_NCLASS; c++) r.n[c] = pre[i1][c] - pre[i0][c];
        if (loop && e - s <= 128 && r.n[QS_BN_SPLIT] && (r.n[QS_BN_IMUL] || r.n[QS_BN_MUL])) b->word_loops++;
        r.kind = k >= (uint64_t)b->n_loops + b->n_ops ? (uint8_t)QS_BN_K_LIMBS : (uint8_t)qs_bn_kind(r.n, e - s, loop, is32);
        if (!r.kind && !(all && loop && (r.n[QS_BN_MUL] || r.n[QS_BN_IMUL] >= 3))) continue;
        r.rva = s, r.len = e - s, r.reachable = pre[i1][QS_BN_NCLASS] != pre[i0][QS_BN_NCLASS];
        if (!loop && b->n && b->v[b->n - 1].kind == r.kind && r.kind != QS_BN_K_LOOP && r.kind != QS_BN_K_HALVES && b->v[b->n - 1].rva + b->v[b->n - 1].len >= s) {
            b->v[b->n - 1].len = e - b->v[b->n - 1].rva; /* a longer run: grow it */
            b->v[b->n - 1].reachable |= r.reachable;
            continue;
        }
        if (b->n == cap) {
            uint32_t nc = cap ? cap * 2 : 64;
            qs_bn_region *q = (qs_bn_region *)realloc(b->v, (size_t)nc * sizeof *q);
            if (!q) { rc = QS_RC_NO_MEMORY; break; }
            b->v = q, cap = nc;
        }
        b->v[b->n++] = r;
    }
    if (rc == QS_RC_OK && b->n > 1) qsort(b->v, b->n, sizeof *b->v, region_cmp);
    if (rc == QS_RC_OK && !all) { /* join overlapping regions: nested loops, a loop inside a long run */
        uint32_t w = 0;
        for (uint32_t i = 0; i < b->n; i++) {
            if (w && b->v[i].rva < b->v[w - 1].rva + b->v[w - 1].len) {
                qs_bn_region *p = &b->v[w - 1];
                uint32_t end = b->v[i].rva + b->v[i].len;
                if (end > p->rva + p->len) p->len = end - p->rva;
                p->reachable |= b->v[i].reachable;
                if (b->v[i].kind < p->kind) p->kind = b->v[i].kind;
            } else b->v[w++] = b->v[i];
        }
        if (w > QS_BN_MAX_REGIONS) w = QS_BN_MAX_REGIONS, b->budget_hit = 1;
        b->n = w;
        for (uint32_t i = 0; i < w; i++) {
            uint32_t i0 = lower(b, b->v[i].rva), i1 = lower(b, b->v[i].rva + b->v[i].len);
            for (uint32_t c = 0; c < QS_BN_NCLASS; c++) b->v[i].n[c] = pre[i1][c] - pre[i0][c];
        }
    }
    free(pre);
    return rc;
}

const char *qs_bn_kind_name(uint32_t k) {
    static const char *const N[] = {"-", "CARRY_LOOP", "HALF_WORD_LOOP", "UNROLLED", "IFMA52", "PRODUCT_SUMS", "LIMB_CARRIES"};
    return k < QS_BN_K_COUNT_ ? N[k] : N[0];
}

qs_rc qs_bn_write(qs_json *j, const qs_bn *b) {
    uint32_t reach = 0;
    for (uint32_t i = 0; i < b->n; i++) reach += b->v[i].reachable != 0;
    qs_json_obj_begin(j);
    qs_json_ku64(j, "regions", b->n);
    qs_json_ku64(j, "reachable", reach);
    qs_json_kbool(j, "truncated", b->budget_hit);
    qs_json_key(j, "listed");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < b->n && i < QS_BN_MAX_LISTED; i++) {
        qs_json_obj_begin(j);
        qs_json_ku64(j, "rva", b->v[i].rva);
        qs_json_ku64(j, "length", b->v[i].len);
        qs_json_kstr(j, "kind", qs_bn_kind_name(b->v[i].kind));
        qs_json_kbool(j, "reachable", b->v[i].reachable);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return j->err;
}

void qs_bn_free(qs_bn *b) {
    if (!b) return;
    free(b->ops), free(b->loops), free(b->v), free(b->marks);
    memset(b, 0, sizeof *b);
}
