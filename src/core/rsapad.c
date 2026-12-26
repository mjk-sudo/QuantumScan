/* RSA block padding and identifiers in code; contract: include/qs/rsapad.h. Encodings: Intel SDM Vol. 2 (MOV C6 C7 88, CMP 80 /7 38 3A 3C
 * 81 /7 83 /7 3D, LEA 8D, SUB/ADD/XOR 83, TEST F6 /0, MOVZX 0F B6, SHR/SAR D3, MOV B8+r). */
#include "qs/rsapad.h"

#include <stdlib.h>
#include <string.h>

/* parts; all but the last few carry the base register of the memory operand */
enum {
    P_ST0 = 1, /* byte [r] = 0 or a register */
    P_ST1,     /* byte [r + 1] = 1, 2 or a register */
    P_STW,     /* word [r] = the bytes 00 01 or 00 02 */
    P_LEA2,    /* r + 2 by LEA: ADD r, 2 is how text and records are written */
    P_LESS3,   /* x - 3 */
    P_LESS11,  /* x - 11, or a comparison with 11 */
    P_CMP0,    /* byte [r] compared with 0 or a register */
    P_CMP1,    /* byte [r + 1] compared with 1, 2 or a register */
    P_LD1,     /* byte [r + 1] loaded into register val */
    P_CMPW,    /* word [r] compared with the bytes 00 01; 00 02 is also a version number */
    P_CMPR,    /* register base compared with 1 or 2 */
    P_RUNFF,   /* byte compared with FF */
    P_RUN0,    /* byte compared with 0 or a register; base 0x40 = not at [r] */
    P_BACK,    /* branch back by val bytes */
    P_MIN8,    /* register compared with 8..11 */
    P_ARC,     /* 113549 compared or loaded */
    P_ONE,     /* 1 compared with memory (val 1), or the pair 1, 1 loaded (val 2) */
    P_BC,      /* byte BC stored or compared */
    P_FF,      /* 0FFh loaded */
    P_SHIFT,   /* shift right by cl */
    P_LD0,     /* byte [r] loaded */
    P_XOR,     /* register base XOR 1 or 2 */
    P_TWO,     /* byte in memory = 2 */
    P_FIX,     /* byte [r] or [r + index] = 1 */
    P_MORE11,  /* x + 11 */
    P_HASH1,   /* x - (hLen + 1), hLen the 20, 32, 48 or 64 bytes of a SHA hash */
    P_BCMEM    /* byte in memory compared with BC */
};
#define REACH 0x80 /* in base: decoded from an entry */
#define ANY 0xFF
#define HEAD_NEAR 32u
#define BLOCK_NEAR 176u
#define RUN_MAX 64u

static qs_rc put(qs_rp *r, uint32_t rva, uint32_t part, uint32_t base, uint32_t val, uint32_t ilen, int reachable) {
    if (r->n >= QS_RP_MAX_MARKS) { r->budget_hit = 1; return QS_RC_OK; }
    if (r->n == r->cap) {
        uint32_t nc = r->cap ? r->cap * 2 : 1024;
        qs_rp_mark *q = (qs_rp_mark *)realloc(r->v, (size_t)nc * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        r->v = q, r->cap = nc;
    }
    r->v[r->n++] = (qs_rp_mark){rva, (uint8_t)part, (uint8_t)(base | (reachable ? REACH : 0)), (uint8_t)val, (uint8_t)ilen};
    return QS_RC_OK;
}

typedef struct insn {
    const uint8_t *imm;        /* behind the operand */
    uint32_t left;             /* bytes there */
    uint32_t op, reg, base, w; /* op: 0F xx as 0x0Fxx; base: ANY = none, or with an index */
    int32_t disp;
    int mem, p66, index;
} insn;

static int parse(const uint8_t *p, uint32_t n, int is32, insn *o) {
    uint32_t i = 0, rex = 0;
    memset(o, 0, sizeof *o);
    if (i < n && p[i] == 0x66) o->p66 = 1, i++;
    if (!is32 && i < n && (p[i] & 0xF0) == 0x40) rex = p[i++];
    if (i >= n) return 0;
    o->w = rex >> 3 & 1;
    o->op = p[i++];
    if (o->op == 0x0F) {
        if (i >= n) return 0;
        o->op = 0x0F00 | p[i++];
        if (o->op != 0x0FB6) return 0;
    }
    switch (o->op) {
    case 0x3C: case 0x3D: case 0x2C: o->reg = 7; o->base = 0; break; /* CMP al/eax, imm (2C: SUB al) */
    case 0x80: case 0x81: case 0x83: case 0x84: case 0xC6: case 0xC7: case 0x88: case 0x38: case 0x3A: case 0x8D: case 0x8A: case 0x0FB6: case 0xD3: case 0xF6: {
        if (i >= n) return 0;
        uint32_t m = p[i++], mod = m >> 6, rm = m & 7;
        o->reg = (m >> 3 & 7) | (rex << 1 & 8);
        o->base = rm | (rex << 3 & 8);
        if (mod != 3) {
            o->mem = 1;
            if (rm == 4) {
                if (i >= n) return 0;
                uint32_t s = p[i++], x = (s >> 3 & 7) | (rex << 2 & 8);
                o->index = x != 4;
                o->base = (s & 7) | (rex << 3 & 8);
                if (mod == 0 && (s & 7) == 5) mod = 2, o->base = ANY;
            } else if (mod == 0 && rm == 5) mod = 2, o->base = ANY;
            if (mod == 1) {
                if (i >= n) return 0;
                o->disp = (int8_t)p[i++];
            } else if (mod == 2) {
                if (i + 4 > n) return 0;
                o->disp = (int32_t)(p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16 | (uint32_t)p[i + 3] << 24), i += 4;
            }
        }
        break;
    }
    default:
        if ((o->op & 0xF0) == 0xB0) { o->base = (o->op & 7) | (rex << 3 & 8); break; } /* MOV r, imm */
        return 0;
    }
    o->imm = p + i, o->left = n - i;
    return 1;
}

static uint32_t le32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

#define ARC 113549u /* rsadsi */

qs_rc qs_rp_add(qs_rp *r, const uint8_t *ins, uint32_t ilen, uint32_t rva, int64_t back, int is32, int reach) {
    if (back >= 0) {
        if (back < rva && (uint64_t)rva + ilen - (uint64_t)back <= RUN_MAX) return put(r, rva, P_BACK, 0, (uint32_t)(rva - (uint64_t)back), ilen, reach);
        return QS_RC_OK;
    }
    insn o;
    if (!parse(ins, ilen, is32, &o)) return QS_RC_OK;
    uint32_t b = o.base, v = o.left ? o.imm[0] : 0;
    int at = o.mem && !o.index && b != ANY && b != 4 /* the stack */;
#define PUT(part, base, val) return put(r, rva, part, base, val, ilen, reach)
    switch (o.op) {
    case 0xC6: /* MOV r/m8, imm8 */
        if ((o.reg & 7) || !o.mem || !o.left) break;
        if (v == 0xBC) PUT(P_BC, 0, 0);
        if (at && o.disp == 0 && v == 0) PUT(P_ST0, b, 0);
        if (at && o.disp == 1 && (v == 1 || v == 2)) PUT(P_ST1, b, v);
        if (o.disp == 0 && b != ANY && b != 4 && v == 1) PUT(P_FIX, b, 0);
        if (at && o.disp == 0 && v == 2) PUT(P_TWO, b, 0);
        break;
    case 0x88: /* MOV r/m8, r8 */
        if (at && o.disp == 0) PUT(P_ST0, b, ANY);
        if (at && o.disp == 1) PUT(P_ST1, b, ANY);
        break;
    case 0xC7:
        if ((o.reg & 7) == 0 && at && o.p66 && o.disp == 0 && o.left == 2 && v == 0 && (o.imm[1] == 1 || o.imm[1] == 2)) PUT(P_STW, b, o.imm[1]);
        break;
    case 0x8D: /* LEA */
        if (!o.mem) break;
        if (at && o.disp == 2) PUT(P_LEA2, b, 0);
        if (o.disp == -3) PUT(P_LESS3, 0, 0);
        if (o.disp == -11) PUT(P_LESS11, 0, 0);
        if (at && o.disp == 11) PUT(P_MORE11, 0, 0);
        if (at && (o.disp == -21 || o.disp == -33 || o.disp == -49 || o.disp == -65)) PUT(P_HASH1, 0, 0);
        break;
    case 0x83: /* ADD, SUB, CMP r/m, imm8 */
        if (!o.left) break;
        if ((o.reg & 7) == 7 && o.mem && v == 1) PUT(P_ONE, 0, 1);
        if ((o.reg & 7) == 7 && v >= 8 && v <= 11) PUT(P_MIN8, 0, v);
        if ((o.reg & 7) == 7 && !o.mem && (v == 1 || v == 2)) PUT(P_CMPR, b, v);
        if (o.mem) break;
        if ((o.reg & 7) == 6 && (v == 1 || v == 2)) PUT(P_XOR, b, v);
        if ((o.reg & 7) == 0 && v == 11) PUT(P_MORE11, 0, 0);
        if ((o.reg & 7) == 5 && (v == 21 || v == 33 || v == 49 || v == 65)) PUT(P_HASH1, 0, 0);
        if (((o.reg & 7) == 5 && v == 3) || ((o.reg & 7) == 0 && v == 0xFD)) PUT(P_LESS3, 0, 0);
        if (((o.reg & 7) == 5 && v == 11) || ((o.reg & 7) == 0 && v == 0xF5)) PUT(P_LESS11, 0, 0);
        break;
    case 0x3C: /* CMP al, imm8 */
        if (v == 0xBC) PUT(P_BC, 0, 0);
        if (v == 1 || v == 2) PUT(P_CMPR, 0, v);
        if (v == 0xFF) PUT(P_RUNFF, 0, 0);
        break;
    case 0x84: /* TEST r8, r8 */
        if (!o.mem && b == o.reg) PUT(P_RUN0, 0x40, 0);
        break;
    case 0x80: /* CMP r/m8, imm8 */
        if ((o.reg & 7) != 7 || !o.left) break;
        if (v == 0xBC) PUT(o.mem ? P_BCMEM : P_BC, 0, 0);
        if (!o.mem && (v == 1 || v == 2)) PUT(P_CMPR, b, v);
        if (at && o.disp == 1 && (v == 1 || v == 2)) PUT(P_CMP1, b, v);
        if (v == 0xFF) PUT(P_RUNFF, 0, 0);
        if (o.mem && v == 0) PUT(P_RUN0, at && o.disp == 0 ? b : 0x40, 0);
        break;
    case 0x38: case 0x3A: /* CMP with a register */
        if (at && o.disp == 1) PUT(P_CMP1, b, ANY);
        if (o.mem) PUT(P_RUN0, at && o.disp == 0 ? b : 0x40, ANY);
        break;
    case 0x8A: case 0x0FB6:
        if (at && o.disp == 1) PUT(P_LD1, b, o.reg);
        if (at && o.disp == 0) PUT(P_LD0, b, 0);
        break;
    case 0xF6: /* TEST byte [r], 80h */
        if ((o.reg & 7) == 0 && at && o.disp == 0 && v == 0x80) PUT(P_RUN0, b, 0);
        break;
    case 0x81: case 0x3D: /* CMP r/m32, imm32 */
        if ((o.reg & 7) != 7) break;
        if (o.left == 4 && le32(o.imm) == ARC) PUT(P_ARC, 0, 0);
        if (o.left == 4 && !o.mem && le32(o.imm) == 0xFF) PUT(P_RUNFF, 0, 0);
        if (o.op == 0x81 && o.left == 2 && at && o.disp == 0 && v == 0 && o.imm[1] == 1) PUT(P_CMPW, b, o.imm[1]);
        break;
    case 0xD3:
        if (!o.mem && ((o.reg & 7) == 5 || (o.reg & 7) == 7)) PUT(P_SHIFT, 0, 0);
        break;
    default: /* MOV r, imm */
        if (o.op >= 0xB8 && o.left == 8) {
            uint32_t lo = le32(o.imm), hi = le32(o.imm + 4);
            if (lo == 840 && hi == ARC) PUT(P_ARC, 0, 0);
            if (lo == ARC && hi == 1) PUT(P_ARC, 0, 1);
            if (lo == 1 && hi == 1) PUT(P_ONE, 0, 2);
        }
        if ((o.op >= 0xB8 && o.left == 4 && le32(o.imm) == 0xFF) || (o.op < 0xB8 && o.left == 1 && v == 0xFF)) PUT(P_FF, 0, 0);
        break;
    }
#undef PUT
    return QS_RC_OK;
}

static int cmp(const void *a, const void *b) {
    const qs_rp_mark *x = (const qs_rp_mark *)a, *y = (const qs_rp_mark *)b;
    return x->rva != y->rva ? (x->rva < y->rva ? -1 : 1) : (int)x->part - (int)y->part;
}

/* a mark of this part within near bytes of mark i; base ANY and val ANY match all; UINT32_MAX = none */
static uint32_t find(const qs_rp *r, uint32_t i, uint32_t part, uint32_t base, uint32_t val, uint32_t near, int before) {
    uint32_t at = r->v[i].rva;
    for (uint32_t k = i; before && k-- && at - r->v[k].rva <= near;)
        if (r->v[k].part == part && (base == ANY || (uint32_t)(r->v[k].base & 0x7F) == base) && (val == ANY || r->v[k].val == val)) return k;
    for (uint32_t k = i + 1; k < r->n && r->v[k].rva - at <= near; k++)
        if (r->v[k].part == part && (base == ANY || (uint32_t)(r->v[k].base & 0x7F) == base) && (val == ANY || r->v[k].val == val)) return k;
    return UINT32_MAX;
}
#define HAS(part, base, val, near) (find(r, i, part, base, val, near, 1) != UINT32_MAX)

/* a loop of at most RUN_MAX bytes behind mark i that compares bytes in memory: part P_RUNFF or P_RUN0 */
static int run(const qs_rp *r, uint32_t i, uint32_t part) {
    for (uint32_t k = i + 1; k < r->n && r->v[k].rva - r->v[i].rva <= BLOCK_NEAR; k++) {
        if (r->v[k].part != P_BACK) continue;
        if (r->v[k].rva - r->v[i].rva < r->v[k].val) continue; /* the loop starts before the mark */
        for (uint32_t j = k; j-- > i && r->v[k].rva - r->v[j].rva <= r->v[k].val;)
            if (r->v[j].part == part) return 1;
    }
    return 0;
}

static uint32_t judge(const qs_rp *r, uint32_t i) {
    const qs_rp_mark *x = &r->v[i];
    uint32_t b = x->base & 0x7F;
    switch (x->part) {
    case P_STW: case P_ST1: /* 00 BT, then PS at + 2, whose length is k - 3 - |M| */
        if (x->part == P_ST1 && !HAS(P_ST0, b, 0, HEAD_NEAR) && !(x->val != ANY && HAS(P_ST0, b, ANY, HEAD_NEAR))) return 0;
        return HAS(P_LEA2, b, ANY, BLOCK_NEAR) && (HAS(P_LESS3, ANY, ANY, BLOCK_NEAR) || HAS(P_LESS11, ANY, ANY, BLOCK_NEAR) || HAS(P_MIN8, ANY, 11, BLOCK_NEAR)) ? QS_RP_WRITE : 0;
    case P_FIX: /* the bytes 0 of a random PS become 1, behind BT = 02 (Sec. 7.2.1: PS has no byte 0) */
        for (uint32_t k = i; k-- && x->rva - r->v[k].rva <= 8;)
            if (r->v[k].part == P_RUN0 && ((uint32_t)(r->v[k].base & 0x7F) == (uint32_t)b || (uint32_t)(r->v[k].base & 0x7F) == 0x40) && find(r, i, P_TWO, ANY, ANY, 96, 1) < i &&
                (HAS(P_MORE11, ANY, ANY, BLOCK_NEAR) || HAS(P_LESS11, ANY, ANY, BLOCK_NEAR) || HAS(P_MIN8, ANY, 11, BLOCK_NEAR)))
                return QS_RP_WRITE;
        return 0;
    case P_CMPW: case P_CMP1: case P_LD1: /* 00, BT, a run of FF or of bytes that are not 0, at least 8 of them */
        if (x->part == P_LD1 && HAS(P_LD0, b, ANY, HEAD_NEAR) && find(r, i, P_XOR, x->val, ANY, HEAD_NEAR, 0) != UINT32_MAX && HAS(P_LESS11, ANY, ANY, BLOCK_NEAR))
            return QS_RP_CHECK; /* without branches, so that time tells nothing */
        if ((x->part != P_CMPW && !HAS(P_RUN0, b, ANY, HEAD_NEAR)) || !HAS(P_MIN8, ANY, ANY, BLOCK_NEAR)) return 0;
        if (x->part == P_LD1) {
            int one = find(r, i, P_CMPR, x->val, 1, HEAD_NEAR, 0) != UINT32_MAX, two = find(r, i, P_CMPR, x->val, 2, HEAD_NEAR, 0) != UINT32_MAX;
            return (one && run(r, i, P_RUNFF)) || (two && run(r, i, P_RUN0)) ? QS_RP_CHECK : 0;
        }
        if (x->val != 2 && run(r, i, P_RUNFF)) return QS_RP_CHECK;
        return x->val == 2 && run(r, i, P_RUN0) ? QS_RP_CHECK : 0;
    case P_ARC: { /* 113549, then 1, 1, x */
        uint32_t ones = x->val, k = i + 1;
        for (; k < r->n && r->v[k].rva - x->rva <= 96; k++) ones += r->v[k].part == P_ONE ? r->v[k].val : 0;
        return ones >= 2 ? QS_RP_OID : 0;
    }
    case P_BCMEM: /* the last byte is BC, the first has its top bit clear, DB is k - hLen - 1 long */
        if (HAS(P_HASH1, ANY, ANY, 64) && HAS(P_RUN0, ANY, 0, HEAD_NEAR)) return QS_RP_PSS;
        /* fall through */
    case P_BC: return HAS(P_FF, ANY, ANY, BLOCK_NEAR) && HAS(P_SHIFT, ANY, ANY, BLOCK_NEAR) ? QS_RP_PSS : 0;
    default: return 0;
    }
}

qs_rc qs_rp_finish(qs_rp *r) {
    if (r->n > 1) qsort(r->v, r->n, sizeof *r->v, cmp);
    uint32_t cap = 0;
    for (uint32_t i = 0; i < r->n; i++) {
        uint32_t k = judge(r, i);
        if (!k) continue;
        if (r->n_hits && r->hits[r->n_hits - 1].kind == k && r->v[i].rva - r->hits[r->n_hits - 1].rva <= BLOCK_NEAR) continue;
        if (r->n_hits == cap) {
            uint32_t nc = cap ? cap * 2 : 16;
            qs_rp_hit *q = (qs_rp_hit *)realloc(r->hits, (size_t)nc * sizeof *q);
            if (!q) return QS_RC_NO_MEMORY;
            r->hits = q, cap = nc;
        }
        r->hits[r->n_hits++] = (qs_rp_hit){r->v[i].rva, (uint8_t)k, r->v[i].ilen, (uint8_t)((r->v[i].base & REACH) != 0)};
    }
    return QS_RC_OK;
}

void qs_rp_free(qs_rp *r) {
    if (!r) return;
    free(r->v), free(r->hits);
    memset(r, 0, sizeof *r);
}
