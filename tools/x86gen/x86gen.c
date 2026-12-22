/* x86gen: derives QuantumScan's x86-64 and 32-bit x86 length-decoder tables from Zydis (test/tool only).
 *
 *   qs-x86gen OUT64.c OUT32.c
 *
 * The decoder (src/decode/x86_decode.asm and its C twin) needs, for every opcode in every
 * opcode map, two facts: does a ModRM byte follow, and how many immediate bytes follow (which
 * can depend on the 66/REX.W/67 prefixes and, for F6/F7, on ModRM.reg). Those facts are not
 * typed in from memory (SPEC §7): this tool PROBES the reference implementation, Zydis 4.1.1
 * (docs/sources.md S19), with crafted encodings and measures the instruction lengths it reports:
 *
 *   ModRM present  <=>  [op C0] and [op 05 +disp32] (or [op 45 +disp8]) give different lengths
 *   immediate size  =  length - prefixes - opcode - (ModRM + SIB/disp of the probe form)
 *
 * Each opcode's measured sizes, over all probed contexts and ModRM.reg values, must fit exactly
 * one immediate class (below); otherwise the tool stops with an error, so a table can never
 * silently describe something Zydis disagrees with. The emitted file is generated data: do not
 * edit it by hand; rerun scripts/x86tables.cmd.
 */
#include <Zydis/Zydis.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- entry format (must match include/qs/x86.h) ---- */
#define E_MODRM 0x01u
#define E_IMM_SHIFT 1
#define E_IMM_REG01 0x10u /* immediate only when ModRM.reg is 0 or 1 (F6/F7 TEST) */
#define E_VALID 0x20u
#define E_NOIMM 0x40u /* the length bytes of the class are not an immediate operand (Zydis lists
                       * none): 3DNow! suffix, MOV CRn/DRn, the moffs address of A0-A3 */
enum { IMM_NONE, IMM_8, IMM_16, IMM_Z, IMM_V, IMM_16_8, IMM_MOFFS, IMM_32 };
static const char *IMM_NAME[8] = {"none", "imm8", "imm16", "immz", "immv", "imm16+8", "moffs", "imm32"};

/* flat table layout (must match include/qs/x86.h) */
#define T_MAP0 0
#define T_LEG1 256    /* 0F    [mp][op] */
#define T_LEG2 1280   /* 0F38  [mp][op] */
#define T_LEG3 2304   /* 0F3A  [mp][op] */
#define T_VEX 3328    /* [(map-1)*4+pp][op], maps 1..3 */
#define T_EVEX 6400   /* [(map-1)*4+pp][op], maps 1..7 */
#define T_XOP 13568   /* [map-8][op], maps 8..10 */
#define T_SIZE 14336
static unsigned char tab[T_SIZE];
static int m32; /* 0: 64-bit mode, 1: 32-bit protected mode */

static ZydisDecoder dec;
#define MAXP 8 /* most probe contexts per opcode */

/* contexts for legacy maps: which size prefixes the probe carries */
enum { C_NONE, C_66, C_W, C_67, C_66W, C_N };
static const int CTX_66[C_N] = {0, 1, 0, 0, 1};
static const int CTX_W[C_N] = {0, 0, 1, 0, 1};
static const int CTX_67[C_N] = {0, 0, 0, 1, 0};

static int imm_expected(int cls, int reg01, int ctx, int reg) {
    if (reg01 && reg > 1) return 0;
    int o16 = CTX_66[ctx] && !CTX_W[ctx];
    if (m32 && cls == IMM_V) return o16 ? 4 : 6; /* no 8-byte immediates here: the class means ptr16:16/32 */
    if (m32 && cls == IMM_MOFFS) return CTX_67[ctx] ? 2 : 4;
    switch (cls) {
    case IMM_NONE: return 0;
    case IMM_8: return 1;
    case IMM_16: return 2;
    case IMM_Z: return o16 ? 2 : 4;
    case IMM_V: return CTX_W[ctx] ? 8 : (CTX_66[ctx] ? 2 : 4);
    case IMM_16_8: return 3;
    case IMM_MOFFS: return CTX_67[ctx] ? 4 : 8;
    case IMM_32: return 4;
    }
    return -1;
}

static int zlen(const unsigned char *b, size_t n) {
    ZydisDecodedInstruction in;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, NULL, b, n, &in))) return -1;
    /* Knights Corner (Xeon Phi coprocessor) encodings are not x86-64 CPU instructions: x86-64
     * CPUs raise #UD on them. Zydis 4.1.1 still decodes the VEX-encoded KNC mask branches
     * (e.g. C5 F8 85 = jknzd) with ZYDIS_DISABLE_KNC, so they are excluded here by ISA. */
    if (in.meta.isa_ext == ZYDIS_ISA_EXT_KNC || in.meta.isa_ext == ZYDIS_ISA_EXT_KNCE ||
        in.meta.isa_ext == ZYDIS_ISA_EXT_KNCV)
        return -1;
    return in.length;
}

/* modrm probe forms: [len of modrm+sib+disp], byte. 44 (mod 1, rm 4) carries a SIB byte (the
 * fill) + disp8: instructions that need a SIB, e.g. the AVX2 gathers with VSIB, accept only it.
 * The last form is a second register form whose rm differs from reg and from the probes' vvvv
 * (register 0): AMX TDP* need three distinct tile registers and reject C0 | reg << 3. */
#define NFORM 5
static const int FORM_EXTRA_[NFORM] = {1, 5, 2, 3, 1}; /* C0: modrm; 05: +disp32; 45: +disp8; 44: +SIB+disp8 */
/* 32-bit mode with 67 uses 16-bit addressing: 05 = [di], 45 = [di+disp8], 44 = [si+disp8] (no SIB) */
static const int FORM_EXTRA16_[NFORM] = {1, 1, 2, 2, 1};
static int fextra(int form, int ctx) { return m32 && CTX_67[ctx] ? FORM_EXTRA16_[form] : FORM_EXTRA_[form]; }
static const unsigned char FORM_BYTE[NFORM] = {0xC0, 0x05, 0x45, 0x44, 0xC7};
static unsigned char form_byte(int form, int reg) {
    if (form == 4) return (unsigned char)(0xC0 | (reg << 3) | (reg == 7 ? 6 : 7));
    return (unsigned char)(FORM_BYTE[form] | (reg << 3));
}
static const unsigned char FILLS[3] = {0x00, 0x90, 0x0C};

typedef struct probe {
    unsigned char pre[8];
    int npre;     /* prefix/escape bytes before the opcode (incl. map escapes, VEX/EVEX bytes) */
} probe;

/* measured[ctx][reg][form] = instruction length, or -1 if Zydis rejects every fill */
static int measure(const probe *pr, unsigned op, int reg, int form) {
    for (int f = 0; f < 3; f++) {
        unsigned char b[32];
        memset(b, FILLS[f], sizeof b);
        memcpy(b, pr->pre, (size_t)pr->npre);
        b[pr->npre] = (unsigned char)op;
        b[pr->npre + 1] = form_byte(form, reg);
        int l = zlen(b, 15);
        if (l > 0) return l;
    }
    return -1;
}

/* Total raw immediate bytes Zydis reports for the probe that measure() accepted, or -1. */
static int zimm(const probe *pr, unsigned op, int reg, int form) {
    for (int f = 0; f < 3; f++) {
        unsigned char b[32];
        memset(b, FILLS[f], sizeof b);
        memcpy(b, pr->pre, (size_t)pr->npre);
        b[pr->npre] = (unsigned char)op;
        b[pr->npre + 1] = form_byte(form, reg);
        if (zlen(b, 15) <= 0) continue;
        ZydisDecodedInstruction in;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, NULL, b, 15, &in))) return -1;
        return (in.raw.imm[0].size + in.raw.imm[1].size) / 8;
    }
    return -1;
}

static int g_errors;

/* Classifies one opcode from probes in nctx contexts; returns the entry byte. */
static unsigned char classify(const char *where, unsigned op, const probe *pr, int nctx, const int *ctxid) {
    int L[MAXP][8][NFORM];
    int any = 0;
    for (int c = 0; c < nctx; c++)
        for (int r = 0; r < 8; r++)
            for (int f = 0; f < NFORM; f++) {
                L[c][r][f] = measure(&pr[c], op, r, f);
                if (L[c][r][f] > 0) any = 1;
            }
    if (!any) return 0; /* invalid in this mode for every probe */

    /* ModRM: any pair of valid forms that differ <=> present; equal <=> absent */
    int seen_diff = 0, seen_same = 0;
    for (int c = 0; c < nctx; c++)
        for (int r = 0; r < 8; r++)
            for (int f = 0; f < NFORM; f++)
                for (int g = f + 1; g < NFORM; g++) {
                    int a = L[c][r][f], b = L[c][r][g];
                    if (a < 0 || b < 0 || fextra(f, ctxid[c]) == fextra(g, ctxid[c])) continue; /* same size: no signal */
                    if (a - b == fextra(f, ctxid[c]) - fextra(g, ctxid[c])) seen_diff = 1;
                    else if (a == b) seen_same = 1;
                    else {
                        fprintf(stderr, "%s %02X: odd length pair %d/%d\n", where, op, a, b);
                        g_errors++;
                    }
                }
    if (seen_diff && seen_same) {
        fprintf(stderr, "%s %02X: ModRM presence depends on the probe\n", where, op);
        g_errors++;
    }
    int modrm = seen_diff;
    if (!seen_diff && !seen_same) {
        /* only one form valid anywhere: lengths cannot separate. Use the immediate-class test
         * below for both hypotheses and keep the one that fits. */
        modrm = -1;
    }
    int imm[MAXP][8];
    for (int pass = 0; pass < 2; pass++) {
        int mh = modrm >= 0 ? modrm : pass == 0; /* unknown: try "present" first */
        int ok_fit = 0;
        for (int c = 0; c < nctx; c++)
            for (int r = 0; r < 8; r++) {
                imm[c][r] = -1;
                for (int f = 0; f < NFORM; f++) {
                    if (L[c][r][f] < 0) continue;
                    int v = L[c][r][f] - pr[c].npre - 1 - (mh ? fextra(f, ctxid[c]) : 0);
                    if (imm[c][r] >= 0 && imm[c][r] != v) imm[c][r] = -2;
                    else if (imm[c][r] != -2) imm[c][r] = v;
                }
            }
        for (int reg01 = 0; reg01 < 2 && !ok_fit; reg01++)
            for (int ci = 0; ci < 8; ci++) {
                /* fixed sizes first: when the probes carry no 66, "immz" and "imm32" both fit 4
                 * bytes, and the fixed class is the one that stays right if a 66 shows up later
                 * (rel32 of 0F 8x ignores 66 in 64-bit mode; maps probed with 66 separate them). */
                static const int ORDER[8] = {IMM_NONE, IMM_8, IMM_16, IMM_32, IMM_16_8, IMM_Z, IMM_V, IMM_MOFFS};
                int cls = ORDER[ci];
                int fit = 1, used = 0;
                for (int c = 0; c < nctx && fit; c++)
                    for (int r = 0; r < 8 && fit; r++) {
                        if (imm[c][r] == -1) continue;
                        used = 1;
                        if (imm[c][r] != imm_expected(cls, reg01, ctxid[c], r)) fit = 0;
                    }
                if (fit && used) {
                    unsigned char e = (unsigned char)(E_VALID | (mh ? E_MODRM : 0) | (cls << E_IMM_SHIFT) |
                                                      (reg01 ? E_IMM_REG01 : 0));
                    if (reg01 && !mh) fit = 0;
                    if (fit && cls != IMM_NONE) {
                        /* are those bytes an immediate operand? ask Zydis on every probe that has them */
                        int yes = 0, no = 0;
                        for (int c = 0; c < nctx; c++)
                            for (int r = 0; r < 8; r++)
                                for (int f = 0; f < NFORM; f++) {
                                    if (L[c][r][f] < 0 || imm_expected(cls, reg01, ctxid[c], r) <= 0) continue;
                                    int zi = zimm(&pr[c], op, r, f);
                                    if (zi == imm_expected(cls, reg01, ctxid[c], r)) yes++;
                                    else if (zi == 0) no++;
                                    else {
                                        fprintf(stderr, "%s %02X: Zydis immediate size %d, class says %d\n", where, op, zi,
                                                imm_expected(cls, reg01, ctxid[c], r));
                                        g_errors++;
                                    }
                                }
                        if (yes && no) {
                            fprintf(stderr, "%s %02X: immediate operand depends on the probe\n", where, op);
                            g_errors++;
                        }
                        if (no && !yes) e |= E_NOIMM;
                    }
                    if (fit) return e;
                }
            }
        if (modrm >= 0) break;
    }
    fprintf(stderr, "%s %02X: no immediate class fits:", where, op);
    for (int c = 0; c < nctx; c++) {
        fprintf(stderr, " ctx%d[", ctxid[c]);
        for (int r = 0; r < 8; r++) fprintf(stderr, "%d%s", imm[c][r], r < 7 ? "," : "]");
    }
    fprintf(stderr, " modrm=%d\n", modrm);
    g_errors++;
    return 0;
}

static int is_legacy_prefix(unsigned b) {
    return b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 || b == 0x66 ||
           b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3;
}

/* Structural facts the decoder code relies on, checked against Zydis too. */
static void check_structure(void) {
    unsigned char b[16];
    for (unsigned p = 0; p < 256; p++) {
        int claimed = is_legacy_prefix(p) || (!m32 && p >= 0x40 && p <= 0x4F);
        memset(b, 0x90, sizeof b);
        b[0] = (unsigned char)p;
        /* a prefix in front of NOP (90) gives a 2-byte instruction; F3 90 is PAUSE (also 2) */
        int want = 2;
        if (p == 0xF0) { /* LOCK needs a lockable memory form: F0 00 00 = LOCK ADD [rax], al */
            b[1] = 0x00;
            b[2] = 0x00;
            want = 3;
        }
        int l = zlen(b, 15);
        if (claimed && l != want) {
            fprintf(stderr, "structure: %02X is not a 1-byte prefix (len %d)\n", p, l);
            g_errors++;
        }
    }
    /* REX before a legacy prefix is ignored: 48 66 B8 imm16 is 5 bytes (66 wins, W dropped) */
    unsigned char r1[16] = {0x48, 0x66, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (!m32 && zlen(r1, 15) != 5) {
        fprintf(stderr, "structure: REX-then-66 rule (len %d)\n", zlen(r1, 15));
        g_errors++;
    }
    if (m32) { /* C4, C5 and 62 are LES, LDS and BOUND (ModRM memory form) unless the next byte is >= C0 */
        static const unsigned char O[3] = {0xC4, 0xC5, 0x62};
        for (int k = 0; k < 3; k++) {
            unsigned char m1[16] = {O[k], 0x05}, m2[16] = {O[k], 0x84}, m3[16] = {0x67, O[k], 0x06};
            if (zlen(m1, 15) != 6 || zlen(m2, 15) != 7 || zlen(m3, 15) != 5) {
                fprintf(stderr, "structure: %02X memory form (%d %d %d)\n", O[k], zlen(m1, 15), zlen(m2, 15), zlen(m3, 15));
                g_errors++;
            }
        }
    }
    /* 15-byte limit: 14 prefixes + NOP is fine, 15 prefixes + NOP is too long */
    unsigned char lp[17];
    memset(lp, 0x2E, sizeof lp);
    lp[14] = 0x90;
    if (zlen(lp, 15) != 15) { fprintf(stderr, "structure: 15-byte case\n"); g_errors++; }
    memset(lp, 0x2E, sizeof lp);
    lp[15] = 0x90;
    if (zlen(lp, 16) != -1) { fprintf(stderr, "structure: 16-byte case\n"); g_errors++; }
}

static int generate(const char *path) {
    memset(tab, 0, sizeof tab);
    if (!ZYAN_SUCCESS(m32 ? ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32)
                          : ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return 70;
    check_structure();

    /* map 0: one entry per opcode, contexts none/66/W/67/66+W */
    for (unsigned op = 0; op < 256; op++) {
        if (m32 && (op == 0xC4 || op == 0xC5 || op == 0x62)) { /* LES, LDS, BOUND: check_structure */
            tab[T_MAP0 + op] = E_VALID | E_MODRM;
            continue;
        }
        if (is_legacy_prefix(op) || (!m32 && op >= 0x40 && op <= 0x4F) || op == 0x0F || op == 0xC4 || op == 0xC5 ||
            op == 0x62)
            continue; /* handled by the decoder's prefix/escape code, not by the table */
        probe pr[C_N];
        int ids[C_N], nc = 0;
        for (int c = 0; c < C_N; c++) {
            if (m32 && CTX_W[c]) continue; /* no REX in 32-bit mode */
            int n = 0;
            if (CTX_66[c]) pr[nc].pre[n++] = 0x66;
            if (CTX_67[c]) pr[nc].pre[n++] = 0x67;
            if (CTX_W[c]) pr[nc].pre[n++] = 0x48;
            pr[nc].npre = n;
            ids[nc++] = c;
        }
        tab[T_MAP0 + op] = classify("map0", op, pr, nc, ids);
    }
    /* legacy 0F / 0F38 / 0F3A maps, per mandatory prefix mp: 0 none, 1 66, 2 F3, 3 F2 */
    static const unsigned char MP[4] = {0, 0x66, 0xF3, 0xF2};
    for (int m = 0; m < 3; m++)
        for (int mp = 0; mp < 4; mp++)
            for (unsigned op = 0; op < 256; op++) {
                if (m == 0 && (op == 0x38 || op == 0x3A)) continue;
                probe pr[C_N];
                int ids[C_N], nc = 0;
                for (int c = 0; c < C_N; c++) {
                    if (mp == 1 && !CTX_66[c]) continue; /* 66 is the mandatory prefix itself */
                    if (mp != 1 && CTX_66[c]) continue;  /* keep 66 out: it would change mp */
                    if (m32 && CTX_W[c]) continue;
                    int n = 0;
                    if (mp) pr[nc].pre[n++] = MP[mp];
                    if (CTX_67[c]) pr[nc].pre[n++] = 0x67;
                    if (CTX_W[c]) pr[nc].pre[n++] = 0x48;
                    pr[nc].pre[n++] = 0x0F;
                    if (m == 1) pr[nc].pre[n++] = 0x38;
                    if (m == 2) pr[nc].pre[n++] = 0x3A;
                    pr[nc].npre = n;
                    ids[nc++] = c;
                }
                char where[32];
                snprintf(where, sizeof where, "leg%d mp%d", m + 1, mp);
                tab[(m == 0 ? T_LEG1 : m == 1 ? T_LEG2 : T_LEG3) + mp * 256 + op] =
                    classify(where, op, pr, nc, ids);
            }
    /* VEX (C4, 3-byte form), maps 1..3, per pp; W=0 and W=1 must agree */
    for (int map = 1; map <= 3; map++)
        for (int pp = 0; pp < 4; pp++)
            for (unsigned op = 0; op < 256; op++) {
                probe pr[4]; /* W 0/1 x L 0/1 */
                int ids[4] = {C_NONE, C_NONE, C_NONE, C_NONE};
                for (int k = 0; k < 4; k++) {
                    pr[k].pre[0] = 0xC4;
                    pr[k].pre[1] = (unsigned char)(0xE0 | map);
                    pr[k].pre[2] = (unsigned char)(((k & 1) << 7) | 0x78 | ((k >> 1) << 2) | pp);
                    pr[k].npre = 3;
                }
                char where[32];
                snprintf(where, sizeof where, "vex m%d pp%d", map, pp);
                tab[T_VEX + ((map - 1) * 4 + pp) * 256 + op] = classify(where, op, pr, 4, ids);
            }
    /* EVEX, maps 1..7, per pp; W=0/1 must agree */
    for (int map = 1; map <= 7; map++)
        for (int pp = 0; pp < 4; pp++)
            for (unsigned op = 0; op < 256; op++) {
                probe pr[6]; /* W 0/1 x L'L 00/01/10 */
                int ids[6] = {C_NONE, C_NONE, C_NONE, C_NONE, C_NONE, C_NONE};
                for (int k = 0; k < 6; k++) {
                    pr[k].pre[0] = 0x62;
                    pr[k].pre[1] = (unsigned char)(0xF0 | map);
                    pr[k].pre[2] = (unsigned char)(((k & 1) << 7) | 0x78 | 0x04 | pp);
                    pr[k].pre[3] = (unsigned char)(0x08 | ((k >> 1) << 5));
                    pr[k].npre = 4;
                }
                char where[32];
                snprintf(where, sizeof where, "evex m%d pp%d", map, pp);
                tab[T_EVEX + ((map - 1) * 4 + pp) * 256 + op] = classify(where, op, pr, 6, ids);
            }
    /* XOP (8F), maps 8..10, pp 0; W=0/1 must agree */
    for (int map = 8; map <= 10; map++)
        for (unsigned op = 0; op < 256; op++) {
            probe pr[4]; /* W 0/1 x L 0/1 */
            int ids[4] = {C_NONE, C_NONE, C_NONE, C_NONE};
            for (int k = 0; k < 4; k++) {
                pr[k].pre[0] = 0x8F;
                pr[k].pre[1] = (unsigned char)(0xE0 | map);
                pr[k].pre[2] = (unsigned char)(((k & 1) << 7) | 0x78 | ((k >> 1) << 2));
                pr[k].npre = 3;
            }
            char where[32];
            snprintf(where, sizeof where, "xop m%d", map);
            tab[T_XOP + (map - 8) * 256 + op] = classify(where, op, pr, 4, ids);
        }

    if (g_errors) {
        fprintf(stderr, "x86gen: %d error(s); no table written\n", g_errors);
        return 1;
    }
    FILE *o = fopen(path, "wb");
    if (!o) return 73;
    fprintf(o, "/* GENERATED by tools/x86gen/x86gen.c from Zydis %s (docs/sources.md S19). Do not edit;\n"
               " * rerun scripts/x86tables.cmd. Entry: bit0 ModRM, bits1-3 immediate class, bit4 immediate\n"
               " * only for ModRM.reg 0/1, bit5 valid in %s-bit mode. Layout: include/qs/x86.h. */\n",
            "4.1.1", m32 ? "32" : "64");
    fprintf(o, "#include \"qs/x86.h\"\n\nconst unsigned char qs_x86_tab%s[QS_X86_TAB_SIZE] = {\n", m32 ? "32" : "");
    for (int i = 0; i < T_SIZE; i++) fprintf(o, "%s0x%02X,%s", i % 16 ? "" : "    ", tab[i], i % 16 == 15 ? "\n" : "");
    fprintf(o, "};\n");
    fclose(o);
    int counts[8] = {0}, valid = 0, noimm = 0;
    for (int i = 0; i < T_SIZE; i++)
        if (tab[i] & E_VALID) {
            valid++;
            counts[(tab[i] >> E_IMM_SHIFT) & 7]++;
            noimm += (tab[i] & E_NOIMM) != 0;
        }
    printf("x86gen %d-bit: %d valid entries;", m32 ? 32 : 64, valid);
    for (int c = 0; c < 8; c++) printf(" %s=%d", IMM_NAME[c], counts[c]);
    printf("; not an immediate operand: %d\n", noimm);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: qs-x86gen OUT64.c OUT32.c\n");
        return 64;
    }
    int rc = generate(argv[1]);
    if (rc) return rc;
    m32 = 1;
    return generate(argv[2]);
}
