/* x86-64 instruction LENGTH decoder (M3, SPEC D20): one instruction per call.
 *
 * qs_x86_decode_asm (src/decode/x86_decode.asm) is the product routine; qs_x86_decode_c
 * (src/decode/x86_decode.c) is its C twin and test oracle. Both read the same opcode tables
 * (qs_x86_tab, generated from Zydis 4.1.1 by tools/x86gen) and fill the same job struct.
 *
 * The decoder answers only what code analysis needs: how long the instruction is, whether it
 * changes control flow (and where to, for direct branches), and whether it has a RIP-relative
 * memory operand (and its displacement). It does not name instructions or check every operand
 * rule, so it can accept some encodings a CPU would reject (the Zydis cross-check counts them).
 * Input is hostile: no byte at or past job.len is ever read.
 */
#ifndef QS_X86_H
#define QS_X86_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- opcode table (flat; layout shared with x86_decode.asm) ---- */
#define QS_X86_T_MAP0 0      /* one-byte opcodes [op] */
#define QS_X86_T_LEG1 256    /* 0F xx    [mp*256 + op], mp: 0 none, 1 66, 2 F3, 3 F2 */
#define QS_X86_T_LEG2 1280   /* 0F 38 xx [mp*256 + op] */
#define QS_X86_T_LEG3 2304   /* 0F 3A xx [mp*256 + op] */
#define QS_X86_T_VEX 3328    /* [((map-1)*4 + pp)*256 + op], maps 1..3 */
#define QS_X86_T_EVEX 6400   /* [((map-1)*4 + pp)*256 + op], maps 1..7 */
#define QS_X86_T_XOP 13568   /* [(map-8)*256 + op], maps 8..10 */
#define QS_X86_TAB_SIZE 14336

#define QS_X86_E_MODRM 0x01u      /* a ModRM byte follows the opcode */
#define QS_X86_E_IMM_SHIFT 1      /* bits 1-3: immediate class */
#define QS_X86_E_IMM_REG01 0x10u  /* immediate only when ModRM.reg is 0 or 1 (F6/F7) */
#define QS_X86_E_VALID 0x20u      /* opcode exists in 64-bit mode */
#define QS_X86_E_NOIMM 0x40u      /* the class's length bytes are not an immediate operand (Zydis
                                   * lists none): moffs of A0-A3, 3DNow! suffix, MOV CRn/DRn */

enum {
    QS_X86_IMM_NONE = 0,
    QS_X86_IMM_8,
    QS_X86_IMM_16,
    QS_X86_IMM_Z,     /* 2 with 66 (and no REX.W), else 4 */
    QS_X86_IMM_V,     /* 8 with REX.W, 2 with 66, else 4 (MOV r, imm) */
    QS_X86_IMM_16_8,  /* 3 (ENTER) */
    QS_X86_IMM_MOFFS, /* 4 with 67, else 8 (MOV AL/rAX <-> moffs) */
    QS_X86_IMM_32     /* 4 always (rel32 of CALL/JMP/Jcc) */
};

extern const unsigned char qs_x86_tab[QS_X86_TAB_SIZE];
/* 32-bit mode, same layout. Two classes mean something else there: IMM_V is a far pointer (4 bytes
 * with 66, else 6) and IMM_MOFFS is 2 bytes with 67, else 4. */
extern const unsigned char qs_x86_tab32[QS_X86_TAB_SIZE];

/* ---- results ---- */
enum {
    QS_X86_OK = 0,
    QS_X86_END,       /* pos >= len: nothing to decode */
    QS_X86_TRUNCATED, /* the instruction runs past len */
    QS_X86_INVALID,   /* opcode or prefix combination not valid in 64-bit mode */
    QS_X86_TOO_LONG   /* longer than 15 bytes */
};

/* control-flow kind */
enum {
    QS_X86_K_NONE = 0,  /* falls through */
    QS_X86_K_JMP,       /* direct jump: target only */
    QS_X86_K_JCC,       /* conditional (Jcc, LOOPcc, JrCXZ): target and fall-through */
    QS_X86_K_CALL,      /* direct call: target and fall-through */
    QS_X86_K_RET,       /* RET, RETF, IRET: stops */
    QS_X86_K_JMP_IND,   /* FF /4, FF /5: stops, target unknown */
    QS_X86_K_CALL_IND,  /* FF /2, FF /3: falls through, target unknown */
    QS_X86_K_STOP       /* INT3, HLT, UD0/UD1/UD2: stops */
};

#define QS_X86_F_RIPREL 0x01u /* has a [rip + disp32] memory operand */
#define QS_X86_F_ABS32 0x02u  /* 32-bit mode: memory operand [disp32], no register: disp is an address */
#define QS_X86_F_DISP32 0x04u /* 32-bit mode: memory operand with a disp32 and a register */

typedef struct qs_x86_job {
    const uint8_t *p;  /* +0  buffer */
    uint64_t len;      /* +8  bytes in the buffer */
    uint64_t pos;      /* +16 instruction start */
    uint8_t ilen;      /* +24 out: length (1..15) */
    uint8_t kind;      /* +25 out: QS_X86_K_* */
    uint8_t disp_off;  /* +26 out: offset of the RIP disp32 in the instruction (0 = none) */
    uint8_t rel_off;   /* +27 out: offset of rel8/rel32 (0 = none) */
    uint8_t rel_size;  /* +28 out: 1 or 4 (0 = none) */
    uint8_t flags;     /* +29 out: QS_X86_F_* */
    uint8_t imm_off;   /* +30 out: offset of the immediate field (0 = none) */
    uint8_t imm_size;  /* +31 out: its size in bytes: 1, 2, 3 (ENTER iw ib), 4 or 8; 0 = none.
                        *     A rel8/rel32 branch target is the immediate field too. Entries
                        *     marked QS_X86_E_NOIMM report none (as in Zydis). */
    int32_t disp;      /* +32 out: RIP displacement (target = pos + ilen + disp) */
    int32_t rel;       /* +36 out: branch displacement (target = pos + ilen + rel) */
    uint64_t pad1;     /* +40 */
} qs_x86_job;          /* 48 bytes */

/* Both return QS_X86_*. On anything but OK the out fields are zero. */
uint32_t qs_x86_decode_asm(qs_x86_job *job);
uint32_t qs_x86_decode_c(qs_x86_job *job);

/* 32-bit protected mode (SPEC D32). C only: Zydis is its oracle (tools/x86xcheck). Differences in the
 * job: disp_off/disp are set for every 32-bit displacement (flags say which kind; moffs is an
 * absolute address too, but is not reported); rel_size can be 2 (66 prefix: the target is cut to
 * 16 bits); direct far CALL/JMP (9A, EA) are CALL_IND/JMP_IND: their target is not resolved. */
uint32_t qs_x86_decode32_c(qs_x86_job *job);

#ifdef __cplusplus
}
#endif
#endif
