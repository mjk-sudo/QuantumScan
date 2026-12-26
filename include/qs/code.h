/* Code analysis (M3, SPEC D20): recursive-descent decoding of x86-64 code and the references
 * it makes, used for the "reachability" dimension (SPEC §2 principle 4).
 *
 * What it does:
 *   - decodes code with the MASM decoder (or its C twin) starting from ROOTS:
 *       entry roots: the entry point, exported code, TLS callbacks;
 *       pdata roots: every function start listed in .pdata (x64 exception data);
 *     following direct jumps, calls and conditional branches inside executable sections, and
 *     stopping at RET, indirect JMP, INT3/HLT/UD*, invalid bytes or the section end;
 *   - switch jump tables (MSVC x64 keeps them as arrays of 32-bit RVAs inside the function's
 *     .pdata range): runs of >= QS_CODE_JT_MIN 4-byte-aligned values, in bytes no decoded
 *     instruction covers, each pointing back into the same .pdata function and never into the
 *     middle of a decoded instruction. Their targets become roots; reachable ones only if that
 *     function holds an indirect JMP decoded from an entry root;
 *   - records every [rip + disp32] operand target (code -> data/code references);
 *   - reads the base relocation table: every DIR64 slot holds an absolute pointer, recorded as
 *     a data -> target reference;
 *   - (SPEC D23) records decoded instructions whose 4- or 8-byte immediate operand equals a
 *     watched value (qs_code_limits.imm_watch). A branch displacement is not an operand; a
 *     4-byte immediate is compared as its unsigned 32-bit value. Each instruction is decoded
 *     once, so each is recorded at most once.
 * What a reference means (and does not):
 *   - "reachable" = the referencing instruction was decoded from an ENTRY root by following
 *     direct control flow only. It is a static, path-insensitive claim: POTENTIALLY reachable.
 *   - a pdata-only or data-pointer reference shows the bytes are referenced, not that any path
 *     reaches them. No reference found never means unreachable (indirect calls, jump tables
 *     and data-driven dispatch are not resolved).
 */
#ifndef QS_CODE_H
#define QS_CODE_H

#include <stdint.h>

#include "qs/bignum.h"
#include "qs/rsapad.h"
#include "qs/bytes.h"
#include "qs/dataflow.h"
#include "qs/pe.h"
#include "qs/pe_pdata.h"
#include "qs/pe_tables.h"
#include "qs/status.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { QS_CREF_CODE_RIP = 1, QS_CREF_DATA_PTR = 2 };
#define QS_CODE_JT_MIN 3u      /* shortest run of RVAs taken as a jump table */
#define QS_CODE_JT_ROUNDS 4u   /* table rounds (case code can hold nested switches) */
#define QS_CODE_JT_MAX 65536u  /* most tables recorded / used (budget) */

typedef struct qs_code_ref {
    uint32_t target_rva; /* referenced address */
    uint32_t from_rva;   /* referencing instruction (CODE_RIP) or pointer slot (DATA_PTR) */
    uint8_t kind;        /* QS_CREF_* */
    uint8_t reachable;   /* CODE_RIP from code decoded from an entry root */
    uint8_t ilen;        /* instruction length (CODE_RIP) */
    uint8_t pad;
} qs_code_ref;

#define QS_CODE_MAX_IMM_HITS 65536u /* most immediate hits recorded (budget) */

typedef struct qs_code_imm {
    uint32_t rva;       /* the instruction */
    uint32_t watch;     /* index into qs_code_limits.imm_watch */
    uint8_t reachable;  /* decoded from an entry root */
    uint8_t ilen;       /* instruction length */
    uint8_t imm_off;    /* offset of the immediate inside the instruction */
    uint8_t imm_size;   /* 4 or 8 */
} qs_code_imm;

/* Call graph input (qs_code_limits.record_calls): every decoded direct CALL/JMP and every
 * CALL/JMP through a [rip + disp32] memory slot, with where it is and where it goes. */
enum { QS_CCALL_CALL = 1, QS_CCALL_JMP = 2, QS_CCALL_CALL_MEM = 3, QS_CCALL_JMP_MEM = 4 };
#define QS_CODE_MAX_CALLS 4000000u /* most call/jump sites recorded (budget) */
typedef struct qs_code_call {
    uint32_t from;      /* the instruction */
    uint32_t target;    /* branch target (CALL/JMP) or the memory slot read (CALL_MEM/JMP_MEM) */
    uint8_t kind;       /* QS_CCALL_* */
    uint8_t reachable;  /* decoded from an entry root */
    uint8_t pad[2];
} qs_code_call;
enum { QS_CROOT_ENTRY = 1, QS_CROOT_EXPORT = 2, QS_CROOT_TLS = 3 };
typedef struct qs_code_root { uint32_t rva; uint8_t kind; uint8_t pad[3]; } qs_code_root;

typedef struct qs_code_result {
    qs_code_ref *refs; /* sorted by (target_rva, kind, reachable desc, from_rva) after analysis */
    uint32_t n_refs, cap_refs;
    uint64_t insns;            /* instructions decoded */
    uint64_t insns_reachable;  /* ... of them from entry roots */
    uint64_t code_bytes;       /* file-backed bytes of executable sections */
    uint64_t decoded_bytes;    /* bytes covered by decoded instructions */
    uint32_t roots_entry, roots_pdata;
    uint32_t stop_invalid;     /* paths that ran into bytes the decoder rejected */
    uint32_t indirect;         /* indirect JMP/CALL (targets not resolved) */
    uint32_t jump_tables;      /* switch tables found inside .pdata functions */
    uint32_t jump_targets;     /* their entries, used as roots */
    uint32_t *table_rva;       /* RVA of each table found (jump_tables entries), in discovery order */
    uint32_t relocs_dir64;     /* DIR64 relocation slots read */
    uint32_t relocs_other;     /* relocation entries of other types (counted, not used) */
    int reloc_status;          /* QS_TBL_*: ABSENT, ANALYZED, PARTIAL (budget) or MALFORMED */
    int budget_hit;            /* instruction or reference budget reached */
    qs_code_imm *imms;         /* SPEC D23: watched immediates, in decode order */
    uint32_t n_imms, cap_imms;
    int imm_budget_hit;        /* more than QS_CODE_MAX_IMM_HITS hits: the rest not recorded */
    qs_code_call *calls;       /* record_calls: call/jump sites, in decode order */
    uint32_t n_calls, cap_calls;
    int calls_budget_hit;      /* more than QS_CODE_MAX_CALLS sites: the rest not recorded */
    qs_code_root *roots;       /* record_calls: the entry roots (entry point, exports, TLS callbacks) */
    uint32_t n_roots, cap_roots;
    /* SPEC D32, 32-bit images only: function starts found through pointers (sorted, unique) */
    uint32_t *code_ptrs;
    uint32_t n_code_ptrs, cap_code_ptrs;
    int is32;
    qs_bn bn;                  /* find_bignum: big-number multiplication code (SPEC D37) */
    qs_rp rp;                  /* find_bignum: RSA block padding and identifiers in code (SPEC D86) */
    qs_df_call *df;            /* df_imports: calls to watched imports, sorted by rva (SPEC D42) */
    uint32_t n_df;
    int df_truncated;          /* more than QS_DF_MAX_CALLS */
    int relocs_stripped;       /* no relocation table: absolute operands inside a section taken as addresses */
} qs_code_result;

typedef struct qs_code_limits {
    uint64_t max_insns;  /* default 160,000,000 */
    uint32_t max_refs;   /* default 32,000,000 */
    uint32_t max_relocs; /* default 16,000,000 */
    const uint64_t *imm_watch; /* SPEC D23: immediate values to record (NULL = none) */
    uint32_t n_imm_watch;      /* at most 64 */
    int find_bignum;           /* fill bn; 2 = also every loop with a multiply (qs-pedump) */
    const qs_df_import *df_imports; /* SPEC D42: sorted by slot_rva; fill df[] */
    uint32_t n_df_imports;
    int record_calls;          /* fill calls[] and roots[] (call graph input) */
    /* SPEC D27 heatmap: if heat_decoded != NULL, heat_decoded[b] += file bytes in
       [b * heat_bin_size, (b + 1) * heat_bin_size) that are part of a decoded instruction
       (each file byte counted once, even if several executable sections map it) */
    uint64_t *heat_decoded;
    uint64_t heat_bin_size;
    uint32_t heat_bins;
    /* SPEC D69, ELF programs: more entry roots; and follow_addresses: code whose address code takes (main, callbacks) is decoded too, and
     * what is left undecoded inside the ranges of pd (switch cases: the tables of gcc and clang are not read) is decoded from its first byte on */
    const uint32_t *roots;
    uint32_t n_roots;
    int follow_addresses;
} qs_code_limits;

qs_code_limits qs_code_limits_default(void);

/* pe must be VALID for this file, machine AMD64, I386 or ARM64; t and pd may be NULL.
 * 32-bit images (SPEC D32) have no .pdata and no RIP-relative operands. There the references are the
 * relocated operands and pointers (HIGHLOW), switch tables are the relocated tables that indirect
 * JMPs index, and the code no root reaches is entered through pointers to likely function starts.
 * use_asm changes nothing for them (the 32-bit decoder is C only).
 * use_asm selects qs_x86_decode_asm (1) or its C twin (0). Returns OK, NO_MEMORY or BAD_ARG. */
qs_rc qs_code_analyze(qs_buf f, const qs_pe *pe, const qs_pe_tables *t, const qs_pe_pdata *pd, int use_asm,
                      const qs_code_limits *lim, qs_code_result *out);
void qs_code_free(qs_code_result *r);

/* References whose target lies in [rva, rva + len): returns their count, *first = index. */
uint32_t qs_code_refs_in(const qs_code_result *r, uint32_t rva, uint64_t len, uint32_t *first);

#ifdef __cplusplus
}
#endif
#endif
