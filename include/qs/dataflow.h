/* Constant arguments of Windows crypto calls (SPEC D42): which algorithm and key size the code passes.
 *
 * For every decoded call to a watched import the instructions just before it are followed forward,
 * from the start of their straight-line run (nothing known jumps into it) to the call, tracking the
 * values of the general registers and of stack slots.
 *   - A value is a constant, or an unknown start value plus a constant offset. Whatever an
 *     instruction not modelled here may write becomes unknown: never a guess.
 *   - A call makes the volatile registers and the stack slots unknown, except slots of this function's frame whose
 *     address it never passes on (SPEC D87, qs_df_frame): nothing else can write those.
 *   - CMOV, SETcc, SBB r,r and AND with one bit give one of two values; both are followed (SPEC D87).
 *   - Slots written before a store through a pointer of another origin are "weak": they are still
 *     taken as outgoing arguments (compilers do not alias those), but never as the content of a buffer.
 * A value that is still unknown at the start of the run is looked up in every run that leads there: the one
 * that falls through, the jumps, and at a function's entry its direct callers (SPEC D45, src/core/code.c).
 * Each constant found that way is passed on some path through the code; whether that path is ever taken is
 * not known.
 * Not followed: handles, memory written by called functions, or calls through registers. Such a call is
 * counted as undetermined, or (through a register) not seen.
 * tests/unit/test_dataflow.c compares qs_df_step with the interpreter of src/emu/cpu.c. */
#ifndef QS_DATAFLOW_H
#define QS_DATAFLOW_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/pe.h"
#include "qs/pe_tables.h"
#include "qs/status.h"
#include "qs/x86.h"

#define QS_DF_SLOTS 48u
#define QS_DF_MAX_BACK 256u    /* instructions looked at before a call */
#define QS_DF_MAX_CALLS 16384u /* watched call sites looked at (budget) */
#define QS_DF_MAX_LISTED 256u  /* calls listed in a report; all are counted */
#define QS_DF_ARGS 6u

typedef struct qs_df_val { uint32_t base; uint64_t v; } qs_df_val; /* base 0: the constant v; else unknown #base + v */
typedef struct qs_df_slot { qs_df_val at, val; uint8_t size, weak; } qs_df_slot;
typedef struct qs_df {
    int is32;
    uint32_t next;       /* next unknown */
    qs_df_val r[16];
    qs_df_slot m[QS_DF_SLOTS];
    uint32_t nm;
    /* which stack slots still hold what they held at the start: none if lost, else those of the only base written;
     * private slots of the frame also after a call or a write through another pointer (soft) */
    uint8_t lost, soft, wrote;
    uint32_t wbase;
    /* the frame (SPEC D87): offsets from the stack pointer at the function's entry; at[0]/at[1]: of the values that
     * RSP/RBP had at the start of the run, if known */
    struct { uint8_t on, known[2], bp; int64_t at[2], low, esc[2], soft_esc[2]; } fr; /* esc: see qs_df_frame; so far, and at the last soft */
    /* where unknown #id comes from (QS_DF_O_*); the oldest entry is replaced when all are used */
    struct { uint32_t id; uint8_t kind; qs_df_val at, or_; } org[16];
    uint32_t norg;
    qs_buf f;            /* for pointers loaded from read-only sections; pe NULL: none */
    const qs_pe *pe;
} qs_df;

void qs_df_init(qs_df *d, int is32, qs_buf f, const qs_pe *pe);
/* What the whole function does with its frame (SPEC D87). Offsets count from RSP at its entry (the return address is at 0). */
typedef struct qs_df_frame {
    uint32_t entry;
    uint8_t ok, has_bp;  /* RBP holds a frame address in the body */
    uint16_t alias;      /* registers that hold RSP of the entry when its first run ends */
    int64_t sp, bp;      /* RSP (64-bit code only) and RBP in the body */
} qs_df_frame;
/* Before the first step: the run starts at the function's entry, or in its body. esc: the lowest offset whose address
 * was made on some way to here, below the entry's RSP and from it up (INT64_MAX: none). */
void qs_df_set_frame(qs_df *d, const qs_df_frame *w, int at_entry, const int64_t esc[2]);
/* One decoded instruction; next_va = address of the instruction after it. */
void qs_df_step(qs_df *d, const qs_x86_job *j, const uint8_t *ins, uint64_t next_va);
/* Value of an n-byte stack slot; 0 if not known to be constant. weak_ok: see above. */
int qs_df_load(const qs_df *d, qs_df_val at, uint8_t size, int weak_ok, qs_df_val *out);

/* A place whose value at some point is wanted: register reg, or the pointer-sized slot at reg + off; plus add;
 * low: only the low 32 bits of the sum, zero-extended. */
typedef struct qs_df_loc { uint8_t slot, reg, low; uint64_t off, add; uint8_t size; } qs_df_loc; /* size: of the slot, 0 = a pointer's */
enum { QS_DF_O_SLOT = 0, QS_DF_O_LOW, QS_DF_O_RETURN, QS_DF_O_HANDLE, QS_DF_O_GLOBAL, QS_DF_O_EITHER };
/* The place l at the end of a run: 1 = the constant *v; 2 = what *next held at the start of the run; 0 = unknown;
 * SPEC D81: 3 = what *next held when the function at RVA *v returned; 4 = the handle that the call at RVA *v
 * opened; 5 = what the global variable at address *v holds. SPEC D87: 6 = one of two values, see qs_df_trace_half. */
int qs_df_trace(const qs_df *d, const qs_df_loc *l, int weak_ok, uint64_t *v, qs_df_loc *next);
/* After a 6 with *v and *next: the one (half 0) and the other value (half 1), as qs_df_trace. */
int qs_df_trace_half(const qs_df *d, uint64_t v6, const qs_df_loc *next6, int half, uint64_t *v, qs_df_loc *next);
qs_df_loc qs_df_arg_loc(int is32, uint32_t arg, int tail);
/* After the step over a direct call: its result is what the function at RVA fn returns. */
void qs_df_returned(qs_df *d, uint32_t fn);
/* First argument before a call; after the step over it: the pointer-sized variable there holds the handle opened at RVA site. */
qs_df_val qs_df_first_arg(const qs_df *d, int tail);
void qs_df_opened(qs_df *d, qs_df_val var, uint32_t site);
/* The 32-bit value that argument arg points to, as qs_df_trace. */
int qs_df_trace_pointee(const qs_df *d, uint32_t arg, int tail, uint64_t *v, qs_df_loc *next);

/* ---- call sites ---- */
typedef struct qs_df_arg { uint8_t known, pointee_known; uint64_t v; uint32_t pointee; } qs_df_arg;
typedef struct qs_df_call {
    uint32_t rva;
    uint8_t api;         /* index into the API table */
    uint8_t reachable, ilen;
    uint8_t alt;         /* > 0: another value for the same call as the entry before */
    uint8_t followed;    /* the value came from another run (SPEC D45) */
    uint8_t partial;     /* some way to the call was not followed to a constant */
    uint8_t by_name;     /* a[0] is a handle; its v is the address of the algorithm name it was opened with (SPEC D81) */
    qs_df_arg a[QS_DF_ARGS];
} qs_df_call;
typedef struct qs_df_import { uint32_t slot_rva; uint8_t api; } qs_df_import;

/* Watched imports of a module, sorted by slot (malloc; *n may be 0 with *v NULL). */
qs_rc qs_df_imports(const qs_pe_tables *t, qs_df_import **v, uint32_t *n);
/* Arguments at the call: d is the state just before it; tail: a JMP (the return address is on the stack). */
void qs_df_args(const qs_df *d, int tail, qs_df_call *c);

/* Arguments that qs_df_meaning reads: bits; *primary: those that name the algorithm, in the order to try. */
uint32_t qs_df_wanted(uint32_t api, uint8_t primary[2]);
int qs_df_opens(uint32_t api);       /* writes a handle for the algorithm named by argument 1 to the variable of argument 0 */
int qs_df_takes_handle(uint32_t api); /* argument 0 is such a handle */
int qs_df_size_behind(uint32_t api);  /* the argument that points to a key size, or -1 */
/* A CNG algorithm name (bcrypt.h): 0 when it names no public-key algorithm. */
int qs_df_named(const char *s, uint16_t *alg, uint16_t *bits);
/* The arguments of an alternative value: a size may belong to another path. */
void qs_df_drop_size(qs_df_call *c);

/* ---- meaning ---- */
enum { QS_DF_SKIP = 0, QS_DF_PUBLIC_KEY, QS_DF_KEY_SIZE_ONLY, QS_DF_OTHER, QS_DF_UNDETERMINED };
typedef struct qs_df_fact {
    uint8_t cls;         /* QS_DF_* (SKIP: a property that is not a key length) */
    uint16_t algorithm;  /* qs_algorithm, PUBLIC_KEY only */
    uint8_t writable;    /* the name was read from writable data: the program could change it */
    uint32_t bits;       /* key size passed, 0 = not known */
    uint8_t any_format;  /* UNDETERMINED: the key format is known and can hold any algorithm; the key's data decides at run time */
} qs_df_fact;
const char *qs_df_api_name(uint32_t api); /* NULL past the end */
qs_df_fact qs_df_meaning(qs_buf f, const qs_pe *pe, const qs_df_call *c);
/* The report's canonical "crypto_calls" value. */
qs_rc qs_df_write(qs_json *j, qs_buf f, const qs_pe *pe, const qs_df_call *v, uint32_t n, int truncated);

#endif
