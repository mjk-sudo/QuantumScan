/* Constant arguments of Windows crypto calls (SPEC D42): which algorithm and key size the code passes.
 *
 * For every decoded call to a watched import the instructions just before it are followed forward,
 * from the start of their straight-line run (nothing known jumps into it) to the call, tracking the
 * values of the general registers and of stack slots.
 *   - A value is a constant, or an unknown start value plus a constant offset. Whatever an
 *     instruction not modelled here may write becomes unknown: never a guess.
 *   - A call makes the volatile registers and every stack slot unknown.
 *   - Slots written before a store through a pointer of another origin are "weak": they are still
 *     taken as outgoing arguments (compilers do not alias those), but never as the content of a buffer.
 * Not followed: values from callers, across joins of control flow, through handles, or calls through
 * registers. Such a call is counted as undetermined, or (through a register) not seen.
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
    qs_buf f;            /* for pointers loaded from read-only sections; pe NULL: none */
    const qs_pe *pe;
} qs_df;

void qs_df_init(qs_df *d, int is32, qs_buf f, const qs_pe *pe);
/* One decoded instruction; next_va = address of the instruction after it. */
void qs_df_step(qs_df *d, const qs_x86_job *j, const uint8_t *ins, uint64_t next_va);
/* Value of an n-byte stack slot; 0 if not known to be constant. weak_ok: see above. */
int qs_df_load(const qs_df *d, qs_df_val at, uint8_t size, int weak_ok, qs_df_val *out);

/* ---- call sites ---- */
typedef struct qs_df_arg { uint8_t known, pointee_known; uint64_t v; uint32_t pointee; } qs_df_arg;
typedef struct qs_df_call {
    uint32_t rva;
    uint8_t api;         /* index into the API table */
    uint8_t reachable, ilen, pad;
    qs_df_arg a[QS_DF_ARGS];
} qs_df_call;
typedef struct qs_df_import { uint32_t slot_rva; uint8_t api; } qs_df_import;

/* Watched imports of a module, sorted by slot (malloc; *n may be 0 with *v NULL). */
qs_rc qs_df_imports(const qs_pe_tables *t, qs_df_import **v, uint32_t *n);
/* Arguments at the call: d is the state just before it; tail: a JMP (the return address is on the stack). */
void qs_df_args(const qs_df *d, int tail, qs_df_call *c);

/* ---- meaning ---- */
enum { QS_DF_SKIP = 0, QS_DF_PUBLIC_KEY, QS_DF_KEY_SIZE_ONLY, QS_DF_OTHER, QS_DF_UNDETERMINED };
typedef struct qs_df_fact {
    uint8_t cls;         /* QS_DF_* (SKIP: a property that is not a key length) */
    uint16_t algorithm;  /* qs_algorithm, PUBLIC_KEY only */
    uint8_t writable;    /* the name was read from writable data: the program could change it */
    uint32_t bits;       /* key size passed, 0 = not known */
} qs_df_fact;
const char *qs_df_api_name(uint32_t api); /* NULL past the end */
qs_df_fact qs_df_meaning(qs_buf f, const qs_pe *pe, const qs_df_call *c);
/* The report's canonical "crypto_calls" value. */
qs_rc qs_df_write(qs_json *j, qs_buf f, const qs_pe *pe, const qs_df_call *v, uint32_t n, int truncated);

#endif
