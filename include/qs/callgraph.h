/* Interprocedural call graph (SPEC D24), built from the call/jump sites that code analysis
 * (code.h, record_calls) decoded.
 *
 * Functions (nodes) are the start addresses the file itself states or that code calls:
 *   entry point, exported code, TLS callbacks, .pdata function starts, direct CALL targets,
 *   and address-taken code (a [rip + disp32] operand or a DIR64 pointer naming executable bytes
 *   outside every .pdata range, or exactly at a range start), and tail-call targets (a direct JMP
 *   from inside a .pdata function to bytes outside it that no other .pdata range holds), and
 *   exception handlers named by unwind data (Windows calls them; code does not).
 * An instruction belongs to the .pdata function whose range holds it (chained ranges resolve to
 * their primary function); outside every .pdata range, to the nearest function start at or
 * before it in the same section (leaf functions have no .pdata record).
 * Edges:
 *   CALL         direct CALL rel32 to a function start;
 *   TAIL_JMP     direct JMP to another function's start (a tail call);
 *   IMPORT_CALL  CALL [rip + disp32] through an IAT slot (the import named in the file);
 *   IMPORT_JMP   JMP  [rip + disp32] through an IAT slot (import thunk or tail call).
 * Not resolved: calls through registers, vtables or other data (counted, never guessed).
 * "reachable" = reached from an entry, export or TLS function through CALL/TAIL_JMP edges:
 * a static, path-insensitive claim (POTENTIALLY reachable). Not reached never means unreachable.
 */
#ifndef QS_CALLGRAPH_H
#define QS_CALLGRAPH_H
#include <stdint.h>
#include "qs/code.h"
#include "qs/json.h"
#include "qs/pe.h"
#include "qs/pe_pdata.h"
#include "qs/pe_tables.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_CG_MAX_FUNCS 100000u /* larger graphs: counts only, no lists (complete = false) */
#define QS_CG_MAX_EDGES 200000u

enum { QS_CGF_ENTRY = 1, QS_CGF_EXPORT = 2, QS_CGF_TLS = 4, QS_CGF_PDATA = 8, QS_CGF_CALLED = 16, QS_CGF_ADDRESS_TAKEN = 32,
       QS_CGF_TAIL_TARGET = 64, QS_CGF_UNWIND_HANDLER = 128 };
enum { QS_CGE_CALL = 1, QS_CGE_TAIL_JMP = 2, QS_CGE_IMPORT_CALL = 3, QS_CGE_IMPORT_JMP = 4 };

typedef struct qs_cg_func {
    uint32_t rva;
    uint32_t export_index; /* into qs_pe_tables.exports_v, or UINT32_MAX */
    uint16_t flags;        /* QS_CGF_* */
    uint8_t reachable;
    uint8_t pad;
} qs_cg_func;

typedef struct qs_cg_edge {
    uint32_t caller;     /* function RVA */
    uint32_t callee;     /* function RVA (CALL, TAIL_JMP) or import entry index (IMPORT_*) */
    uint32_t sites;      /* instructions making this call */
    uint32_t first_site; /* lowest RVA among them */
    uint8_t kind;        /* QS_CGE_* */
    uint8_t pad[3];
} qs_cg_edge;

typedef struct qs_callgraph {
    qs_cg_func *funcs; uint32_t n_funcs;   /* sorted by rva */
    qs_cg_edge *edges; uint32_t n_edges;   /* sorted by (caller, kind, callee) */
    uint32_t reachable_funcs;
    uint32_t call_sites;          /* sites that became (part of) an edge */
    uint32_t intra_jumps;         /* direct JMPs inside one function (not edges) */
    uint32_t unattributed_sites;  /* no function holds the site */
    uint32_t unresolved_mem;      /* CALL/JMP [rip + x] whose slot is not an IAT slot */
    uint32_t bad_targets;         /* direct CALL to bytes outside executable sections */
    int complete;                 /* no budget reached here or in code analysis */
    int lists_omitted;            /* over QS_CG_MAX_*: counts only */
    /* shortest-path tree of the reachability search (exposure paths, SPEC D25) */
    uint32_t *parent;             /* per function: index of the caller it was first reached from; UINT32_MAX = root or unreached */
    uint8_t *via;                 /* per function: QS_CGE_* of that edge (0 for a root) */
    void *frag_;                  /* internal: .pdata ranges for function attribution */
    uint32_t n_frag_;
} qs_callgraph;

/* Exposure paths (SPEC D25): a sink is a place where code uses a finding's evidence. */
enum { QS_SINK_CODE_REFERENCE = 1, QS_SINK_IMMEDIATE = 2, QS_SINK_DATA_POINTER = 3 };
#define QS_CG_MAX_SINKS_PER_FINDING 8u  /* paths listed per finding (shortest first); the rest are counted */
#define QS_CG_MAX_PATH 256u             /* longer paths are cut (path_truncated) */
#define QS_CG_MAX_REACHED_FROM 4096u    /* root names listed per finding (all counted) */
typedef struct qs_cg_sink {
    uint32_t finding;  /* final finding id */
    uint32_t evidence; /* final evidence id */
    uint32_t site;     /* instruction RVA (CODE_REFERENCE, IMMEDIATE) or pointer slot RVA (DATA_POINTER) */
    uint8_t kind;      /* QS_SINK_* */
    uint8_t pad[3];
} qs_cg_sink;
typedef struct qs_cg_finding_info { uint32_t id; const char *algorithm; } qs_cg_finding_info;

/* code must have been analyzed with record_calls. t and pd may be NULL. */
qs_rc qs_callgraph_build(const qs_code_result *code, const qs_pe *pe, const qs_pe_tables *t, const qs_pe_pdata *pd,
                         qs_callgraph *out);
void qs_callgraph_free(qs_callgraph *g);
/* Writes the "call_graph" object value (names from t). */
/* Function holding the instruction at rva (index into funcs), or UINT32_MAX. */
uint32_t qs_callgraph_func_of(const qs_callgraph *g, const qs_pe *pe, uint32_t rva);
/* Writes the "call_graph" object value (names from t). sinks (sorted by finding) may be NULL;
   findings lists every finding (id order) so findings without a sink are reported too. */
void qs_callgraph_write(qs_json *j, const qs_callgraph *g, const qs_pe *pe, const qs_pe_tables *t,
                        uint32_t indirect_total, const qs_cg_sink *sinks, uint32_t n_sinks,
                        const qs_cg_finding_info *findings, uint32_t n_findings);

#ifdef __cplusplus
}
#endif
#endif
