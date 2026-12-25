/* .NET method bodies (SPEC D46): every CIL body is decoded and its calls to members of public-key
 * types of other assemblies are listed, with the key size or curve when the code passes a constant.
 * Sources (docs/sources.md S22, S36): ECMA-335 II.22.25 MemberRef, II.22.26 MethodDef, II.22.37 TypeDef,
 * II.23.2 signatures, II.24.2.4 heaps, II.25.4 method bodies, III.1.2.1 opcodes; .NET reference documentation
 * for the member names and what their parameters mean.
 * Nothing is run. A call in a body does not show that the method is ever called. */
#ifndef QS_PE_IL_H
#define QS_PE_IL_H

#include <stdint.h>
#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/pe.h"
#include "qs/pe_clr.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_IL_MAX_CALLS 65536u
#define QS_IL_MAX_LISTED 256u
#define QS_IL_NAME 256u

typedef struct qs_il_call {
    uint32_t rva;       /* of the call instruction */
    uint32_t method;    /* MethodDef row, from 1 */
    uint32_t member;    /* MemberRef row, from 1 */
    uint16_t bits;      /* key size passed or named; 0: none, or not a constant */
    uint8_t algorithm;  /* qs_algorithm */
    uint8_t ilen;
    uint8_t skip;       /* the analyzer added no evidence for it: not listed */
} qs_il_call;

typedef struct qs_il_result {
    uint32_t bodies;      /* methods with a CIL body in the file */
    uint32_t native;      /* methods whose body is machine code (II.23.1.10 CodeTypeMask) */
    uint32_t undecodable; /* bodies with a bad header, opcode, operand or branch: decoded up to there */
    uint8_t stripped;     /* SPEC D85: a reference assembly: marked as one, and no body has a byte of code. Then undecodable is 0. */
    uint64_t il_bytes;
    uint8_t layout_ok;    /* 0: the tables needed for this do not fit the file: nothing read */
    uint8_t budget_hit, truncated; /* work limit; QS_IL_MAX_CALLS */
    uint8_t math;         /* SPEC D84: code that public-key arithmetic could be: 64-bit products in a body, or products of big numbers and their reduction. In doubt: 1 */
    uint32_t n_calls;
    qs_il_call *calls;    /* in method order */
} qs_il_result;

/* SPEC D47: a type the file itself defines (TypeDef row), of interest to the caller */
typedef struct qs_il_def {
    uint32_t first, end;  /* its MethodDef rows [first, end) */
    uint8_t has_body;     /* one of them has code in the file */
    uint8_t called;       /* set by qs_il_scan: a method outside the type calls, creates or takes the address of one */
} qs_il_def;
#define QS_IL_MAX_DEFS 254u
/* TypeDef row i (from 0): names ("" when unusable; not nested types, which have no namespace). 0: no such row. */
int qs_il_type_def(qs_buf f, const qs_pe_clr *c, uint32_t i, const char **ns, const char **name);
void qs_il_def_methods(qs_buf f, const qs_pe_clr *c, uint32_t i, qs_il_def *d);

/* c: ANALYZED for f. defs may be NULL. type_alg[i]: qs_algorithm of TypeRef row i, 0 for other types. Free the result in every case. */
qs_rc qs_il_scan(qs_buf f, const qs_pe *pe, const qs_pe_clr *c, const uint8_t *type_alg, qs_il_def *defs, uint32_t n_defs, qs_il_result *o);
void qs_il_free(qs_il_result *o);
/* "RSA::Create" / "Namespace.Type::Method"; 0 when a name is missing, too long or not printable ASCII. */
int qs_il_member_name(qs_buf f, const qs_pe_clr *c, uint32_t member, char out[QS_IL_NAME]);
int qs_il_method_name(qs_buf f, const qs_pe_clr *c, uint32_t method, char out[QS_IL_NAME]);
/* The evidence text of a call. */
void qs_il_text(const char *member, uint32_t algorithm, uint32_t bits, char *out, uint32_t cap);
/* The report's canonical "managed_code" value. */
qs_rc qs_il_write(qs_json *j, qs_buf f, const qs_pe_clr *c, const qs_il_result *r);

#ifdef __cplusplus
}
#endif
#endif
