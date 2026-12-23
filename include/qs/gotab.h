/* The function table that every Go program carries (SPEC D54), also after `-ldflags "-s -w"`.
 * Layout: Go's src/debug/gosym/pclntab.go and src/runtime/symtab.go (docs/sources.md). It lists the functions
 * the Go linker kept, with names. Hostile input: every read is checked; a bad entry is skipped. */
#ifndef QS_GOTAB_H
#define QS_GOTAB_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/pe.h"

#define QS_GO_MAX_FUNCS 4000000u
#define QS_GO_MAX_NAME 512u

typedef struct qs_go_table {
    uint32_t version;        /* 12, 116, 118, 120: the Go release (1.2, 1.16, ...) that introduced the layout */
    uint32_t n;              /* functions */
    uint32_t w;              /* pointer size */
    uint32_t have_text;      /* function addresses are known */
    uint64_t at, end;        /* file range: the table's header, the end of its section's data */
    uint64_t names, functab, funcdata; /* file offsets */
    uint64_t text;           /* what entry offsets are relative to, as an RVA */
} qs_go_table;

#ifdef __cplusplus
extern "C" {
#endif

/* 1 and *t filled when f has such a table, else 0. */
int qs_go_find(qs_buf f, const qs_pe *pe, qs_go_table *t);
/* Function i: its name without type arguments ("[...]"), where the name is in the file, and its RVA (0 = not known
 * or not inside the image). Returns 0 when the entry cannot be read. */
int qs_go_func(qs_buf f, const qs_pe *pe, const qs_go_table *t, uint32_t i, char name[QS_GO_MAX_NAME], uint64_t *name_off, uint32_t *rva);

#ifdef __cplusplus
}
#endif
#endif
