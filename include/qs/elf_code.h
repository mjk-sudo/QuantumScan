/* SPEC D69: the machine code of x86-64 ELF programs, given to the same decoder as Windows programs.
 * The loadable segments become the sections of a qs_pe: RVA = address - the page-aligned lowest load address. Function starts come from the
 * binary search table of .eh_frame_hdr (docs/sources.md S79) and from the symbol tables. Nothing is mapped or run; every offset
 * comes from the file and is checked. */
#ifndef QS_ELF_CODE_H
#define QS_ELF_CODE_H
#include "qs/elf.h"
#include "qs/pe.h"
#include "qs/pe_pdata.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct qs_elf_code {
    qs_pe_pdata funcs;   /* begin and end of every known function, sorted, no two with the same begin */
    uint32_t *roots;     /* functions other files can call: defined in .dynsym */
    uint32_t n_roots;
    int unwind_table;    /* .eh_frame_hdr was read: it lists (nearly) all functions of a C or C++ program */
} qs_elf_code;
/* 1 = *pe and *c are filled (qs_elf_code_free), 0 = no x86-64 or ARM64 code that can be laid out, -1 = no memory. pe->machine tells which. */
int qs_elf_code_open(qs_buf f, const qs_elf *e, qs_pe *pe, qs_elf_code *c);
void qs_elf_code_free(qs_elf_code *c);
#ifdef __cplusplus
}
#endif
#endif
