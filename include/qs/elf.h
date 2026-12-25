/* SPEC D56: function names of a Linux ELF file (.dynsym, .symtab), read without mapping or running it. Little-endian ELF32 and
 * ELF64. Layout: Go's debug/elf/elf.go (docs/sources.md S52). Every offset comes from the file and is checked before use. */
#ifndef QS_ELF_H
#define QS_ELF_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif
#define QS_ELF_MAX_SYMBOLS 2000000u /* per table */
#define QS_ELF_MAX_NAME 128u        /* longer names are skipped; no DB name is longer */
typedef struct qs_elf_table { uint64_t off, str_off, str_len; uint32_t n; uint8_t present, partial; } qs_elf_table;
struct qs_macho;
typedef struct qs_elf {
    const struct qs_macho *mac; /* SPEC D77: not ELF but Mach-O, given to the same analysis; dyn: what others see, sym: the rest */
    int is64;
    uint16_t machine;
    uint8_t sections;       /* a section table was found and read */
    qs_elf_table dyn, sym;  /* .dynsym: what the file asks for and offers; .symtab: all its functions, if not stripped */
} qs_elf;
typedef enum { QS_ELF_NO = 0, QS_ELF_OK, QS_ELF_UNSUPPORTED } qs_elf_status; /* UNSUPPORTED: big-endian, or a cut header */
qs_elf_status qs_elf_parse(qs_buf f, qs_elf *e);
/* Symbol i of a table. 1 = a function defined here, 2 = a name another file must supply, 0 = anything else.
 * *name points into the file and is *len bytes long (1..QS_ELF_MAX_NAME); *off is the symbol's own place in the file. */
int qs_elf_symbol(qs_buf f, const qs_elf *e, const qs_elf_table *t, uint32_t i, const uint8_t **name, uint32_t *len, uint64_t *off);
#ifdef __cplusplus
}
#endif
#endif
