/* SPEC D77: macOS programs and libraries (Mach-O), read without mapping or running them. Layout: Apple's mach-o/loader.h,
 * nlist.h and fat.h (docs/sources.md S99). Little-endian, 32 and 64 bits. Every offset comes from the file and is checked. */
#ifndef QS_MACHO_H
#define QS_MACHO_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/status.h"
#include "qs/pe.h"
#include "qs/zip.h"
#ifdef __cplusplus
extern "C" {
#endif
#define QS_MACHO_MAX_SECTIONS 255u /* a symbol names its section in one byte */
#define QS_MACHO_CPU_X86_64 0x01000007u
#define QS_MACHO_CPU_ARM64 0x0100000Cu
typedef struct qs_macho_section { uint64_t addr, size, off; uint32_t flags, prot; char name[17]; } qs_macho_section;
typedef struct qs_macho {
    int is64;
    uint32_t cpu, type;            /* type: 1 object, 2 program, 6 library, 8 bundle */
    uint64_t base;                 /* address of the file's first byte */
    uint32_t n_sections;
    qs_macho_section s[QS_MACHO_MAX_SECTIONS];
    uint64_t sym_off, str_off, str_len;
    uint32_t n_sym, n_named, n_wanted; /* of all entries: functions defined here with a name; names other files supply */
    uint64_t starts_off, starts_len;   /* LC_FUNCTION_STARTS */
    uint64_t sig_off, sig_len;         /* LC_CODE_SIGNATURE */
    uint64_t entry;                    /* file offset of main, 0 = none */
    uint8_t has_symbols, encrypted, partial;
} qs_macho;
typedef enum { QS_MACHO_NO = 0, QS_MACHO_OK, QS_MACHO_UNSUPPORTED } qs_macho_status; /* UNSUPPORTED: big-endian, or a cut header */
int qs_macho_starts(const uint8_t *p, uint64_t n); /* the first bytes are those of a Mach-O file (not a universal one) */
qs_macho_status qs_macho_parse(qs_buf f, qs_macho *m);
/* Symbol i: 1 = a function defined here (*global: other files can call it), 2 = a name another file must supply, 0 = anything else.
 * *name is without the leading underscore of C names. */
int qs_macho_symbol(qs_buf f, const qs_macho *m, uint32_t i, const uint8_t **name, uint32_t *len, uint64_t *off, uint64_t *addr, int *global);
/* The sections as those of a qs_pe: RVA = address - base. 0 = they cannot be laid out. */
int qs_macho_layout(qs_buf f, const qs_macho *m, qs_pe *pe);

/* universal file: the same program for several kinds of processor, listed like an archive */
int qs_macho_universal(const uint8_t *p, uint64_t n);
qs_rc qs_macho_universal_open(qs_buf f, qs_zip *z);
const char *qs_macho_cpu_name(uint32_t cpu);
#ifdef __cplusplus
}
#endif
#endif
