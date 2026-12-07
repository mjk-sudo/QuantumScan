/* qs-pedump: developer tool. Prints what qs_pe_parse() saw, in a stable key=value
 * form that tools/xcheck_dumpbin.py compares against `dumpbin /headers`.
 * Reads the file as data only (qs_input_load_file); never maps or executes it.
 * Exit: 0 parsed (any outcome), 2 could not load, 64 usage. */
#include <stdio.h>
#include <wchar.h>

#include "qs/input.h"
#include "qs/pe.h"
#include "qs/pe_tables.h"

/* Section names are hostile bytes: print printable ASCII, escape everything else. */
static void print_name(const char *n) {
    for (const unsigned char *p = (const unsigned char *)n; *p; p++) {
        if (*p > 0x20 && *p < 0x7F && *p != '\\') putchar(*p);
        else printf("\\x%02X", *p);
    }
}

static int dump_tables(const qs_input *in, const qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("tables=not-parsed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_tables t;
    qs_rc rc = qs_pe_tables_parse(qs_input_buf(in), pe, NULL, &t);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: tables error: %s\n", qs_rc_name(rc));
        return 2;
    }
    qs_pe_tables_dump(stdout, &t);
    qs_pe_tables_free(&t);
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    int tables = argc == 3 && wcscmp(argv[1], L"--tables") == 0;
    if (argc != 2 && !tables) {
        fputs("usage: qs-pedump [--tables] FILE\n", stderr);
        return 64;
    }
    qs_input in;
    qs_rc rc = qs_input_load_file(argv[argc - 1], 0, &in);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: load failed: %s (win32 error %lu)\n", qs_rc_name(rc), (unsigned long)in.win32_error);
        return 2;
    }
    static qs_pe pe; /* large: keep it off the stack */
    rc = qs_pe_parse(qs_input_buf(&in), &pe);
    if (rc != QS_RC_OK) {
        qs_input_free(&in);
        fprintf(stderr, "qs-pedump: parse error: %s\n", qs_rc_name(rc));
        return 2;
    }
    if (tables) {
        int r = dump_tables(&in, &pe);
        qs_input_free(&in);
        return r;
    }
    qs_input_free(&in);
    printf("outcome=%s\nreason=%s\nanomalies=", qs_pe_outcome_name(pe.outcome), qs_pe_reason_name(pe.reason));
    if (!pe.anomalies) printf("-");
    for (uint32_t b = 0, first = 1; b < QS_PEA_COUNT_; b++)
        if (pe.anomalies & (1u << b)) { printf("%s%s", first ? "" : "|", qs_pe_anomaly_name(1u << b)); first = 0; }
    printf("\nfile_len=%llX\n", (unsigned long long)pe.file_len);
    if (pe.machine == 0) return 0; /* nothing past the DOS header was read */
    printf("machine=%X\nnum_sections=%X\nopt_size=%X\ncharacteristics=%X\n", pe.machine, pe.num_sections,
           pe.opt_size, pe.characteristics);
    if (pe.magic == 0) return 0;
    printf("magic=%X\nentry_rva=%X\nimage_base=%llX\nsection_alignment=%X\nfile_alignment=%X\n"
           "size_of_image=%X\nsize_of_headers=%X\nsubsystem=%X\ndll_characteristics=%X\nnum_rva_and_sizes=%X\n",
           pe.magic, pe.entry_rva, (unsigned long long)pe.image_base, pe.section_alignment, pe.file_alignment,
           pe.size_of_image, pe.size_of_headers, pe.subsystem, pe.dll_characteristics, pe.num_rva_and_sizes);
    for (uint32_t i = 0; i < pe.num_dirs; i++) printf("dir.%u=%X,%X\n", i, pe.dirs[i].va, pe.dirs[i].size);
    if (pe.outcome != QS_PE_VALID && pe.outcome != QS_PE_VALID_EMPTY) return 0;
    for (uint32_t i = 0; i < pe.num_sections; i++) {
        const qs_pe_section *s = &pe.sections[i];
        printf("section.%u=", i + 1);
        print_name(s->name);
        printf(",%X,%X,%X,%X,%X backed=%X file_lo=%llX\n", s->vsize, s->va, s->raw_size, s->raw_ptr,
               s->characteristics, s->backed, (unsigned long long)s->file_lo);
    }
    printf("header_backed=%X\noverlay=%llX,%llX\n", pe.header_backed, (unsigned long long)pe.overlay_offset,
           (unsigned long long)pe.overlay_size);
    return 0;
}
