/* unpack_compare LIST: how much of the original does unpacking by emulation (SPEC D39) recover?
 * LIST: lines "packed<TAB>original". Files are read, never run. Prints per pair: percent of the original's
 * executable section bytes found at the same RVA in the packed file as it stands (raw) and in the unpacked
 * image (code), and of all its section bytes in the unpacked image (all; -1 = nothing unpacked); then
 * the stop reason, API, layers, instructions, imports. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/emu.h"
#include "qs/pe.h"

static uint8_t *slurp(const char *p, size_t *n) {
    FILE *f = NULL;
    if (fopen_s(&f, p, "rb") || !f) return NULL;
    fseek(f, 0, SEEK_END);
    long l = ftell(f);
    rewind(f);
    uint8_t *b = l > 0 ? malloc((size_t)l) : NULL;
    if (b && fread(b, 1, (size_t)l, f) != (size_t)l) free(b), b = NULL;
    fclose(f);
    *n = (size_t)l;
    return b;
}

int main(int argc, char **argv) {
    FILE *l = NULL;
    char line[1200];
    if (argc < 2 || fopen_s(&l, argv[1], "r") || !l) return 64;
    while (fgets(line, sizeof line, l)) {
        char *t = strchr(line, '\t');
        if (!t) continue;
        *t++ = 0;
        t[strcspn(t, "\r\n")] = 0;
        size_t n = 0, m = 0;
        uint8_t *a = slurp(line, &n), *b = slurp(t, &m);
        static qs_pe pa, pb;
        qs_emu e;
        memset(&e, 0, sizeof e);
        double x = -1, all = -1;
        const char *base = strrchr(line, '/');
        base = base ? base + 1 : line;
        if (!a || !b || qs_pe_parse((qs_buf){a, n}, &pa) != QS_RC_OK || qs_pe_parse((qs_buf){b, m}, &pb) != QS_RC_OK) {
            printf("%-44s cannot parse\n", base);
        } else {
            qs_emu_unpack((qs_buf){a, n}, &pa, 0, &e);
            double r[2][2];
            for (int k = 0; k < 2; k++) { /* 0: as the packed file stands, 1: unpacked */
                uint64_t c[4] = {0, 0, 0, 0};
                for (uint32_t s = 0; s < pb.num_sections; s++) {
                    const qs_pe_section *q = &pb.sections[s];
                    for (uint32_t i = 0; i < q->backed; i++) {
                        int got = -1;
                        if (k) got = q->va + i < e.image_len && e.image ? e.image[q->va + i] : -1;
                        else
                            for (uint32_t z = 0; z < pa.num_sections; z++)
                                if (q->va + i - pa.sections[z].va < pa.sections[z].backed) got = a[pa.sections[z].file_lo + (q->va + i - pa.sections[z].va)];
                        int eq = got == b[q->file_lo + i], x2 = (q->characteristics & 0x20000000u) != 0;
                        c[0] += eq, c[1]++, c[2] += eq && x2, c[3] += x2;
                    }
                }
                r[k][0] = c[3] ? 100.0 * (double)c[2] / (double)c[3] : -1, r[k][1] = c[1] ? 100.0 * (double)c[0] / (double)c[1] : -1;
            }
            printf("raw %6.2f ", r[0][0]);
            if (e.image) x = r[1][0], all = r[1][1];
            printf("%-44s code %6.2f all %6.2f  %-11s %-26s rva %06X layers %u insns %llu imports %u\n", base, x, all, qs_emu_stop_name(e.stop),
                   e.stop_api, e.stop_rva, e.layers, (unsigned long long)e.insns, e.n_imports);
        }
        fflush(stdout);
        qs_emu_free(&e);
        free(a), free(b);
    }
    fclose(l);
    return 0;
}
