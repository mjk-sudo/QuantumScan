/* Fuzz harness for the x86-64 length decoder (M3, SPEC D20): MASM (x86_decode.asm) vs its C twin.
 *
 * ASan does not instrument MASM, so the input is copied flush against a NOACCESS guard page
 * (tests/guardpage.h): a read even one byte past the end faults, from asm or C.
 *
 * Invariants (abort() = libFuzzer crash), at every start offset of the input:
 *   - asm and C return the same result code and, on OK, the same output fields;
 *   - on OK: 1 <= ilen <= 15 and pos + ilen <= len; disp_off / rel_off lie inside the instruction;
 *     RIP flag <=> disp_off != 0; rel_size in {0,1,4} and 0 <=> rel_off == 0;
 *   - on any failure the outputs are zero (the job is not partially written);
 *   - END only at pos == len, TRUNCATED only when fewer than 15 bytes remain.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/x86.h"

#define MAX_IN 4096u

static void die(const char *what, uint64_t pos) {
    fprintf(stderr, "fuzz_x86 invariant broken at %llu: %s\n", (unsigned long long)pos, what);
    abort();
}

static qs_gp_region g_gp;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    if (qs_gp_alloc(MAX_IN, &g_gp) != 0) die("guard alloc", 0);
    return 0;
}

static int outputs_zero(const qs_x86_job *j) {
    return j->ilen == 0 && j->kind == 0 && j->disp_off == 0 && j->rel_off == 0 && j->rel_size == 0 &&
           j->flags == 0 && j->disp == 0 && j->rel == 0;
}

/* 32-bit decoder (SPEC D32): no twin (Zydis is its oracle offline), so invariants and guard pages */
static void check32(const uint8_t *p, uint64_t len, uint64_t pos) {
    qs_x86_job a;
    memset(&a, 0, sizeof a);
    a.p = p;
    a.len = len;
    a.pos = pos;
    uint32_t r = qs_x86_decode32_c(&a);
    if (r == QS_X86_OK) {
        if (a.ilen < 1 || a.ilen > 15 || pos + a.ilen > len) die("32: length", pos);
        if (a.kind > QS_X86_K_STOP) die("32: kind", pos);
        if ((a.flags != 0) != (a.disp_off != 0) || (a.flags & QS_X86_F_RIPREL)) die("32: flags", pos);
        if (a.disp_off && a.disp_off + 4u > a.ilen) die("32: disp outside", pos);
        if ((a.rel_size == 0) != (a.rel_off == 0)) die("32: rel size/off", pos);
        if (a.rel_size != 0 && a.rel_size != 1 && a.rel_size != 2 && a.rel_size != 4) die("32: rel size", pos);
        if (a.rel_off && a.rel_off + a.rel_size > a.ilen) die("32: rel outside", pos);
        if (a.imm_off && a.imm_off + a.imm_size > a.ilen) die("32: imm outside", pos);
    } else {
        if (!outputs_zero(&a)) die("32: outputs written on failure", pos);
        if ((r == QS_X86_END) != (pos == len)) die("32: END", pos);
        if (r == QS_X86_TRUNCATED && len - pos >= 15) die("32: TRUNCATED with 15 bytes", pos);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > MAX_IN) return -1;
    uint8_t *p = qs_gp_trailing(&g_gp, size);
    memcpy(p, data, size);
    uint64_t len = size;
    for (uint64_t pos = 0; pos <= len; pos++) {
        qs_x86_job a, c;
        memset(&a, 0, sizeof a);
        a.p = p;
        a.len = len;
        a.pos = pos;
        c = a;
        uint32_t ra = qs_x86_decode_asm(&a), rc = qs_x86_decode_c(&c);
        if (ra != rc) die("result asm != c", pos);
        if (memcmp(&a, &c, sizeof a) != 0) die("job asm != c", pos);
        if (ra == QS_X86_OK) {
            if (a.ilen < 1 || a.ilen > 15 || pos + a.ilen > len) die("length", pos);
            if (a.kind > QS_X86_K_STOP) die("kind", pos);
            if (((a.flags & QS_X86_F_RIPREL) != 0) != (a.disp_off != 0)) die("rip flag", pos);
            if (a.disp_off && a.disp_off + 4u > a.ilen) die("disp outside", pos);
            if ((a.rel_size == 0) != (a.rel_off == 0)) die("rel size/off", pos);
            if (a.rel_size != 0 && a.rel_size != 1 && a.rel_size != 4) die("rel size", pos);
            if (a.rel_off && a.rel_off + a.rel_size > a.ilen) die("rel outside", pos);
        } else {
            if (!outputs_zero(&a)) die("outputs written on failure", pos);
            if (ra == QS_X86_END && pos != len) die("END before the end", pos);
            if (ra != QS_X86_END && pos == len) die("not END at the end", pos);
            if (ra == QS_X86_TRUNCATED && len - pos >= 15) die("TRUNCATED with 15 bytes", pos);
            if (ra != QS_X86_TRUNCATED && ra != QS_X86_INVALID && ra != QS_X86_TOO_LONG && ra != QS_X86_END)
                die("unknown result", pos);
        }
        check32(p, len, pos);
    }
    return 0;
}
