/* A bounded software interpreter for the integer part of x86 and x64 (SPEC D39).
 *
 * Nothing here runs guest code on the real CPU: every instruction is decoded and computed in C, and
 * every guest address is looked up in the table of regions below, so guest code can only reach the
 * buffers it was given. Anything not implemented stops the run; nothing is guessed.
 */
#ifndef QS_EMU_CPU_H
#define QS_EMU_CPU_H

#include <stdint.h>

enum {
    QS_CPU_OK = 0,
    QS_CPU_UNSUPPORTED, /* an instruction this interpreter does not have */
    QS_CPU_BAD_MEMORY,  /* access outside the regions */
    QS_CPU_TRAP         /* INT3, HLT, UD2, INT n, SYSCALL, divide error */
};

#define QS_FL_CF 0x001u
#define QS_FL_PF 0x004u
#define QS_FL_AF 0x010u
#define QS_FL_ZF 0x040u
#define QS_FL_SF 0x080u
#define QS_FL_TF 0x100u /* 32-bit only: the caller raises the single-step exception */
#define QS_FL_DF 0x400u
#define QS_FL_OF 0x800u

#define QS_CPU_MAX_REGIONS 8

typedef struct qs_cpu_region {
    uint64_t base, size;
    uint8_t *p;
    uint8_t *dirty; /* one bit per byte, set by guest writes; NULL = not tracked */
    uint64_t lo, hi; /* all marked bytes are in [lo, hi) if the owner set lo = size, hi = 0 at the start */
} qs_cpu_region;

typedef struct qs_cpu {
    uint64_t r[16]; /* rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
    uint64_t ip;
    uint32_t fl;
    int is64;
    uint8_t x[16][16];
    uint64_t seg_base; /* FS (32-bit) or GS (64-bit) */
    uint64_t insns;    /* executed; each repetition of a string instruction counts */
    uint64_t limit;    /* a string instruction stops repeating when insns reaches it, and resumes */
    int fault;
    /* what Windows would raise for the fault (measured with tools/winprobe); xcode 0 = nothing is raised */
    uint32_t xcode, xinfo[2], xparams, xskip; /* xskip: how far the reported address lies after the instruction's start */
    int ilen;          /* length of the last instruction */
    uint32_t n_regions;
    qs_cpu_region reg[QS_CPU_MAX_REGIONS];
} qs_cpu;

/* Executes one instruction. Not OK: ip is still at that instruction. */
int qs_cpu_step(qs_cpu *c);

/* n bytes at a guest address, inside one region; NULL otherwise. No dirty marks. */
uint8_t *qs_cpu_ptr(qs_cpu *c, uint64_t a, uint64_t n);
/* 1 if the byte at a was written by the guest since its region's dirty map was cleared. */
/* Marks n bytes as written by the guest (for an imitated call that wrote them). */
void qs_cpu_touch(qs_cpu *c, uint64_t a, uint64_t n);
int qs_cpu_is_dirty(qs_cpu *c, uint64_t a);
int qs_cpu_read(qs_cpu *c, uint64_t a, int n, uint64_t *v);
int qs_cpu_write(qs_cpu *c, uint64_t a, int n, uint64_t v);

#endif
