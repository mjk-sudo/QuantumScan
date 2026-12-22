/* x86xcheck: compares QuantumScan's x86-64 decoder (MASM and C twin) with Zydis 4.1.1.
 *
 *   qs-x86xcheck [--vectors OUT.txt] FILE... | @LISTFILE (one path per line)
 *
 * For every byte offset of every executable section of every PE given (instruction starts
 * and mid-instruction offsets alike, so real code and "garbage" are both covered) it decodes
 * with Zydis, qs_x86_decode_c and qs_x86_decode_asm and compares:
 *   - accepted / rejected,
 *   - length,
 *   - RIP-relative operand: present, offset of disp32, value,
 *   - relative branch: offset, size, value, and the control-flow kind,
 *   - immediate field: offset and total size (ENTER's iw + ib count as one 3-byte field).
 * Counts are printed per category with the first mismatching byte strings. Exit 1 if any
 * HARD mismatch (we reject what Zydis accepts, or both accept and any field differs, or the
 * two twins differ in anything). "We accept what Zydis rejects" is counted, not failed: the
 * length decoder does not check every operand rule.
 * --vectors writes a sample of Zydis-checked instructions (all fields) for tests/unit.
 */
#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/x86.h"

#include <Zydis/Zydis.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SCN_EXEC 0x20000000u /* IMAGE_SCN_MEM_EXECUTE (Microsoft PE/COFF spec, docs/sources.md) */

static ZydisDecoder zd;
static int m32; /* the current file is a 32-bit image: qs_x86_decode32_c against Zydis in 32-bit mode */

enum { HARD_REJECT, HARD_LEN, HARD_RIP, HARD_REL, HARD_KIND, HARD_IMM, HARD_TWIN, SOFT_ACCEPT, N_CAT };
static const char *CAT[N_CAT] = {"we reject, Zydis accepts", "length differs", "RIP operand differs",
                                 "branch displacement differs", "flow kind differs", "immediate field differs",
                                 "MASM and C twins differ", "we accept, Zydis rejects (tolerated)"};
static uint64_t immn;
static uint64_t cnt[N_CAT], shown[N_CAT], both_ok, both_bad, offsets;
static uint64_t kinds[8], ripn, xbegin;

static void show(int cat, const uint8_t *p, size_t n, const char *fmt, long a, long b) {
    cnt[cat]++;
    if (shown[cat]++ >= 8) return;
    printf("  [%s] ", CAT[cat]);
    for (size_t k = 0; k < n && k < 15; k++) printf("%02X", p[k]);
    printf("  ");
    printf(fmt, a, b);
    printf("\n");
}

static int expected_kind(const ZydisDecodedInstruction *in) {
    /* direct = a relative IMMEDIATE (ZYDIS_ATTRIB_IS_RELATIVE is also set for [rip+disp]) */
    int rel = in->raw.imm[0].is_relative || in->raw.imm[1].is_relative;
    switch (in->mnemonic) {
    case ZYDIS_MNEMONIC_CALL: return rel ? QS_X86_K_CALL : QS_X86_K_CALL_IND;
    case ZYDIS_MNEMONIC_JMP: return rel ? QS_X86_K_JMP : QS_X86_K_JMP_IND;
    case ZYDIS_MNEMONIC_RET: case ZYDIS_MNEMONIC_IRET: case ZYDIS_MNEMONIC_IRETD: case ZYDIS_MNEMONIC_IRETQ:
        return QS_X86_K_RET;
    case ZYDIS_MNEMONIC_INT3: case ZYDIS_MNEMONIC_HLT: case ZYDIS_MNEMONIC_UD0: case ZYDIS_MNEMONIC_UD1:
    case ZYDIS_MNEMONIC_UD2:
        return QS_X86_K_STOP;
    case ZYDIS_MNEMONIC_XBEGIN: return -1; /* relative fall-back address: kind NONE by design */
    default: break;
    }
    /* a conditional branch has a relative target; Zydis also files XEND (RTM, no operand, falls
     * through when the transaction commits) under COND_BR: without a target it is kind NONE */
    if (in->meta.category == ZYDIS_CATEGORY_COND_BR) return rel ? QS_X86_K_JCC : QS_X86_K_NONE;
    return QS_X86_K_NONE;
}

static FILE *vec;
static uint64_t vec_seen[8][2][16][9], vec_n;

static void maybe_vector(const uint8_t *p, const qs_x86_job *j) {
    if (!vec) return;
    /* stratify by kind x rip x length x immediate size so the sample covers every shape seen */
    int k = j->kind & 7, r = (j->flags & QS_X86_F_RIPREL) ? 1 : 0, l = j->ilen & 15;
    if (vec_seen[k][r][l][j->imm_size % 9]++ >= 40) return;
    for (int i = 0; i < j->ilen; i++) fprintf(vec, "%02X", p[i]);
    fprintf(vec, " %u %u %u %d %u %u %d %u %u\n", j->ilen, j->kind, j->disp_off, j->disp, j->rel_off, j->rel_size, j->rel,
            j->imm_off, j->imm_size);
    vec_n++;
}

static int same_job(const qs_x86_job *a, const qs_x86_job *b) {
    return a->ilen == b->ilen && a->kind == b->kind && a->disp_off == b->disp_off && a->rel_off == b->rel_off &&
           a->rel_size == b->rel_size && a->flags == b->flags && a->disp == b->disp && a->rel == b->rel &&
           a->imm_off == b->imm_off && a->imm_size == b->imm_size;
}

static void check_section(const uint8_t *s, uint64_t n) {
    for (uint64_t off = 0; off < n; off++) {
        offsets++;
        qs_x86_job jc, ja;
        memset(&jc, 0, sizeof jc);
        jc.p = s;
        jc.len = n;
        jc.pos = off;
        ja = jc;
        uint32_t rc = m32 ? qs_x86_decode32_c(&jc) : qs_x86_decode_c(&jc);
        uint32_t ra = m32 ? rc : qs_x86_decode_asm(&ja);
        if (m32) ja = jc;
        if (rc != ra || !same_job(&jc, &ja)) show(HARD_TWIN, s + off, (size_t)(n - off), "c=%ld asm=%ld", (long)rc, (long)ra);

        ZydisDecodedInstruction in;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        size_t avail = (size_t)(n - off);
        int zok = ZYAN_SUCCESS(ZydisDecoderDecodeFull(&zd, s + off, avail, &in, ops));
        /* KNC (Xeon Phi coprocessor) encodings are #UD on x86-64 CPUs: count them as rejected,
         * the same rule as tools/x86gen (Zydis 4.1.1 decodes some even with ZYDIS_DISABLE_KNC). */
        if (zok && (in.meta.isa_ext == ZYDIS_ISA_EXT_KNC || in.meta.isa_ext == ZYDIS_ISA_EXT_KNCE ||
                    in.meta.isa_ext == ZYDIS_ISA_EXT_KNCV))
            zok = 0;
        int qok = rc == QS_X86_OK;
        if (zok && !qok) { show(HARD_REJECT, s + off, avail, "zlen=%ld rc=%ld", in.length, (long)rc); continue; }
        if (!zok && qok) { show(SOFT_ACCEPT, s + off, avail, "len=%ld kind=%ld", jc.ilen, jc.kind); continue; }
        if (!zok) { both_bad++; continue; }
        both_ok++;
        if (in.length != jc.ilen) { show(HARD_LEN, s + off, avail, "zydis=%ld ours=%ld", in.length, jc.ilen); continue; }
        /* RIP-relative memory operand */
        int zrip = 0;
        for (int k = 0; k < in.operand_count; k++)
            if (ops[k].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                (ops[k].mem.base == ZYDIS_REGISTER_RIP || ops[k].mem.base == ZYDIS_REGISTER_EIP))
                zrip = 1;
        int qrip = (jc.flags & QS_X86_F_RIPREL) != 0;
        if (m32) { /* every disp32 of a ModRM operand; ABS32 <=> the operand uses no register */
            zrip = in.raw.disp.size == 32 && (in.attributes & ZYDIS_ATTRIB_HAS_MODRM);
            qrip = jc.disp_off != 0;
            int zabs = 0;
            for (int k = 0; k < in.operand_count; k++)
                if (ops[k].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[k].visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN &&
                    ops[k].mem.base == ZYDIS_REGISTER_NONE && ops[k].mem.index == ZYDIS_REGISTER_NONE)
                    zabs = 1;
            if (zrip && qrip && zabs != ((jc.flags & QS_X86_F_ABS32) != 0)) {
                show(HARD_RIP, s + off, avail, "zydis_abs=%ld ours_flags=%ld", zabs, jc.flags);
                continue;
            }
        }
        if (zrip != qrip || (zrip && (in.raw.disp.offset != jc.disp_off || in.raw.disp.value != jc.disp))) {
            show(HARD_RIP, s + off, avail, "zydis_off=%ld ours_off=%ld", zrip ? in.raw.disp.offset : 0, jc.disp_off);
            continue;
        }
        ripn += qrip;
        int ek = expected_kind(&in);
        if (ek < 0) { xbegin++; ek = QS_X86_K_NONE; }
        if (ek != jc.kind) { show(HARD_KIND, s + off, avail, "zydis=%ld ours=%ld", ek, jc.kind); continue; }
        kinds[jc.kind & 7]++;
        if (jc.rel_size) {
            int found = 0;
            for (int k = 0; k < 2; k++)
                if (in.raw.imm[k].is_relative && in.raw.imm[k].offset == jc.rel_off &&
                    in.raw.imm[k].size == jc.rel_size * 8 && in.raw.imm[k].value.s == jc.rel)
                    found = 1;
            if (!found) { show(HARD_REL, s + off, avail, "rel=%ld size=%ld", jc.rel, jc.rel_size); continue; }
        }
        /* immediate: Zydis lists up to two raw immediates (sizes in bits); ours is one field */
        unsigned zsz = (in.raw.imm[0].size + in.raw.imm[1].size) / 8, zoff = zsz ? in.raw.imm[0].offset : 0;
        if (zsz != jc.imm_size || zoff != jc.imm_off) {
            show(HARD_IMM, s + off, avail, "zydis=%ld ours=%ld", (long)(zoff * 100 + zsz), (long)(jc.imm_off * 100 + jc.imm_size));
            continue;
        }
        immn += jc.imm_size != 0;
        maybe_vector(s + off, &jc);
    }
}

static uint8_t *read_file(const char *path, uint64_t *len) {
    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || !f) return NULL;
    _fseeki64(f, 0, SEEK_END);
    long long sz = _ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    uint8_t *b = sz > 0 ? (uint8_t *)malloc((size_t)sz) : NULL;
    if (b && fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); b = NULL; }
    fclose(f);
    *len = (uint64_t)sz;
    return b;
}

int main(int argc, char **argv) {
    int first = 1;
    if (argc > 2 && strcmp(argv[1], "--vectors") == 0) {
        if (fopen_s(&vec, argv[2], "wb") != 0) return 73;
        fprintf(vec, "# Zydis 4.1.1-checked decodes (tools/x86xcheck). hex len kind disp_off disp rel_off rel_size rel imm_off imm_size\n");
        first = 3;
    }
    unsigned files = 0, skipped = 0;
    uint64_t code_bytes = 0;
    static char line[4096];
    FILE *list = NULL;
    for (int a = first; a < argc || list;) {
        const char *path;
        if (list) {
            if (!fgets(line, sizeof line, list)) { fclose(list); list = NULL; continue; }
            line[strcspn(line, "\r\n")] = 0;
            if (!line[0]) continue;
            path = line;
        } else if (argv[a][0] == '@') {
            if (fopen_s(&list, argv[a++] + 1, "rb") != 0) return 66;
            continue;
        } else {
            path = argv[a++];
        }
        uint64_t len = 0;
        uint8_t *b = read_file(path, &len);
        qs_buf buf;
        qs_pe pe;
        if (!b || qs_buf_make(b, len, &buf) != QS_RC_OK || qs_pe_parse(buf, &pe) != QS_RC_OK ||
            pe.outcome != QS_PE_VALID) {
            skipped++;
            free(b);
            continue;
        }
        files++;
        m32 = pe.magic == QS_PE_MAGIC_PE32;
        if (ZYAN_FAILED(m32 ? ZydisDecoderInit(&zd, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32)
                            : ZydisDecoderInit(&zd, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
            return 70;
        for (unsigned k = 0; k < pe.num_sections; k++) {
            const qs_pe_section *sc = &pe.sections[k];
            if (!(sc->characteristics & SCN_EXEC) || sc->backed == 0) continue;
            check_section(b + sc->file_lo, sc->backed);
            code_bytes += sc->backed;
        }
        free(b);
    }
    if (vec) fclose(vec);
    printf("files %u (skipped %u), executable bytes %llu, offsets %llu\n", files, skipped,
           (unsigned long long)code_bytes, (unsigned long long)offsets);
    printf("both accept %llu, both reject %llu; RIP-relative (32-bit: disp32) %llu; with an immediate %llu; XBEGIN (kind NONE by design) %llu\n",
           (unsigned long long)both_ok, (unsigned long long)both_bad, (unsigned long long)ripn,
           (unsigned long long)immn, (unsigned long long)xbegin);
    printf("kinds: none %llu jmp %llu jcc %llu call %llu ret %llu jmp_ind %llu call_ind %llu stop %llu\n",
           (unsigned long long)kinds[0], (unsigned long long)kinds[1], (unsigned long long)kinds[2],
           (unsigned long long)kinds[3], (unsigned long long)kinds[4], (unsigned long long)kinds[5],
           (unsigned long long)kinds[6], (unsigned long long)kinds[7]);
    int hard = 0;
    for (int c = 0; c < N_CAT; c++) {
        printf("%-40s %llu\n", CAT[c], (unsigned long long)cnt[c]);
        if (c != SOFT_ACCEPT && cnt[c]) hard = 1;
    }
    if (vec) printf("vectors written: %llu\n", (unsigned long long)vec_n);
    printf("%s\n", hard ? "XCHECK FAILED" : "XCHECK OK");
    return hard;
}
