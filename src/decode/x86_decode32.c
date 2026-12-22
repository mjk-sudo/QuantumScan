/* 32-bit x86 instruction length decoder (SPEC D32). Same steps as x86_decode.c; what 32-bit
 * protected mode changes:
 *   - 40-4F are INC/DEC, not REX;
 *   - C4, C5 and 62 are LES, LDS and BOUND unless the next byte is C0 or above (then VEX/EVEX);
 *   - 67 selects 16-bit addressing (no SIB; mod 00 rm 110 = [disp16]);
 *   - mod 00 rm 101 is the absolute address [disp32], not RIP-relative;
 *   - 66 before a relative branch makes it rel16; 9A and EA are direct far CALL and JMP.
 * Opcode facts come from qs_x86_tab32 (Zydis, tools/x86gen); results are compared with Zydis on
 * real code by tools/x86xcheck. No byte at or past job.len is ever read. */
#include "qs/x86.h"

#include <string.h>

#define MAX_LEN 15u

static int is_legacy_prefix(uint8_t b) {
    switch (b) {
    case 0x26: case 0x2E: case 0x36: case 0x3E: case 0x64: case 0x65:
    case 0x66: case 0x67: case 0xF0: case 0xF2: case 0xF3:
        return 1;
    default:
        return 0;
    }
}

static uint32_t fail(qs_x86_job *j, uint32_t rc) {
    j->ilen = j->kind = j->disp_off = j->rel_off = j->rel_size = j->flags = j->imm_off = j->imm_size = 0;
    j->disp = j->rel = 0;
    return rc;
}

static int32_t rd32(const uint8_t *p) {
    return (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
}

uint32_t qs_x86_decode32_c(qs_x86_job *j) {
    if (j->pos >= j->len) return fail(j, QS_X86_END);
    uint64_t left = j->len - j->pos;
    /* n = bytes we may read; running past n means TRUNCATED if the buffer ended, TOO_LONG if
     * the 15-byte limit did. */
    uint32_t n = left < MAX_LEN ? (uint32_t)left : MAX_LEN;
    uint32_t past = left < MAX_LEN ? QS_X86_TRUNCATED : QS_X86_TOO_LONG;
    const uint8_t *p = j->p + j->pos;
    uint32_t i = 0;
    int o66 = 0, a67 = 0, rep = 0, any_legacy_simd = 0;

    for (;;) { /* 1. prefixes */
        if (i >= n) return fail(j, past);
        uint8_t b = p[i];
        if (is_legacy_prefix(b)) {
            if (b == 0x66) o66 = 1;
            if (b == 0x67) a67 = 1;
            if (b == 0xF3) rep = 2;
            if (b == 0xF2) rep = 3;
            if (b == 0x66 || b == 0xF0 || b == 0xF2 || b == 0xF3) any_legacy_simd = 1;
            i++;
            continue;
        }
        break;
    }
    int mp = rep ? rep : (o66 ? 1 : 0);
    uint32_t base; /* table base for the opcode */
    int map0 = 0, leg1 = 0;

    uint8_t b = p[i]; /* 2. opcode map (i < n checked by the loop) */
    if (b == 0x0F) {
        if (++i >= n) return fail(j, past);
        uint8_t b2 = p[i];
        if (b2 == 0x38 || b2 == 0x3A) {
            base = (b2 == 0x38 ? QS_X86_T_LEG2 : QS_X86_T_LEG3) + (uint32_t)mp * 256u;
            if (++i >= n) return fail(j, past);
        } else {
            base = QS_X86_T_LEG1 + (uint32_t)mp * 256u;
            leg1 = 1;
        }
    } else if (((b == 0xC5 || b == 0xC4 || b == 0x62) && i + 1 < n && p[i + 1] >= 0xC0) ||
               (b == 0x8F && i + 1 < n && (p[i + 1] & 0x1F) >= 8)) {
        /* VEX / EVEX / XOP: no 66/F0/F2/F3 may come before them */
        if (any_legacy_simd) return fail(j, QS_X86_INVALID);
        uint32_t plen = b == 0xC5 ? 2u : b == 0x62 ? 4u : 3u;
        if (i + plen >= n) return fail(j, past); /* prefix bytes and the opcode must fit */
        uint32_t map, pp;
        if (b == 0xC5) {
            map = 1;
            pp = p[i + 1] & 3u;
            base = QS_X86_T_VEX + (pp)*256u;
        } else if (b == 0xC4) {
            map = p[i + 1] & 0x1Fu;
            pp = p[i + 2] & 3u;
            if (map < 1 || map > 3) return fail(j, QS_X86_INVALID);
            base = QS_X86_T_VEX + ((map - 1) * 4u + pp) * 256u;
        } else if (b == 0x62) {
            map = p[i + 1] & 0x07u;
            pp = p[i + 2] & 3u;
            /* P0 bit 3 must be 0 and P1 bit 2 must be 1 */
            if (map == 0 || (p[i + 1] & 0x08) || !(p[i + 2] & 0x04)) return fail(j, QS_X86_INVALID);
            base = QS_X86_T_EVEX + ((map - 1) * 4u + pp) * 256u;
        } else {
            map = p[i + 1] & 0x1Fu;
            if (map > 10 || (p[i + 2] & 3u) != 0) return fail(j, QS_X86_INVALID);
            base = QS_X86_T_XOP + (map - 8) * 256u;
        }
        i += plen;
    } else {
        base = QS_X86_T_MAP0;
        map0 = 1;
    }
    uint8_t op = p[i]; /* 3. table entry */
    uint8_t e = qs_x86_tab32[base + op];
    if (!(e & QS_X86_E_VALID)) return fail(j, QS_X86_INVALID);
    i++;

    uint32_t disp_off = 0, modrm_reg = 0;
    uint8_t flags = 0;
    if (e & QS_X86_E_MODRM) { /* 4. ModRM / SIB / displacement */
        if (i >= n) return fail(j, past);
        uint8_t m = p[i++];
        uint32_t mod = m >> 6, rm = m & 7u;
        modrm_reg = (m >> 3) & 7u;
        uint32_t dsz = 0;
        if (mod != 3 && a67) { /* 16-bit addressing */
            if (mod == 1) dsz = 1;
            if (mod == 2 || (mod == 0 && rm == 6)) dsz = 2;
        } else if (mod != 3) {
            uint32_t rmb = rm;
            flags = QS_X86_F_DISP32;
            if (rm == 4) {
                if (i >= n) return fail(j, past);
                uint8_t sib = p[i++];
                rmb = sib & 7u;
                if (mod == 0 && rmb == 5 && ((sib >> 3) & 7u) == 4) flags = QS_X86_F_ABS32; /* no index either */
            }
            if (mod == 0 && rm == 5) flags = QS_X86_F_ABS32;
            if (mod == 0 && rmb == 5) dsz = 4;
            if (mod == 1) dsz = 1;
            if (mod == 2) dsz = 4;
            if (dsz == 4) disp_off = i;
        }
        if (dsz > n - i) return fail(j, past);
        i += dsz;
    }
    uint32_t cls = (e >> QS_X86_E_IMM_SHIFT) & 7u, isz = 0;
    if (!(e & QS_X86_E_IMM_REG01) || modrm_reg <= 1) {
        switch (cls) {
        case QS_X86_IMM_8: isz = 1; break;
        case QS_X86_IMM_16: isz = 2; break;
        case QS_X86_IMM_Z: isz = o66 ? 2 : 4; break;
        case QS_X86_IMM_V: isz = o66 ? 4 : 6; break; /* far pointer */
        case QS_X86_IMM_16_8: isz = 3; break;
        case QS_X86_IMM_MOFFS: isz = a67 ? 2 : 4; break;
        case QS_X86_IMM_32: isz = 4; break;
        default: isz = 0; break;
        }
    }
    if (leg1 && op >= 0x80 && op <= 0x8F) isz = o66 ? 2 : 4; /* 66 counts even with F2/F3 */
    if (isz > n - i) return fail(j, past);
    uint32_t imm_off = i;
    i += isz;

    /* 5. control flow */
    uint8_t kind = QS_X86_K_NONE, rel_size = 0;
    if (map0) {
        if ((op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3)) kind = QS_X86_K_JCC, rel_size = 1;
        else if (op == 0xEB) kind = QS_X86_K_JMP, rel_size = 1;
        else if (op == 0xE9) kind = QS_X86_K_JMP, rel_size = (uint8_t)isz;
        else if (op == 0xE8) kind = QS_X86_K_CALL, rel_size = (uint8_t)isz;
        else if (op == 0x9A) kind = QS_X86_K_CALL_IND;
        else if (op == 0xEA) kind = QS_X86_K_JMP_IND;
        else if (op == 0xC2 || op == 0xC3 || op == 0xCA || op == 0xCB || op == 0xCF) kind = QS_X86_K_RET;
        else if (op == 0xCC || op == 0xF4) kind = QS_X86_K_STOP;
        else if (op == 0xFF && (modrm_reg == 2 || modrm_reg == 3)) kind = QS_X86_K_CALL_IND;
        else if (op == 0xFF && (modrm_reg == 4 || modrm_reg == 5)) kind = QS_X86_K_JMP_IND;
    } else if (leg1) {
        if (op >= 0x80 && op <= 0x8F) kind = QS_X86_K_JCC, rel_size = (uint8_t)isz;
        else if (op == 0x0B || op == 0xB9 || op == 0xFF) kind = QS_X86_K_STOP;
    }

    j->ilen = (uint8_t)i;
    j->kind = kind;
    j->flags = disp_off ? flags : 0;
    j->disp_off = (uint8_t)disp_off;
    j->disp = disp_off ? rd32(p + disp_off) : 0;
    j->rel_size = rel_size;
    j->rel_off = rel_size ? (uint8_t)imm_off : 0;
    j->rel = rel_size == 1 ? (int32_t)(int8_t)p[imm_off] : rel_size == 4 ? rd32(p + imm_off)
             : rel_size == 2 ? (int32_t)(int16_t)((uint16_t)p[imm_off] | (uint16_t)p[imm_off + 1] << 8) : 0;
    /* length bytes that are not an immediate operand (table bit from Zydis) are not reported */
    uint32_t rep_isz = (e & QS_X86_E_NOIMM) ? 0 : isz;
    j->imm_off = rep_isz ? (uint8_t)imm_off : 0;
    j->imm_size = (uint8_t)rep_isz;
    j->pad1 = 0;
    return QS_X86_OK;
}
