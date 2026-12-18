; =============================================================================
; x86_decode.asm - x86-64 instruction LENGTH decoder, MASM x64 (ml64.exe)
;
; uint32_t qs_x86_decode_asm(qs_x86_job *job);           rcx = job
;
; Decodes ONE instruction at job.p[job.pos] and fills job: length, control-flow
; kind, RIP-relative displacement (offset + value) and branch displacement
; (offset, size, value). Returns QS_X86_OK (0), END (1), TRUNCATED (2),
; INVALID (3) or TOO_LONG (4). On anything but OK every out field is zero.
;
; It reads the bytes in the order the CPU does:
;   1. prefixes: legacy (26 2E 36 3E 64 65 66 67 F0 F2 F3) and REX (40-4F)
;   2. opcode map: 0F / 0F 38 / 0F 3A escape, or VEX (C4/C5), EVEX (62), XOP (8F)
;   3. table entry qs_x86_tab[base + opcode]: ModRM? immediate class? valid?
;   4. ModRM, SIB, displacement ([rip+disp32] when mod=00 rm=101), immediate
;   5. control-flow kind for the opcodes that branch, return or stop
; The table is data generated from Zydis 4.1.1 (tools/x86gen); this file is the
; walking logic. qs_x86_decode_c (x86_decode.c) is the C twin and test oracle,
; and tools/x86xcheck compares both with Zydis on every offset of real code.
;
; Memory safety (input is hostile): r11 holds n = min(len - pos, 15), the bytes
; we may read. Every read of p[i] comes after a check that i < n, or that a
; whole k-byte field fits (k <= n - i). Running out of bytes returns TRUNCATED
; if the buffer ended and TOO_LONG if the 15-byte limit did.
; Outputs are written only once the whole instruction has been decoded.
; =============================================================================

QS_X86_JOB STRUCT              ; 48 bytes, must match include/qs/x86.h
    x_p        QWORD ?         ; +0  const uint8_t *p
    x_len      QWORD ?         ; +8  uint64_t len
    x_pos      QWORD ?         ; +16 uint64_t pos
    x_ilen     BYTE ?          ; +24 out: length
    x_kind     BYTE ?          ; +25 out: control-flow kind
    x_dispoff  BYTE ?          ; +26 out: offset of RIP disp32 (0 = none)
    x_reloff   BYTE ?          ; +27 out: offset of rel8/rel32 (0 = none)
    x_relsize  BYTE ?          ; +28 out: 1 or 4 (0 = none)
    x_flags    BYTE ?          ; +29 out: bit0 = RIP-relative
    x_immoff   BYTE ?          ; +30 out: offset of the immediate (0 = none)
    x_immsize  BYTE ?          ; +31 out: immediate size in bytes (0 = none)
    x_disp     DWORD ?         ; +32 out: RIP displacement
    x_rel      DWORD ?         ; +36 out: branch displacement
    x_pad1     QWORD ?         ; +40
QS_X86_JOB ENDS

X_OK        EQU 0              ; results
X_END       EQU 1
X_TRUNC     EQU 2
X_INVALID   EQU 3
X_TOOLONG   EQU 4
K_NONE      EQU 0              ; control-flow kinds
K_JMP       EQU 1
K_JCC       EQU 2
K_CALL      EQU 3
K_RET       EQU 4
K_JMPIND    EQU 5
K_CALLIND   EQU 6
K_STOP      EQU 7
T_LEG1      EQU 256            ; table bases (include/qs/x86.h)
T_LEG2      EQU 1280
T_LEG3      EQU 2304
T_VEX       EQU 3328
T_EVEX      EQU 6400
T_XOP       EQU 13568
E_MODRM     EQU 01h            ; entry bits
E_REG01     EQU 10h
E_VALID     EQU 20h
E_NOIMM     EQU 40h            ; length bytes that are not an immediate operand
; prefix state bits in r9d
S_66        EQU 01h            ; operand-size prefix seen
S_67        EQU 02h            ; address-size prefix seen
S_REXW      EQU 04h            ; the REX in force has W=1
S_SIMD      EQU 08h            ; 66, F0, F2 or F3 seen (not allowed before VEX/EVEX/XOP)
S_REX       EQU 10h            ; a REX is in force
S_REP       EQU 300h           ; bits 8-9: 2 = F3 last, 3 = F2 last
; bits 16-23 of r9d: offset of the RIP disp32 (0 = none)
; bits 24-31 of r9d: immediate size in bytes (set in step 4b, 0 = none)

EXTERN qs_x86_tab:BYTE

; ---- register plan ---------------------------------------------------------
;   rcx  job (kept)              r8   p = job.p + job.pos (instruction start)
;   r10  i = next byte to read   r11  n = bytes we may read (<= 15)
;   r9d  prefix state (S_* bits, disp offset in bits 16-23, imm size in bits 24-31)
;   esi  table base, then the table entry; later the branch size
;   edi  map: 0 = one-byte map, 1 = 0F map, 2 = any other map
;   ebx  bits 0-7 opcode, bits 8-10 ModRM.reg
;   edx  immediate offset (after step 4); scratch before
;   rax  scratch
; rbx, rsi, rdi are non-volatile (Windows x64 ABI): saved in the prologue, with
; .pushreg so Windows can unwind through this frame.

; NEED k: jump to fail_past unless k more bytes fit at i (k <= n - i). Uses rax.
NEED MACRO k
    mov     rax, r11
    sub     rax, r10
    cmp     rax, k
    jb      fail_past
ENDM

.code
qs_x86_decode_asm PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    .endprolog

    xor     eax, eax                ; outputs start (and stay, on failure) zero
    mov     qword ptr [rcx].QS_X86_JOB.x_ilen, rax  ; bytes +24..+31
    mov     qword ptr [rcx].QS_X86_JOB.x_disp, rax  ; bytes +32..+39

    ; ---- window: pos < len, n = min(len - pos, 15) ----------------------------
    mov     rax, [rcx].QS_X86_JOB.x_len
    mov     rdx, [rcx].QS_X86_JOB.x_pos
    cmp     rdx, rax
    jae     ret_end                 ; nothing left to decode
    sub     rax, rdx                ; left = len - pos >= 1
    mov     r11d, 15
    cmp     rax, r11
    cmovb   r11, rax                ; n = min(left, 15)
    mov     r8, [rcx].QS_X86_JOB.x_p
    add     r8, rdx                 ; r8 = instruction start
    xor     r10d, r10d              ; i = 0
    xor     r9d, r9d                ; no prefixes yet

    ; ---- 1. prefixes -----------------------------------------------------------
prefix_loop:
    cmp     r10, r11
    jae     fail_past               ; only prefixes in the window
    movzx   eax, byte ptr [r8 + r10]
    cmp     al, 66h
    je      pfx_66
    cmp     al, 67h
    je      pfx_67
    cmp     al, 0F3h
    je      pfx_f3
    cmp     al, 0F2h
    je      pfx_f2
    cmp     al, 0F0h
    je      pfx_lock
    cmp     al, 26h                 ; segment prefixes: 26 2E 36 3E 64 65
    je      pfx_next
    cmp     al, 2Eh
    je      pfx_next
    cmp     al, 36h
    je      pfx_next
    cmp     al, 3Eh
    je      pfx_next
    cmp     al, 64h
    je      pfx_next
    cmp     al, 65h
    je      pfx_next
    mov     edx, eax                ; REX = 40h..4Fh: high nibble 4
    and     edx, 0F0h
    cmp     edx, 40h
    jne     prefixes_done
    and     r9d, NOT (S_REX OR S_REXW)   ; only the last REX counts
    or      r9d, S_REX
    test    al, 08h                 ; REX.W
    jz      @F
    or      r9d, S_REXW
@@: inc     r10
    jmp     prefix_loop
pfx_66:
    or      r9d, S_66 OR S_SIMD
    jmp     pfx_next
pfx_67:
    or      r9d, S_67
    jmp     pfx_next
pfx_f3:
    and     r9d, NOT S_REP
    or      r9d, 200h OR S_SIMD     ; F3 is now the last REP prefix
    jmp     pfx_next
pfx_f2:
    or      r9d, 300h OR S_SIMD     ; F2 is now the last REP prefix
    jmp     pfx_next
pfx_lock:
    or      r9d, S_SIMD
pfx_next:
    and     r9d, NOT (S_REX OR S_REXW)   ; a legacy prefix after a REX cancels it
    inc     r10
    jmp     prefix_loop

    ; ---- 2. opcode map (al = p[i], i < n) --------------------------------------
prefixes_done:
    mov     esi, r9d                ; mandatory prefix mp: F3 -> 2, F2 -> 3,
    shr     esi, 8                  ;   else 66 -> 1, else 0
    and     esi, 3
    jnz     @F
    mov     esi, r9d
    and     esi, S_66
@@: shl     esi, 8                  ; esi = mp * 256 (row inside a legacy map)
    cmp     al, 0Fh
    je      esc_0f
    cmp     al, 0C5h
    je      esc_vex2
    cmp     al, 0C4h
    je      esc_vex3
    cmp     al, 62h
    je      esc_evex
    cmp     al, 8Fh
    je      maybe_xop
map0:
    xor     esi, esi                ; one-byte map: base 0
    xor     edi, edi
    jmp     opcode

esc_0f:
    inc     r10
    cmp     r10, r11
    jae     fail_past
    movzx   eax, byte ptr [r8 + r10]
    cmp     al, 38h
    je      esc_38
    cmp     al, 3Ah
    je      esc_3a
    add     esi, T_LEG1             ; 0F xx
    mov     edi, 1
    jmp     opcode
esc_38:
    add     esi, T_LEG2             ; 0F 38 xx
    jmp     esc_3byte
esc_3a:
    add     esi, T_LEG3             ; 0F 3A xx
esc_3byte:
    mov     edi, 2
    inc     r10
    cmp     r10, r11
    jae     fail_past
    jmp     opcode

maybe_xop:                          ; 8F is XOP only if the next byte's map field >= 8
    lea     rdx, [r10 + 1]
    cmp     rdx, r11
    jae     map0                    ; no next byte: plain 8F (POP r/m)
    movzx   edx, byte ptr [r8 + r10 + 1]
    and     edx, 1Fh
    cmp     edx, 8
    jb      map0
    test    r9d, S_SIMD OR S_REX    ; no 66/F0/F2/F3/REX before XOP
    jnz     fail_invalid
    NEED    4                       ; 3 prefix bytes + the opcode
    cmp     edx, 10                 ; maps 8..10
    ja      fail_invalid
    test    byte ptr [r8 + r10 + 2], 3   ; pp must be 0
    jnz     fail_invalid
    shl     edx, 8
    lea     esi, [rdx + T_XOP - 8 * 256]
    add     r10, 3
    mov     edi, 2
    jmp     opcode

esc_vex2:                               ; C5 [R vvvv L pp]: map 1
    test    r9d, S_SIMD OR S_REX
    jnz     fail_invalid
    NEED    3
    movzx   eax, byte ptr [r8 + r10 + 1]
    and     eax, 3                  ; pp
    shl     eax, 8
    lea     esi, [rax + T_VEX]
    add     r10, 2
    mov     edi, 2
    jmp     opcode

esc_vex3:                               ; C4 [RXB mmmmm] [W vvvv L pp]
    test    r9d, S_SIMD OR S_REX
    jnz     fail_invalid
    NEED    4
    movzx   edx, byte ptr [r8 + r10 + 1]
    and     edx, 1Fh                ; map
    cmp     edx, 1
    jb      fail_invalid
    cmp     edx, 3
    ja      fail_invalid
    movzx   eax, byte ptr [r8 + r10 + 2]
    and     eax, 3                  ; pp
    lea     edx, [rdx * 4 - 4]
    add     edx, eax                ; (map - 1) * 4 + pp
    shl     edx, 8
    lea     esi, [rdx + T_VEX]
    add     r10, 3
    mov     edi, 2
    jmp     opcode

esc_evex:                               ; 62 [RXBR' 0 mmm] [W vvvv 1 pp] [z L'L b V' aaa]
    test    r9d, S_SIMD OR S_REX
    jnz     fail_invalid
    NEED    5
    movzx   edx, byte ptr [r8 + r10 + 1]
    test    dl, 08h                 ; must be 0
    jnz     fail_invalid
    and     edx, 7                  ; map 1..7
    jz      fail_invalid
    movzx   eax, byte ptr [r8 + r10 + 2]
    test    al, 04h                 ; must be 1
    jz      fail_invalid
    and     eax, 3                  ; pp
    lea     edx, [rdx * 4 - 4]
    add     edx, eax
    shl     edx, 8
    lea     esi, [rdx + T_EVEX]
    add     r10, 4
    mov     edi, 2
    ; fall through to opcode

    ; ---- 3. table entry (p[i] is the opcode, i < n) ----------------------------
opcode:
    movzx   ebx, byte ptr [r8 + r10]    ; ebx = opcode
    add     esi, ebx
    lea     rdx, qs_x86_tab
    movzx   esi, byte ptr [rdx + rsi]   ; esi = entry
    test    esi, E_VALID
    jz      fail_invalid
    inc     r10

    ; ---- 4a. ModRM, SIB, displacement --------------------------------------------
    test    esi, E_MODRM
    jz      modrm_done
    cmp     r10, r11
    jae     fail_past
    movzx   eax, byte ptr [r8 + r10]    ; ModRM = mod(2) reg(3) rm(3)
    inc     r10
    mov     edx, eax
    and     edx, 38h
    shl     edx, 5                  ; reg -> bits 8-10 of ebx
    or      ebx, edx
    mov     edx, eax
    shr     edx, 6                  ; edx = mod
    cmp     edx, 3
    je      modrm_done              ; register operand: no SIB, no displacement
    and     eax, 7                  ; eax = rm
    cmp     eax, 4
    jne     no_sib
    cmp     r10, r11                ; rm = 100: a SIB byte follows
    jae     fail_past
    movzx   eax, byte ptr [r8 + r10]
    inc     r10
    and     eax, 7                  ; SIB.base
    test    edx, edx
    jnz     disp_by_mod
    cmp     eax, 5                  ; mod 00 + base 101: disp32, no base
    jne     modrm_done
    jmp     disp32
no_sib:
    test    edx, edx
    jnz     disp_by_mod
    cmp     eax, 5                  ; mod 00 + rm 101: [rip + disp32]
    jne     modrm_done
    mov     eax, r10d
    shl     eax, 16
    or      r9d, eax                ; remember where the disp32 starts
    jmp     disp32
disp_by_mod:
    cmp     edx, 1
    jne     disp32                  ; mod 10: disp32
    NEED    1                       ; mod 01: disp8
    inc     r10
    jmp     modrm_done
disp32:
    NEED    4
    add     r10, 4
modrm_done:

    ; ---- 4b. immediate ------------------------------------------------------------
    xor     eax, eax                ; eax = immediate size
    test    esi, E_REG01            ; F6/F7: only TEST (reg 0/1) has an immediate
    jz      @F
    test    ebx, 600h               ; reg >= 2?
    jnz     imm_have
@@: mov     edx, esi
    shr     edx, 1
    and     edx, 7                  ; immediate class
    cmp     edx, 1
    je      imm_1
    cmp     edx, 2
    je      imm_2
    cmp     edx, 3
    je      imm_z
    cmp     edx, 4
    je      imm_v
    cmp     edx, 5
    je      imm_3
    cmp     edx, 6
    je      imm_moffs
    cmp     edx, 7
    je      imm_4
    jmp     imm_have                ; class 0: none
imm_1:
    mov     eax, 1
    jmp     imm_have
imm_2:
    mov     eax, 2
    jmp     imm_have
imm_3:
    mov     eax, 3
    jmp     imm_have
imm_z:                              ; 2 with 66 and no REX.W, else 4
    mov     eax, 4
    test    r9d, S_REXW
    jnz     imm_have
    test    r9d, S_66
    jz      imm_have
    mov     eax, 2
    jmp     imm_have
imm_v:                              ; 8 with REX.W, else 2 with 66, else 4
    mov     eax, 8
    test    r9d, S_REXW
    jnz     imm_have
    mov     eax, 4
    test    r9d, S_66
    jz      imm_have
    mov     eax, 2
    jmp     imm_have
imm_moffs:                          ; 4 with 67, else 8
    mov     eax, 8
    test    r9d, S_67
    jz      imm_have
    mov     eax, 4
    jmp     imm_have
imm_4:
    mov     eax, 4
imm_have:
    mov     rdx, r11
    sub     rdx, r10
    cmp     rdx, rax
    jb      fail_past               ; immediate does not fit
    mov     edx, r10d               ; edx = immediate offset
    add     r10, rax                ; r10 = instruction length
    test    esi, E_NOIMM            ; esi = table entry: bytes that are not an operand
    jnz     @F                      ; (moffs address, 3DNow! suffix, MOV CRn/DRn): none reported
    shl     eax, 24
    or      r9d, eax                ; remember the immediate size (bits 24-31)
@@:

    ; ---- 5. control flow (bl = opcode, ebx bits 8-10 = ModRM.reg) -------------------
    xor     eax, eax                ; eax = kind
    xor     esi, esi                ; esi = branch displacement size
    cmp     edi, 1
    je      flow_0f
    test    edi, edi
    jnz     flow_done               ; VEX/EVEX/XOP, 0F38, 0F3A: no flow change
    cmp     bl, 70h                 ; 70-7F Jcc rel8
    jb      @F
    cmp     bl, 7Fh
    jbe     jcc8
@@: cmp     bl, 0E0h                ; E0-E3 LOOPNE/LOOPE/LOOP/JrCXZ rel8
    jb      @F
    cmp     bl, 0E3h
    jbe     jcc8
@@: cmp     bl, 0EBh
    je      jmp8
    cmp     bl, 0E9h
    je      jmp32
    cmp     bl, 0E8h
    je      call32
    cmp     bl, 0C3h                ; RET
    je      is_ret
    cmp     bl, 0C2h                ; RET imm16
    je      is_ret
    cmp     bl, 0CBh                ; RETF
    je      is_ret
    cmp     bl, 0CAh                ; RETF imm16
    je      is_ret
    cmp     bl, 0CFh                ; IRET
    je      is_ret
    cmp     bl, 0CCh                ; INT3
    je      is_stop
    cmp     bl, 0F4h                ; HLT
    je      is_stop
    cmp     bl, 0FFh                ; FF /2 /3 call, /4 /5 jmp (indirect)
    jne     flow_done
    mov     edx, ebx                ; FF has no branch displacement, so edx is free
    shr     edx, 8
    and     edx, 7                  ; ModRM.reg
    mov     eax, K_CALLIND
    cmp     edx, 2
    je      flow_done
    cmp     edx, 3
    je      flow_done
    mov     eax, K_JMPIND
    cmp     edx, 4
    je      flow_done
    cmp     edx, 5
    je      flow_done
    xor     eax, eax                ; FF /0 /1 /6: INC, DEC, PUSH
    jmp     flow_done
flow_0f:
    cmp     bl, 80h                 ; 0F 80-8F Jcc rel32
    jb      @F
    cmp     bl, 8Fh
    jbe     jcc32
@@: cmp     bl, 0Bh                 ; UD2
    je      is_stop
    cmp     bl, 0B9h                ; UD1
    je      is_stop
    cmp     bl, 0FFh                ; UD0
    je      is_stop
    jmp     flow_done
jcc8:
    mov     eax, K_JCC
    mov     esi, 1
    jmp     flow_done
jcc32:
    mov     eax, K_JCC
    mov     esi, 4
    jmp     flow_done
jmp8:
    mov     eax, K_JMP
    mov     esi, 1
    jmp     flow_done
jmp32:
    mov     eax, K_JMP
    mov     esi, 4
    jmp     flow_done
call32:
    mov     eax, K_CALL
    mov     esi, 4
    jmp     flow_done
is_ret:
    mov     eax, K_RET
    jmp     flow_done
is_stop:
    mov     eax, K_STOP
flow_done:

    ; ---- write the results ------------------------------------------------------------
    mov     [rcx].QS_X86_JOB.x_ilen, r10b
    mov     [rcx].QS_X86_JOB.x_kind, al
    mov     eax, r9d
    shr     eax, 16
    and     eax, 0FFh               ; disp32 offset, 0 if none
    jz      no_rip
    mov     [rcx].QS_X86_JOB.x_dispoff, al
    mov     byte ptr [rcx].QS_X86_JOB.x_flags, 1
    mov     eax, dword ptr [r8 + rax]    ; inside the instruction: offset + 4 <= length
    mov     [rcx].QS_X86_JOB.x_disp, eax
no_rip:
    mov     eax, r9d
    shr     eax, 24                 ; immediate size, 0 if none
    jz      no_imm
    mov     [rcx].QS_X86_JOB.x_immsize, al
    mov     [rcx].QS_X86_JOB.x_immoff, dl
no_imm:
    test    esi, esi
    jz      no_rel
    mov     [rcx].QS_X86_JOB.x_relsize, sil
    mov     [rcx].QS_X86_JOB.x_reloff, dl
    cmp     esi, 1
    jne     rel32
    movsx   eax, byte ptr [r8 + rdx]     ; rel8, sign-extended
    jmp     rel_store
rel32:
    mov     eax, dword ptr [r8 + rdx]
rel_store:
    mov     [rcx].QS_X86_JOB.x_rel, eax
no_rel:
    xor     eax, eax                ; QS_X86_OK
    jmp     done

ret_end:
    mov     eax, X_END
    jmp     done
fail_invalid:
    mov     eax, X_INVALID
    jmp     done
fail_past:                          ; out of bytes: buffer end or 15-byte limit?
    mov     rax, [rcx].QS_X86_JOB.x_len
    sub     rax, [rcx].QS_X86_JOB.x_pos
    cmp     rax, 15
    mov     eax, X_TRUNC
    jb      done                    ; fewer than 15 bytes were left: the buffer ended
    mov     eax, X_TOOLONG
done:
    pop     rdi
    pop     rsi
    pop     rbx
    ret
qs_x86_decode_asm ENDP
END
