; =============================================================================
; textrun.asm - find the next run of text units, MASM x64 (ml64.exe)
;
; uint32_t qs_next_run_asm(qs_run_job *job);          rcx = job
;
; Used by string extraction (strings.c).  Starting at job.pos and moving in
; steps of job.step (1 = ANSI bytes, 2 = UTF-16LE units), it skips non-text
; units, records the first text unit in job.lo, then walks the maximal run and
; records the offset just after it in job.hi.  Returns 1 if a run was found,
; 0 if no text unit is left.
;
; Text unit (policy, docs/sources.md §9):
;   ANSI:      byte 09h, or 20h..7Eh
;   UTF-16LE:  low byte 09h or 20h..7Eh, and high byte 00h
;
; Memory safety: before every read of p[i] (and p[i+1] for UTF-16) the
; FITS_OR_JUMP macro checks i < len and len - i >= step, so the read stays
; inside p[0 .. len-1].  i only grows, and i + step cannot wrap because i < len.
;
; Leaf function: only volatile registers (rax, rcx, r8-r11), no stack use.
; =============================================================================

QS_RUN_JOB STRUCT                  ; must match include/qs/kernels.h (48 bytes)
    r_p     QWORD ?                ; +0  const uint8_t *p
    r_len   QWORD ?                ; +8  uint64_t len
    r_pos   QWORD ?                ; +16 uint64_t pos
    r_lo    QWORD ?                ; +24 uint64_t lo   (out)
    r_hi    QWORD ?                ; +32 uint64_t hi   (out)
    r_step  DWORD ?                ; +40 uint32_t step (1 or 2)
    r_pad   DWORD ?                ; +44
QS_RUN_JOB ENDS

; registers:  r8 = p   r9 = len   r10 = i (current offset)   r11 = step
;             rax = scratch

; ---- FITS_OR_JUMP: jump to `outside` unless a whole unit fits at i ----------
FITS_OR_JUMP MACRO outside
    cmp     r10, r9
    jae     outside                 ; i >= len
    mov     rax, r9
    sub     rax, r10                ; rax = len - i  (>= 1)
    cmp     rax, r11
    jb      outside                 ; fewer than `step` bytes left
ENDM

; ---- TEXT_OR_JUMP: jump to `notext` unless the unit at i is a text unit ------
; Uses the classic range trick: (c - 20h) <= 5Eh (unsigned) <=> 20h <= c <= 7Eh.
TEXT_OR_JUMP MACRO notext
    LOCAL is_text, low_byte
    movzx   eax, byte ptr [r8 + r10]        ; low (or only) byte
    cmp     r11d, 2
    jne     low_byte
    cmp     byte ptr [r8 + r10 + 1], 0      ; UTF-16LE: high byte must be 0
    jne     notext
low_byte:
    cmp     al, 09h                         ; tab is text
    je      is_text
    sub     al, 20h
    cmp     al, 5Eh
    ja      notext                          ; outside 20h..7Eh
is_text:
ENDM

.code

qs_next_run_asm PROC
    mov     r8,  [rcx].QS_RUN_JOB.r_p
    mov     r9,  [rcx].QS_RUN_JOB.r_len
    mov     r10, [rcx].QS_RUN_JOB.r_pos
    mov     r11d, [rcx].QS_RUN_JOB.r_step   ; zero-extends into r11

    ; ---- phase 1: skip units that are not text -------------------------------
skip_loop:
    FITS_OR_JUMP not_found
    TEXT_OR_JUMP skip_next
    jmp     run_start                       ; text unit found at i
skip_next:
    add     r10, r11
    jmp     skip_loop

    ; ---- phase 2: walk the run ----------------------------------------------
run_start:
    mov     [rcx].QS_RUN_JOB.r_lo, r10
run_loop:
    add     r10, r11                        ; next unit
    FITS_OR_JUMP run_end
    TEXT_OR_JUMP run_end
    jmp     run_loop
run_end:
    mov     [rcx].QS_RUN_JOB.r_hi, r10
    mov     eax, 1
    ret

not_found:
    xor     eax, eax
    ret
qs_next_run_asm ENDP

END
