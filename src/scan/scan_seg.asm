; =============================================================================
; scan_seg.asm - QuantumScan byte-pattern scanner kernel, MASM x64 (ml64.exe)
;
; uint32_t qs_scan_seg_asm(qs_seg_job *job);            (Windows x64 ABI)
;
; Scans ONE segment of the input: for every start offset pos in [seg_lo, seg_hi)
; and every pattern p (in the db's id order), it records a match when
;     pos + p.len <= len   and   input[pos .. pos+p.len) == p.bytes[0 .. p.len)
; Matches are written in (offset, id) order - the outer loop walks offsets, the
; inner loop walks patterns sorted by id - which is exactly the output order the
; scanner ABI promises (SPEC §6).
;
; The kernel never writes more than job.cap matches, but it keeps COUNTING past
; that point and returns the full count in job.total.  The C driver (scan.c)
; uses the count to decide between "the whole segment fits", QS_OUTPUT_FULL and
; QS_ERR_OUT_CAP; segments are all-or-nothing, so the cursor only ever stops on a
; segment boundary.
;
; Memory safety (input is hostile, SPEC §5): the only input reads are
; input[pos + j] with pos + p.len <= len and j < p.len, so no read can go past
; the end of the input buffer.  Pattern reads stay inside p.bytes[0 .. p.len).
; Output writes only happen while total < cap.  tests/unit/test_scan.c checks
; this with guard pages placed directly before and after the input.
;
; This is the product path (QS_IMPL_SCALAR_ASM).  qs_scan_seg_c in scan.c is
; its C twin; the tests require both to give identical results on random and
; hand-made inputs, and compare both with a third, naive matcher.
; =============================================================================

; ---- shared data layouts: must match include/qs/scan.h -----------------------
; (scan.c has static_asserts on every C offset listed here.)

QS_PATTERN STRUCT              ; 16 bytes
    p_bytes   QWORD ?          ; +0  const uint8_t *bytes
    p_len     DWORD ?          ; +8  uint32_t len   (1 .. 4096)
    p_id      DWORD ?          ; +12 uint32_t id
QS_PATTERN ENDS

QS_MATCH STRUCT                ; 16 bytes
    m_offset  QWORD ?          ; +0  uint64_t offset
    m_id      DWORD ?          ; +8  uint32_t id
    m_len     DWORD ?          ; +12 uint32_t len
QS_MATCH ENDS

QS_SEG_JOB STRUCT              ; 64 bytes
    j_input   QWORD ?          ; +0  const uint8_t *input
    j_len     QWORD ?          ; +8  uint64_t len      (whole input)
    j_lo      QWORD ?          ; +16 uint64_t seg_lo
    j_hi      QWORD ?          ; +24 uint64_t seg_hi   (seg_lo < seg_hi <= len)
    j_pats    QWORD ?          ; +32 const qs_pattern *pats
    j_out     QWORD ?          ; +40 qs_match *out
    j_npats   DWORD ?          ; +48 uint32_t npats
    j_cap     DWORD ?          ; +52 uint32_t cap      (slots available in out)
    j_total   DWORD ?          ; +56 uint32_t total    (result)
    j_pad     DWORD ?          ; +60
QS_SEG_JOB ENDS

; ---- register plan (all inside the procedure) --------------------------------
;   rcx  job pointer (argument 1, kept for the whole call)
;   r8   input base            r9   len (whole input)
;   r10  pos (current offset)  r11  seg_hi
;   rbx  current pattern       r12d patterns left in the inner loop
;   r13  pattern bytes         r14  pattern length
;   r15d total matches         esi  cap        rdi  out base
;   rax, rdx  scratch
; rbx, rsi, rdi, r12-r15 are non-volatile in the Windows x64 ABI, so they are
; saved in the prologue; the FRAME / .pushreg directives emit the unwind data
; Windows needs to walk this frame during exception handling.

.code

qs_scan_seg_asm PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    .endprolog

    ; load the job fields we need into registers
    mov     r8,  [rcx].QS_SEG_JOB.j_input
    mov     r9,  [rcx].QS_SEG_JOB.j_len
    mov     r10, [rcx].QS_SEG_JOB.j_lo
    mov     r11, [rcx].QS_SEG_JOB.j_hi
    mov     rdi, [rcx].QS_SEG_JOB.j_out
    mov     esi, [rcx].QS_SEG_JOB.j_cap
    xor     r15d, r15d                      ; total = 0

; ---- outer loop: every start offset in the segment ---------------------------
pos_loop:
    cmp     r10, r11
    jae     finished                        ; pos >= seg_hi: segment done
    mov     rbx, [rcx].QS_SEG_JOB.j_pats    ; restart at the first pattern
    mov     r12d, [rcx].QS_SEG_JOB.j_npats

; ---- inner loop: every pattern, in id order ----------------------------------
pat_loop:
    test    r12d, r12d
    jz      next_pos                        ; no patterns left at this offset
    mov     r13, [rbx].QS_PATTERN.p_bytes
    mov     r14d, [rbx].QS_PATTERN.p_len    ; writing r14d zero-extends into r14

    ; bounds: the whole pattern must fit before the end of the input.
    ; pos < len <= 2^64 - 1 and p.len <= 4096, so pos + p.len cannot wrap.
    lea     rax, [r10 + r14]
    cmp     rax, r9
    ja      next_pat                        ; pos + p.len > len: cannot match here

    ; quick reject on the first byte (most positions fail here)
    movzx   eax, byte ptr [r8 + r10]
    cmp     al, byte ptr [r13]
    jne     next_pat

    ; compare the remaining bytes 1 .. p.len-1
    mov     eax, 1                          ; j = 1 (rax: upper half cleared)
cmp_loop:
    cmp     rax, r14
    jae     found                           ; all p.len bytes equal
    lea     rdx, [r10 + rax]                ; input index pos + j  (< len, see above)
    movzx   edx, byte ptr [r8 + rdx]
    cmp     dl, byte ptr [r13 + rax]
    jne     next_pat                        ; mismatch
    inc     rax
    jmp     cmp_loop

found:
    cmp     r15d, esi
    jae     count_only                      ; output full: count, do not write
    mov     edx, r15d                       ; rdx = total (zero-extended)
    shl     rdx, 4                          ; * SIZEOF QS_MATCH (16)
    add     rdx, rdi                        ; rdx = &out[total]
    mov     [rdx].QS_MATCH.m_offset, r10
    mov     eax, [rbx].QS_PATTERN.p_id
    mov     [rdx].QS_MATCH.m_id, eax
    mov     [rdx].QS_MATCH.m_len, r14d
count_only:
    inc     r15d                            ; total++

next_pat:
    add     rbx, SIZEOF QS_PATTERN          ; next pattern
    dec     r12d
    jmp     pat_loop

next_pos:
    inc     r10                             ; next start offset
    jmp     pos_loop

finished:
    mov     [rcx].QS_SEG_JOB.j_total, r15d
    mov     eax, r15d                       ; return value: total

    ; epilogue: restore non-volatile registers in reverse order
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
qs_scan_seg_asm ENDP

END
