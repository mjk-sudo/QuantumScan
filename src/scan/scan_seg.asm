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
; Speed: before the loops the kernel builds a 256-bit "first byte" bitmap on
; the stack, one bit per byte value that starts at least one pattern.  At each
; offset ONE bit test decides whether any pattern can start there; most offsets
; fail it and skip the whole pattern loop.  The result is unchanged: a pattern
; can only match where its first byte is, and the bitmap holds every first byte.
; (Release build, 39-pattern DB, 21 MB of System32 DLLs: see docs/m2_log.md.)
; With hundreds of patterns most byte values start one, so the driver also passes
; a table of the first TWO bytes (job.pairs, 65536 bits, SPEC D90).  Where a second
; byte exists the kernel tests that table; at the last byte of the input, or
; without a table, it uses the first-byte bitmap.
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

QS_SEG_JOB STRUCT              ; 72 bytes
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
    j_pairs   QWORD ?          ; +64 const uint64_t *pairs (1024 QWORDs) or 0
QS_SEG_JOB ENDS

; ---- register plan (all inside the procedure) --------------------------------
;   rcx  job pointer (argument 1, kept for the whole call)
;   r8   input base            r9   len (whole input)
;   r10  pos (current offset)  r11  seg_hi
;   rbx  current pattern       r12d patterns left in the inner loop
;   r13  pattern bytes         r14  pattern length
;   r15d total matches         esi  cap        rdi  out base
;   rbp  two-byte table (0 = none)
;   rax, rdx  scratch
;   [rsp .. rsp+31]  first-byte bitmap: bit b set <=> some pattern starts with b
; rbx, rbp, rsi, rdi, r12-r15 are non-volatile in the Windows x64 ABI, so they are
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
    push    rbp
    .pushreg rbp
    sub     rsp, 32                         ; 32 bytes = 256 bits for the bitmap
    .allocstack 32
    .endprolog

    ; load the job fields we need into registers
    mov     r8,  [rcx].QS_SEG_JOB.j_input
    mov     r9,  [rcx].QS_SEG_JOB.j_len
    mov     r10, [rcx].QS_SEG_JOB.j_lo
    mov     r11, [rcx].QS_SEG_JOB.j_hi
    mov     rdi, [rcx].QS_SEG_JOB.j_out
    mov     esi, [rcx].QS_SEG_JOB.j_cap
    mov     rbp, [rcx].QS_SEG_JOB.j_pairs
    xor     r15d, r15d                      ; total = 0

; ---- build the first-byte bitmap (4 QWORDs at [rsp]) ---------------------------
    xor     eax, eax
    mov     [rsp], rax                      ; clear all 256 bits
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax
    mov     rbx, [rcx].QS_SEG_JOB.j_pats
    mov     r12d, [rcx].QS_SEG_JOB.j_npats
bm_loop:
    test    r12d, r12d
    jz      bm_done
    mov     r13, [rbx].QS_PATTERN.p_bytes
    movzx   eax, byte ptr [r13]             ; first byte b (p.len >= 1, so it exists)
    mov     edx, eax
    shr     edx, 6                          ; which QWORD: b / 64
    mov     r14, [rsp + rdx*8]
    bts     r14, rax                        ; set bit b mod 64 (BTS on a register uses the count mod 64)
    mov     [rsp + rdx*8], r14
    add     rbx, SIZEOF QS_PATTERN
    dec     r12d
    jmp     bm_loop
bm_done:

; ---- outer loop: every start offset in the segment ---------------------------
pos_loop:
    cmp     r10, r11
    jae     finished                        ; pos >= seg_hi: segment done

    ; filter on two bytes, when there is a table and input[pos + 1] exists
    test    rbp, rbp
    jz      one_byte
    lea     rax, [r10 + 1]
    cmp     rax, r9
    jae     one_byte                        ; pos is the last byte of the input
    movzx   eax, word ptr [r8 + r10]        ; w = input[pos] | input[pos+1] << 8
    mov     edx, eax
    shr     edx, 6                          ; which QWORD: w / 64  (< 1024)
    mov     rdx, [rbp + rdx*8]
    bt      rdx, rax                        ; CF = bit (w mod 64)
    jnc     next_pos                        ; no pattern starts with these two bytes
    jmp     try_all
one_byte:

    ; filter: can any pattern start with input[pos]?  One bit test.
    movzx   eax, byte ptr [r8 + r10]        ; b = input[pos]  (pos < seg_hi <= len)
    mov     edx, eax
    shr     edx, 6
    mov     rdx, [rsp + rdx*8]              ; the QWORD that holds bit b
    bt      rdx, rax                        ; CF = bit (b mod 64)
    jnc     next_pos                        ; no pattern starts with b: skip all patterns

try_all:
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

    ; epilogue: free the bitmap, restore non-volatile registers in reverse order
    add     rsp, 32
    pop     rbp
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
