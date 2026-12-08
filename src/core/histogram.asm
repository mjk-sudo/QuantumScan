; =============================================================================
; histogram.asm - byte histogram for entropy, MASM x64 (ml64.exe)
;
; void qs_byte_histogram_asm(const uint8_t *p, uint64_t n, uint64_t hist[256]);
;   rcx = p, rdx = n, r8 = hist                       (Windows x64 ABI)
;
; Sets hist[b] = number of bytes in p[0..n) equal to b.  The entropy formula
; (pe_packing.c, qs_entropy_milli) then uses these 256 counts.  Counting is the
; part that touches every byte of a section, so it is the part done here; the
; 256 log2 terms stay in C so the result is bit-identical to the reviewed C code.
;
; Memory safety: reads only p[0 .. n-1]; writes only hist[0 .. 255].
;
; Leaf function: no calls, no stack use, only volatile registers
; (rax, rcx, rdx, r8-r10), so it needs no prologue and no unwind data.
; =============================================================================

.code

qs_byte_histogram_asm PROC
    ; ---- step 1: hist[0..255] = 0 -------------------------------------------
    xor     eax, eax
    mov     r9d, 256                        ; r9 = counters left to clear
clear_loop:
    mov     qword ptr [r8 + r9*8 - 8], rax  ; hist[r9-1] = 0
    dec     r9
    jnz     clear_loop

    ; ---- step 2: count, 4 bytes per iteration --------------------------------
    ; r9 = i (index), r10 = n rounded down to a multiple of 4
    xor     r9d, r9d
    mov     r10, rdx
    and     r10, -4
quad_loop:
    cmp     r9, r10
    jae     tail_loop                       ; fewer than 4 bytes left
    movzx   eax, byte ptr [rcx + r9]        ; b = p[i]
    inc     qword ptr [r8 + rax*8]          ; hist[b]++
    movzx   eax, byte ptr [rcx + r9 + 1]
    inc     qword ptr [r8 + rax*8]
    movzx   eax, byte ptr [rcx + r9 + 2]
    inc     qword ptr [r8 + rax*8]
    movzx   eax, byte ptr [rcx + r9 + 3]
    inc     qword ptr [r8 + rax*8]
    add     r9, 4
    jmp     quad_loop

    ; ---- step 3: the last 0..3 bytes, one at a time --------------------------
tail_loop:
    cmp     r9, rdx
    jae     done
    movzx   eax, byte ptr [rcx + r9]
    inc     qword ptr [r8 + rax*8]
    inc     r9
    jmp     tail_loop

done:
    ret
qs_byte_histogram_asm ENDP

END
