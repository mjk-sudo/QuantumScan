; =============================================================================
; der_header.asm - decode one DER TLV header, MASM x64 (ml64.exe)
;
; uint32_t qs_der_header_asm(qs_der_job *job);         rcx = job
;
; DER data is a chain of Tag-Length-Value triplets.  This routine reads the
; Tag byte and the Length bytes at job.pos, checks that the Value fits inside
; job.p[0 .. job.len-1], and writes:
;     job.tag        the tag byte
;     job.flags      CONSTRUCTED / LONG_FORM / NONMINIMAL (see below)
;     job.value_off  offset of the first value byte
;     job.value_len  number of value bytes
; It returns 0 (QS_DER_OK) or one of the error codes below.  The tree walker
; (der.c) calls it once per element.  The C twin qs_der_header_c is the
; test oracle: both must give the same answer for every input.
;
; Encoding facts used (docs/sources.md S13, Microsoft "About Encoded Tag
; Bytes" / "About Encoded Length and Value Bytes"):
;   tag byte : bits 7-6 class, bit 5 = constructed, bits 4-0 = tag number
;   length   : bit 7 clear -> this byte IS the length (0..127)  "short form"
;              bit 7 set   -> bits 6-0 = how many length bytes follow,
;                             big-endian                          "long form"
; Our policies (include/qs/der.h):
;   tag number bits 11111 (multi-byte tag)  -> refused, HIGH_TAG
;   long form with 0 length bytes (80h)     -> refused, NO_LEN_BYTES
;   long form with more than 4 length bytes -> refused, LEN_TOO_LONG
;   long form that was not needed (value < 128) or starts with a 00h byte
;                                           -> accepted, flag NONMINIMAL
;
; Memory safety: every byte read is at an offset i with i < len, checked just
; before the read.  Offsets only grow and never pass len, so no add can wrap.
;
; Leaf function: only volatile registers (rax, rcx, rdx, r8-r11), no stack
; use, no calls, so no unwind information (PROC FRAME) is needed.
; =============================================================================

QS_DER_JOB STRUCT                  ; must match include/qs/der.h (48 bytes)
    d_p      QWORD ?               ; +0  const uint8_t *p
    d_len    QWORD ?               ; +8  uint64_t len
    d_pos    QWORD ?               ; +16 uint64_t pos        (in)
    d_voff   QWORD ?               ; +24 uint64_t value_off  (out)
    d_vlen   QWORD ?               ; +32 uint64_t value_len  (out)
    d_tag    DWORD ?               ; +40 uint32_t tag        (out)
    d_flags  DWORD ?               ; +44 uint32_t flags      (out)
QS_DER_JOB ENDS

; result codes (include/qs/der.h)
DER_OK              EQU 0
DER_END             EQU 1
DER_TRUNCATED       EQU 2
DER_HIGH_TAG        EQU 3
DER_NO_LEN_BYTES    EQU 4
DER_LEN_TOO_LONG    EQU 5
DER_VALUE_PAST_END  EQU 6
DER_BAD_POS         EQU 7

; flag bits (include/qs/der.h)
F_CONSTRUCTED       EQU 1
F_LONG_FORM         EQU 2
F_NONMINIMAL        EQU 4

; registers:  rcx = job           r8  = p (buffer)     r9 = len
;             r10 = i (offset)    r11d = flags
;             rax = value length  edx = scratch / count of length bytes

.code

qs_der_header_asm PROC
    mov     r8,  [rcx].QS_DER_JOB.d_p
    mov     r9,  [rcx].QS_DER_JOB.d_len
    mov     r10, [rcx].QS_DER_JOB.d_pos

    ; ---- where are we? -----------------------------------------------------
    cmp     r10, r9
    ja      bad_pos                         ; pos > len: caller error
    je      at_end                          ; pos == len: nothing left

    ; ---- tag byte (i < len, so p[i] is readable) ---------------------------
    movzx   edx, byte ptr [r8 + r10]        ; edx = tag
    mov     [rcx].QS_DER_JOB.d_tag, edx     ; store now: frees edx
    xor     r11d, r11d                      ; flags = 0
    test    dl, 20h                         ; bit 5: constructed?
    jz      tag_number
    or      r11d, F_CONSTRUCTED
tag_number:
    and     edx, 1Fh                        ; bits 4-0: tag number
    cmp     edx, 1Fh
    je      high_tag                        ; 11111: multi-byte tag, refused
    inc     r10                             ; i = pos + 1  (<= len)

    ; ---- first length byte -------------------------------------------------
    cmp     r10, r9
    jae     truncated                       ; no room for a length byte
    movzx   eax, byte ptr [r8 + r10]        ; eax = first length byte
    inc     r10                             ; i now points after it (<= len)
    test    al, 80h
    jz      have_length                     ; short form: rax = 0..127 is the length

    ; ---- long form: al = 80h | n, n length bytes follow --------------------
    or      r11d, F_LONG_FORM
    mov     edx, eax
    and     edx, 7Fh                        ; edx = n
    jz      no_len_bytes                    ; 80h: n = 0, refused
    cmp     edx, 4
    ja      len_too_long                    ; n > 4, refused
    mov     rax, r9
    sub     rax, r10                        ; rax = bytes left (len - i >= 0)
    cmp     rax, rdx
    jb      truncated                       ; fewer than n bytes left

    cmp     byte ptr [r8 + r10], 0          ; a leading 00h byte was not needed
    jne     read_length
    or      r11d, F_NONMINIMAL
read_length:
    xor     eax, eax                        ; value length = 0
length_loop:                                ; big-endian: length = length*256 + byte
    shl     rax, 8                          ; low byte of rax is now 0 ...
    mov     al, byte ptr [r8 + r10]         ; ... so this sets exactly that byte
    inc     r10
    dec     edx
    jnz     length_loop                     ; n bytes read, i <= len (checked above)
    cmp     rax, 80h
    jae     have_length
    or      r11d, F_NONMINIMAL              ; < 128 fits the short form

    ; ---- the value must fit: value_len <= len - i ---------------------------
have_length:
    mov     rdx, r9
    sub     rdx, r10                        ; rdx = bytes left after the header
    cmp     rax, rdx
    ja      value_past_end
    mov     [rcx].QS_DER_JOB.d_voff, r10
    mov     [rcx].QS_DER_JOB.d_vlen, rax
    mov     [rcx].QS_DER_JOB.d_flags, r11d
    mov     eax, DER_OK
    ret

    ; ---- exits -------------------------------------------------------------
at_end:
    mov     eax, DER_END
    ret
bad_pos:
    mov     eax, DER_BAD_POS
    ret
truncated:
    mov     eax, DER_TRUNCATED
    ret
high_tag:
    mov     eax, DER_HIGH_TAG
    ret
no_len_bytes:
    mov     eax, DER_NO_LEN_BYTES
    ret
len_too_long:
    mov     eax, DER_LEN_TOO_LONG
    ret
value_past_end:
    mov     eax, DER_VALUE_PAST_END
    ret
qs_der_header_asm ENDP

END
