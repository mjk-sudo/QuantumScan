# QuantumScan: viva notes

Plain notes for explaining the project and its assembly. Every number here comes from a run
recorded in `docs/m1_log.md`, `docs/m2_log.md` or the demo script (`scripts/demo.ps1`).

## 1. The project in one minute

QuantumScan reads a Windows x64 program (`.exe` / `.dll`) **without running it** and lists the
public-key cryptography it finds evidence of: RSA, Diffie-Hellman, DSA, elliptic curves and
Curve25519. These are the algorithms a large quantum computer would break (NIST IR 8547), so
an organisation needs this list before it can migrate.

- `quantumscan.exe` (controller) starts one sandboxed `qs-worker.exe` per file: low-integrity
  token, Job Object with memory/CPU/time limits, no child processes, only its pipes and a
  read-only handle to the input inherited.
- The worker checks the signed signature DB, reads the file into a private buffer, parses
  the PE, and runs the four assembly routines below.
- Output: console text, JSON reports (`--json-dir`), CycloneDX 1.6 CBOMs (`--cbom-dir`), and
  an offline HTML viewer for the reports.
- Exit codes: 0 = no SUPPORTED finding (**not** "no crypto"), 1 = SUPPORTED finding,
  2 = partial, 3 = failed / unsupported, 64 = usage, 65 = DB refused.

## 2. Where the assembly is

| File | Lines | What it does | Used by |
|---|---|---|---|
| `src/scan/scan_seg.asm` | 215 | Byte-pattern scanner (the hot loop) | every scan; `--impl masm` (default) |
| `src/core/der_header.asm` | 162 | Decodes one DER tag + length, with bounds checks | DER walker, `qs-pedump --der` |
| `src/core/textrun.asm` | 99 | Finds the next run of ASCII / UTF-16 text | string extraction |
| `src/core/histogram.asm` | 61 | Counts each byte value (for entropy) | packing check |
| `src/decode/x86_decode.asm` | 567 | Decodes one x86-64 instruction: length, RIP operand, branch | code analysis (reachability) |

1,104 lines of MASM against 6,219 lines of product C (not counting the generated opcode table):
about 15%. Tests, tools and fuzzers are
all C/Python, so the share of *all* code is lower. Be ready for that question (see §7).

Every routine has a **C twin** with the same contract (`qs_scan_seg_c`, `qs_der_header_c`,
`qs_next_run_c`, `qs_byte_histogram_c`, `qs_x86_decode_c`). The C twin is the test oracle: tests feed both the
same inputs and require identical results.

## 3. Calling convention (Windows x64 ABI)

- Arguments 1–4 arrive in `rcx, rdx, r8, r9`; the return value goes in `rax`/`eax`.
- Volatile (free to use): `rax, rcx, rdx, r8–r11`. Non-volatile (must be saved and restored):
  `rbx, rbp, rdi, rsi, r12–r15`.
- Three routines take **one pointer to a job struct** in `rcx` instead of many arguments
  (the histogram uses three plain arguments).
  The struct layout is declared twice, in C and in MASM (`STRUCT ... ENDS`), and C
  `_Static_assert`s check every offset and the size (`scan.c:12-19`, `kernels.c:7-8`,
  `der.c:7-8`). If someone changes one side, the build fails.
- **Leaf functions** (histogram, textrun, der_header) use only volatile registers, call
  nothing and never touch the stack, so they need no prologue, no shadow space and no unwind
  data.
- **scan_seg** needs 7 non-volatile registers and 32 bytes of stack, so it is
  `PROC FRAME` with `.pushreg` for each push and `.allocstack 32`. Those directives emit unwind
  data, so Windows can walk the stack through this function if an exception happens.
  The epilogue undoes everything in reverse order (`add rsp,32`, then pops).

## 4. The five routines

### 4.1 `scan_seg.asm`: the pattern scanner

Goal: for every offset `pos` in a segment and every pattern `p`, record a match when
`input[pos .. pos+p.len)` equals `p.bytes`.

Register plan (from the file header): `r8` input, `r9` length, `r10` pos, `r11` segment end,
`rbx` current pattern, `r12d` patterns left, `r13` pattern bytes, `r14` pattern length,
`r15d` match count, `esi` output capacity, `rdi` output array.

1. **Bitmap of first bytes.** Before scanning it builds a 256-bit bitmap on the stack
   (4 QWORDs at `[rsp]`): bit *b* is set if some pattern starts with byte *b*.
   `shr edx,6` picks the QWORD (b / 64); `bts r14, rax` sets bit *b mod 64* (on a register
   `bts` uses the count mod 64).
2. **Outer loop over offsets.** At each offset one `bt` decides whether any pattern can
   start here. Most offsets fail and skip all patterns (`jnc next_pos`).
3. **Inner loop over patterns** (in id order, so output is sorted by offset, then id):
   - bounds check first: `lea rax,[r10+r14]` / `cmp rax,r9` / `ja next_pat`, so a pattern that
     would run past the end is never read;
   - quick first-byte reject, then compare bytes 1..len-1 in `cmp_loop`.
4. **Output.** A match is written to `out[total]` only while `total < cap`
   (`shl rdx,4` = ×16 bytes per match). The count keeps increasing, so the C driver knows the
   real number and can report "output full" instead of losing matches silently.

Why the bitmap is safe: a pattern can only match where its first byte appears, and the bitmap
contains every first byte, so skipping is never wrong. Measured effect (Release, 21 MB of
System32 DLLs): **12.8 MB/s → 331 MB/s**, identical matches.

### 4.2 `der_header.asm`: one DER tag + length

DER (used in certificates and keys) is nested Tag-Length-Value. This routine decodes one
header at `pos`, and returns a result code (OK, END, TRUNCATED, HIGH_TAG, NO_LEN_BYTES,
LEN_TOO_LONG, VALUE_PAST_END, BAD_POS) plus flags (CONSTRUCTED, LONG_FORM, NONMINIMAL).

- Tag: bit 5 = constructed; low 5 bits = `1Fh` means a multi-byte tag, which is refused.
- Length: short form (< 128) or long form with 1–4 length bytes, read big-endian with
  `shl rax,8` / `mov al,[...]`. A leading `00h` or a long form for a value < 128 is flagged
  NONMINIMAL (DER requires the shortest form).
- Last check: the value must fit in what is left of the buffer (`value_len <= len - i`).
  The C tree walker (`der.c`) also checks that a child never extends past its parent.

### 4.3 `textrun.asm`: next run of text

Finds the next run of text, either bytes (`step=1`) or UTF-16LE units (`step=2`).
Two macros keep it readable:
- `FITS_OR_JUMP`: before every read, check `i < len` and `len - i >= step`.
- `TEXT_OR_JUMP`: a unit is text if it is tab, or 20h..7Eh (for UTF-16 the high byte must
  be 0). The range test uses one comparison: `sub al,20h` / `cmp al,5Eh` / `ja notext`.
  Subtracting 20h maps 20h..7Eh to 0..5Eh, and anything below 20h wraps to a large unsigned
  value, so a single unsigned `ja` rejects both sides.

Phase 1 skips non-text, phase 2 walks the run, then it stores `lo`/`hi` and returns 1
(or 0 if nothing is left).

### 4.4 `histogram.asm`: byte counts

Arguments: `rcx` = bytes, `rdx` = count, `r8` = 256 counters (a normal 3-argument call, not a
job struct). Clears the counters, then `movzx eax, byte ptr [rcx+r9]` /
`inc qword ptr [r8+rax*8]` for every byte, unrolled 4 bytes per iteration with a tail loop for the rest. The entropy formula
(log2) stays in C so results are bit-identical between the two versions.

### 4.5 `x86_decode.asm`: one x86-64 instruction

Goal: at `p[pos]`, find how long the instruction is, whether it uses `[rip + disp32]` (and the
disp32), and whether it changes control flow (JMP, JCC, CALL, RET, indirect JMP/CALL, or a STOP
such as INT3/HLT/UD2) with its relative displacement. It does not name the instruction: the
scanner only needs lengths, RIP operands and branch targets.

Register plan (from the file header): `rcx` job, `r8` instruction start, `r10` i (next byte),
`r11` n = min(bytes left, 15), `r9d` prefix state bits, `esi` table base then entry, `edi` map,
`ebx` opcode | ModRM.reg << 8.

1. **Window.** `n = min(len - pos, 15)` with `cmp` / `cmovb`: x86 instructions are at most
   15 bytes. Every byte read is guarded by `i < n` (macro `NEED k` for multi-byte reads), so the
   routine can never read past the buffer. Running out gives TRUNCATED if the buffer ended,
   TOO_LONG if the 15-byte limit did (`fail_past`).
2. **Prefixes** loop: 66/67/F0/F2/F3/segments set bits in `r9d`; a REX (40-4F, tested with
   `and edx,0F0h` / `cmp edx,40h`) counts only if nothing follows it but the opcode: a later
   legacy prefix clears it (`and r9d, NOT (S_REX OR S_REXW)`). The last of F2/F3 wins as
   "mandatory prefix", else 66: that picks one of 4 rows of a legacy table.
3. **Opcode map.** `0F`, `0F 38`, `0F 3A` escapes; VEX (`C5`/`C4`), EVEX (`62`), XOP (`8F` only
   when the next byte's map field is >= 8, else it is POP r/m). VEX/EVEX/XOP after
   66/F0/F2/F3/REX is invalid (`test r9d, S_SIMD OR S_REX`).
4. **Table entry** `qs_x86_tab[base + opcode]`: bit 5 VALID, bit 0 ModRM, bits 1-3 immediate
   class, bit 4 "immediate only for reg 0/1" (F6/F7: only TEST has one).
5. **ModRM / SIB / displacement.** `mod = modrm >> 6`; mod 3 = register (nothing follows);
   rm 4 = SIB follows; mod 0 + rm 5 = `[rip + disp32]`, whose offset is kept in `r9d` bits 16-23;
   mod 1 = disp8, mod 2 = disp32.
6. **Immediate** by class: 1, 2, 4, 2-or-4 (66 vs not), 2/4/8 (MOV r64, imm64), 3 (ENTER),
   moffs 4/8 (67), and a fixed 4 for rel32.
7. **Kind.** Opcode checks: `E8` CALL rel32, `E9`/`EB` JMP, `7x`/`0F 8x`/`E0-E3` JCC,
   `C2/C3/CA/CB/CF` RET, `FF /2 /3` indirect CALL, `FF /4 /5` indirect JMP, `CC/F4/0F 0B/0F B9/0F FF`
   STOP.
8. **Write results only on success** (`ilen`, `kind`, `disp_off`, `disp`, `rel_off`, `rel`).
   On any failure the job's outputs stay zero (they are zeroed with two QWORD stores first).

**Why a table and not 1,000 `cmp`s:** the table is *generated* (`tools/x86gen`) by asking the
reference decoder Zydis 4.1.1 about every opcode in every map and prefix context, so nothing
about encodings is typed from memory. The MASM and C versions read the same table, so the only
thing that can differ between them is the walking logic, which is what the tests compare.

`rbx`, `rsi`, `rdi` are non-volatile, so the routine is `PROC FRAME` with `.pushreg` for each.

## 5. How the assembly is tested

- **Twins agree:** DER header: all 67 million inputs of 1–3 bytes plus 2 million random ones.
  Scanner: random and hand-made inputs, compared with the C twin and a third naive matcher.
- **Guard pages:** inputs are placed directly against a no-access page, so reading even one
  byte too far crashes the test immediately.
- **Fuzzing:** six libFuzzer harnesses (one per hostile input format, plus the decoder),
  0 crashes.
- **Decoder vs a reference decoder:** every byte offset of the code of 3,997 Windows files
  (1.31 billion offsets) decoded by Zydis, the C twin and the MASM: 0 length, RIP, branch, kind or
  twin differences. MASM = C on all 16.7 million 3-byte inputs.
- **Mutation testing:** I broke the assembly on purpose (e.g. `ja` → `jae`, wrong offset) and
  checked the tests fail: x86 decoder 20/20 caught; DER walker 8/8 caught; scanner bitmap 6/7 caught (the 7th only sets
  extra bitmap bits, which costs time and cannot change results).
- **Same answer both ways:** `--impl c` vs `--impl masm` give identical canonical reports
  (demo step 4).

## 6. What the results mean (and don't)

- **SUPPORTED** = Windows CNG algorithm names were found (e.g. bcrypt.dll: ECDH, ECDSA). It
  does not prove the program calls them.
- **UNRESOLVED** = evidence found but not enough to name the use: e.g. OID tables compiled into
  mbedTLS/wolfSSL, or Curve25519 constants in libsodium.
- Matches inside the code-signing signature never become findings (kernel32: RSA in its
  signature only → exit 0).
- **Reachability** (M3): POTENTIALLY_REACHABLE = code decoded from the entry point, exports or
  TLS callbacks references the evidence; REFERENCED = only code from `.pdata` function starts or a
  relocated pointer does; NO_REFERENCE_FOUND = nothing found, which is *not* "unreachable"
  (indirect calls are not followed). Checked against the linker on libsodium: the X25519 program
  contains the Ed25519 constants but links no function that uses them (NO_REFERENCE_FOUND), the
  Ed25519 program links three (POTENTIALLY_REACHABLE): 6 / 6 builds right.
- No probabilities or scores are reported. No detection rate is claimed: the corpus has
  only 8 independent programs, far below the 30 needed.

## 7. Likely questions

- *Why is most of the code C?* Parsing, sandboxing and reporting need careful error handling
  and are not speed-critical. The assembly is used where it matters (the hot scan loop gave a
  26× speed-up) or where exact byte-level control is the point (DER, text, histogram). Each
  routine is written for readability, commented, and checked against a C twin.
- *Why one job-struct pointer?* One register in, layout checked at compile time on both
  sides, easy to extend.
- *Why `jae`/`ja` instead of `jge`/`jg`?* Offsets and lengths are unsigned; signed jumps
  would treat huge values as negative.
- *Why can't `pos + p.len` overflow?* `pos < len` and `p.len <= 4096` (DB rule), so the sum
  stays far below 2^64.
- *Why no shadow space in the leaf routines?* Shadow space is for functions that call others;
  these call nothing.
- *Why `.pushreg`?* Without unwind data, an exception passing through the function would
  leave Windows unable to unwind the stack.
- *Is a sample ever executed?* No. The worker only reads bytes; it imports no process-start
  functions (Release build imports no loader functions either).
- *How do you know the decoder is right?* Its opcode table is generated by probing Zydis, a
  widely used open-source decoder, not typed in; then all three (Zydis, C, MASM) are compared on
  every offset of real Windows code, and the remaining tolerated gap (we accept some encodings
  Zydis rejects, e.g. LOCK on a non-lockable instruction) is documented in `docs/m3_log.md`.
- *Why is reachability "potentially"?* Static analysis follows direct jumps and calls only; it
  cannot know which branch runs. It never claims "proven unreachable".
- *How do you handle `switch` statements?* MSVC compiles a large `switch` into `jmp reg` plus a
  table of 32-bit RVAs after the function. The scanner finds those tables (runs of at least 3
  values that all point back into the same function and never into the middle of a decoded
  instruction) and decodes their targets. Checked against the linker's MAP files: 289 of 289
  detected tables are real; 284 of 357 real tables are found.
- *How do you tell X25519 from Ed25519?* Both use the same curve, so the shared field constants
  cannot tell them apart. X25519's Montgomery ladder multiplies by a fixed small number, 121665 or
  121666 (RFC 7748: (486662 ∓ 2) / 4). The MASM decoder reports each instruction's immediate
  operand, so `imul eax, ecx, 121666` counts, but the same 4 bytes as data or inside a `call`
  displacement do not (a wolfSSL program has exactly such a `call`, correctly ignored). Ed25519 is
  named by its RFC 8032 "dom2" prefix string. Checked against the linker: all 44 corpus hits are
  inside the X25519 ladder function, and across 4,252 System32 files only the two DLLs that really
  implement Curve25519 match.
- *What if names and constants are encrypted?* The scanner also looks for the shape of big-number
  multiplication in the decoded code. It reports this as a note, not a finding, because Poly1305,
  Argon2 and big-integer libraries have the same shape.
- *What if the file is packed?* UPX files are unpacked in memory: our own decoder reads the compressed
  data and rebuilds the original program; the packed file is never run. For other packers our own
  interpreter (`src/emu/cpu.c`) computes the start-up code step by step in private memory, waits until
  the program has written and entered its own code, and scans that memory. The result is always
  PARTIAL, because nobody can prove that everything was unpacked.
- *What is not done?* Resolving other indirect calls (virtual calls, function pointers), packers
  that detect an emulator or use their own virtual machine (VMProtect, Themida, TELock, Yoda-Protector), a production signing key for Release builds.

## 8. Running the demo

```powershell
powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\demo.ps1 -Pause
```

Thirteen steps, each run live: bcrypt.dll (exit 1), kernel32.dll (exit 0, signature-only),
mbedTLS / libsodium / a no-crypto control, MASM vs C identical, report + CBOM validated, the
DER walker on bcrypt's certificate, the x86 decoder + reachability on the two libsodium programs
(both link the X25519 ladder: 10 `imul ..., 121666` instructions; only the sign program has the
Ed25519 dom2 prefix and code referencing the Ed25519 constants), and a non-PE file (exit 3, UNSUPPORTED / NOT_PE).
Steps 8 to 11 show the analyses built on the decoder: crypt32's call graph (4,151 functions)
and the shortest path from an exported function to its RSA code; the certutil -> crypt32 /
ncrypt / bcrypt dependency map (23 imports resolved through ncrypt's forwarders to bcrypt); the
coverage heatmap re-checked from the raw file; and `--compare` between the mbedTLS RSA and ECC
programs (X25519 ADDED, exit 1). Step 13 writes everything into one folder and opens one HTML page.
It needs the Debug build; steps 3, 7 and 11 are skipped if the corpus samples are not on E:.

## 9. The analyses on top of the decoder (SPEC D24 to D28)

| Feature | Option | How it is checked |
|---|---|---|
| Interprocedural call graph | `--call-graph` | against the linker MAP files: 14,186 / 14,186 functions found are real, 40,847 / 40,847 calls credited to the right caller |
| Exposure paths | `--call-graph` | each path re-derived edge by edge (`tools/check_callgraph.py`); `reached_from` re-derived by reverse search |
| Cross-module dependency map | `--dep-map FILE` | recomputed independently (`tools/check_depmap.py`): certutil + 10 crypto DLLs, 0 differences |
| Evidence coverage heatmap | every report | recomputed from the raw file (`tools/check_heatmap.py`): 248 / 248 files match |
| Change impact | `--compare OLD NEW` | unit tests for each kind of change; two real crypt32 builds from WinSxS |

Likely question: *is the call graph complete?* No. Calls through registers or function pointers
are counted but not followed, so "no path" never means "unreachable". Data flow is followed only for the arguments of eight Windows crypto functions.

## 10. Post-quantum assessment (SPEC D30): questions a cryptographer will ask

Every finding now carries an assessment computed only from cited standards (docs/sources.md §13).
The checker recomputes it from the findings, and `tools/check_pqc.py` recomputes it a second way:
72 of 72 findings agreed on the 24-program corpus and 400 System32 DLLs.

- **"Why is P-521 as bad as P-256 here?"** Classical strength differs (SP 800-57 Table 2: 128,
  192, 256 bits) and the report shows it. Against a cryptanalytically relevant quantum computer
  both fall to Shor's algorithm, which runs in polynomial time in the key size, so a larger curve
  does not buy quantum security. IR 8547 deprecates them on the same dates.
- **"What key size does the RSA finding have?"** For a finding that rests on a name or an OID:
  not claimed ("key size not determined"). If the file holds an RSA key or certificate, that is a separate finding
  with the size read from the modulus (SPEC D36), e.g. RSA-2048. It says the key is there, not that it is used.
- **"Why is X25519 'not named' but Ed25519 dated 2030/2035?"** IR 8547 Table 2 lists EdDSA
  (Ed25519 is EdDSA on edwards25519, RFC 8032). Table 4 lists Elliptic Curve DH under SP 800-56A
  and does not name X25519. Both are still broken by Shor; the report keeps to what the document says.
- **"Harvest now, decrypt later?"** Flagged for key establishment only (IR 8547 §3.1.3): recorded
  traffic can be decrypted once the key exchange falls. Signatures need replacing before forgery
  becomes possible, not before.
- **"What replaces them?"** ML-KEM (FIPS 203; ML-KEM-768 is NIST's default) for key establishment;
  ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures.
- **"Is this a risk score?"** No. The tool reports facts with their sources and leaves priority
  to the reader; there are no weights.
- **"Did you test runtime behaviour?"** Deliberately not: a scanner for possibly hostile files
  must never run them. Every finding is static evidence, and the output says so once.
