# M3 log: x86-64 decoder and reachability (SPEC D20, D21)

Owner instruction 2026-12-17: "complete it" (the remaining milestone, SPEC §11 M3: MASM decoder,
Zydis oracle, recursive descent, RIP resolver), under D15 (no permission prompts; accuracy first).

## What was built

| Piece | File | Notes |
|---|---|---|
| Decoder, MASM | `src/decode/x86_decode.asm` (567 lines) | one instruction per call through a 48-byte job; length, RIP disp32, branch rel8/rel32, flow kind |
| Decoder, C twin | `src/decode/x86_decode.c` | test oracle, same contract, same table |
| Opcode table | `src/decode/x86_tables.c` (generated, 14,336 entries, 2,106 valid) | `tools/x86gen` probes Zydis 4.1.1 (sources.md S19); `scripts\x86tables.cmd` regenerates it |
| Recursive descent + references | `src/core/code.c`, `include/qs/code.h` | roots: entry point, exported code, TLS callbacks; then `.pdata` starts. RIP operands + DIR64 relocations |
| Reachability in reports | `src/core/analyze.c` | per finding; up to 3 CODE_REFERENCE evidence items per referenced evidence, REFERENCES relations |
| Oracle cross-check | `tools/x86xcheck`, `scripts\x86xcheck.cmd` | Zydis vs C vs MASM at every byte offset of executable sections |
| Independent reference check | `tools/check_refs.py` (ctest `test_refs`) | re-derives every reported reference from raw file bytes, without the decoder |

The product does not link Zydis: it is a build-time oracle only.

## Decoder: cross-check against Zydis 4.1.1

Every byte offset of every executable section of 3,997 PE files (System32 `*.dll` / `*.exe` + the
24 corpus programs; 38 skipped as not AMD64 PE images), decoded by Zydis, the C twin and the MASM
routine. Final run (`scratchpad xcheck_full4.log`):

| Category | Count |
|---|---|
| offsets | 1,310,218,768 |
| both accept | 1,233,702,055 |
| both reject | 47,261,855 |
| RIP-relative operands | 38,309,010 |
| we reject, Zydis accepts | **0** |
| length differs | **0** |
| RIP operand (offset / value) differs | **0** |
| branch displacement differs | **0** |
| flow kind differs | **0** |
| MASM and C twins differ | **0** |
| we accept, Zydis rejects (tolerated) | 29,254,858 |

Kinds seen: none 1,020,497,181; jmp 12,407,817; jcc 58,536,537; call 26,882,195; ret 20,100,276;
indirect jmp 650,770; indirect call 10,215,204; stop 84,412,075. XBEGIN 4,500 (kind NONE by design).

How the run got to 0 (each fix found by this cross-check, then re-run on all files):
1. **Knights Corner.** `C5 F8 85 …` is `jknzd` (Xeon Phi coprocessor), which Zydis 4.1.1 decodes
   even with `ZYDIS_FEATURE_KNC=OFF`. x86-64 CPUs raise #UD on it. The table generator and the
   cross-check now treat ISA ext KNC / KNCE / KNCV as invalid: 15 table entries removed (VEX
   mask branches 84/85, KNC prefetches and others).
2. **SIB-only instructions.** The generator probed ModRM forms C0 / 05 / 45, none with a SIB byte,
   so AVX2 gathers (`vpgatherdd`, VEX 66 0F38 90-93) and AMX tile loads/stores (0F38 4B) were
   missing. Added probe form `44 SIB disp8`: 7 entries added.
3. **Distinct registers.** AMX `TDP*` (0F38 5C/5E) need three different tile registers; the
   register probe always used rm 0. Added a register form with rm != reg, rm != 0: 5 entries added.
4. **XEND.** Zydis files XEND under COND_BR; it has no target and falls through on commit, so
   the cross-check now expects JCC only for a COND_BR with a relative operand. No decoder change.

"We accept, Zydis rejects" is the one tolerated category: operand-level rules the length decoder
does not model. Sampled cases: LOCK on a non-lockable instruction (`F0 89 7D FC`), unused
ModRM.reg values of group opcodes (`C7 /1`). In both, our length is the natural one; the effect
can only be that a descent path continues past such bytes instead of stopping.

## Decoder tests

- `test_x86`: limits (15-byte limit, TRUNCATED vs TOO_LONG, END); 3,594 Zydis-checked vectors from
  the cross-check, stratified by kind × RIP × length (808 RIP-relative, all 8 kinds); MASM = C on
  **all 2^24 3-byte inputs** at buffer lengths 3 and 15, plus all 1- and 2-byte inputs; 3 million
  random inputs; guard pages on both sides.
- Mutation test of the MASM (`x86_decode.asm`): 20 single-line mutants (window bound, prefix
  loop bound, REX cancelling, F2/F3 row, XOP map and pp checks, REX-before-VEX, invalid entry,
  ModRM bound, mod/rm/SIB/RIP detection, disp size, F6/F7 test, immz rules): **20 / 20 caught**.
- `fuzz_x86` (libFuzzer + guard page): MASM vs C at every offset, output invariants (length,
  in-bounds offsets, rel size 1 or 4, outputs zero on failure, END/TRUNCATED rules).

### 30-minute campaigns (SPEC D13), build of commit 1033cf0 (before switch tables)

`scripts\fuzz.ps1 -Seconds 1800 -Harness fuzz_x86,fuzz_pe`, both at once:

| harness | inputs | crashes / memory errors | other |
|---|---|---|---|
| `fuzz_x86` | 4,540,696 in 1,803 s (2,518/s) | 0 | peak 584 MB |
| `fuzz_pe` | 136,999 (97/s) | 0 | 1 timeout (> 20 s), 2 slow inputs (10 s, 14 s); peak 790 MB |

The first attempt ran neither harness: `fuzz.ps1` received `fuzz_x86,fuzz_pe` as one string under
`powershell -File`. The script now splits comma-separated lists.

**The `fuzz_pe` timeout and slow inputs** (1,435-1,438-byte files) share one cause, in the M1
export parser, not in M3: the export directory declares about 285 million functions and 757
million names in zero-filled memory, so the parser reads up to its budget of 1,048,576 entries
and the report says PARTIAL (`BUDGET_EXHAUSTED`). Code analysis decodes 0 instructions in these
files. A full scan takes 0.93 s in the Debug build and 0.17 s in the ASan build; the harness runs
the analysis twice (MASM and C) in the fuzz build, which has coverage instrumentation, hence
over 20 s. Bounded by the budget, so left as is; a smaller export budget or collapsing identical
zero-filled entries would remove it.

## Reachability

`test_code` builds a PE by hand whose every count is worked out in its header comment (8
instructions, 6 from the entry root, 1 indirect jump, 3 references, one dead function referencing
data nothing reachable references); MASM and C give the same result; budgets and malformed
relocation blocks (sizes 0, 4, 7, 15, 17, 2^32-1) are covered.

Every reference in the reports is re-derived from the file bytes by `tools/check_refs.py`
(RIP: some disp32 inside the instruction gives the target; pointer: the 8 bytes minus ImageBase
give the target; relation lands inside the referenced evidence; POTENTIALLY_REACHABLE only with an
entry-root reference, NO_REFERENCE_FOUND only without any). The checker was itself checked: a
report with one target shifted by 4, and one whose reachable references were relabelled, both fail.

| Input | References checked | Bad |
|---|---|---|
| 24 corpus programs + 25 System32 DLL copies + bcrypt/ncrypt/cryptoss | 357 | 0 |
| ctest `test_refs` (bcrypt, ncrypt, crypt32, cryptsp, kernel32, bcryptprimitives) | 115 | 0 |

Findings by reachability on that scan:

| Set | POTENTIALLY_REACHABLE | REFERENCED | NO_REFERENCE_FOUND |
|---|---|---|---|
| libsodium (6 programs) | 3 | 0 | 3 |
| mbedTLS (6) | 0 | 24 | 0 |
| wolfSSL (6) | 3 | 9 | 6 |
| System32 DLLs | 25 | 31 | 1 |

**Checked against the linker (libsodium, 6 / 6).** The Curve25519 constants `d`, `d2`, `sqrtm1`
are used, in `ed25519_ref10.c` (S18), only by `ge25519_frombytes*`, `ge25519_is_canonical`,
`ge25519_is_on_curve`, `ge25519_p3_to_cached`, `ge25519_p3_to_precomp` and the ristretto255
functions. The MAP files (corpus manifests) show `sodium_kx` (X25519) links none of them at
`/Od`, `/O1`, `/O2`, while `sodium_sign` (Ed25519) links three. The scanner reports the
constants NO_REFERENCE_FOUND in all three `sodium_kx` builds and POTENTIALLY_REACHABLE in all
three `sodium_sign` builds: the constants are dead data in the X25519 program. The other
libraries were not checked this way.

mbedTLS and wolfSSL OID tables are reached through relocated pointers (tables of pointers to
OID byte strings), so they are REFERENCED, not POTENTIALLY_REACHABLE: data-flow from code to
those pointer tables is not followed.

## Switch jump tables (SPEC D22)

**The miss that started it.** In `wolfssl-5.9.4-wolf_ecc-O2.exe` the three ECDSA OIDs (RVAs
0x7FFF8, 0x80000, 0x80008) are used by `lea r9,[rip+...]` instructions at 0x1B163-0x1B17B
inside `GetOID` (`.pdata` 0x1AFC0-0x1B8A4). Those instructions are reached only through the
switch table `$LN188` at 0x1B854 (an indirect `jmp`), so they were never decoded and the
finding read NO_REFERENCE_FOUND.

**What was added** (`src/core/code.c`, pass 3). MSVC x64 stores a switch table as 32-bit RVAs
in `.text`, right after the function's code. After the `.pdata` pass, each `.pdata` fragment
(plus the gap up to the next fragment) is searched for runs of at least 3 four-byte-aligned
values in bytes no decoded instruction covers. A run is a table only if every value is an RVA
inside a fragment of the same primary function (chained `.pdata` entries are resolved to their
primary, because `/O2` splits functions and puts case blocks in other fragments), no value points
into the run itself, and none lands in the middle of a decoded instruction. Targets become new
roots; they count as reached from an entry root only if that function holds an indirect `jmp`
that was itself decoded from an entry root. Up to 4 rounds (case code can hold another switch).
Table RVAs are kept in the result (`qs-pedump --code FILE` lists them).

**Checked against the linker.** Each corpus MAP file names every compiler jump table as an
`$LN` label. Over all 24 programs:

| | count |
|---|---|
| tables detected | 289 |
| detected tables starting exactly at an `$LN` label | 284 |
| detected tables starting inside an `$LN` table (its first entries were rejected or already decoded) | 5 |
| detected tables not inside any `$LN` table | **0** |
| `$LN` tables (3+ RVAs) found | 284 of 357 |

The first version (same `.pdata` fragment only, no gap after the code) found 247 of 357. The
73 still missed (67 in `/O2` builds, 6 of 174 in `/Od` builds), classified by
`jt_odd.py` against the MAP files: a target in code with no `.pdata` entry (31); a target, or
the table's own bytes, overlapping bytes the decoder had already decoded (23); tables found only
from a later entry, so the run does not start at the label (19; these are partly used).

**Effect on findings** (47 files: corpus plus cross-check DLLs): table targets added 101,916
instructions; the number of paths that stopped at undecodable bytes stayed 7 (a wrong target
usually decodes into garbage, so this would rise if targets were wrong). Six findings moved from
NO_REFERENCE_FOUND to REFERENCED: ECDSA in both wolfSSL `/O2` programs and RSA and ECDSA in both
wolfSSL `/Od` programs. `tools/check_refs.py` re-derived all 401 references from raw bytes: 0
bad. In `wolf_ecc-O2` the ECDSA OIDs are now referenced from 0x1B163, 0x1B16F, 0x1B17B (the
`GetOID` case blocks) and from 0x1D822-0x1D84E. No finding count, outcome or exit code changed.
The `libsodium` `sodium_kx` constants stay NO_REFERENCE_FOUND, as the MAP files say they should.

`mshtml.dll`: 12 tables, 383 targets; the whole scan took 0.79 s in Debug (was 0.59 s).

**Unit test** (`test_code` `switch_tables`, every count worked out by hand in the test's
comment; MASM and C decoders): a reachable switch (cases become reachable); a `.pdata`-only
switch (cases decoded, not reachable); a 2-entry run (not a table); a run with a target inside a
`lea` (rejected); in-function RVAs inside bytes decoded code covers (an `imm64` and the next
instructions; rejected); a table whose targets are in another function (rejected); a table in
the gap after a fragment, with targets in a chained fragment of the same function (found); a
table with a target inside itself (rejected); no tables without `.pdata`.

**Hostile `.pdata`, found by review of the new code:** fragments that overlap (possible only in
a crafted file; the parser allows up to 2^20 entries) were each searched over the same bytes, so
the cost was entries x code bytes, and the same table was counted once per entry: with 2^20
identical entries over a 512-byte `.text`, 65,536 "tables" were counted, the table budget was hit
and the real reference was lost (test `many_overlapping_fragments`, which failed first). Now no
byte is searched twice in a round: 63 ms in Debug, 1 table, reference found. Results on the
corpus did not change (289 detected, 284 of 357 found).

**Planted bugs:** 15 deliberate changes to the table code (minimum run length, each rejection
rule, the reachability rule, chained-`.pdata` resolution, the gap after a fragment, the
"new targets" gate, the once-per-round rule, the rounds, the counters). The first test caught 6 of 13, and 4 more did not
compile; the cases above were added for the 3 that survived, and the final test catches 15 of 15.

**30-minute `fuzz_pe` on the switch-table build (commit 3bc9259):** 224,515 inputs in 1,801 s
(124/s), 0 crashes, 0 timeouts, no slow inputs, peak 407 MB.

**Full CI after switch tables:** exit 0. Debug 27/27, Release 25/25, ASan 27/27; 30 s of each of
the 6 fuzzers, 0 crashes (`fuzz_pe` 5,284 inputs, `fuzz_x86` 53,306).

## Limits (stated in reports and SPEC D21, D22)

- Indirect calls and jumps other than switch tables are counted, not resolved (virtual calls,
  function pointers); functions reached only through them and with no `.pdata` entry (leaf
  functions) are not decoded.
- Switch tables are recognised only in the MSVC x64 form (32-bit RVAs near the function);
  73 of 357 corpus tables are missed (see above).
- A reference counts only if its target lies inside the evidence bytes; a reference to the start
  of a larger table that contains the evidence is not attributed to it.
- REFERENCED / POTENTIALLY_REACHABLE are static and path-insensitive. No finding outcome or exit
  code depends on reachability.
- No detection or reachability rate is claimed (n < 30 independent programs).

## Performance

`mshtml.dll` (17.8 MB of code): 4,406,696 instructions decoded (1,082,119 from entry roots),
52 entry roots, 61,253 `.pdata` roots, 266,315 relocations; the whole scan took 0.59 s in the
Debug build.

## Assembly share

MASM: 1,104 lines in 5 routines (was 537 in 4). Product C (excluding the generated table):
6,219 lines. Share of product code: about 15% (was about 8%).
After D22 and D23 (2026-12-18, same count: `src/**/*.asm`, and `src/**/*.c` without the generated
table): MASM 1,118 lines, product C 6,508 lines; share about 15%.

## Input paths with a trailing separator (2026-12-17)

Reported by the owner: `quantumscan.exe --db m1.qsdb C:\Windows\System32\bcrypt.dll\` gave
`FAILED / IO_ERROR`. Windows refuses a file path ending in `\` with Win32 error 267
(`ERROR_DIRECTORY`), which the input loader did not map, so it fell to the generic IO_ERROR.

- The controller now drops trailing `\` or `/` from an argument when what remains is an existing
  file, scans it, and prints `note: trailing path separator removed`. Folders and drive roots are
  left alone.
- Error 267 maps to NOT_FOUND (no file has that exact path).
- A folder given with a trailing separator (`C:\dir\`, `C:\`) fails to open with
  PATH_NOT_FOUND and was reported NOT_FOUND; it is now NOT_A_FILE, like `C:\dir`.
- `test_cli`: 10 new checks (`x\`, `x/`, `x\\` give the same findings and exit code as `x`,
  plus the note; missing file and folder, each with a trailing separator). Full CI: exit 0.

The coverage line keeps reason IO_ERROR for every input that could not be read: the report
schema's coverage reasons group all of them; the result line gives the exact reason.

## Telling X25519 from Ed25519 (SPEC D23, 2026-12-18)

Owner request: "Tell X25519 from Ed25519". Both algorithms use Curve25519, so the field
constants of D18 cannot separate them (CURVE25519_UNSPECIFIED).

**What separates them (primary sources, in `E:\QuantumScan-downloads`):**
- X25519: the Montgomery ladder multiplies by a fixed constant. RFC 7748 §4.1 gives A = 486662,
  §5 gives a24 = (486662 - 2) / 4 = 121665; libsodium 1.0.22 uses the equivalent ladder form
  (A + 2) / 4 = 121666 (`crypto_scalarmult/curve25519/ref10/x25519_ref10.c:126`). In compiled
  code it is an instruction immediate (`imul r32, r/m32, 0x1DB42`, `mov edx, 121666`).
- Ed25519: RFC 8032 §2 defines dom2 with the 32-octet prefix "SigEd25519 no Ed25519 collisions",
  stored as bytes by libsodium (`crypto_sign/ed25519/ref10/sign.c:14`).
- `tools/c25519_constants.py` derives all three from the RFC values and also checks that
  -121665/121666 mod p equals RFC 8032's d, tying the two RFCs together (ctest test_c25519_db;
  changing 121666 to 121667 in the DB makes it fail).

**Decoder: immediates (commit 6c8de96).** `qs_x86_job` reports `imm_off`/`imm_size` (former
padding at +30/+31), from MASM and C. `qs-x86gen` asks Zydis whether a class's length bytes are an
operand and sets table bit `E_NOIMM` (0x40) on the 24 entries where they are not (moffs of A0-A3,
the 3DNow! suffix byte, MOV CRn/DRn); no other table byte changed. Zydis cross-check on 44 files
(24,879,472 offsets, 6,717,706 with an immediate): 0 differences in every category, including the
new "immediate field differs"; MASM and C twins 0 differences. Vectors regenerated: 4,141
(stratified by immediate size too); test_x86 checks the immediate of each.

**Matching.** New DB kind IMMEDIATE (`imm` in the TSV): 8 bytes, at least 3 significant bytes, at
most 64 per DB; kept out of the byte scanner. `qs_code_analyze` compares the 4- or 8-byte
immediate operand of each decoded instruction (never a branch displacement) with the DB values;
each instruction is decoded once, so it is recorded once. A hit becomes CODE_IMMEDIATE evidence
(IMPLEMENTATION group, so UNRESOLVED); its reachability is its own decode root (entry root:
POTENTIALLY_REACHABLE and flag DECODED_FROM_ENTRY_ROOT; `.pdata` root: REFERENCED). DB rows 410,
411 (X25519, WEAK) and 420 (ED25519 dom2, MODERATE, BYTES).

**Results on the 24 corpus programs** (findings added; nothing else changed, verify.py 24/24):

| programs | X25519 (immediates) | ED25519 (dom2) |
|---|---|---|
| libsodium kx /O1 /O2 /Od | 10, 10, 1, REFERENCED | none |
| libsodium sign /O1 /O2 /Od | 10, 10, 1, REFERENCED | 1 each, POTENTIALLY_REACHABLE |
| mbedTLS ecc /O1 /O2 | 1 each, POTENTIALLY_REACHABLE | none |
| mbedTLS ecc /Od, mbedTLS rsa, wolfSSL, controls | none | none |

- All 44 immediates checked independently (raw bytes, and the function from the linker MAP):
  `crypto_scalarmult_curve25519_ref10` (libsodium), `ecp_use_curve25519` (/O1) and
  `mbedtls_ecp_group_load` (/O2, inlined). 0 wrong.
- libsodium reaches its ladder through a function pointer, so REFERENCED (not POTENTIALLY_REACHABLE)
  is the right static answer; the mbedTLS group loader is called directly.
- wolfSSL rsa /O1 holds the bytes `41 DB 01 00` inside a `call rel32`; it is not an operand and is
  correctly not reported (the reason a byte pattern would not do).
- mbedTLS ecc /Od keeps the constant in `.rdata` (`curve25519_a24`), not as an immediate: not found.
- The libsodium sign programs link the X25519 ladder too, so they report both algorithms. That is
  what the binary contains, not an error; UNRESOLVED says the use is not established.

**False positives, System32 (4,252 files, Debug build):** X25519 only in `cryptoss.dll` (11
immediates, REFERENCED; also ED25519 dom2 x2) and LibreSSL `libcrypto.dll` (10, POTENTIALLY_REACHABLE),
the same two files D18's constants found; both implement Curve25519. No other file.

**Full CI:** exit 0. Debug 27/27, Release 25/25, ASan 27/27; 30 s of each of the 6 fuzzers, 0 crashes
(`fuzz_pe` 2,238 inputs with the two IMMEDIATE entries in its DB).

**Tests.** test_code `watched_immediates` (hand-encoded imul, mov r32, mov r64 imm64, mov r64
imm32, push imm8, a `call` whose displacement equals the value, data bytes, unreached code; MASM
and C); test_sigdb `immediate_ok` and 4 refusals; test_analyze `immediate_operand` (a hand-built
PE, end to end, report validated; making the entry instruction unreachable removes the finding).
`tools/check_refs.py` now re-reads every CODE_IMMEDIATE from the raw bytes (196 items, 0 bad;
a report edited to 121665 is caught). Planted bugs: 19, all caught (decoder hit filter, operand
offset, reachability, watch index, evidence kind/location/length, group, DB policy, scanner
exclusion). fuzz_pe's DB now has two IMMEDIATE entries.

**Limits.** A library that links both algorithms reports both. Ed25519 code without the ctx/ph
variants has no dom2 string and is not named (LibreSSL's `libcrypto.dll` is such a case). A
constant loaded from data (mbedTLS /Od) or computed is not seen. No detection rate is claimed
(n < 30).

## Interprocedural call graph (SPEC D24, 2026-12-18)

`quantumscan --call-graph` adds a top-level `call_graph` member to each report: functions,
the imports they call, and edges (CALL, TAIL_JMP, IMPORT_CALL, IMPORT_JMP), each edge with its
site count and lowest call-site RVA. Built by `src/core/callgraph.c` from the call/jump sites the
decoder records (`qs_code_limits.record_calls`); the canonical part of the report is unchanged
(test_cli compares it with and without the option).

**How functions are found.** Entry point, exports, TLS callbacks, .pdata primaries (chained
ranges resolve to their primary), direct CALL targets, and three additions, each added after
measuring a miss against the MAP:
- address-taken code (a rip-relative or DIR64 pointer to code outside every .pdata interior);
- tail-call targets (a JMP leaving its .pdata function for code no other range holds; from a
  leaf without .pdata, a JMP before its own start or past the next start). This fixed import
  thunks such as `_set_new_mode` and libsodium/wolfSSL wrapper stubs (30 misattributed edges -> 0);
- exception handlers named in unwind data (`__C_specific_handler`).

**Measured** (24 corpus programs, `tools/check_callgraph.py` against the linker MAP files):

| check | result |
|---|---|
| graph functions that start at a MAP function | 14,186 / 14,186 |
| MAP functions in .text found (recall) | 14,186 / 14,220 (99.76%) |
| edges attributed to the MAP function holding the site | 40,847 / 40,847 |
| edge sites re-read from raw bytes (E8/E9/EB, FF 15/25 + IAT slot) | 40,847 / 40,847 |
| import names equal to the MAP `__imp_` symbol at the slot | 0 mismatches |
| reachability recomputed by BFS from the report | 0 mismatches |

The 34 MAP functions not found (`_c_exit` x24 and a few library functions) are never called,
pointed to or jumped to by decoded code. System32: ntdll.dll 4,689 functions / 12,693 edges,
crypt32.dll 4,151 / 18,052, each scan under 0.5 s (Debug build).

**Tests.** test_callgraph (8 cases, hand-built inputs; includes the controller's checker rejecting
6 tampered graphs), test_cli (option, canonical unchanged, schema), fuzz_pe now builds the graph
(MASM and C reports must be identical and pass report_check). Planted bugs: 14/14 caught. One
planted bug (counting import edges in the BFS) is not catchable with small test files: it only
matters when an import index equals a function RVA; the code excludes import edges explicitly.

**Limits.** Calls through registers, vtables or other data are counted
(`indirect_calls_and_jumps`, `unresolved_memory_calls`), not resolved; such callees appear as
unreached. Over 100,000 functions or 200,000 edges the lists are omitted (`lists_omitted`,
`complete: false`). No 30-minute fuzz campaign has been run on this code yet.

## Exposure paths (SPEC D25, 2026-12-18)

With `--call-graph`, `call_graph.exposure_paths` lists, for every finding, the places code uses
its evidence ("sinks") and the shortest call path to each one from an entry, export or TLS
function:
- IMMEDIATE: the instruction whose operand is the DB value (X25519 ladder constant);
- CODE_REFERENCE: an instruction with a [rip + disp32] operand pointing into the evidence bytes;
- DATA_POINTER: a DIR64 pointer slot naming the evidence. It has no function and no path:
  finding the code that reads the pointer is data-flow analysis.

The path comes from the breadth-first search that marks functions reachable, so it is a
shortest one (fewest calls). Each step says how it was entered: ROOT, CALL or TAIL_JMP.

**Measured** (24 corpus programs; `tools/check_callgraph.py` checks every path independently):
38 paths, 0 bad (each step an edge of the stated kind, shortest by its own BFS, ends at the
sink's function); sink functions equal to the MAP function holding the site: 124/124. A tampered
report (one middle step removed) is caught. Examples: mbedTLS ecc /O2, X25519 constant reached
from the entry point in 4 calls; libsodium sign /O2, Ed25519 dom2 prefix reached in 5 calls,
while its X25519 ladder has no path (it is called through a function pointer). bcrypt.dll: the
CNG algorithm names are used only through pointer tables, so every sink is DATA_POINTER.

**Tests.** test_callgraph `exposure_paths` (exact JSON for reached / unreached / data sinks; the
controller's checker refuses 5 tampered variants and an unknown finding); planted bugs 9/9 caught.

**Limits.** Paths follow direct calls and tail jumps only. At most 8 sinks per finding are
listed (all are counted in `sinks_total`). A path longer than 256 steps is cut
(`path_truncated`).

## Cross-module dependency map (SPEC D26, 2026-12-18)

- `quantumscan --dep-map FILE` keeps each final report and writes one map: modules (with findings), dependencies (imported / resolved / through forwarders / call sites), unscanned modules, unresolved imports (BY_ORDINAL, NO_CALL_GRAPH, FORWARDER_NOT_RESOLVED, NO_NAMED_EXPORT_FUNCTION) and crypto_reach.
- Call graph additions it needs: `exposure_paths[].sink_functions` (all functions holding a code sink, uncapped), `functions[].export_names` (every alias), `forwarders`.
- First real run (certutil + crypt32/ncrypt/bcrypt/bcryptprimitives/ncryptprov) left 36 imports unresolved. Cause 1: crypt32 exports one function under several names (CertAddCRLContextToStore / CertAddCTLContextToStore / CertAddCertificateContextToStore all at 0x7F0B0) and the report kept one name; fixed with `export_names` -> 23 left. Cause 2: certutil imports BCrypt* from ncrypt.dll, which forwards them to bcrypt; fixed by following forwarders -> 0 left (23 resolved through forwarders).
- Check: certutil + 10 System32 crypto DLLs: `tools/check_depmap.py` recomputes 23 dependencies, 0 unresolved, 103 crypto_reach entries from the reports alone: all MATCH; a map with one calls_inside changed is reported DIFFER. 11/11 reports valid against the schema.
- Tests: `test_depmap` (3 cases on hand-written reports: aliases, forwarders, ordinals, unscanned and ambiguous modules, missing call graph); 9/9 planted bugs caught (1 more, accepting "module.#ordinal" forwarders, survives: such a target can never match an export name, so it is equivalent). test_cli: 4 --dep-map checks. Full CI exit 0 (29/27/29 unit tests, 6 fuzzers 0 crashes).
- Limits: only imports that code calls are in the call graph (data references to IAT slots are not); delay-load imports are not linked; reach inside the imported module follows direct calls and tail jumps only; DATA_POINTER sinks (e.g. bcrypt CNG name tables) have no function, so a module can depend on a module with findings without any crypto_reach entry.

## Evidence coverage heatmap (SPEC D27, 2026-12-18)

- Every report of a file that was read now has `heatmap`: up to 256 bins; per bin the byte classes (certificate > header > code > data > other), decoded-instruction bytes, not-fully-analyzed bytes, and evidence counts (all / cited by a finding / cited by a SUPPORTED finding). Always on; about 15 KB per report.
- Decoded bytes come from code analysis (`qs_code_limits.heat_decoded`); a file byte mapped by two executable sections counts once (test_code heat_bins: an alias section decoded twice gives the same bins).
- Checks: the controller rejects wrong geometry, classes not adding up, counts above the bin length, decoded bytes without code analysis and evidence counts that differ from a recount of the canonical report (7 tampered variants rejected in test_heatmap). `tools/check_heatmap.py` recomputes classes from the raw file with its own PE header parser, recounts evidence and unanalyzed bytes, and checks decoded bytes add up to the INSTRUCTIONS coverage: corpus 24/24, 224 System32 DLLs 224/224, bcrypt/kernel32/notepad/ntdll/crypt32 and a non-PE file match; a tampered class or evidence count is reported.
- Planted bugs: 11/11 in heatmap.c, 2/2 in the decoded-byte counting. One planted bug was left in heatmap.c when the mutation script stopped on a bad pattern; the next full CI failed on it (test_heatmap), and the line was restored before the commit.
- Viewer: a "Coverage heatmap" section with four strips (what the bytes are, decoded code, evidence, not fully analyzed); each column has a tooltip with its exact counts. Checked in the built-in browser with the bcrypt report.
- Full CI exit 0 (30/28/30 unit tests, 6 fuzzers 0 crashes).

## Change impact analysis (SPEC D28, 2026-12-19)

- `quantumscan --compare OLD.json NEW.json [--out FILE]`: prints one line per added / removed / changed finding and writes the `quantumscan-impact/1` document. Reports are checked first (`qs_report_check_saved`, the worker-frame checks plus `run_metadata`).
- First trial (crypt32 26100.1591 vs 26100.10248 from WinSxS) showed exported functions "added" and "removed" for every finding. They came from the 8 listed sample paths, whose roots change with tie-breaking, not with the code: an overclaim. Fixed by adding `reached_from` to every exposure entry: the complete, sorted set of root names that reach a sink function (reverse BFS over CALL/TAIL_JMP). The same comparison now shows 103 exported functions reaching RSA in both builds; only sink counts differ (44 vs 45 code uses, 8 vs 10 reachable).
- `reached_from` checks: report_check (count, cap, and empty exactly when no sink is reachable); `tools/check_callgraph.py` recomputes it: corpus 24, crypt32 x2, bcrypt/ncrypt/rsaenh/schannel/bcryptprimitives: 0 errors.
- Corpus trials: mbedTLS RSA /Od vs /O2: no change (exit 0). mbedTLS RSA vs ECC /O2: X25519 ADDED. libsodium kx vs sign /O2: ED25519 ADDED, CURVE25519_UNSPECIFIED reachability and exposure changed. wolfSSL RSA /Od vs /O2: exposure changed for RSA, ECDSA, EC_UNSPECIFIED (inlining).
- Tests: test_impact 3 cases (pairing in order, address-only evidence change is no change, evidence multiset, each field alone, reached_from names with the same count, no call graph on one side); 11/11 planted bugs caught (6 survived the first version of the tests; single-change cases added). test_cli: 6 --compare checks (same report -> 0, findings added -> 1, not a report -> 3, usage -> 64).
- Limits: findings with the same key pair in report order (a reordering inside one key can show as CHANGED); `reached_from` lists at most 4096 names (counted beyond); exported functions are named by one export name; ordinal-only exports share the name "<export by ordinal>".

## Output and accuracy pass (SPEC D29, 2026-12-21)

- DB 48 -> 60 entries: 12 names from `bcrypt.h` (lines 462-687, 829), each checked against the header by script. bcrypt: RSA, FFDH, DSA now SUPPORTED (were UNRESOLVED on the WEAK names alone); rsaenh RSA, dssenh FFDH+DSA SUPPORTED; kernel32 and notepad still no finding.
- Dependency chains: first test run showed a redundant chain back into a module the import already reaches directly (b -> c!G -> b!F -> c!G2); rule tightened (a module reached directly or by a shorter chain is done) in the code and in the checker. Unit test with 4 modules, a cycle, two crypto functions in one module and an unreached finding; 7/7 compiling planted bugs caught.
- certutil + crypt32 + ncrypt + bcrypt: 70 imports reach crypto directly, 99 chains through a further module, e.g. certutil -> crypt32!CryptSignMessage -> ncrypt!NCryptSignHash.
- HTML report checked in the browser pane: 4 reports + map listed, map page renders 5 sections, no console errors. Data is embedded as JSON (`</` escaped) and shown with text nodes only.

## Production packaging (SPEC D31, 2026-12-23)

- Large folder (320 files, Common Files + the VS x64 tools): was over 110 s (did not finish), now 29 s. Causes: one worker at a time, and the dependency map repeating a name lookup for every pair of modules (output byte-identical after the fix, 40 System32 modules). All 320 reports equal those of the sequential run. report.html 202 MB -> 4.9 MB (call graph only in json\).
- Tests: Debug 32/32, Release 30/30, ASan 32/32, msvc-dist package tests passed; test_cli compares --jobs 1, 2, 7 and 64.
- Fuzzing, 1800 s each, 0 crashes, timeouts or slow units: fuzz_pe 29,298 inputs (only 16/s), fuzz_worker_proto 13.1 M, fuzz_cbom 5.2 M. Then the CI fuzz step on commit c0309a2: 6 harnesses, 30 s, 0 crashes. fuzz_db, fuzz_der and fuzz_x86 had no new 30-minute run.
- Not done: a PC without Visual Studio, code signing, a real release key, licence. src/core/depmap.c has no fuzz harness; it reads only reports that passed qs_report_check.

## Phase 2: 32-bit, .NET, function names, accuracy (SPEC D32-D35, 2026-12-23)

- 32-bit: Zydis cross-check on 19 SysWOW64 DLLs, 31,126,879 offsets, 0 mismatches. 24 new x86 corpus builds: verify.py 48/48; against the MAP files 14,916 of 14,929 functions found, 42,695 of 42,868 call sites credited to the right function (99.6%), 0 wrong call sites, paths or import names. SysWOW64: 3,062 files in 62 s, 3,055 COMPLETE (before: nearly all UNSUPPORTED).
- .NET: `tools/check_clr.py` against System.Reflection.Metadata: 2,114 files, 1,525 with metadata, 185,227 TypeRef rows, 0 differences. End to end on 200 assemblies: every DB type found, nothing extra. A test caught a bug before release: images with no file-backed sections failed the whole scan (VALID_EMPTY was refused by the new reader).
- First measurement on software no rule had seen (3,618 distinct files under Program Files and the user's Programs folder; truth = named exports / imports with an algorithm prefix, and files with no crypto keyword at all), BEFORE D34:
  - 12 libraries that export the OpenSSL API: 34 of 60 (file, algorithm) pairs found (RSA 12/12, ECDSA 12/12, FFDH 10/12, DSA 0/12, ECDH 0/12), all UNRESOLVED.
  - 11 modules that import those functions: 1 of 11 found.
  - 216 files without any crypto keyword: 0 findings.
- Cause: imported and exported names were never compared. D34 adds them. After: 60/60 and 11/11 SUPPORTED, 216 still clean. These files are no longer an independent test of D34.
- The same scan showed 11 wrong FFDH findings resting only on `L"DH"` (C runtime and country tables in CryptoForge, a Borland runtime, Office MSO.DLL). D35 removes them.
- Hold-out (Visual Studio, Windows Kits, .NET SDK, Microsoft SDKs; kept out of the set above while D34 and D35 were written): `tools/accuracy_survey.py`, 16,530 distinct files, 1,227 with truth: 56 of 56 (file, algorithm) pairs SUPPORTED, 1,207 clean files, 0 false alarms.
- What these numbers do not say: the positive truth is also based on function names, so after D34 it mostly tests that the tables are read correctly on real files. Statically linked crypto without names is measured only by library text in the first set: Go crypto/rsa 5/5, BoringSSL 11/12 and OpenSSL 20/24 files had a finding (of the 4 OpenSSL files without one, `_hashlib.pyd` uses hashes only, two `ssleay32.dll` import by ordinal; `cpprest_2_10.dll` and the BoringSSL file were not explained). With 0 of 1,207, the 95% upper bound of the false-alarm rate on such files is about 0.25% (rule of three).
- Limits: imports by ordinal and GetProcAddress are not named; a .NET file is always PARTIAL (exit 2 even when a finding is SUPPORTED, by the documented precedence).
- Planted bugs in the new code: 26 in `pe_clr.c` and `analyze.c`. The first run caught 17, 7 survived and 2 did not build. New boundary tests (`bounds`) and re-planting the two in a form that builds brought it to 23, two of them seen only by the ASan build. The 3 left: the stream-count cap and the 32-character name cap only bound the work (the outcome is the same); the "." separator check matters only for a namespace that ends inside a DB name.
- Full CI on 2929e2c plus the log and survey changes: Debug 33/33, Release 31/31, ASan 33/33, six fuzzers 30 s each, 0 crashes. The `bounds` test was added after it and run in Debug and ASan. No 30-minute fuzz run on the phase 2 code yet.

## RSA key sizes (SPEC D36, 2026-12-23)

- New reader `src/core/rsakey.c`; sizes appear in the terminal, JSON, CBOM (certificate / related-crypto-material) and HTML.
- Independent check, `tools/check_keys.py`: every reported object is cut out and read by OpenSSL, and every key found by a second method must have been reported. Git 628 files (49 distinct objects), System32 508 (143), Node.js + GitHub CLI + VirtualBox 66 (146), .NET + osquery 5,020 (202): 0 wrong sizes. The sets overlap in objects. Two places not reported: a 512-bit CryptoAPI blob with exponent 1 in System.Security.Cryptography.dll (two versions), refused on purpose because it is no usable key.
- The 5,020 .NET files hold 5,011 files with keys, all code signing or strong names: 0 key findings. node.exe: 35 RSA-2048 and 66 RSA-4096 certificates (its root store). msys-gnutls-30.dll holds an RSA-2048 private key as PEM text.
- Found while testing: RSA keys below 2048 bits were given the 2030/2035 dates of IR 8547, whose tables start at 112 bits. They now say "already disallowed" (SP 800-57 Pt1 r5 Table 4). The HTML overview showed only the last RSA finding of a file; it now joins them.
- Planted bugs: 59 in the new code. First run 42 of 57 caught (one did not apply); strictness tests added; now 58 of 59. The one left (`cm != (bits + 7) / 8`) cannot change a result: the modulus size is compared with BitLength again two lines later.
- Accuracy survey repeated on 7,002 files (part of the earlier hold-out): 15 of 15 known pairs SUPPORTED, 174 clean files, 0 false alarms.
- Full CI: Debug 34/34, Release 32/32, ASan 34/34, six fuzzers 30 s each, 0 crashes. Only the HTML viewer's text and docs changed after it. No 30-minute fuzz run on this code.

## Phase 3, step 1: big-number code (SPEC D37, 2026-12-23)

- Purpose: a file whose names and constants are encrypted still has to multiply big numbers. `qs-pedump --bignum FILE` lists the places; reports carry `bignum_code`.
- Against the linker MAP files of the 48 corpus programs every region lies in big-number arithmetic: mbedtls_mpi_core_mla, wolfSSL _sp_mont_red (x86), libsodium fe25519_mul/sq/sq2 and sc25519_muladd, and also Poly1305 (4 functions) and Argon2 fill_block (x86). The last two are not public-key crypto: the reason this is an observation and not a finding.
- The same check caught a mistake: IMUL with a constant is array indexing in /Od code, so SHA-512, AES and ChaCha20 were reported. Constant multiplies no longer count.
- Programs found, x64: libsodium 6 of 6, mbedTLS 4 of 6 (not /Od), wolfSSL 0 of 6. x86: mbedTLS 6 of 6, libsodium 4 of 6 (not /Od), wolfSSL 4 of 6 (not /Od). Controls without crypto: 0 of 12.
- Real files, measured before constant multiplies were dropped (which can only remove hits): 70 random System32 files 0 hits, 90 random SysWOW64 files 2 (HardwareId.dll, webauthn.dll), 250 random files under Program Files and Git 8 (7 with crypto or big-number library text, and d3dcompiler_47.dll, a false alarm that the later change removes). The first density-only version on 629 files (Git, VirtualBox, Node.js, GitHub CLI, osquery): 25 hits, 21 with library text; the others are libgcc (2), apr and libSkiaSharp. Files with no crypto keyword: 0 hits of 237 in these four runs.
- Instruction classes compared with dumpbin on 457,775 distinct encodings from 6 DLLs: no real difference. 155 text mismatches are instructions dumpbin prints behind a `rep`, `lock`, `xacquire` or `vex` prefix word.
- Planted bugs: first run 33 of 36; three tests added, now 36 of 36.
- Tests: Debug 35/35, Release 33/33, ASan 35/35. fuzz_pe and fuzz_worker_proto, the two harnesses that reach this code, 30 s each: 0 crashes. The other four were not repeated.

## 30-minute fuzz campaign on dd9be93 (Phase 2 with RSA key sizes, before D37; 2026-12-23)

1800 s per harness, two at a time, 0 crashes in all six: fuzz_pe 55,016 inputs (30 per second, the weakest of the six), fuzz_db 179,294,593, fuzz_x86 844,560, fuzz_der 26,546,317, fuzz_worker_proto 23,792,630, fuzz_cbom 7,043,496.

30-minute runs on e322806 (D37): fuzz_pe 30,759 inputs, fuzz_worker_proto 9,362,260, 0 crashes. Other work ran on the PC at the same time.

## Phase 3, step 2: static UPX unpacking (SPEC D38, 2026-12-23)

- `qs-pedump --unpack-upx FILE OUT` writes the rebuilt program. Against `upx -d` of UPX 5.3.1: 65 of 65 files equal outside the resource directory, which we do not rebuild: 20 packings of 5 corpus programs (4 methods), 45 of Windows and Git DLLs and EXEs, 32- and 64-bit, 10 of them `--exact`. This ran before the certificate change below, which makes our security directory entry differ from `upx -d` on purpose.
- `tools/check_upx.py`: scan of the packed file against scan of the original, 65 of 65 pairs with equal findings and evidence (59 findings, 386 evidence items). Before this step a packed corpus program gave 0 findings and PARTIAL.
- The first run gave 63 of 65. Two signed DLLs packed with `--force` keep their old certificate as an overlay, and its RSA identifiers became a false RSA finding. Such an overlay is now marked as a certificate table again.
- Planted bugs: 64 of 86 caught at first; tests added, then the survivors and the report changes repeated: 4 left. Two cannot change a result (relocation flag tested twice, one-descriptor import table), one is an LZMA length class that our two test vectors do not reach (real LZMA files do), one is the size limit for a very large overlay.
- New harness fuzz_upx (checksums off). 30 s: fuzz_upx 121,059 inputs, fuzz_pe, fuzz_worker_proto, fuzz_cbom: 0 crashes. Debug 36/36, Release 34/34, ASan 36/36.
- Not covered: other packers, UPX files whose pack header was wiped, UPX versions other than 5.3.1 (the format versions 12 and 13 are the same code path, but no old release was tried).

30-minute runs on c88b4fc (D38): fuzz_upx 16,277,286 inputs, fuzz_pe 68,535, fuzz_worker_proto 16,995,431, 0 crashes. Other work ran on the PC at the same time.

## Phase 3, step 3: unpacking by emulation (SPEC D39, 2026-12-23)

- Interpreter against the real CPU (`scripts\emucheck.cmd`): first 2,665,510 (64-bit) and 2,704,925 (32-bit) instructions, after the last change to cpu.c 887,966 and 901,525: 0 differences. A short 64-bit run is now a ctest. Jumps, calls, RIP-relative and absolute addresses are covered by `test_emu` instead.
- Test files: the 65 UPX files of step 2 with the pack header overwritten and the sections renamed, so that neither UPX nor our static unpacker accepts them. Before: 0 findings. Now 65 of 65 give the findings and evidence of the original program (59 findings, 386 evidence items). Entry point right in 65 of 65 (against `upx -d`).
- Reaching that took three fixes. Without relocations 12 of 65 differed (references through pointer tables were missing): the relocation table is now rebuilt from a second run at another base. The second run needs the packed file's own relocations applied, as the loader does. Rebuilt tables against `upx -d`: all 257,800 relocations present, 575 extra ones, all in the stub's own area.
- Found by reading the code: the rebuilt import table's buffer was sized for module names of at most 256 characters; it now uses the real length.
- Ordinary files: 500 random files from System32, SysWOW64 and Git, 1 with packing indicated, none emulated into an image, 9 s in total.
- Worst case, a stub that never ends: 19 to 35 s in Debug, 21 s in Release (worker timeout 120 s).
- Planted bugs. Unpacking and reports: 43 of 77 caught at first, after more tests 62 of 77 (1 did not apply). Of the 14 left, 2 are buffer sizes that only ASan could see and the rest are redundant checks or cannot change a result in the tests. Interpreter: 53 of 72 random mutants caught; the survivors showed two untested forms (RIP-relative operand followed by an immediate, MOV with an absolute address), for which tests were added; not repeated after that.
- New harness fuzz_emu. All eight harnesses 30 s: 0 crashes (fuzz_emu 12,435 inputs; 20,263 in an earlier 60 s run). Two crashes before that were mistakes in the harness itself. Debug 38/38, Release 36/36, ASan 38/38; corpus 48/48.
- Not covered: every real stub tested is UPX's; other packers were not available as test files, only stubs written for `test_emu`. Stubs that detect an emulator, wait for events, use exceptions, FPU code or their own virtual machine stop early, and the file is then reported as before (PACKING PARTIAL).

30-minute runs on a0b0035 (D39): fuzz_emu 339,458 inputs, 0 crashes. fuzz_pe stopped after 68,433 inputs with one timeout (24 s, limit 20 s) and two slow inputs, no memory error. The input is a 787-byte file that claims more than a million exports: the export parser's known weak spot, made worse because emulation analyses a second image. The export limit is now 65,536 entries instead of 1,048,576: ordinals and the ordinal table are 16-bit, so nothing can refer to a later entry, and a larger table is reported PARTIAL as before. The largest table in 4,210 DLLs on this PC has 65,527 (OART.DLL). The timeout input now takes 1.6 s in the fuzzer and 0.5 s as a Debug scan (before 2.1 s). Debug 38/38.

## Phase 4: CI gate (D40, 2026-12-23)

- New: `--policy`, `--baseline`, `--write-baseline`, `--sarif`; `docs/CI.md`, `tools/validate_sarif.py`, `fuzz/fuzz_gate.c`.
- The unit tests found a real bug while writing: a misspelt top-level policy member was accepted.
- Fixed on the way: non-ASCII file names were written byte by byte (`caf\u00c3\u00a9`) in reports, HTML, CBOMs, dependency maps and `--compare`. They are now correct, tested with Urdu and an emoji.
- Planted bugs in gate.c: 33 of 33 caught in the last run. Earlier runs had survivors: one was dead code and was removed, the others got tests. The first count was unreliable (mutants shared one output folder), so it was redone with a folder each.
- fuzz_gate 30 s: 213,769 inputs, 0 crashes; fuzz_cbom 30 s: 399,090, 0 crashes. Debug 40/40, Release 38/38, ASan 40/40.
- Not tried: a SARIF viewer, a real CI server. GitHub code scanning needs line numbers, which programs do not have.
- The fuzzer's memory use showed a leak: `qs_gate_add` kept the nodes of a report that does not parse. Fixed; 20,000 repeats stay at 2 MB (before: 404 MB). The scanner itself only passes reports it has just written.
- The first 30-minute fuzz_gate run stopped after 407,915 inputs: a report with an asset class the scanner never writes got a shortened name in the baseline, which then did not cover it. Not reachable from real reports; such a report is now refused. The input replays cleanly and 60 s of fuzzing (491,075 inputs) found nothing. The 30-minute run was started again.
- Second 30-minute fuzz_pe run (6b867af): stopped after 77,993 inputs by a timeout, no memory error. The 1,579-byte input holds an endless loop, so emulation ran to its limit of 300 million instructions: 16 s in a Debug scan (PARTIAL, as designed), over 20 s in the slower fuzz build. Only the fuzz build now uses a lower limit (2 million); the product is unchanged. Started again.
- fuzz_gate, 30 minutes on ee96130: 17,109,121 inputs, 0 crashes, peak memory 513 MB.
- fuzz_pe, 30 minutes on 16c7d8e: 93,357 inputs, 0 crashes, 0 timeouts, peak memory 554 MB. About 51 inputs/s, so this is weaker evidence than the other harnesses.

### Phase 4: inventory of several computers (SPEC D41, 2026-12-23)
- `--inventory` merges saved reports; new `src/core/inventory.c`, viewer page, CSV, `docs/INVENTORY.md`.
- `tools/check_inventory.py` (no shared code) recomputes every count and list. Trial: 226 real files of this PC plus three simulated computers made from the same reports (858 reports, repeated scans, an Urdu name, a name that is a spreadsheet formula): all agree. A changed count and a removed place were both reported. 100 simulated computers, 20,000 reports: all agree, 46 s in the Debug build.
- Planted bugs: 44 of 51 caught at first; tests added; now 50 of 51. The one left skips the message of report_check, and the report is refused all the same.
- fuzz_inventory 40 s: 6,442 inputs, 0 crashes. Page checked in the browser; an old 20-pixel overflow of the file list on narrow screens fixed.
- Not tried: reports of more than one real computer, a real network share, the CSV in Excel.

- 30-minute fuzz_inventory on `a74cc94`: 456,980 inputs, 0 crashes, 281 MB peak (253/s).

## Constant arguments of crypto calls (SPEC D42, 2026-12-23)

- `src/core/dataflow.c` (value tracker, API table), `watched_calls` in `src/core/code.c` (call sites, thunks, start of the straight run). First data-flow analysis; the rest of data flow is still not done.
- Tracker against the interpreter of `src/emu/cpu.c` (itself compared with the CPU): 1.19 million random steps, 185,288 constants and 378,305 stack slots compared, 0 differences. It found one real error first: slots kept after the stack pointer moved elsewhere.
- Known programs (`corpus/calls`, 45 functions, x64 and x86, /Od /O1 /O2, never run): 45 of 45 as in the source in all six, 0 wrong. At first /Od gave 19: there the compiler puts names in writable data; now read, as MODERATE evidence.
- Real files: 570 DLLs and EXEs of System32 and SysWOW64 that contain one of the function names: 2,013 calls; 376 pass a public-key algorithm, 35 only a key size, 775 another algorithm, 827 (41%) not determined. `tools/check_calls_real.py` traces each of the 411 claims backwards in dumpbin's text: 410 agree; the one other passes length 0 with the P-256 handle, and the reported 256 bits come from the handle.
- Effect on those files: 21 findings went from UNRESOLVED to SUPPORTED, 9 are new.
- Planted bugs: 60 of 63 caught. Left: two that cannot change a result or are repeated by another check, and the 32-bit tail-jump wiring in `one_call` (the argument offset itself is tested).
- `tools/check_refs.py` failed at first: it did not know the new evidence kind; it now checks that its bytes are a call or jump.
- Debug 42/42, Release 40/40, ASan 42/42, corpus 48/48. The post-quantum table of the page made narrow windows scroll sideways; fixed.

- 30 minutes on `5569fa7`: fuzz_pe 48,570 inputs (26/s, weak evidence), fuzz_worker_proto 33,570,706; 0 crashes in both.

## Keys other than RSA (SPEC D43, 2026-12-23)

- `tools/check_key_forms.py` (test `test_key_forms`): 84 objects made by OpenSSL while the test runs, 57 to report, 27 that must not be; MASM and C, 0 wrong.
- Real files, every object read again by OpenSSL (`tools/check_keys.py`): Git 134 files, Node.js 1, System32\drivers 474, .NET 1,209: 0 wrong.
- Planted bugs: 24 of 38 caught by the unit test before its last three cases were added; not measured again. Some of the rest (algorithms swapped) are only covered by `test_key_forms`.
- Found late: the schema did not know key form SEC1_PRIVATE, so a report of msys-gnutls-30.dll was invalid against it. Fixed; `test_key_forms` now validates its reports.

## Post-quantum algorithms (SPEC D44, 2026-12-23)

- `src/core/pqscan.c`, report section `post_quantum`, CBOM components, readiness table on the overview page.
- `tools/check_pq.py` (own search, tables read from the text of FIPS 203/204): 640 files of System32 and Git, 0 differences. 22 have post-quantum evidence; all 22 are crypto, TLS, SSH or WebAuthn files. msys-gcrypt-20.dll is found by its ML-KEM table alone.
- Planted bugs: 28 of 33 caught at first (one did not compile), 33 of 33 after more tests.
- Debug 44/44, Release 41/41, ASan 44/44, corpus 48/48, 252 post-quantum assessments recomputed with 0 mismatches.
- Not covered: tables in another order or made at run time, SLH-DSA code without a name or OID, use of the algorithm.

## Values from other paths and callers (SPEC D45, 2026-12-23)

- Measured first where values were lost in the 827 undetermined calls of the 570 files of D42: about 280 at a join of two paths, about 150 in parameters, about 150 had a known constant that names no single algorithm (or, for 57 EC blobs, one not in the table).
- Same 570 files now: undetermined 827 -> 655 (41% -> 33%), public-key 376 -> 508, other algorithm 775 -> 814, size only 35 -> 37. No earlier claim lost; 46 findings are new and 5 went from UNRESOLVED to SUPPORTED.
- `tools/check_calls_paths.py` (backwards through dumpbin's text of the whole file, no shared tracing code): all 122 followed claims agree. Control with every algorithm replaced by a wrong one (116 claims): 91 refused, 25 not, so the check is not strict for a call that can take several algorithms. `tools/check_calls_real.py`: 467 of 468 direct claims agree, the other is the known BioIso.exe case.
- `corpus/calls` has wrapper functions now: 48 of 48 as in the source in all six builds. The first run missed one: a 32-bit register copy (`mov r8d, edx`); now followed.
- Planted bugs: 25 of 45 caught at first, after more tests 37 of 45. A count of 45 of 45 in between was wrong: the test needs 15 s for the interpreter comparison, so the runs had only timed out. Left: the two work limits, a 32-bit tail jump, and checks that others repeat.
- Worst case built by hand (5.3 MB of branches, 300 calls, the 4-million-instruction limit reached): 1.7 s in Debug.

## .NET method bodies (SPEC D46, 2026-12-23)

- Compared with Microsoft's readers (`tools/il_oracle.ps1`, `tools/check_il.py`): 1,525 .NET Framework files and 795 files of Visual Studio, the .NET SDK and others; 3.2 million bodies, 2,103 calls to public-key members: address, member, algorithm, calling method and size all agree, 0 files differ. 34 calls pass a constant size. In 2 the reference text shows a number (0xA400) that the scanner does not claim: the call is reached from two sides.
- Known answers (`corpus/dotnet/t.cs`, built by the .NET 9 compiler with and without optimisation and by the .NET Framework compiler): 27 of 27 in all three.
- Two errors found by these: `new CspParameters()` as second argument lost the size; and `b ? 1024 : 2048` was reported as 1024 when a `nop` stood at the join (only the Framework compiler writes one).
- Of the 1,525 Framework files 1,519 are COMPLETE now (all were PARTIAL before D46), 6 are PARTIAL for packing indicators.
- Planted bugs: 48 of 69 caught at first, 60 after more tests. Left: reads past the end that only a sanitizer sees, and checks that others repeat.
- 30 minutes of fuzzing on 69e1f7a: fuzz_pe 68,412 inputs, fuzz_worker_proto 62,123,864, 0 crashes.
- 30 minutes of fuzzing on f6c2f7f (data flow, D45): fuzz_pe 71,477 inputs, fuzz_worker_proto 43,325,989, 0 crashes.

## BouncyCastle for .NET (SPEC D47, 2026-12-23)

- Before: `Certes.dll`, a certificate client built on BouncyCastle, gave 0 findings and exit 0. Now RSA, ECDSA and EC, exit 1.
- 25 real files (BouncyCastle 1.9, 2.2.1, 2.7.0, SSH.NET, Certes, WebPush, iText adapter, DocuSign; NuGet, hashes checked): 249,967 bodies, 544 calls, 0 files differ from Microsoft's reader (`tools/check_il.py`, whose name rules are written separately).
- Known answers (`corpus/dotnet/bc1.cs`, `bc2.cs`, .NET 9 compiler, with and without optimisation): 386 of 386, among them all 367 names of the library's signer map.
- `VS.Renci.SshNet.dll` (Visual Studio) carries a copy of parts of BouncyCastle under `Renci.SshNet.Security.Org.BouncyCastle`: the reason for the prefix rule.
- Planted bugs: 31 of 46 caught at first, 41 after more tests. Left: two that cannot change a result, one bound that hostile tables alone reach, one for mixed native methods, one for a namespace that no DB row has.
- The schema check on these reports found an error in the schema of feeb574: `managed_code` did not allow X25519 and ED25519 (7 of 30 reports refused). Fixed; 830 reports valid. 800 Visual Studio and .NET SDK files rescanned: 1,309 calls, 0 differences, one file with other findings than before (the SSH.NET copy, as intended).

- 30 minutes of fuzzing on 87dfe6c (.NET code, D46): fuzz_pe 71,715 inputs, fuzz_worker_proto 35,573,459, 0 crashes.
- 30 minutes of fuzzing on feeb574 (BouncyCastle, D47): fuzz_pe 75,046 inputs, fuzz_worker_proto 46,267,292, 0 crashes.

## More curves and encrypted keys (SPEC D48, 2026-12-23)

- `tools/check_key_forms.py`: OpenSSL makes one throw-away key of every kind in every form; 260 objects, 201 to report, 59 that must not be: 0 wrong, with the MASM and the C routines. The curve is compared too.
- Real files read again by OpenSSL (`tools/check_keys.py`): Git 453 files, 350 System32 DLLs and node.exe: 0 wrong, 0 not reported. None of them holds a key on one of the new curves or an encrypted key, so those are shown only on made files.
- One difference was looked into: msys-gnutls-30.dll holds an EC P-384 private key as PEM on one line. OpenSSL refuses PEM without line breaks and reads the same key once they are added; the checker now adds them.
- Planted bugs: 46 of 62 caught at first, 61 of 64 after more tests. Two rules came out of these tests: an inner OID may not be empty, and the AuthenticatedSafe must fill its OCTET STRING. Left: two checks that nothing follows an inner element, and a damaged DEK-Info header.
- 30 minutes of fuzzing on a52715a: fuzz_pe 71,390 inputs, fuzz_worker_proto 18,899,070, 0 crashes.

## Real packers other than UPX (SPEC D49, 2026-12-23)

Data: S44, 12 programs per packer. The first half of each packer's files was used while writing the code ("dev"), the second was not looked at until the emulator was finished ("holdout"). Windows Defender removed some files (all of Amber, some of others); they are left out and nothing was done about it.

Recovery = at least 90 % of the original's code bytes at the right address, emulator alone (`tools/emucheck/unpack_compare.c`), holdout:

| | before D49 | now |
|---|---|---|
| all | 60 of 137 | 101 of 137 |

| Packer | holdout now | | Packer | holdout now |
|---|---|---|---|---|
| ASPack, BeRoEXEPacker, EXpressor, Eronana, JDPack | 6/6 each | | MEW, MPRESS, Neolite, PECompact, Packman | 6/6 each |
| RLPack, UPX, Yoda-Crypter | 6/6 each | | WinUpack | 5/5 |
| FSG, NSPack, PEtite | 5/6 each | | Exe32pack | 3/6 |
| Enigma Virtual Box | 0/6, its code is in plain view | | Alienyze, Molebox, TELock, Yoda-Protector | 0/6 each |

- Dev half: 96 of 130 now. Before: 62 of 146, counted before Defender removed files, so not directly comparable.
- Whole scans (`tools/check_packers.py`, both halves, 267 files): opened 230, opened or reported as not COMPLETE 263. Of 80 programs whose original has findings, 76 show all of them. Missed (all RSA): NSPack psshutdown, TELock, Themida and Yoda-Protector openedfilesview. 4 files show an RSA finding that the original has only in its signature: three with other bytes around the old certificate table (Alienyze, Exe32pack, UPX with one byte before it), one Enigma file not looked into.
- EXEC_GROWS and the leftover-signature rule were made after looking at whole scans of BOTH halves, so the 230, 263 and 4 are not a blind test. Before them: opened 205, 22 false RSA findings.
- 4 files (Exe32pack) are neither opened nor flagged: such a file can read COMPLETE although it is packed.
- Ordinary files: 380 from System32, SysWOW64 and Git scanned with the D48 and the new build, 0 differences. UPX without headers: 65 of 65 pairs still match.
- Interpreter against the real CPU: 857,706 + 512,269 (64-bit) and 904,183 + 542,821 (32-bit) instructions, after the last change 51,188 and 54,360: 0 differences.
- Planted bugs: a first count of 60 of 65 was wrong, because time-outs of a slow debug build counted as caught. With an optimised build and an unchanged control: 37 of 63 at first, 50 after more tests. Left: 13, mostly limits and repeated checks; the alignment and range check of a handler record, the limit of 16 TLS callbacks and a read that starts past the end of the own file are real gaps in the tests.
- `test_key_forms` timed out under ASan (300 s): the C scanner needs 4.4 s per file there, MASM 0.5 s, for 260 files. Not new code. The two variants now run side by side with 12 jobs each: 163 s, 0 wrong.
- Schema check on 63 reports of packed files found that `entry_rva` 0 was not allowed; fixed (0 only together with `layers` 0), 63 of 63 valid, two reports with a broken pair refused.
- Fuzzing for 40 s found a 1,334-byte file that took 3.9 s (0.27 s before D49): its entry point lies in 64 MB of zero bytes, and `00 00` is a valid instruction. The run now stops after 256 of them in a row; 0.75 s in a Debug build. Holdout and UPX results are unchanged.
- `fuzz_emu` stopped on its own old rule (no image without executed code); the rule now follows D49. After that 90 s, 21,154 inputs, 0 crashes; fuzz_pe and fuzz_worker_proto 40 s each, 0 crashes.
- Suites on the final code: Debug 45/45, Release 42/42, ASan 45/45, corpus 48/48.

## Hostile files and the evidence budget (SPEC D50, 2026-12-23)

- Found by trying it: a copy of `BioIso.exe` with 250,000 appended RSA OIDs gave FAILED ("crypto_calls without evidence", exit 3) instead of its 11 findings. The flood used up the budget, the calls got no evidence, and the controller refused the report. Now: all 11 findings, PARTIAL, exit 2 (`tools/check_flood.py`, a ctest).
- The first repair took 96 s for that file: the post-quantum section searched the evidence list from the start for each of 100,000 items. The search now goes on from the last item: 1.7 s. The same search in `--compare` was changed too.
- 380 ordinary files: 0 differences to the D48 build.

## P-224 and OpenSSH keys (SPEC D51, 2026-12-24)

- `tools/check_key_forms.py`: 302 objects made by OpenSSL and ssh-keygen (24 OpenSSH files: 6 key kinds, without passphrase and with 3 ciphers), 238 to report, 0 wrong, MASM and C scanner.
- 32 planted bugs, one of them an unchanged control. First run 28 caught; the 3 real survivors (even RSA exponent, ssh-dss with a field missing, curve name unlike the key type) got tests.
- Git for Windows: 42 distinct keys re-read by OpenSSL, 0 wrong, 0 not reported. `msys-gnutls-30.dll` holds a P-224 private key that was not reported before. No OpenSSH key was found there.

## Release preparation (2026-12-24)

- 30-minute fuzz runs on ad567b0: fuzz_emu 305,554 inputs, fuzz_pe 43,264 inputs (24 per second, so the weaker test), 0 crashes.
- `--help` and `--version`; changelog, security policy, third-party notices and user guide, all in the zip. `package.ps1` refuses a release without `LICENSE.txt`.
- Debug 46/46, Release 42/42, ASan 46/46, corpus 48/48, UPX 65/65; 380 ordinary files: 1 differs from the D48 build, the P-224 key above. The preview zip was tried from a new folder on this PC only.
- 30-minute fuzz runs on 929a78e: fuzz_pe 46,235 inputs (25 per second), fuzz_worker_proto 25,419,409 inputs, 0 crashes. One 5,357-byte input took 12 s during the fuzz_pe run and 24 s when replayed alone, which is over the 20 s limit, so it can stop a later fuzz run. Its code section claims address 0xA001000 (160 MB) in the image. The scanner itself needs 0.7 s (preview zip) and 1.0 s (Debug, MASM and C, with and without the call graph). With that address changed to 0x1000 the replay takes 0.08 s. The fuzz build now emulates images up to 16 MB only (the scanner: 256 MB, unchanged).

## Packed files without a warning (SPEC D52, 2026-12-24)

- 4 Exe32pack files neither opened nor carried a warning. An empty first section now is enough: 267 of 267 packed files are opened or flagged (263 before), 0 of their originals. Installed software: 1 of about 38,000 files (`mssrch.dll`).

## Names built by code (SPEC D53, 2026-12-24)

- `corpus/strings/t.c`, 5 names hidden in 5 ways (XOR loop, stored character by character, in place with a 4-byte key, running subtraction, rotated bits), 3 controls; x64 and x86 at /Od /O1 /O2: 30 of 30 names, 0 wrong (`tools/check_strings.py`). These are our own programs and the code was completed with them (29 of 30 before SSE2 was added), so this is not a detection rate for real obfuscated software.
- False alarms: 0 on 1,504 installed files (600 System32, 500 SysWOW64, 404 other programs), about 1.9 million functions, with the first version; 0 on 700 files with the final one. It also means: no hidden crypto name was found in real software, so usefulness there is unproven.
- The interpreter learned the SSE2 integer instructions (compilers vectorise decoding loops). `tools/emucheck`: 2.6 million instructions, 64- and 32-bit, 0 differences to the real CPU.
- `test_analyze` caught a mistake: images without content sections (VALID_EMPTY) made the whole analysis fail. Fixed before commit.
- Time: 200 System32 files 5.7 s before, 7.8 s after (optimised build, on battery); about 10 ms per file.
- Planted bugs: 24 of 28 caught; 3 of the rest only cost time, 1 concerns running out of imitated heap.

## Critical review: Go programs, long paths, options (SPEC D54, 2026-12-24)

- Found by scanning installed Go programs: `gh.exe`, `git-lfs.exe`, `azcopy.exe`, `ollama.exe` and `ollama app.exe` contain RSA and ECDSA, but the reports were COMPLETE and named only X25519 and Ed25519 or Curve25519. A silent miss, the worst kind.
- Now: 109 of 109 names in 5 programs (Go 1.17, 1.25, 1.26), addresses included, compared with a separate Python reader (`tools/check_go.py`, `tools/gotab.py`). Both readers follow the same Go source, so an error in reading that source would show in neither.
- Source: go1.27.5.src.tar.gz (SHA-256 as published on go.dev) and golang.org/x/crypto v0.62.0 (hash as in sum.golang.org).
- Planted bugs in the table reader: 25; the first tests caught 16, with guard pages and more cases 21. The other 4 remove a second check of the same thing.
- Paths of 260 characters and more could not be opened, and folders that deep were only counted in a warning. Now scanned, also on network shares.
- `--recurse` left out `.pyd`, `.node`, `.ocx`, `.cpl`, `.scr`, `.drv`, `.ax`, `.acm`, `.efi` and `.com`; Python's and Node's crypto modules have such names. Included now.
- `--timeout-ms 5x` was read as 5. Numbers must now be whole and in range, and the message names the option.
- Checked and fine: junction loops, file names with `%`, `&`, quotes and Urdu letters, empty files, folders named `.dll`, spreadsheet formulas in the inventory CSV.
- Rust programs (`uv.exe`, `code-tunnel.exe`): RSA, ECDSA, X25519 and more are found through object identifiers and constants, as UNRESOLVED.
- Search for silent misses: 2,984 installed files; 1,746 different ones contain public-key words, 1,687 of these had no finding. Nearly all hold only the "RSA" of a .NET strong-name key or a code signing certificate. 23 had other words; read by hand, two were real misses: `ssleay32.dll` (OpenSSL 1.0's TLS part, imports by number only) and `SirepClient.dll` (SSH names). Protocol names added (SPEC D55).
- Effect of the names on 2,500 installed files, old DB against new: nothing lost, 5 files gained 6 algorithms (ssh.exe and two SSH helpers Ed25519, libssl ECDH and ECDSA, cpprestsdk ECDH). No file without findings got one.
- Survey on all of `Program Files` and `Program Files (x86)` (`tools/accuracy_survey.py`): 21,692 distinct files, 2,196 with truth; 122 of 122 (file, algorithm) pairs SUPPORTED, 2,156 clean files, 0 false alarms. Not an independent set: it contains files the rules were developed on. The truth is exported and imported function names, so it says nothing about crypto without names. The first run showed 104 of 122: the tool kept the last finding of an algorithm, not the strongest; the scanner had reported all as SUPPORTED. It did show that the new protocol names made a useless second finding; fixed (D55).
- Fresh clone with a throwaway key: Debug 48/48, Release 44/44. Without a key the build passes but silently leaves out the end-to-end tests, so the workflow makes one. `.github/workflows/ci.yml` has not run on GitHub.
- Packers: 235 of 267 files open, all 267 are marked as packed; all findings in 76 of 80 programs with crypto.
- PE fuzzing: numbers were written with snprintf, which took 80 % of the time under ASan; and every input was analysed twice. 161 inputs of a grown corpus: 12.7 s before, 4.8 s now.
- ASan suite: 46 of 47; `test_strdec` read one byte behind its own test string. Fixed; that test and `test_analyze` pass.
- Also fixed: `--json-dir` with a missing folder lost all reports at the end of the scan; direction marks in file names reached the terminal.
- 30 minutes of fuzzing per harness on f03d66b (D53 to D55): fuzz_pe 65,729 inputs (36/s, other work running at the same time), fuzz_emu 102,088, fuzz_worker_proto 16,497,392; 0 crashes, 0 timeouts. The 10 lines added to `analyze.c` afterwards (name-only findings) are not covered.

## Market review, key files, ELF, library versions (SPEC D56, D57, 2026-12-24)

- Review: `docs/MARKET_REVIEW.md`.
- Certificates against OpenSSL (`tools/check_certs.py`): all certificate files on this PC, 2,930 certificates (637 different): dates and signature algorithm equal, none missed. The first run missed every `TRUSTED CERTIFICATE` block; fixed.
- ELF against readelf (`tools/check_elf.py`): 121 files (ARM, ARM64, x86, x64, PowerPC, MIPS, AVR), 0 differences. Only the 7 made for this test hold DB names, so the positive side rests on them. One big-endian file is refused.
- Planted bugs: 48 of 53 caught; the other 5: three checks that another check repeats, an overflow guard, and which of two symbol tables of one type is used.
- 380 Windows and Git files: only the 4 that D55 had already changed differ from the older build.
- Full tests: Debug 49, Release 45, ASan 49, dist 49 pass; corpus 48/48, UPX pairs 65/65; 38 reports and 38 CBOMs of the zip build valid.
- Fuzzing of caf2502, 5 minutes per harness (battery at 20 %): fuzz_pe 25,354 inputs (84/s), fuzz_worker_proto 2,730,590; 0 crashes. 30 minutes per harness afterwards, same build: fuzz_pe 124,461 inputs (69/s), fuzz_worker_proto 24,928,066; 0 crashes, 0 timeouts, slowest input under 1 s.

## 2026-12-24: ZIP archives (D58)

- 194 real archives on this PC (nupkg, msix, zip, appx, jar, whl; 229 MB): the 2,137 members read, their names and SHA-256 equal those of Python's zipfile (tools/check_zip.py), 0 differences. All 2,331 reports valid. 575 members had findings that were invisible before.
- test_zip: 8 tests (guard page: every cut and every changed byte; bombs; zip64; hand-made DEFLATE blocks). Planted bugs: 32 of 47 caught; the 15 others are double checks, a speed table entry, or guards that only a memory checker sees. fuzz_zip is new.
- Debug 50 of 50, command line 159 of 159; 380 Windows and Git files as before.
- Fuzzing, 60 s: fuzz_zip 108,613, fuzz_worker_proto 145,817, fuzz_pe 3,096 inputs (an ASan build ran at the same time), 0 crashes.
- Not read: Java classes, .msi, .7z, .tar, methods other than stored and DEFLATE.

## 2026-12-24: Java classes (D59)

- `corpus/java/Calls.java` (compiled, never run): 34 of 34 expected calls, and the 6 names that are not constant are counted as such (`tools/check_java.py`).
- Real archives against javap: 6 Java libraries from Maven Central (7,555 classes) and 186 jars of a JDK 8 (57,579 classes): 0 classes undecodable, 0 problems. 64 `getInstance` calls were derived from javap's listing, all found with at least that count; 14 more are only ours (constant through a variable or a longer argument), checked only for the constant being in the class. The BouncyCastle `new` rows and key sizes are not covered by this comparison.
- First version showed java-jwt and sshd-common as empty: they hand the names over through fields. Such names are now UNRESOLVED evidence.
- Also fixed: a report with more evidence items at one offset than bytes in a heatmap bin was refused (small archives).
- Planted bugs: 41 of 58 caught. Of the 17 others most are double checks and guards that only a memory checker sees; the test of a jump that lands between a constant and its call is a real gap.
- Debug 51, Release 47, ASan 51 tests pass; 380 Windows and Git files: only the 4 known differences; 6 reports and 6 CBOMs of the libraries valid.
- Fuzzing, 60 s, three at once: fuzz_zip (with a Java branch) 200,996, fuzz_pe 7,677, fuzz_worker_proto 640,469 inputs, 0 crashes.
- Not read: .dex, loose .class files, reflection, configuration files, Java crypto libraries other than BouncyCastle.

## 2026-12-24: installers and cabinets (D60)

- Real files against 7-Zip 26.03 (`tools/check_cab.py`): 359 different .msi and .cab files of this PC (about 1 GB), more than 6,000 programs and keys inside, compared by SHA-256: none missed, none different. One installer (2f2385a.msi) 7-Zip cannot open; its 9 programs are equal to what Windows' own installer API returns. One more report is for a damaged ZIP file that the checker does not count.
- Real names: 6,868 names from 33 installers equal those of Windows' installer API.
- Not tested on real files: .msp and .msm (none here), Quantum (none here), cabinets split over several files.
- test_cab: 9 tests with cabinets from makecab.exe (tools/gen_cab_data.py) and hand-made compound files. Planted bugs: 49 of 80 caught. The other 31 are mostly memory guards that only a memory checker or the fuzzer sees, limits too large for a unit test, and double checks. Real gaps: the E8 translation at the end of a block and the 16-bit case of the padding before an uncompressed block; these rest on the comparison with 7-Zip.
- Largest installer here (206 MB, VMware): 195 reports, 36 programs with a SUPPORTED finding that no scan showed before; two copies of it took 84 s together, with fuzzing running.
- Debug 52 of 52, Release 48 of 48, ASan 52 of 52 (test_cli needed the file that test_cab writes; the order is now fixed in CMake), command line 166 of 166; 380 Windows and Git files: only the 4 known differences; corpus 48 of 48; 133 reports and 133 CBOMs valid. UPX pairs not rerun (code unchanged).
- Fuzzing, 60 s: fuzz_zip 156,377, fuzz_pe 8,976, fuzz_worker_proto 827,692 inputs, 0 crashes.
- 30 minutes of the version before (9451175, Java): fuzz_zip 7,049,207 inputs, fuzz_pe 88,273 (49/s); 0 crashes, 0 timeouts.

## 2026-12-25: post-quantum keys and certificates (D61)

- `tools/check_key_forms.py`: OpenSSL 3.5.4 makes keys of all 18 parameter sets in every form (public, private as seed / expanded / both, self-signed certificates, certificates signed with RSA, ECDSA, Ed25519), plus damaged ones and templates: 521 objects (379 to report, the others must stay silent), 0 wrong, with the MASM and the C variant.
- The examples printed in RFC 9881, 9909 and 9935: 40 of 40 read. The certificates among them and four more: dates and signature algorithm equal to OpenSSL.
- No false key: 453 files of Git for Windows, none with a KEY item; the 380-file regression shows only the 4 known differences.
- Unit test post_quantum. Planted bugs in the reader: first 34 of 44 caught, after more tests 40 of 44. Of the other 4, three cannot change a result; the fourth reads one entry past the size table and was not run under ASan.
- Debug 52 of 52, Release 48 of 48, ASan 52 of 52, preview package 52 of 52, command line 166 of 166, corpus 48 of 48.
- Fuzzing, 60 s with new seeds: fuzz_pe 9,781, fuzz_worker_proto 835,737 inputs, 0 crashes. The first seeds had a wrong length for one certificate, a mistake in the seed script.
- Not done: no certificate from a real post-quantum authority was available; all test objects come from OpenSSL or the RFCs. Composite certificates are not read.
- 30 minutes of the version before (ca5e033, installers): fuzz_zip 4,980,801 inputs, fuzz_pe 130,989 (72/s); 0 crashes, 0 timeouts.

## 2026-12-25: crypto without names (D62)

- Question: how much is found when a program has its own crypto code and no names? `corpus/nameless`: 15 open-source libraries that no rule was made from, 41 small programs, each as x64 /O1, x64 /O2 and x86 /O2 (123 files), linked statically without symbols, never run. The answer comes from the linker map.
- The libraries were split before any change. Development (tomcrypt, micro-ecc, TweetNaCl, zlib, tiny-AES) could be looked at. The held-out ones (BearSSL, libsecp256k1, Monocypher, Crypto++, orlp/ed25519, curve25519-donna, p256-m, lz4, BLAKE2, cJSON) were only counted until the rules were committed (822ef23), then measured.

| Found / programs with that crypto | before | after |
|---|---|---|
| development | 0 / 30 | 24 / 30 |
| **held-out** | **20 / 60** | **47 / 60** |
| held-out, elliptic curves (NIST, secp256k1) | 0 / 24 | 24 / 24 |
| held-out, Curve25519 family | 20 / 24 | 20 / 24 |
| held-out, RSA | 0 / 6 | 3 / 6 |
| held-out, DH | 0 / 3 | 0 / 3 |
| held-out, DSA | 0 / 3 | 0 / 3 |
| false findings in the 33 programs without public-key crypto | 0 | 0 |

- Missed in the held-out set: BearSSL RSA (3, no note either), Crypto++ DH and DSA (6), Crypto++ Ed25519 x86 (1), orlp/ed25519 (3). 4 of the 13 are silent, the other 9 carry the big-number note. No rule was changed after this list was made. The set is now known and cannot serve as an independent test again.
- The numbers count programs, not libraries: three builds of one program are not independent. 60 programs come from 7 libraries.
- Installed files: a sample of 2,100 (System32, SysWOW64, Git, Program Files). New hits in Windows files that hold curve numbers without names, for example WMADMOD.DLL and WMVDECOD.DLL (P-384), wlansec.dll (P-256, P-384), pku2u.dll (DH group). Whether they use them is not shown. One false hit, the prime of P-256 in a bitmap in mpunits.dll: such primes were taken out of the DB before the rules were frozen. The big-number note appears in 37 files instead of 32.
- 380-file regression: 8 differences, the 4 known ones and 4 files that gained findings from curve numbers or DH groups (skci.dll, IKEEXT.DLL, WMSPDMOD.DLL, msys-gcrypt-20.dll).
- `tools/check_pqc.py`: 270 findings of the measured files recomputed, 0 mismatches.
- Speed: 1.2 ms per file to build the table, then about 300 MB/s.
- Planted bugs in numscan.c and the new part of bignum.c: 46 of 51 caught. The other five: three guards or double checks, two choices of where a note begins.
- ASan found one overflow, in the new unit test's own buffer (too small), not in the scanner; fixed.
- Debug 54 of 54, Release 50 of 50, ASan 54 of 54 (test_numscan after its own buffer was fixed), preview package 54 of 54, corpus 48 of 48; the package gives the same counts on all 123 programs.
- Fuzzing, 60 s with number seeds: fuzz_pe 10,422, fuzz_db 12,892,073, fuzz_worker_proto 859,033 inputs, 0 crashes.
- 30 minutes of the version before (1946be2, post-quantum keys): fuzz_pe 103,772 inputs (57/s), fuzz_worker_proto 37,769,281; 0 crashes, 0 timeouts.

## 2026-12-25: RSA code without names (D63)

- Rule: the padding of a PKCS #1 v1.5 signature written by code, next to big-number code. Built on the D62 programs, committed (2023fea), then measured once on a second set of libraries that no rule was made from: axTLS, hostap, PuTTY, vboot, libavb (26 programs, cl and gcc, x64). One set, one measurement; no padding code of these libraries was read before.

| RSA programs found | D62 | D63 as frozen (2023fea) | D63 final |
|---|---|---|---|
| **second unseen set** | **6 / 16** | **6 / 16** | 8 / 16 (after looking at the misses) |
| D62 held-out set (known by now) | 3 / 6 | 6 / 6 | 6 / 6 |
| libtomcrypt (development) | 0 / 3 | 0 / 3 | 0 / 3 |

- **The frozen rule found nothing new in the unseen set.** The 6 programs were already found through the DigestInfo prefixes of D62. The honest figure for unseen RSA code is 6 of 16; 8 of 16 comes after a change made with the misses in view and is not independent.
- That change: axTLS uses 32-bit words, whose loops are too common for a big-number note; such a loop now supports the padding rule, still without a note. It found the two axTLS signing programs.
- Still missed (8): hostap (4, with the big-number note), axTLS decryption (2) and PuTTY SSH-1 encryption with cl (2), these four silent.
- No false finding in the 8 programs of the set without public-key crypto, nor in the 33 of D62. DH: 2 of 2.
- Dropped again: a store of 00 02 as a sign of the encryption block. It found the two PuTTY programs, but in rdpserverbase.dll the same bytes are a message header.
- 2,100 installed files: the rule fires in 4 (PCPKsp.dll, quartz.dll, BioIso.exe, tcblaunch.exe), all of which have RSA from other evidence too. 380-file regression: the same 8 differences as D62.
- `tools/check_refs.py` checks the bytes of the new evidence from the file itself: 441 references and code patterns in the two nameless sets, 0 bad. It first reported 2 in Crypto++ programs: patterns that overlap at one address share a reference; the checker expected exactly one.
- Planted bugs in numscan.c and bignum.c: 54 of 58 caught.
- Debug 54 of 54, Release 50 of 50, ASan 54 of 54, preview package 54 of 54, corpus 48 of 48; the package gives the same counts. After the last test line was added only test_bignum was run again in Debug; the package build includes it.
- Fuzzing, 60 s: fuzz_pe 8,649, fuzz_worker_proto 533,476 inputs, 0 crashes.
- 30 minutes of the version before (1f68033, D62): fuzz_pe 121,733 inputs (67/s), fuzz_worker_proto 18,202,021; 0 crashes, 0 timeouts.

## 2026-12-25: key stores, tar, five more libraries, ARM64 (D64 to D66)

- **Key stores:** `tools/check_keystore.py` makes JKS, JCEKS and PKCS#12 stores and tar archives and compares with keytool, tarfile and gzip: 31 checks, 0 bad. Four Java `cacerts` stores of this computer: 519 certificates, the same keys as keytool lists.
- **Linux libraries of Debian 13:** 41 ELF files of 21 packages. The names of D65 were taken from these libraries, so the hits there are a tuning result, not an independent one. Independent check for false alarms: 193 ordinary programs and modules of 10 packages (coreutils, util-linux, gawk, grep, sed, jq, findutils, tar, gzip, less), 0 findings. Dropbear, libssh, stunnel and Tor, which no rule was made from, are found. **Missed:** `wg`, whose `pubkey` command computes X25519 with code of its own; its machine code is not read and it exports no names. `libstunnel.so` shows nothing either (not looked into).
- **Nameless set (D62):** 57 of 60 instead of 47, because 7 Crypto++ programs (DH 3, DSA 3, Ed25519 1) are found only by their class names, and 3 RSA programs by the padding of D63. All Crypto++ programs show such names, so they are not nameless any more; the figure for code without any names does not improve. 0 false findings in 33 crypto-free programs.
- **ARM64:** `tools/check_arm64.py` compares 267 ARM64 programs of the Windows Kits with the x64 build of the same program: 265 with the same algorithms, in 2 x64 shows more, from its machine code. Only 13 of the pairs have findings at all; 60 of the 267 have an x86 header (58 of them .NET), so 207 pairs test ARM64 itself.
- 380-file regression: the same 8 differences as D62. 2,100 installed files: the new names occur in libhogweed-6.dll and msys-gnutls-30.dll only.
- Planted bugs in tar.c and keystore.c: 24 of 35 caught at first, 33 of 35 after more tests. The other two are length checks in the pax reader that overlap with later ones.
- Fuzzing found no error in the scanner. `fuzz_zip` stopped once, on its own rule for the length of names, which was made for installers; the rule now fits gzip and tar.
- `check_key_forms.py` expected no certificate in a PKCS#12 file made with `-nomac`; openssl leaves it open there, the scanner is right, the test was corrected.
- 30-minute fuzzing of this version (fuzz_pe, fuzz_zip, fuzz_worker_proto) replaces the run of D63, which never started because the charger was not connected; it waits for the charger. 60 s runs: fuzz_pe 7,693, fuzz_zip 113,612, fuzz_worker_proto 739,660 inputs, 0 crashes.
- Debug 55 of 55, Release 51 of 51, preview package 55 of 55, corpus 48 of 48.
- ASan: 54 of 54; test_key_forms ran on battery power longer than its limit of 300 s and passed when run by itself without a limit (328 s, 521 objects, 0 wrong). Its limit is 900 s now.

## 2026-12-25: large scans, container images, Linux machine code (D67 to D69)

- **The package used like a buyer would**, on six real program folders. Every SUPPORTED finding was traced to its evidence (imports, call arguments, functions, parsed keys); no false one was seen. What got in the way: 4,037 terminal lines for E:\Git (now 161), exit 3 for a whole folder because of an empty .pem file, no single CBOM, container layers not opened.
- **Container image** (S80): 275 programs and keys in the layers by Python's own tarfile and gzip, 275 scanned, 0 missed. 295 reports and the CBOM of the scan valid.
- **ELF code:** 248 ELF files of Debian 13: 98.4% of the bytes in executable segments decoded. An independent reading of .eh_frame (`build/elf_truth.py`) finds 110,553 functions, none missing from the list; all 49 reported constants are at the reported place. `wg` (X25519 in its own code), missed before, is found. Among the ordinary programs: no finding and no big-number note.
- ELF files can now be COMPLETE; before, they were always PARTIAL. A stripped, statically linked program without an unwind table (musl busybox) stays PARTIAL.
- The report page listed all members of an image under the same cut-off name and opened on the first file; members now show their own name first, and scans of more than 20 files open on the overview.
- 405 post-quantum assessments recomputed: 0 differences. 380-file regression: the same 8 differences as D62. Corpus 48 of 48.
- Planted bugs in the new code: 29 of 41 caught at first, 37 of 41 after more tests; one of the rest is checked twice, three only limit work.
- Fuzzing, 60 s: fuzz_pe 7,462, fuzz_zip 135,437 inputs, 0 crashes.
- 30 minutes of the version before (17e292a, D66): fuzz_pe 140,804 inputs (78/s), fuzz_zip 5,852,415, fuzz_worker_proto 31,152,617; 0 crashes, 0 timeouts. The same run for D69 was started after this entry.
- Debug 56 of 56, Release 52 of 52, ASan 55 of 55 (without test_key_forms, whose code did not change), preview package 56 of 56. The package was unpacked into a new folder and gave the same results for the image, `wg` and bcrypt.dll.
- 30 minutes of D69 (262b38b): fuzz_pe 131,450 inputs (72/s), fuzz_zip 6,123,970, fuzz_worker_proto 42,476,430; 0 crashes, 0 timeouts.

## 2026-12-25: every gap, round two (D70 to D80)

- **Installers and archives (D73, D75):** GNS3's NSIS installer: 1,438 members, the same bytes as 7-Zip. yt-dlp for Linux (PyInstaller): 159 members, the same as a separate reader.
- **Protocols (D76):** 514 mixed files and 7,376 files of the Windows folders compared with dumpbin, readelf and a Python search: 0 differences; 568 of the 7,376 name a protocol. Classes of .NET and Java are not part of this check. Inventory with two simulated computers, 686 reports: recomputed, equal.
- **macOS (D77, D79):** 16 programs or parts (Go, libsodium, cryptography, GitHub's gh), 48,986 functions and wanted names, 206 DB names reported: 0 differences to `tools/check_macho.py`. No Mac was used; the files were only read.
- **ARM64 code (D78):** `tools/check_arm64_code.py` works out addresses from dumpbin's text. 21 programs of the Windows Kits, 774,009 instructions, 51,466 references: 11 differences, each looked at; they led to corrections on both sides. The last run, over 11 programs: 377,791 instructions, 25,419 references, 0 missed, 0 not confirmed. The other 10 were not run again. 260 pairs of ARM64 and x64 builds: 259 with the same findings, in 1 x64 shows more. Before D78 all ARM64 programs were PARTIAL, now 259 of 260 are COMPLETE. Crypto calls agree in 100 of 101 pairs; the other is a key size that only x64 follows over a jump.
- **OpenSSL calls (D80):** 23 programs, 117 calls, 36 constants that stand directly before the call: all 36 as in dumpbin's text. Three more calls in a Perl module are seen only by the scanner; two were looked at and are calls.
- **Not done:** 313 calls of BCryptOpenAlgorithmProvider in the Windows folders stay undetermined. A sample shows algorithm tables, function parameters and variables; following tables would settle a few percent.
- Planted bugs in the ARM64, Mach-O and OpenSSL code: 38 of 76 caught at first, 71 of 76 after more tests. At least three of the other five cannot change a result.
- **Fuzzing, 60 to 75 s:** fuzz_pe 7,894, fuzz_worker_proto 744,715 inputs, 0 crashes. fuzz_zip stopped twice. First on its own rule, which did not know Linux PyInstaller programs. Then on a damaged 7z archive whose list ended before the names: the reader kept incomplete entries. No read outside the buffer; they are dropped now, with a test that fails without the correction. After that 145,280 inputs, 0 crashes.
- 380-file regression: the same 8 differences as D62. Corpus 48 of 48. Debug 65 of 65; Release 58 of 58 and ASan 65 of 65 ran before the last tests and the 7z correction.
- **Trying the package on a real 229 MB Inno Setup installer (Cursor, 21,080 files)** showed an error of ours: when members were fetched, every file counted towards the limit of 20,000 members, so two intact programs at the end were reported as ARCHIVE_MEMBER_DAMAGED. Corrected, with a test that fails without it. Now 56 programs and keys: 0 failed; the 235 MB main program is PARTIAL, because it exceeds the limit of 40 million instructions (85% of its code decoded), and is listed as `file1`, since its name was not found.
- Release 58 of 58 and ASan 64 of 64 (without test_key_forms) on dc1a8bd; after the correction Debug 65 of 65 again.
- 30 minutes of the version before the correction for large installers (dc1a8bd): fuzz_pe 130,296 inputs (72/s), fuzz_zip 3,752,721 inputs (2083/s), fuzz_worker_proto 27,520,646 inputs (15280/s); 0 crashes.

## 2026-12-25: surer answers, plainer reports (D81)

- **Data flow:** the same 570 Windows files, 2,014 calls. Public-key algorithm known in 538 (before: 508), only a key size in 28 (37), another algorithm in 854 (814), not determined in 594, 29% (655, 33%). 70 of the 594 import a key in a format that serves every algorithm. No earlier claim was lost without a more exact one in its place.
- **Checked against dumpbin's text:** direct claims 462 of 463 agree; the other one (BioIso.exe) was looked at before and is right. Followed claims: 155 of 161 agree with `tools/check_calls_paths.py`, which now follows results of functions and key handles too. The other six were read by hand: all right, the checker does not know an address that was copied to another register. Programs with known answers (corpus/calls): 48 of 48 in six builds.
- **Large programs:** Code.exe (227 MB), chrome.dll and msedge.dll are COMPLETE, before PARTIAL. msedge.dll takes 79 s.
- 380-file regression: the same 8 differences as D62. Corpus 48 of 48.
- **Page and terminal** (looked at in a browser, 140 reports, also at phone width, and an inventory): answer first, codes in small print. Found on the way: files without PE tables (Linux, keys) were called "could not be analysed" when they had no finding; the list of files now puts files with findings first. A first draft gave DSA the dates of NIST IR 8547, which does not name it; corrected before the commit.
- Planted bugs: 18 of 29 caught after more tests. Most of the other 11 are checked twice or only limit work.
- Debug 65 of 65, Release 58 of 58, ASan 64 of 64. The command-line test passes 202 of 202.
- Fuzzing, 60 s: fuzz_pe 1,806, fuzz_zip 20,736, fuzz_worker_proto 134,870 inputs, 0 new crashes (other work ran at the same time).
- 30 minutes of f3c40b2 (D81): fuzz_pe 76,333 inputs (42/s), fuzz_worker_proto 14,151,642 inputs (7857/s); 0 crashes. fuzz_zip was not part of this run.
- The package build passes 65 of 65; the zip was unpacked to a separate folder and run, and its page looked at in a browser.

## 2026-12-26: fewer false positives (D82)

- **Measured first:** 6,034 installed programs (a random sample of System32, SysWOW64 and both Program Files), 615 findings: 358 clear, 257 possible. Every group of findings was looked at by the kind of evidence it rests on.
- **What was wrong:** (1) CNG names in programs without any function that could use such a key, called clear evidence (CertEnrollUI.dll, certca.dll, ntasn1.dll, mskeyprotcli.dll, eapputil.dll, rastls.dll for ECDH, SmartcardCredentialProvider.dll); (2) the RSA identifier inside a stored certificate, taken for RSA code (9 findings, for example wintrust.dll, signtool.exe, nvEncMFTH264.dll); (3) the signature of a file carried inside an installer, taken for RSA code (vc_redist.x86.exe).
- **After:** on the 230 files with findings, 13 clear findings are now possible and 24 possible ones are gone. No file lost a call, import, key or export. (The comparison printed 28; the other 4 belong to setup.exe, a file inside an archive that the comparison could not open by its path.)
- **New files:** 2,937 reports of programs that the first sample did not hold, judged by code that shares nothing with the scanner (`build/fp_judge.py`: its own import reader, certificate and signature framing, byte comparison): one finding not confirmed, RSA in MakeCert.exe, an identifier in a certificate with a 512-bit key, which the scanner does not read as a key; the program does create RSA keys. Calls, imports and .NET types (144 findings) were not judged again here; D42, D46 and D81 did. OpenSSL reads the same size from all 66 different DER keys and certificates; 12 Windows key blobs have no second reader.
- Names of SSH and TLS methods stay possible findings: all belonged to SSH, TLS or GnuPG programs and libraries.
- **Nothing lost elsewhere:** programs without names: 57 of 60 held-out programs and 8 of 16 of the later RSA set, 0 wrong in the crypto-free ones. Corpus 48 of 48. 380-file regression: the 8 known differences and iumcrypt.dll, whose ECDH names are now possible (it only imports BCryptSignHash).
- Planted bugs: 15 of 17 caught. The two others: one byte past the end of a key; text keys in the list of binary ones.
- Debug 64 of 65 at first; the command-line test expected a bare name to be clear evidence. Its test file now holds a key as well: passes.
- Debug, Release (58 of 58) and ASan (64 of 64) pass. One new unit test failed at times because it read memory it had not set; the test was corrected and passes three times in a row in Debug and Release, and with ASan.
- Fuzzing, 60 s on battery: fuzz_pe 2,147, fuzz_worker_proto 118,871 inputs, 0 crashes.

## 2026-12-26: identifiers and padding code (D83)

- **A third sample from places not looked at before:** user folders, .NET folders, Windows apps, drive E: 2,490 files chosen, 2,554 reports (archives count more than once), 103 files with findings. The judge of D82 (names, bytes, certificates) has nothing to object to. OpenSSL reads the same size from 494 of 494 different keys and certificates; for 4 of them, PEM text without line ends OpenSSL accepts, the text was decoded by the checker first.
- **Found by reading every group of findings that rests on little:** (1) rg.exe (two copies) and Qt6Core.dll: "possible RSA" from the padding rule of D63 alone. The code belongs to the regular expression library PCRE2; FF is an operand of a conditional move there, not of memset. No other file in the three samples had a finding on that rule alone, so alone it was wrong each time on installed programs. (2) 36 pairs of file and algorithm whose only evidence is an object identifier, in files without any big-number code: the report said "contains code for it" (ncrypt.dll, ntasn1.dll, signtool.exe, CertEnroll.dll, p11-kit.exe). (3) The page said "calls the operating system" for a name without a call.
- **Checked and right:** MakeCert.exe passes CALG_DH_SF (0xAA01) to CryptGenKey, read in the disassembly.
- **After:** the padding findings are gone; identifiers without a reference or next to a finding for the use through a library are no finding; the others say what they are. Left as they are: three findings in System.Formats.Asn1.dll and one in Azure.Identity.dll (.NET, where the absence of big-number code is not measured).
- **Nothing true lost:** programs without names 57 of 60 and 8 of 16, DH 2 of 2, 0 wrong in the crypto-free ones; corpus 48 of 48; 380-file regression: the same 9 differences as after D82.
- **Calls, imports and types judged again** on the 421 files with findings of all three samples: 2,661 of 2,661 imports, exports and .NET types confirmed by another reader; of 430 checks of calls to Windows functions 419 agree with dumpbin's text. The other 11 are 8 places, which were read by hand in the disassembly: all right. 224 calls to OpenSSL functions were not judged here (done under D84).
- Planted bugs: 12 of 13 caught. The other: the condition that the file is not packed.
- Debug 65, Release 58, ASan 64: all pass. After the last changes of wording and one unit test: the command-line test and the two unit tests again in Debug.

## 2026-12-26: OpenSSL calls judged, identifiers in .NET files (D84)

- **The OpenSSL calls that D83 left open:** 211 different ones in the 421 files. tools/check_openssl_reports.py reads the text of dumpbin and the number table of OpenSSL: 96 agree in algorithm or size, 31 name the algorithm in the function, in 59 the report claims elliptic curves only and no size. The other 25 were read by hand, with the callers that pass the value: all right ("RSA" and the numbers of P-256, P-384 and P-521 are loaded in the callers). No wrong claim.
- **False findings removed:** System.Formats.Asn1.dll (RSA, ECDSA, EC: a table of identifiers for reading certificates) and Azure.Identity.dll (RSA). 407 .NET files with findings before and after: only these 4 files (3 copies of the first) changed; BouncyCastle.Cryptography.dll keeps its 13.
- **The first version was wrong and was not kept:** corpus/dotnet/gen.py compiles 11 C# programs, each optimized and not, 8 of them with their own nameless RSA or curve arithmetic. That version lost 2 of the 8 (limbs of 16 bits; the reduction in a method of its own). Now 22 of 22 are right. The rule was corrected on these programs, so they are no independent measurement.
- Known limit: arithmetic with 32-bit products that neither shifts nor stores in the same method would not be seen; only a "possible" finding is lost then, the evidence stays.
- 30-minute fuzz run of D82: fuzz_pe 119,282 inputs (66 per second), fuzz_worker_proto 30,532,699: 0 crashes.
- Planted bugs: 17 of 17 caught. Debug 65, Release 58, ASan 64: all passed but test_analyze, where two tests of D82 used a .NET sample without arithmetic for an identifier that had to be reported; the sample now has some, and the plain case is a test of its own. test_analyze (28) and test_pe_il (10) then pass in all three builds. Corpus 48 of 48; 380-file regression: the same 9 differences.

## 2026-12-26: second devil's advocate review, fourth sample (D85)

- **Fourth sample:** 1,926 programs not used before, 2,098 reports, 95 files with findings. The automatic judge confirmed all it could judge (20 files inside archives were not judged). Reading the weak ones by hand found two false ones that it had accepted: "possible RSA code" in Chakra.dll (flags set up with 01 FF FF..) and in MSO.DLL (255 is a length, not a fill). With two copies of rg.exe and Qt6Core.dll before, all 5 findings on unseen programs that rested on padding alone were wrong. Both causes are fixed.
- **The first fix was wrong and was not kept:** asking for big-number code in every case lost 2 true programs without names. With the 01 as the second byte of the block accepted, they are back.
- **.NET files called "damaged":** 8 files of the sample were reference assemblies (no code by design), 12 files of a Lenovo tool have method bodies that are not valid IL (encrypted by a protector, as it seems). The report now says so; it used to count those methods as read.
- **A missed key found by a random test:** test_key_files makes new keys each time and failed once: an encrypted GnuPG key was not read. GnuPG writes a random value as quoted text when it happens to look like text, with a backslash before a quotation mark, and folds lines anywhere, inside an escape too. That this was the cause of that one failure is likely, not proven: its file was gone. Reproduced with 1,200 made-up key files that provoke it: 407 wrong before, 5 after. In those 5 GnuPG's own folding rule loses a space, so the file does not hold the key any more. 40 keys made by gpg itself: 40 read (none of them had a quoted public key).
- **Before and after** on 494 files with findings or unread .NET code: two findings gone (the two false ones), 13 reference assemblies COMPLETE instead of PARTIAL, nothing else.
- **Nothing true lost:** programs without names 57 of 60, 24 of 30, RSA 8 of 16, DH 2 of 2, 0 wrong in the crypto-free ones; .NET 22 of 22; corpus 48 of 48; 380-file regression: the same 9 differences.
- **docs/ACCURACY.md** collects the measurements, the failures and the scripts. docs/MARKET_REVIEW.md: benchmarks, one more competitor, a second patent.
- Planted bugs: 20, of which 1 does not build; 17 of the other 19 caught, one of them by a test added for it. The two others: a bound that only matters in a file cut off there, and padding with a 01 in the first byte next to a big-number region (seen by corpus/nameless only).
- Debug 65, Release 58, ASan 64: all passed in one run. After it only tests were added (test_analyze 29, test_bignum 12), run in Debug.

## 2026-12-26: RSA code without names, second attempt (D86)

- **Why 8 of 16 were missed:** D63 knew one way of writing the padding. The missed programs check it (axTLS), keep the block type in a register (hostap), write 00 02 (PuTTY) or hold the identifier as numbers. `rsapad.c` now looks for what RFC 8017 fixes: writing a block, checking one, the PSS trailer and mask, 113549.1.1 as numbers.
- **Unseen libraries, rule frozen by hash before the first measurement:** wolfSSL, Mongoose, Nettle, SymCrypt (`build3.py`, 60 programs): **36 of 46** RSA programs; the version of D85 finds 34 in the same set, so on code that nobody had looked at the first form of the rule added 2.
- **Then the 10 misses were read** and three shapes added (check without branches, bytes 0 of a random padding set to 1, PSS check with a mask of fixed size): 45 of 46, no longer independent. Frozen again and measured on libecc and Dropbear (`build4.py`, 30 programs): **19 of 24**, the version of D85 13. 15 of 20 were known when Dropbear's 4 programs were added; both versions find those 4 through the DigestInfo prefixes. After it the loop limit went from 48 to 64 bytes: 20 of 24.
- In the gcc builds of libecc all RSA functions sit in one object file, so a program that uses one shape links the others too; that helps the scanner. In the cl builds, one function each, 5 of 10 were found at first.
- **Wrong findings:** none in the 20 crypto-free programs of the two sets, except that 2 of Mongoose do contain its P-256 and RSA identifiers (linked, not used). On 13,614 installed programs the shapes appear in 65 files. The first forms of the rule had false hits (exif.dll, CppDebug.dll, cpfe.dll, kpromebrowser.dll, vim, winusb.dll, libGLESv2.dll); each was removed by asking for more. Of the 65 those without other signs of RSA were read in the disassembly in part (quartz.dll, winresume.exe, hmkd.dll, wmp.dll, flxconnect64.dll): all are RSA code. Not every one was read.
- **Before and after** on 494 files with findings: RSA goes from possible to clear in 24 (all carry marks of BoringSSL, ring or OpenSSL, or the RSA identifiers), one new possible finding (msmpeg2ac3dec.dll: PSS encoding, read by hand, right), nothing lost.
- Nothing true lost: 57 of 60, 16 of 16, DH 2 of 2; .NET 22 of 22; corpus 48 of 48; 380-file regression: the same 9 differences.
- tools/check_refs.py, which reads the evidence without our decoder, knows the new shapes: 277 items in the programs without names, 0 bad. On libcrypto and libhogweed of Git it reports 7 findings that rest on exported functions, the same 7 with the version of D85: a limit of the checker.
- Planted bugs: 36, of which 1 does not build; 30 of the other 35 caught at first or after two tests were added. Three of the last five are now covered by more cases in test_analyze (not planted again). The two others: a read behind a cut instruction (test_rsapad reads such pieces in ASan) and the limit of 16 items.
- Debug 66, Release 59, ASan 65: all pass. test_refs failed in the first run because the checker did not know the new evidence.
- 30-minute fuzz run of D85: fuzz_pe 144,768 inputs (80 per second), fuzz_worker_proto 43,160,002: 0 crashes.
- Cost: decoding takes about 30% longer (mshtml.dll 0.51 to 0.67 s of a scan of about 2 s).

## 2026-12-26: Windows crypto calls, values in local variables (D87)

- **570 Windows files, 2,014 calls:** public-key algorithm known in 565 (before: 538), only a key size in 38 (28), another algorithm in 867 (854), not determined in 544, 27% (594, 29%). No claim lost.
- **Why the rest stays open:** about 70 import a key in a format that serves every algorithm, about 50 are parameters of functions called from outside, over 100 come from fields of heap objects; tables of names were left out because the wrong entry could be named.
- **Known answers:** `gen_random.py` writes functions that keep names and sizes in locals, structs and arrays while other functions change them through pointers, and works out every value each call can get. 1,250 functions, x64 and x86, Od, O1, O2: 7,500 calls, **0 wrong**; the version of D86 also 0 wrong on the first 3,000, with 569 complete answers against 717. The fixed programs: 48 of 48 in all 6 builds.
- **A bug found by a unit test, before any release:** a store into an array with an unknown index was counted as reaching other slots only after the store, so the old value of a neighbour could be named across a jump. The random programs did not show it (random index writes were added to them afterwards).
- **Real files, dumpbin's text read backwards by code that shares nothing with the scanner:** direct claims 465 of 467 agree, the two others read by hand and right (0x100 as a size; 800h stored in a local). Followed claims: 204 agree, 3 are sizes of a function the checker does not cover, 6 not confirmed. Those 6 are older claims, not new ones: the algorithm is opened a few instructions earlier and the handle used, which the checker cannot follow through another name of the same variable. All 6 read by hand, all right; in one (PCPKsp 949B2) the handle may also have been opened earlier, and the report says "on some path". The 4 calls in files too big for the checker were not checked.
- **Before and after** on 494 files with findings: RSA goes from possible to clear in 6 (secproc.dll and its variants, templateexpander.dll, osclient.uwp.dll twice), nothing lost. 380-file regression: the known 9 differences and secproc.dll. Corpus 48 of 48, .NET 22 of 22.
- Planted bugs, in copies of the sources: 46, of which 37 caught. The other 9 are bounds and second guards (the return address, 32-bit frames that are not understood, a second entry); none of them gave a wrong value in the 7,500 random calls.
- Debug 66, Release 59, ASan 65: all pass. Time for the 61 largest System32 files' code analysis: 4.6 to 5.5 s before, 5.0 to 5.2 s now.

## 2026-12-26: curve code, from possible to clear (D88)

- **Why this:** of 13,854 older reports 996 findings were possible and 1,318 clear; constants of curves were the largest group that could be settled. 32-bit Windows calls (28% not determined, 64-bit 18%) were looked at first: in 18 read by hand the values come from callers, objects or run-time buffers, so nothing was changed there.
- **201 installed files with constants:** Curve25519 46, X25519 36, curves in general 31 and Ed448 17 go from possible to clear. Nothing lost, no other change.
- **Then the rule was frozen** and 7,000 programs that no earlier sample had were searched by a separate script: 43 hold curve numbers. In them 101 findings go to clear. `tools/check_curve_code.py` judges the 89 clear ones for curves, Curve25519 and X25519: 88 confirmed, the last one (prtgappserver.exe, X25519) was clear before and rests on Go function names. The 15 for Ed448 are not covered by that script.
- **239 programs of ours without names, against the linker's map:** 32 clear, 0 wrong.
- **Stays possible on purpose:** numbers as text or highest byte first (OpenSSL's curve list, LibTomCrypt, Crypto++), x64 micro-ecc and BearSSL (no direct reference), one constant alone.
- Before and after on 494 files: only possible to clear. 380-file regression: 10 differ, as before; of these ssh-pkcs11-helper.exe now has its Curve25519 code clear. Corpus 48 of 48, .NET 22 of 22, without names 57 of 60, 16 of 16, 45 of 46, 20 of 24.
- Planted bugs, in copies: 33, of which 23 caught at first; the test got 9 more cases (tables of pointers, 2d, other curves next to Curve25519): 29. The other 4 cannot change a result with the present database.
- 30-minute fuzz run of D87: not done, the computer was shut down before it started.
- Debug 66, Release 59: all pass. ASan 64 of 65 in the full run: one check of test_cli (a name with direction marks) ended with exit 3 while other builds and measurements ran on the computer; alone it passed three times out of three. The cause is not proven; the check now prints what the scanner said.
- One-minute fuzz runs of fuzz_pe and fuzz_worker_proto: 0 crashes.

## 2026-12-27: DH and RSA code, from possible to clear (D89)

- **Why this:** in 494 reports of the current version RSA (71) and DH (42) were large groups of possible findings with more than one kind of evidence.
- **106 files with such findings:** 14 files (13 names) go from possible to clear, no other change: DH in osquery, SenseNas, cryptography, Arrow, Parquet, code-tunnel, nvtelemetry, cryptoss; RSA in ci.dll, skci.dll, peauth.sys, cl32.dll, libgcrypt, code-tunnel, cryptoss.
- **Then the rule was frozen** and run on 137 files it had not seen (99 from a search of 15,373 programs, 38 from older samples): DH clear 14 to 28, RSA clear 49 to 54, nothing lost.
- **Judged another way:** a separate script looked for the libraries' own source names and texts (dh_key.c, rsa_pk1, ...) in every file that changed. All DH ones have them. ci.dll, skci.dll and cl32.dll have only the word RSA, peauth.sys nothing, so the code of all four was read with dumpbin: three write 00 01, FF.., 00 and the DigestInfo header, as RFC 8017 9.2 says, cl32.dll the 00 02 block with random padding of 7.2.1.
- **239 programs of ours without names, before and after:** 6 change, all Mongoose with gcc, and the linker's map has mg_rsa_* in each, also in mg_neg, which links that code without calling it.
- **Stays possible on purpose:** WPS programs (the DigestInfo is used far from the fill), DH with RFC 3526 primes only, numbers highest byte first, files without a reference.
- Planted bugs, in copies: 33, of which 30 caught; a case for one more was added afterwards. Two cannot be told apart by these tests: a code operand counted as a record pointer, and a data pointer counted near the fill.
- 380-file regression: the same 10 differ.
- The app closed in the middle of this work; two debug files (PDB) of the Release build were corrupt afterwards; all of them were made again.
- 30-minute fuzz run of D87 and D88: did not happen, no charger within 3 hours.
- Without names 57 of 60, 16 of 16, 45 of 46, 20 of 24, the same as before; corpus 48 of 48; .NET 22 of 22.
- Debug 66, Release 59, ASan 65: all pass.
- One-minute fuzz runs of fuzz_pe and fuzz_worker_proto: 0 crashes. The new zip was tried from another folder on ci.dll and yara64.exe, and its HTML page looked at in the browser.
- First run on a second PC (2026-12-27, by the user, from this zip): its own, different build of ci.dll (950,512 bytes) was read completely in 250 ms, exit class 1, 5 clear and 2 possible findings; the HTML report was written. The signature DB had the same SHA-256 as in the zip. Same algorithms as on the development PC, except that this build has no RSA-1024 key. Whether Visual Studio is installed there is not known yet.
- 30-minute fuzz run of D89, which also holds the code of D87 and D88: fuzz_pe 71,329 inputs (39 a second), fuzz_worker_proto 19,931,013: 0 crashes. fuzz_zip had no long run this time.

## 2026-12-27: more clear findings, and speed (D90)

- **Where it stood:** of our 178 programs without names that hold public-key code, 167 had a finding or a note, but only 32 a clear finding.
- **Now 79 of 178 are clear.** Linker maps confirm all 89 clear findings for RSA, curves, Curve25519 and X25519; 0 wrong. The rules were made while looking at these programs, so 79 is not an independent figure. Seen at all: 167, unchanged.
- **169 installed files with undecided code evidence:** 18 findings go to clear (16 RSA, 2 X25519), nothing lost. The code of winresume.exe, mfsvr.dll and quartz.dll was read: 00 01, FF for k - 3 - |M| bytes, and the check of |M| + 11, as RFC 8017 9.2 and 7.2.1 say.
- **A wrong claim found on the way:** the first form of the three-hash rule called OpenSSH's programs RSA code; they call libcrypto for it. The rule now excludes files that get RSA from elsewhere.
- **Then the rules were frozen.** 3,000 random programs no sample had before: no finding changed. That says the rules do not fire on ordinary programs, not that they are right. So 36,440 more unseen programs were searched for the numbers: 900 of those that hold some outside their signature: 8 findings go to clear, nothing lost. Five have the library's own names inside; the code of the other three (Microsoft) was read. All 8 are right.
- **Not done on purpose:** a detector for products of 32-bit words. The C runtime converts decimal numbers with the same loop.
- **Speed, worker time, nothing else running:** 169 large files (701 MB) 108.7 to 85.6 s (21% less); 700 random files 83.3 to 77.7 s (7% less). The pattern kernel was 20% of the time on large files, now 3.5%; helpers of the emulator are inlined. Emulator against the CPU: 854,650 instructions, 0 differences. Kernel against its C twin and a naive search: 0 differences.
- **Public YARA crypto rules on the same 239 programs** (Yara-Rules crypto_signatures and findcrypt3, only their rules about public-key code): 37 of 178; this tool 167. The programs are ours, and those rules are general ones, so this is no comparison with a commercial product.
- Planted bugs, in copies: 29, of which 17 caught at first; new cases for the three hashes, the record and the distance: 26. Two of the other three cannot change a result.
- 380-file regression: the same 10 differ. Corpus 48 of 48, .NET 22 of 22, without names 57 of 60, 16 of 16, 45 of 46, 20 of 24.
- Debug 66, Release 59, ASan 65: all pass.
