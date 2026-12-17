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
