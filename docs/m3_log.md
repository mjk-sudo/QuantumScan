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

## Limits (stated in reports and SPEC D21)

- Indirect calls and jumps are counted, not resolved; functions reached only through them and
  with no `.pdata` entry (leaf functions) are not decoded.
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
