# Work log after M1 (owner go-ahead 2026-12-17, SPEC D15)

Real output only. Each entry: what, why, how checked.

## Bare OID values (SPEC D16), 2026-12-17

Why: the T12 corpus showed that statically linked libraries (mbedTLS 3.6.8, wolfSSL 5.9.4)
store OIDs as bare content bytes, so the M1 DB (full DER only) found nothing in them.

What: pattern kind `QS_PK_OID_VALUE` (5); DB kind `oidval` encoded by qsdb-tool from the
dotted OID (same encoder as `oid`, minus the 2 header bytes); loader policy >= 5 bytes and last
byte bit 7 clear; analysis skips a value preceded by its own 06/len header (counted in
`n_oid_value_in_der`); evidence text "OID xx ..". 13 DB entries (ids 300-330), all WEAK, from the
OIDs already in the DB; X25519/Ed25519 left out (3 bytes).

Tests: test_sigdb 8/8 (3 new refusals: < 5 bytes, open last arc, whole-string; 1 load test),
test_analyze 13/13 (oid_value: bare value -> UNRESOLVED IMPLEMENTATION RSA, WEAK, exit class 0;
a header with a wrong length byte does not hide it; synthetic: the value inside its DER OID is
counted once). Debug ctest 21/21.

Corpus (corpus/scripts/verify.py, structure checks unchanged: 24/24 match, exit 0):
```
mbedtls ecc/rsa x O1/O2/Od (6)  UNRESOLVED IMPLEMENTATION ECDH, ECDSA, EC_UNSPECIFIED, RSA
wolfssl ecc/rsa x O1/O2/Od (6)  UNRESOLVED IMPLEMENTATION ECDSA, EC_UNSPECIFIED, RSA
libsodium kx/sign (6)           none (libsodium holds no OIDs)
negative controls (6)           none
```
Before: none of the 24 had any hypothesis. Counts only: 4 independent library programs with
OIDs, far below n = 30, so no rates. The RSA-only programs also show EC hypotheses because each
library links its whole OID table; that is why these stay UNRESOLVED.

System32 copies (20): new OID-value evidence only in bcryptprimitives.dll (7) and cryptsp.dll
(1); combase, kernel32, kernelbase, ntdll, oleaut32, shell32, user32, winhttp, ws2_32, dpapi,
cmd and notepad: no hypothesis, as before.

## pdata zero-fill records skipped, 2026-12-17

Why: found in the CI re-run. A section can be larger in memory than in the file; the image
reader returns zeros there. A small file can point its exception directory into that zero fill
and make the pdata parser store up to max_functions (1,048,576) all-zero records: about 56 MB
and seconds per file.

What: a run of RUNTIME_FUNCTION records wholly inside a section's zero fill is skipped in one
step and counted (`n_zero_fill`, table flag `ZERO_FILL`). Those records are all zero
(begin = end = 0), so they describe no function; records after the run are read as before.
`qs_pe_pdata_dump` prints the flag and `zero_fill_records=N` only when present, so all existing
expectation files are unchanged.

Test (test_pe_pdata zero_fill_records, 5/5 pass), from pd_edge_zf (0x100 bytes of zero fill):
```
new code: case 0: entries 0, zero-fill records 21, status ANALYZED, 0 ms
          case 1 (VirtualSize 256 MiB): entries 0, zero-fill records 1048576, PARTIAL, 0 ms
old code: case 0: entries 21 ...; case 1: entries 1048576, 281 ms -> 4 check failures
```
The two fuzz_pe inputs that ran out of memory in CI, replayed with the ASan fuzz build:
4,894 ms before, 5 ms and 6 ms after. Debug ctest 21/21.

## Scanner speed: first-byte bitmap in the MASM kernel, 2026-12-17

Measured first with a new developer tool, `qs-bench-scan` (tools/bench; times the whole-file scan
per kernel on real files with the real signed DB and checks the kernels give identical matches).
Release build, 39-pattern DB, best of 5, six System32 copies (21.36 MB):
```
before: masm 12.8 MB/s, c 3.1 MB/s (shell32.dll 8.31 MB: masm 653.73 ms)
after:  masm 331.2 MB/s, c 5.5 MB/s (shell32.dll: masm 27.77 ms); matches identical on all 6
```
(The C kernel did not change; 3.1 vs 5.5 MB/s is run-to-run variation.)

What: `scan_seg.asm` builds a 256-bit bitmap of pattern first bytes on the stack (32 bytes,
`.allocstack 32`) and tests one bit per offset (`bt`); offsets whose byte starts no pattern
skip the pattern loop. No ABI or output change. The C twin stays the plain reference.

Tests: test_scan 9/9 (936,046 matches on 300 random inputs, naive vs C vs MASM: 0
disagreements; 2,100 guard-page runs: 0 mismatches). Mutation check, 7 mutants of the new
code: 6 caught. Survivor: leaving the bitmap's last QWORD uncleared; stack garbage there can
only add 1-bits, which make the kernel check more offsets, never fewer, so no output can change
(a missing bit would; those mutants are caught). Debug ctest 21/21; corpus 24/24.

Assembly now 537 lines in 4 MASM files out of 5,885 lines in src/ (about 9%).

## CI after these changes, 2026-12-17 (free commit 12.9 GB)

`CMAKE_BUILD_PARALLEL_LEVEL=2 scripts\ci.cmd`, exit 0:
```
msvc-debug 21/21, msvc-release 20/20, msvc-asan 21/21
fuzz_pe            exit=0 crashes=0      6,568 runs (30 s)   peak 293 MB  (1,442 before the pdata fix)
fuzz_db            exit=0 crashes=0  1,207,489 runs          peak 587 MB  ft 313 (246 before OID_VALUE)
fuzz_worker_proto  exit=0 crashes=0    905,718 runs          peak 384 MB
fuzz_der           exit=0 crashes=0    975,125 runs          peak 418 MB
```
Whole sandboxed scans (Debug build, worker start included): shell32.dll 94 ms, kernelbase.dll
78 ms, ntdll.dll 47 ms.

Not done, and why:
- CycloneDX CBOM (M2): blocked at the time (no download approval); done the same day, below.
- libsodium (X25519/Ed25519) stays undetected: it holds no OIDs; its identifying constants live
  in code (M3 decoder) and would need a primary source (RFC 7748/8032) fetched first.
- AVX2 kernel: not needed after the bitmap filter (331 MB/s); its CPUID bits are still TODO-VERIFY.

## 30-minute fuzz campaign after these changes (2026-12-17 02:27-02:57, all four in parallel)

`scripts\fuzz.ps1 -Seconds 1800 -Work campaign_m2`, FUZZ_EXIT=0, no artifacts:
```
fuzz_pe            exit=0 crashes=0    172,155 runs   95/s   peak 790 MB  ft 4932
fuzz_db            exit=0 crashes=0 42,267,733 runs          peak 507 MB  ft 323
fuzz_worker_proto  exit=0 crashes=0 38,204,704 runs          peak 496 MB  ft 1223
fuzz_der           exit=0 crashes=0 30,089,639 runs          peak 505 MB  ft 268
```
fuzz_pe ran 172,155 inputs in 30 min; the M1 campaign (before the pdata zero-fill fix) is in
`docs/M1_REPORT.md`.

## CycloneDX 1.6 CBOM output (SPEC D17), 2026-12-17

Owner, 2026-12-17: "Continue working on next module dont wait for my permission... Make sure
to give correct precise and accurate result..... dont ask for any single permission". Taken as
approval to fetch the primary sources this needs (docs/sources.md S14-S16), each into its own
folder under E:\QuantumScan-downloads and checked:
- CycloneDX specification tag 1.6.2: bom-1.6, spdx and jsf schemas + LICENSE (Apache-2.0); every
  file's git blob hash equals the one GitHub lists for the tag. Copied unmodified to
  `schemas/cyclonedx-1.6.2/` so validation runs offline.
- NIST IR 8547 final (October 2026): Tables 2 and 4 name the quantum-vulnerable families.
- RFC 9562: UUID v4 layout for `serialNumber`.

What was built:
- `src/core/cbom.c` (`include/qs/cbom.h`): report -> CBOM. Strict parse; every field re-checked;
  strings re-emitted with the report's own escapes. One cryptographic-asset component per
  finding of any outcome, with outcome/strength/reachability/rule as `quantumscan:` properties and
  an outcome sentence in the description (an UNRESOLVED finding says it "does not establish"
  use). nistQuantumSecurityLevel 0 only for RSA, FFDH, ECDH, ECDSA and EC_UNSPECIFIED (named in
  IR 8547); none for DSA/X25519/Ed25519. Up to 64 occurrences per component (file offset, matched
  text as symbol; KEY_MATERIAL text never). compositions aggregate "unknown". No confidences.
- `quantumscan --cbom-dir DIR`: one `NNNN_<file>.cdx.json` per input, random v4 serial
  (BCryptGenRandom), built from the same report text that was written; exit codes unchanged.
- `tools/validate_cbom.py`: official schema (offline, with format checking) plus our rules
  (unique bom-refs, outcome present, level 0 only with an IR 8547 source, no "confidence", RFC
  3339 timestamp, ASCII).

Verification (real output):
```
test_cbom 5/5 (mapping, failed report, refusals incl. every 7th truncation, hostile types, uuid)
test_cbom_schema: 3/3 CBOMs valid
validator negative check: 9/9 deliberately broken CBOMs rejected
  (bad primitive, bad serial, extra field, confidence, missing outcome, level 1, duplicate
   bom-ref, bad hash, bad timestamp)
test_cli 47/47 (5 new: one CBOM per input, valid, components == report findings, SUPPORTED seen,
  exit code unchanged)
corpus: 24/24 CBOMs valid; 0/24 differ from their report (findings, outcomes, evidence counts,
  SHA-256); mbedTLS 6/6 and wolfSSL 6/6 have components, libsodium 0/6, negatives 0/6
bcrypt.dll: ECDH SUPPORTED, ECDSA SUPPORTED, RSA/FFDH/DSA UNRESOLVED; kernel32 and notepad: none
```
The validator's first version passed a CBOM with timestamp "yesterday": jsonschema checks
"date-time" only when an optional package is installed. The check is now done by the validator
itself, and the docstring no longer claims the library does it.

Fuzzing: new harness `fuzz_cbom` (input against a guard page; output must be strict ASCII JSON
with bomFormat/specVersion, no more components than findings, one evidence_count each).

```
fuzz_cbom 10 min alone: exit=0 crashes=0 3,396,720 runs, 5,651/s, peak 499 MB, ft 2141
```
Mutation check of cbom.c: 14 deliberate bugs (KEY_MATERIAL text kept, DSA given a level, wrong
primitive x2, occurrence cap off by one, missing-id count dropped, x86_64 on every finding,
aggregate "complete", UUID version and variant bits, hash shape check, serial length check,
basename, null written as a value): test_cbom caught 14/14.

One mistake found and fixed on the way: test_cbom first wrote its CBOMs under test_out/, which
test_report_schema walks, so they were checked as reports and failed. They now go to
test_out_cbom/.

Full CI after the CBOM work (`CMAKE_BUILD_PARALLEL_LEVEL=2 scripts\ci.cmd`), exit 0:
```
msvc-debug 23/23, msvc-release 22/22, msvc-asan 23/23
fuzz_pe            exit=0 crashes=0      2,791 runs (30 s, five harnesses in parallel)
fuzz_db            exit=0 crashes=0    812,577 runs
fuzz_worker_proto  exit=0 crashes=0    489,489 runs
fuzz_der           exit=0 crashes=0    478,743 runs
fuzz_cbom          exit=0 crashes=0    153,905 runs
```

## Curve25519 constants: libsodium detected (SPEC D18), 2026-12-17

libsodium was 0/6 because it holds no OIDs. It does hold the edwards25519 field constants as
data. Sources (fetched, docs/sources.md S17/S18): RFC 7748 and RFC 8032 for the values; the
libsodium 1.0.22 source for the in-memory layout.

Derivation (`tools/c25519_constants.py`): d = -121665/121666 mod 2^255-19 equals the RFC 8032
Table 1 decimal; sqrt(-1) = 2^((p-1)/4) squares to p-1; each libsodium limb array (fe_25_5 and
fe_51, d / 2d / sqrt(-1)) encodes exactly the RFC value: 6/6 True. The pattern is the array's
bytes. `test_c25519_db` re-derives and compares with db/m1_db.tsv; a one-character change to a
constant makes it fail (checked).

Before adding anything, every candidate was searched in raw bytes:
```
corpus (24 programs): fe_25_5 d, 2d, sqrt(-1) each exactly once in all 12 libsodium programs
                      (sodium_kx and sodium_sign, /Od /O1 /O2); 0 in the 18 others
System32 (4,252 .dll/.exe, 2,465 MB): fe_25_5 hits only in cryptoss.dll ("Crypto Open Source",
                      contains the strings X25519 / ED25519) and libcrypto.dll (LibreSSL): both
                      true Curve25519 implementations. fe_51, little- and big-endian 32-byte
                      encodings: 0 hits anywhere
```
Labeling: the X25519-only driver (sodium_kx) links ge25519_scalarmult_base (linker MAP), i.e.
libsodium computes X25519 public keys with edwards25519 arithmetic. So the constants cannot tell
X25519 from Ed25519, and naming either would overclaim. New label CURVE25519_UNSPECIFIED
(appended as value 9 so existing DB numbers stay; report schema enum extended), IMPLEMENTATION,
always UNRESOLVED; the CBOM gives it no NIST level. Evidence text for raw byte patterns now reads
"BYTES ..." (it said "DER ..." for every non-string pattern, which was wrong for these).

Caveat, stated: the corpus split marks libsodium as "tuning", so 6/6 there is the data the rule
was built from, not an independent test. The independent confirmations are the two System32
DLLs. The wolfSSL programs (held-out split) do not use Curve25519, so they say nothing either way.

Result with the real scanner (Debug, sandboxed worker):
```
libsodium 6/6 CURVE25519_UNSPECIFIED UNRESOLVED IMPLEMENTATION (3 evidence each; was 0/6)
mbedTLS 0/6, wolfSSL 0/6, negatives 0/6 (no new findings); cryptoss.dll and libcrypto.dll: found
26/26 reports and 26/26 CBOMs valid
test_analyze curve25519_constant: passes; fails when the label is reverted to "DER" (checked)
msvc-debug ctest 24/24
```

Full CI (`CMAKE_BUILD_PARALLEL_LEVEL=2 scripts\ci.cmd`), exit 0: msvc-debug 24/24, msvc-release
23/23, msvc-asan 24/24; 30 s fuzz smoke 0 crashes in all five (fuzz_pe 3,171 runs, fuzz_db 880,377,
fuzz_worker_proto 643,283, fuzz_der 557,084, fuzz_cbom 207,499).


## 2026-12-17: input broker (SPEC D19), demo script, viva notes

**Bug found while building the demo.** A valid DLL copied directly into `%TEMP%` was reported
`FAILED / ACCESS_DENIED` (exit 3). The same file in a subfolder of `%TEMP%`, on the Desktop, in
Documents, Downloads or on E: scanned COMPLETE. The low-integrity worker opened the file by path
and was refused for files in the `%TEMP%` root on this machine (that folder has a protected,
non-standard ACL); the exact rule was not pinned down. Also, non-PE files tried from there showed
`IO_ERROR`, which hid that the parser itself answers `UNSUPPORTED / NOT_PE`.

**Fix.** The controller now opens the input itself (read-only, share-read only) and passes only
that handle to the worker (`--input-handle`, inherited through the explicit handle list). The
worker no longer opens any path. If the controller cannot open the file, the worker still gets
the path, so NOT_FOUND / NOT_A_FILE / ACCESS_DENIED come from one place as before. New
`qs_input_load_handle()`; `qs_input_load_file()` now opens and calls it. The console line now
prints the report's own reason (`UNSUPPORTED / NOT_PE`).

**Tests.**
- `test_input`: new `load_handle_reads_and_leaves_handle_open` (contents, handle left open,
  max size, pipe -> NOT_FILE, NULL/INVALID -> BAD_ARG). 9/9.
- `test_cli`: a file directly in `%TEMP%` must scan COMPLETE; a missing file must give
  NOT_FOUND and a directory NOT_A_FILE. With the old path-only behaviour rebuilt, the `%TEMP%`
  check fails (`rc=3 result=FAILED`); with the fix it passes. Caveat: this check only catches the
  old bug on machines whose `%TEMP%` behaves like this one.
- Corpus: 24/24 still match their manifests.

**Demo and notes.** `scripts/demo.ps1` (7 live steps, `-Pause` to step through) and
`docs/VIVA_NOTES.md` (the four MASM routines, ABI, tests, likely questions). Every step of the
demo was run; output matches the notes.

Full CI (`CMAKE_BUILD_PARALLEL_LEVEL=2 scripts\ci.cmd`), exit 0: msvc-debug 24/24, msvc-release
23/23, msvc-asan 24/24; 30 s fuzz smoke 0 crashes in all five (fuzz_pe 1,629 runs, fuzz_db
486,256, fuzz_worker_proto 243,884, fuzz_der 286,605, fuzz_cbom 92,688).
