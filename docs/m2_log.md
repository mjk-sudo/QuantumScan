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
- CycloneDX CBOM (M2): the target version is TODO-VERIFY and output must be validated against
  the official schema, which needs a download the owner has not approved.
- libsodium (X25519/Ed25519) stays undetected: it holds no OIDs; its identifying constants live
  in code (M3 decoder) and would need a primary source (RFC 7748/8032) fetched first.
- AVX2 kernel: not needed after the bitmap filter (331 MB/s); its CPUID bits are still TODO-VERIFY.
