# M1 Plan — Foundation (P0)

Status: **awaiting approval**. Spec: `docs/SPEC.md` v0.2.
Each task ends with: build via `scripts\build.cmd`, run tests, paste real
output into the task's log entry (`docs/m1_log.md`), commit. A task is not done
until its tests pass under both `msvc-debug` and `msvc-asan`.

Out of scope for M1: MASM code, CBOM, classification/validation beyond
recording evidence, DER walker, decoder, OpenSSL (until Perl/NASM approved).

---

## T0 — Primary-source verification (before any dependent code)

Read the primary sources and record each fact with a citation (document, version
or date, section) in `docs/sources.md`. Anything that can't be verified stays
TODO-VERIFY and its code path reports `UNSUPPORTED(NOT_IMPLEMENTED)` instead of
guessing.

| Item | Source | Needed by |
|---|---|---|
| PE/COFF header, section, data-directory layout; security dir is a file offset | Microsoft "PE Format" | T3–T5 |
| Import / delay-import / bound-import / export / forwarder layouts | Microsoft "PE Format" | T4 |
| RUNTIME_FUNCTION, UNWIND_INFO header, flags, padding, chained-entry location | Microsoft "x64 exception handling" | T5 |
| Load-config fields identifying ARM64EC/ARM64X (CHPE metadata) | Microsoft "PE Format" + hybrid test images | T3 |
| WIN_CERTIFICATE layout | Microsoft "PE Format" / Authenticode spec | T5 |
| CNG ECDSA P-384 verify + SHA-384/SHA-256 APIs and key-blob format | Microsoft Learn (bcrypt.h) | T8, T9 |
| OIDs/strings for the initial DB (rsaEncryption, id-ecPublicKey, prime256v1, CNG algorithm id strings) | RFC 8017, RFC 5480, Microsoft CNG docs | T9 |
| Packer indicators and their documented sources | per-indicator citation | T7 |

Exit: `docs/sources.md` committed; every remaining unknown listed.

## T1 — Scaffolding

- `CMakeLists.txt`, `CMakePresets.json` (Ninja + cl): `msvc-debug`,
  `msvc-release`, `msvc-asan` (`/fsanitize=address`), `msvc-fuzz`
  (`/fsanitize=fuzzer,address`). Warnings `/W4 /WX`, `/sdl`, `/guard:cf`,
  `/Qspectre` off-by-default note, `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT`.
- `scripts\build.cmd <preset> [test]`: locates VS via `vswhere`, calls
  `vcvars64.bat`, checks that `where link` resolves to MSVC first (fails loudly
  if the BusyBox shim wins), then configure/build/ctest.
- Minimal C test harness `tests/qs_test.h` (assert macros, test registry,
  non-zero exit on failure), registered with CTest.
- `scripts\ci.cmd`: all presets + tests + short fuzz smoke.

Tests: a trivial passing and a deliberately failing test (failure must turn
CTest red, then removed). Exit: `ci.cmd` green.

## T2 — Safe primitives

- `qs_buf` (ptr, len) with overflow-checked `qs_rd_u8/u16/u32/u64_le`,
  `qs_add_ovf`, `qs_mul_ovf`, range checks `[off, off+n) ⊆ [0,len)`.
- Input loader (worker side, but a library function): `CreateFileW` with
  `FILE_SHARE_READ` only, size check vs max (2 GiB) ⇒ `TOO_LARGE`, read into
  private buffer, `VirtualProtect` to read-only, short-read ⇒ `IO_ERROR`.
- SHA-256 via CNG over that buffer.

Tests: exhaustive boundary tests for every reader (len 0..16, offsets near
`UINT64_MAX`), guard-page harness (`tests/guardpage.c`: buffer flush against a
`PAGE_NOACCESS` page, all lengths 0..N × alignments 0..63), loader tests for
empty file, >max (sparse file), file locked for write by another handle, file
truncated between size check and read (simulated). SHA-256 checked against
known-answer vectors from FIPS 180-4 examples (cited).

## T3 — PE headers, sections, RVA mapping, file outcome

- DOS header, `e_lfanew` bounds, NT signature, COFF header, optional header
  magic (PE32 ⇒ `UNSUPPORTED(ARCH)`), `Machine` ≠ AMD64 ⇒ `UNSUPPORTED(ARCH)`.
- Section table: count limit, raw/virtual overflow, overlaps, alignment,
  file-backed vs zero-fill, header region, overlay extent.
- RVA→file-offset mapping returning validity flags.
- ARM64EC/ARM64X detection per T0 ⇒ `UNSUPPORTED(HYBRID)`.
- Outcome: `VALID` / `VALID_EMPTY` / `MALFORMED(reason)` / `UNSUPPORTED(reason)`.

Tests: `tools/make_test_pe.py` generates hand-crafted PEs (pure Python, no
third-party deps) for: minimal valid PE32+, PE32, wrong machine, truncated at
every header boundary, overlapping sections, `SizeOfRawData` overflow,
`e_lfanew` past EOF, zero sections, hybrid-flagged load config (synthetic, plus
real hybrid images if verifiable per T0). Each case has an expected outcome
file. Cross-check (test-only) section tables against `pefile` for the valid
cases.

## T4 — Imports, delay imports, bound imports, exports, API sets

- Name and ordinal imports, hint/name bounds, thunk-array termination limits.
- Delay-load descriptors; bound-import directory recorded only.
- Exports: names, ordinals, forwarders (verbatim string, unresolved),
  code-vs-data check.
- API-set contract names preserved.

Tests: generated PEs for each form incl. malformed (unterminated thunks, name
RVA out of range, forwarder pointing outside export dir, ordinal-only). Real
system DLL *copies* (e.g. a copy of `bcrypt.dll` read as data, never loaded)
cross-checked against `pefile` (test-only) and `dumpbin /imports /exports`.

## T5 — .pdata, strings, security directory, overlay

- `.pdata` entries + UNWIND_INFO parsing with chaining per T0; cycles and
  out-of-bounds chains ⇒ entry `MALFORMED`.
- ANSI and UTF-16LE string extraction with min length; short-name matching
  only NUL-terminated whole strings.
- Security directory as file offset; WIN_CERTIFICATE walk; tagged
  `CODE_SIGNING_CONTEXT`; cert content not parsed beyond structure in M1.
- Overlay detection.

Tests: generated PEs with chained unwind entries, self-referential chain,
UNWIND_INFO crossing section end; signed binary copy (e.g. a Windows system
file copy) to exercise the security directory; overlay appended data.

## T6 — Evidence / relation / coverage model, canonical JSON report

- Structs per SPEC §4; arena allocation owned by the analysis context.
- Canonical sort then id assignment (§4.1); relations remapped to final ids.
- JSON writer (own, escaping-correct, deterministic number formatting);
  `canonical` vs `run_metadata` split; `schemas/report.schema.json`.
- Key-material redaction path exists now (type, size, SHA-256 only), tested
  with a synthetic key-material evidence item even though M1 detects none.

Tests: determinism (shuffle discovery order 1000× ⇒ identical canonical
bytes); schema validation of every test report with `jsonschema` (already
installed); test that canonical body contains no path, timestamp or hostname
(run the same file from two paths at two times, diff canonical = empty); a
redaction test asserting no input byte sequence ≥ 8 bytes from the synthetic
key appears in the output.

## T7 — Packing and wrong-architecture assessment

- Indicators per T0 citations; outcome `CONFIRMED` / `SUSPECTED` /
  `NOT_INDICATED` / `OPAQUE`; entropy is one indicator at most; `CONFIRMED` only
  with a signature match.
- Coverage records mark packed regions.

Tests: synthetic PEs (high-entropy exec section only ⇒ at most `SUSPECTED`
with one indicator listed; W+X + tiny imports + EP in last section ⇒
`SUSPECTED`); packer-signature fixture. Real UPX-packed samples only if you
approve downloading UPX (not yet requested).

## T8 — Scalar C scanner (ABI v0)

- `qs_scan` + `qs_select_impl` per SPEC §6 (scalar only in M1; AUTO selects
  scalar; forcing SSE4.2/AVX2 ⇒ `QS_ERR_UNSUPPORTED` until M2).
- Pattern matching: exact byte patterns from the DB (simple, obviously-correct
  algorithm; speed is M2's job).

Tests:
- Reference oracle: naive O(n·m) matcher in the test file; random inputs and
  patterns, results must be identical.
- Every `out_cap` from minimum (`QS_ERR_OUT_CAP` with `required_out_cap`) up to
  total matches + 1.
- Random resume sequences with random budgets; concatenated output equals
  single-call output.
- **Exact-fill tests:** last segment exactly fills `out_cap`; last segment
  exactly consumes budget ⇒ `QS_DONE`, no extra call needed.
- Matches straddling segment boundaries; match starting in the last byte.
- Cursor misuse: changed `len` or DB ⇒ `QS_ERR_STATE_MISMATCH`.
- Guard-page run of the scanner over all lengths 0..N × alignments.

## T9 — Signed DB format, loader, qsdb-tool

- Container per SPEC §7; loader with all checks in order; duplicate-pattern
  rejection; rollback via a `last_seen` value passed in by the caller (stored
  by the controller in a per-user file).
- `qsdb-tool` (C, same build): `build` (from a JSON source manifest with a
  required `source` citation per entry), `sign` (ECDSA P-384 via CNG, private
  key from a file outside the repo), `verify`, `inspect`.
- Dev key pair generated by `qsdb-tool keygen` into `%LOCALAPPDATA%\QuantumScan\keys\`,
  files named `*-DEV-ONLY*`; dev public key embedded in debug builds via a
  generated header that contains only the public key.
- Initial DB: minimal entries per T0 with citations.

Tests: good DB loads; each failure refuses: bad magic, truncated at every byte,
flipped bit anywhere (signature fails), wrong key, expired, rollback, duplicate
pattern, oversize lengths, unknown sig_alg, multi-signature with one unknown
alg (policy: all required signatures must verify — confirmed, SPEC D12).

## T10 — Fuzz harnesses

- `fuzz/fuzz_pe.c` (whole parser), `fuzz/fuzz_db.c` (loader, with signature
  check bypassed via a test-only build flag so the parser behind it is reachable;
  the flag cannot be set in release builds), `fuzz/fuzz_worker_proto.c`.
- Seeds: generated PEs from T3–T5, DB variants from T9.

Exit: each harness runs ≥ 30 min under ASan with zero crashes; real run logs
(exec count, coverage, duration) in `docs/m1_log.md`. Any crash ⇒ minimized
reproducer becomes a regression test.

## T11 — Controller / worker

- `quantumscan.exe` (controller) spawns `qs-worker.exe` per file: Job Object
  (memory, CPU-time, active-process = 1, kill-on-close), restricted token / low
  integrity, explicit handle list, wall-clock timeout.
- Length-prefixed, bounded worker protocol; controller parses it as hostile.
- Exit codes per SPEC §3.2.

Tests: worker that crashes (test-only fault-injection flag) ⇒ `ANALYSIS_FAILED`
and exit 3, not 0; worker that hangs ⇒ timeout ⇒ exit 3; worker that emits
garbage ⇒ `WORKER_PROTOCOL` failure; memory-limit breach ⇒ failure; exit-code
matrix across mixed multi-file runs; check that no sample is ever executed (see
T12 verification).

## T12 — Corpus scripts and ground truth

- `corpus/scripts/fetch.py`: downloads pinned tarballs of mbedTLS, libsodium,
  wolfSSL into `corpus/src/` (gitignored), verifies each against the project's
  published hash or signature, and refuses on mismatch. **I will list exact
  URLs, versions and expected hashes and ask you before the first download.**
- `corpus/scripts/build.py`: builds small driver programs linking each library
  at `/Od`, `/O1`, `/O2` (and static vs DLL where meaningful) with `/MAP` and
  `/DEBUG`; MAP/PDB go to `corpus/truth/` (gitignored, never a scan input).
- Ground truth extractor: linked-function lists from MAP files ⇒
  `corpus/manifests/*.json` (committed). pefile/lief never used for labels.
- Negative controls: crypto-free C programs built the same way.
- Split: `dev` / `tuning` / `final` assigned by library+version (so correlated
  optimization-level builds never straddle splits); `final` locked.
- "Never executed" check: corpus is only built, never run; the controller
  test suite asserts the worker never calls `CreateProcess`/`LoadLibrary` on an
  input (import-table check of `qs-worker.exe` + code review).

Exit: controlled corpus analyzed; per-sample report matches expected structural
evidence (imports, exports, sections, strings present in the manifest). No
detection metrics are quoted in M1 (classification is M2); the M1 report states
counts of samples only.

## M1 exit criteria (from the brief, made checkable)

- [x] `scripts\ci.cmd` green on `msvc-debug` and `msvc-asan`.
- [x] Guard-page suite clean.
- [x] Each fuzz harness ≥ 30 min, zero crashes, logs committed.
- [x] Controlled corpus (mbedTLS, libsodium, wolfSSL + negatives) analyzed;
      structural evidence matches manifests; failed/packed/unsupported cases
      reported as such.
- [x] No sample ever executed.
- [x] Every evidence item traceable (rule id/version, DB hash/signer, tool
      version, input SHA-256).
- [x] `docs/SPEC.md`, `PROJECT_RULES.md`, `docs/sources.md`, `docs/m1_log.md` updated.
- [x] Milestone report: built / tested (real output) / not done / limitations.

## Permissions I will ask for during M1 (not yet granted)

1. Creating the Python venv and installing pinned pytest, pefile, lief
   (approved in principle; I'll show the lock file and wheel availability for
   Python 3.14 first).
2. Each corpus tarball download (URL + version + expected hash shown first).
3. Perl + NASM via scoop for OpenSSL (deferred).
4. UPX download for packed-sample tests (optional).

## Open points for you

- T9: multi-signature policy — require **all** present signatures to verify
  (my proposal) or **at least one trusted**?
- T10: is 30 min per fuzz harness enough for M1 exit, or do you want longer?
  Answered: 30 min is enough (SPEC D13).
