# QuantumScan — Specification (v0.2, approved for M1 with required changes applied)

Status: v0.1 reviewed and approved for M1 subject to the changes recorded in
this version. M1 is implemented (status, real test output and deviations from this
spec: `docs/M1_REPORT.md`). Work after M1 (owner go-ahead D15): `docs/m2_log.md`; M3 (decoder and reachability, D20-D23; call graph D24, exposure paths D25):
`docs/m3_log.md`. Verified facts and
their citations live in `docs/sources.md` (T0, 2026-12-07).
Items marked **TODO-VERIFY** have not been checked against a primary source and
must not be coded as fact until they are.

---

## 1. Purpose and scope

QuantumScan statically scans compiled Windows PE files (x64, x86 and .NET) (no source code) and
produces an evidence-backed inventory of quantum-vulnerable public-key
cryptography: RSA, finite-field DH, ECDH/ECDSA, X25519/Ed25519.

In scope (product): PE32+ / AMD64 and PE32 / i386 images (D32) and .NET type references and method bodies (D33, D46), up to the maximum input size (§5.1).
Out of scope until M4+: ELF, ARM64, .NET IL analysis, Go-specific adapters,
runtime scanning, PQC fingerprints.

Non-goals: proving absence of crypto; executing samples; probabilities or
composite risk scores.

## 2. Principles (normative)

1. Claims never exceed evidence. Every claim names its evidence class and scope
   (e.g. "structurally valid RSA-2048 SPKI at file offset 0x1A2C0").
2. Asset classes are never conflated: `IMPLEMENTATION`, `API_DEPENDENCY`,
   `KEY_MATERIAL`, `CERTIFICATE`, `PROTOCOL_CONFIG`.
3. Validation outcome per hypothesis: `SUPPORTED`, `UNRESOLVED`, `CONFLICTED`.
4. Three independent dimensions, never collapsed:
   - detection status (outcome above)
   - static reachability: `NO_REFERENCE_FOUND` | `REFERENCED` |
     `POTENTIALLY_REACHABLE` | `PROVEN_UNREACHABLE`
     ("no reference found" is never reported as unreachable)
   - runtime observation: `NOT_TESTED` | `NOT_OBSERVED` | `OBSERVED`
     (M1–M3 always emit `NOT_TESTED`)
5. Failure to analyze is a result. Packed, opaque, unsupported-arch,
   unknown-instruction regions are reported. No negative claim without a
   coverage statement.
6. Evidence strength is ordinal (`WEAK` < `MODERATE` < `STRONG`), uncalibrated.
   No probabilities, no composite scores.
7. Samples are never executed. All input (PE, signature DB, worker output) is
   hostile.
8. Authenticode certificates are tagged `CODE_SIGNING_CONTEXT`, not app crypto.
9. Public-key crypto is the priority; symmetric/hash evidence is context only.
10. **Reports never contain key bytes.** Key-material findings carry location,
    type, size and SHA-256 of the DER encoding only. Candidate secret content
    is never logged, printed, or written to debug output.

## 3. Architecture

```
input & arch identification
  -> evidence acquisition (PE structure, imports/exports, strings, byte scanner, DER walker, [M3] decoder)
  -> evidence/relationship engine
  -> classification & validation
  -> completeness assessment (coverage records)
  -> reporting (canonical JSON; CycloneDX CBOM from M2)
```

Languages: C17 (parser, model, validation, reporting, CLI) and MASM x64
(scanner, TLV walker, later decoder). Every MASM routine has a scalar C
reference twin behind the same C ABI, selectable at runtime. **The product is
complete with C only**; MASM is an accelerator.

### 3.1 Process model

- Controller (CLI) spawns one low-privilege worker per file on disk (D74) inside a Job Object
  (memory, CPU-time and wall-clock limits, kill-on-close, no child processes).
  The worker is created with an explicit inheritable-handle list
  (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) containing only its I/O pipes.
- **Input acquisition:** the controller opens the file with `FILE_SHARE_READ` only (deny write
  and delete) and hands the worker that read-only handle (D19); the worker opens no path. The worker rejects files larger than the max input size, then reads the whole
  file into a private, read-only-after-load buffer. The file is not memory-mapped,
  so a shrinking file or dropped network drive cannot raise an in-page error
  mid-scan. A short read or I/O error ⇒ `ANALYSIS_FAILED(IO_ERROR)`.
  SHA-256 of the input is computed **from that same buffer**.
- Worker crash/timeout/limit kill ⇒ `ANALYSIS_FAILED` for that file — never an
  empty or clean result.
- **Worker output is untrusted.** The controller parses it with the same
  hostile-input rules as any input (bounded lengths, schema-checked, no trust
  in counts); malformed worker output ⇒ `ANALYSIS_FAILED(WORKER_PROTOCOL)`.

### 3.2 Exit codes (CLI contract)

| Code | Meaning |
|---|---|
| 0 | Analysis complete for every input; **no SUPPORTED findings in scope**. Coverage statement still printed. Does **not** mean "no crypto exists". |
| 1 | Analysis complete; at least one SUPPORTED finding. |
| 2 | Partial or incomplete analysis for at least one input (any coverage record not `ANALYZED`, budget exhausted, packed/opaque regions), regardless of findings. |
| 3 | Analysis failed or input unsupported for at least one input. |
| 64+ | Usage / configuration errors (bad arguments, DB refused to load, …). |

Precedence across multiple inputs: 64+ > 3 > 2 > 1 > 0.

## 4. Data model (C structs, sketch)

- `qs_location { u64 file_offset; u32 rva; u16 section_id; u16 validity; }`
  validity flags: `HAS_FILE_OFFSET`, `HAS_RVA`, `IN_OVERLAY`, `IN_HEADER`,
  `IN_SECTION_SLACK`.
- `qs_evidence { u32 id; qs_location loc; u16 kind; u16 subtype; u16 arch;
  u8 strength; u32 flags; u32 rule_id; u16 rule_version; u64 length; }`
  kinds: `IMPORT`, `DELAY_IMPORT`, `BOUND_IMPORT`, `EXPORT`, `FORWARDER`,
  `STRING_ANSI`, `STRING_UTF16`, `BYTE_PATTERN`, `DER_OBJECT`,
  `AUTHENTICODE`, `PDATA_FUNCTION`, …
- `qs_relation { u32 from_id; u32 to_id; u16 rel_kind; }` (many per evidence)
  rel kinds: `CONTAINED_IN`, `REFERENCES`, `CO_LOCATED`, `PART_OF_FUNCTION`,
  `CONTRADICTS`, `SIGNS` …
- `qs_hypothesis { u32 id; u16 algorithm; u16 asset_class; u16 param;
  u32 evidence_ids[]; }`
- `qs_classification { u32 hypothesis_id; u8 outcome; u8 strength;
  u8 reachability; u8 runtime; }`
- `qs_coverage { u32 region_id; u16 stage; u8 status; u16 reason; }`
  status: `ANALYZED` | `PARTIAL` | `UNANALYZED` | `UNSUPPORTED`
  reason: `PACKED_CONFIRMED`, `PACKED_SUSPECTED`, `OPAQUE`, `UNKNOWN_INSTR`,
  `UNRESOLVED_INDIRECT`, `ARCH_UNSUPPORTED`, `MALFORMED`, `BUDGET_EXHAUSTED`,
  `TOO_LARGE`, `IO_ERROR`, `NOT_IMPLEMENTED`.
- Lengths and offsets that can exceed 4 GiB in principle are `u64`.
- Provenance on every finding: evidence ids, rule id+version, scanner
  implementation+version, DB version/hash/signer id, tool version, input SHA-256.

### 4.1 Ordering and determinism

- Two distinct orders, both total:
  - **Scanner match order** (ABI output): `(start_offset, signature_id)`.
  - **Evidence order** (report): `(file_offset, kind, subtype, rule_id,
    length, content-derived tiebreak)`.
- Evidence ids, hypothesis ids and region ids are **assigned after canonical
  sorting**, never in discovery order, so they are identical across
  implementations, resume patterns and thread schedules. Relations are stored
  by those final ids.
- The report has two parts:
  - `canonical` — byte-deterministic for the same input bytes + DB + tool
    version + options. Contains **no timestamps, absolute paths, hostnames,
    usernames, durations, or implementation choice** (scalar/SSE/AVX2 must not
    change it). Input is identified by SHA-256 and size only.
  - `run_metadata` — non-canonical: start/end time, input path as given, host,
    selected scanner implementation, wall-clock durations, and "DB expiry
    checked against system clock at <time>". Never read by tests that compare
    canonical output.
- The clock-dependent DB expiry check can only cause refusal to load (exit 64+);
  it never changes the canonical body.

## 5. PE parser

### 5.1 Limits
- Max input size: 2 GiB (2^31 bytes). Larger ⇒ `UNSUPPORTED(TOO_LARGE)`,
  exit 3. Configurable downward only.
- Max sections, imports, exports, strings, candidates, nesting depth and output
  records are explicit compile-time defaults with runtime overrides; hitting
  one ⇒ `PARTIAL(BUDGET_EXHAUSTED)` coverage for the affected region.

### 5.2 Structures
Validates and records (each with a coverage record):
- DOS/NT headers, `Machine`, `Magic` (PE32 refused as `ARCH_UNSUPPORTED` in
  M1), section table: overlaps, raw/virtual overflow, alignment, RVA→offset
  mapping, file-backed vs zero-fill regions.
- Imports by name and ordinal; delay-load descriptors; bound imports
  (recorded, timestamps not trusted).
- Exports: names, ordinals, forwarders (forwarder string recorded verbatim,
  never resolved); data vs code export check (RVA in executable section).
- API-set names (`api-ms-win-*`, `ext-ms-*`): contract name preserved; no
  host-mapping invented.
- `.pdata`: RUNTIME_FUNCTION entries point to UNWIND_INFO. **Chaining is
  signalled in the UNWIND_INFO flags, not in the RUNTIME_FUNCTION record.**
  UNWIND_INFO is variable-length (fixed header + unwind-code array, padded,
  then optional handler data or a chained RUNTIME_FUNCTION). The parser reads
  and bounds-checks each UNWIND_INFO to detect chained fragments and links them
  to the parent function; a cycle or out-of-bounds chain ⇒ `MALFORMED` for
  that entry. **VERIFIED** (docs/sources.md §3): header layout, flag values,
  even-count padding, chained RUNTIME_FUNCTION at
  `UnwindCode[(CountOfCodes+1)&~1]`. An unknown UNWIND_INFO version ⇒ entry
  `UNSUPPORTED` (Unwind V3 / APX exists), not `MALFORMED`.
- Strings: ANSI and UTF-16LE. Short algorithm names (e.g. `L"RSA"`) only as
  NUL-terminated whole-string matches, `WEAK` alone.
- Security directory: entry is a **file offset**, not an RVA, located in the
  overlay; WIN_CERTIFICATE parsed structurally; contents tagged
  `CODE_SIGNING_CONTEXT`.
- Overlay detection and scanning.
- Load config: refuse hybrid images, conservatively (docs/sources.md §6):
  Machine ≠ 0x8664 ⇒ `UNSUPPORTED(ARCH)`; Machine = 0x8664 with load-config
  Size ≥ 208 and `CHPEMetadataPointer` (offset 200, SDK winnt.h) ≠ 0 ⇒
  `UNSUPPORTED(HYBRID)`, reported as "hybrid metadata present", not as a claim
  that the image is ARM64X. **PARTIAL**: offset verified; meaning of a nonzero
  value and a real hybrid test image still **TODO-VERIFY** (ARM64EC build
  tools not installed).
- Outcome taxonomy per file: `VALID`, `VALID_EMPTY`, `MALFORMED(reason)`,
  `UNSUPPORTED(reason)`.

### 5.3 Packing assessment
`CONFIRMED` / `SUSPECTED` / `NOT_INDICATED` / `OPAQUE` from multiple
documented indicators (executable-section entropy, import-table size, entry
point outside first exec section or in writable section, TLS callbacks, W+X
sections, known packer section names/signatures). Entropy alone never yields
more than one indicator; `CONFIRMED` requires a signature match.
Thresholds are **TODO-VERIFY** / tuned only on the dev set.

## 6. Scanner ABI (v0, unfrozen until the M2 vertical slice works)

```c
qs_status qs_scan(const qs_scan_impl *impl, const uint8_t *input, uint64_t len,
                  const qs_db *db, qs_cursor *cur, qs_match *out,
                  uint32_t out_cap, uint32_t *out_count, uint64_t budget,
                  uint32_t *required_out_cap);

qs_status qs_select_impl(qs_impl_request req, const qs_scan_impl **chosen);
```
- Work unit: 4096-byte logical segments. A match belongs to the segment of its
  first byte; reading ahead into immutable input is allowed. All impls stop
  only on segment boundaries ⇒ identical cursors across scalar/SSE4.2/AVX2.
- Output order within and across calls: `(start_offset, signature_id)`.
- **Implementation selection.** `qs_select_impl(QS_IMPL_AUTO, …)` picks the best
  runnable implementation using the gating in §6.1 and reports which one it
  chose (recorded in `run_metadata` only). Requesting a specific impl that
  cannot run on this host ⇒ `QS_ERR_UNSUPPORTED` (no silent fallback).
  `qs_scan` re-checks that the passed impl is runnable and returns
  `QS_ERR_UNSUPPORTED` otherwise.
- **Statuses and precedence:**
  1. Errors: `QS_ERR_BAD_ARG`, `QS_ERR_STATE_MISMATCH`, `QS_ERR_UNSUPPORTED`,
     `QS_ERR_OUT_CAP` (no progress, `out_count==0`, `required_out_cap` set).
  2. `QS_DONE` — returned **iff** after this call the cursor equals `len` and
     every match has been emitted. It wins over `OUTPUT_FULL` and
     `BUDGET_EXHAUSTED`: a call whose last segment exactly fills the output
     buffer or exactly consumes the budget returns `QS_DONE`, so no extra empty
     call is needed.
  3. `QS_OUTPUT_FULL` (progress, `out_count>0`, more input remains).
  4. `QS_BUDGET_EXHAUSTED` (progress, more input remains).
- Every non-error return advances ≥1 segment (or the scan was already at `len`
  with nothing pending ⇒ `QS_DONE`, `out_count==0`). `out_count` reset per call.
  Budget is in implementation-independent units (bytes examined), never time.
- Cursor stores `len` and DB hash; mismatch ⇒ `QS_ERR_STATE_MISMATCH`.
  Implementation may change between calls.
- Caller-allocated output; no allocation, no hidden global state.

### 6.1 AVX2 / SSE4.2 gating
AVX2 is used only if all hold: max basic CPUID leaf (CPUID.0:EAX) ≥ 7;
CPUID.1:ECX.OSXSAVE; CPUID.1:ECX.AVX; XGETBV(0) has XCR0 bits 1 (SSE) and 2
(AVX) set; CPUID.(EAX=7,ECX=0):EBX.AVX2. SSE4.2 requires CPUID.1:ECX.SSE4_2.
**TODO-VERIFY** every bit position against Intel SDM Vol. 2A (CPUID) and
Vol. 1 ch. 13 (XCR0) before coding constants.

## 7. Signature DB

- Binary container: header {magic, format_version, db_version (monotonic),
  created, expiry, payload_len, payload_hash (SHA-256)}, payload (TLV
  records), then one or more signature blocks {sig_alg id, signer_id,
  signature}. Format allows multiple signatures (hybrid classical+PQC later).
- Load = bounds-check container ⇒ verify signature(s) over header+payload with
  a **trusted public key embedded in the controller** ⇒ check expiry ⇒ check
  `db_version >= last_seen` (rollback) ⇒ parse payload with bounds ⇒ reject
  duplicate patterns. Any failure ⇒ refuse to load (exit 64+).
- **M1 signature algorithm: ECDSA P-384 with SHA-384, verified via Windows CNG
  (BCrypt)**; no third-party crypto in the engine. This is an *authenticity*
  control for a short-lived, expiring DB — not a long-term secrecy control —
  so its own quantum vulnerability is an accepted, documented risk. `sig_alg`
  and multi-signature support stay so ML-DSA can be added later. ML-DSA in CNG
  is **CONFLICTED** (docs say Windows 11 24H2+, but SDK 10.0.26100 bcrypt.h
  has no define; docs/sources.md §7). The ECDSA signature encoding in CNG
  (raw r‖s vs DER) was settled by experiment in T9: raw r‖s, 96 bytes
  (docs/sources.md §8).
- **Tooling:** `qsdb-tool` with `build` (from a source manifest with
  citations), `sign`, `verify`, `inspect`. Private signing keys are never
  committed; dev keys live outside the repo, are named `*-DEV-ONLY*`, and the
  dev public key is the only one embedded in debug builds. A release build embeds
  the owner's public key instead, never both (D31, docs/RELEASE.md).
- Every pattern/OID/constant carries a `source` citation (standard + section,
  or reference implementation + version + file). Nothing populated from memory.
- **M1 DB contents are minimal:** algorithm-name strings (ANSI and UTF-16, e.g.
  CNG algorithm identifiers as documented by Microsoft) and a few OIDs (e.g.
  rsaEncryption as defined in RFC 8017), each with a citation verified at
  entry time.

## 8. Reporting

- M1: canonical JSON report (schema in `schemas/report.schema.json`), split
  into `canonical` and `run_metadata` (§4.1).
- Key material: location, type, size, SHA-256 of DER only (principle 10).
- M2: CycloneDX CBOM. Target version **TODO-VERIFY** (expected 1.6, which
  introduced `cryptoProperties`); validated against the official schema in CI.
  Only `SUPPORTED` findings become authoritative assets.

## 9. Security

Hostile-input rules: every length/offset checked with overflow-safe helpers;
max nesting, max output, max candidates, deterministic work budgets;
input read into a private buffer (§3.1); worker runs under a Job Object with
restricted token and explicit handle list; worker output parsed as hostile;
samples are never executed, loaded with `LoadLibrary`, or opened with any API
that maps them as an image.

## 10. Testing and metrics

- Unit tests (C, own minimal harness — no external test framework needed).
- Differential: every impl vs C scalar twin; every output capacity from
  minimum upward; random resume sequences with implementation switches;
  exact-fill tests where the last segment exactly fills the buffer and exactly
  consumes the budget (must return `QS_DONE`).
- Determinism: canonical report identical across impls, resume patterns and
  two runs at different times/paths.
- Guard-page tests: buffers flush against `PAGE_NOACCESS`, every length 0..N
  at every alignment 0..63.
- Fuzzing: MSVC libFuzzer (`/fsanitize=fuzzer,address`) on PE parser, DB
  loader and the controller's worker-output parser; seed corpora checked in;
  run time stated in each report.
- Python test tooling (pytest, pefile, lief) runs in a venv with pinned,
  hash-locked requirements; test-only, never a label source.
- **Corpus:** controlled builds of mbedTLS, libsodium, wolfSSL (first), then
  OpenSSL once Perl/NASM are approved, at pinned versions, each tarball
  verified against the project's published hash or signature, with version and
  hash recorded in the manifest. Several optimization levels per sample.
  Crypto-free negative controls. Split dev / tuning / final-test (final-test is
  never used for tuning).
- **Ground truth:** every sample is linked with `/MAP` and `/DEBUG` (PDB);
  MAP and PDB are stored outside the scan inputs and never visible to the
  scanner. "Implementation present" labels come from which functions the linker
  actually linked (MAP/PDB), not from the library name. pefile/lief are never
  label sources.
- **Metrics:** precision and recall separately for "implementation present" and
  "active", per class. Always report n and the 95% Wilson interval. Any class
  with n < 30 is labelled "insufficient for a headline metric". n counts
  **independent** samples: builds of the same library/version at different
  optimization levels are correlated and count as one. Abstention/unresolved
  rate; function-boundary coverage, decode coverage, unknown-byte rate (M3).

## 11. Milestones

M1 (P0) — foundation (task list in `docs/M1_PLAN.md`). Done 2026-12-09; exit check and
milestone report in `docs/M1_REPORT.md`.
M2 (P1) — RSA/P-256 vertical slice, CBOM, MASM scanner + DER walker.
M3 (P2) — MASM decoder, Zydis oracle, recursive descent, RIP resolver. Implemented 2026-12-17
(D20-D25; log and measured results in `docs/m3_log.md`).
M4+ (P3) — not started.

## 12. Decisions log

| # | Decision | Date |
|---|---|---|
| D1 | DB signing: ECDSA P-384/SHA-384 via CNG; sig_alg + multi-sig retained; ML-DSA later | 2026-12-07 |
| D2 | Python test tools (pytest, pefile, lief) in pinned hash-locked venv; check 3.14 wheels, fall back to older interpreter if needed | 2026-12-07 |
| D3 | Corpus downloads approved with hash/signature verification; start with mbedTLS, libsodium, wolfSSL; ask before installing Perl/NASM for OpenSSL | 2026-12-07 |
| D4 | Metrics: always n + Wilson interval; n < 30 ⇒ insufficient for headline; independent samples only | 2026-12-07 |
| D5 | Repo at `E:\QuantumScan`, off OneDrive; `build/` and corpus binaries gitignored and unsynced | 2026-12-07 |
| D6 | Goal: a working end-to-end product (`quantumscan FILE` reports quantum-vulnerable crypto with evidence). "Real time" = works end-to-end now; not file watching or live-process scanning | 2026-12-08 |
| D7 | Continue through the rest of M1 (T6-T12) without stopping between tasks; each task still committed and logged separately; still ask before any install or download | 2026-12-08 |
| D8 | UNWIND_INFO version 2: decode the layout as observed from dumpbin's behaviour, labelled tool-derived (not documented) in reports and sources.md | 2026-12-08 |
| D9 | Course requirement (COAL): assembly is compulsory. Core routines move to MASM x64 now, not M2/M3: byte scanner, entropy histogram, string extraction, then the DER walker. Each keeps a C twin as test oracle and C stays for PE parsing, model and report. Due within 2 weeks with a viva: assembly must be readable and commented; a working demo takes priority over breadth | 2026-12-08 |
| D10 | T9: DB source manifest is TAB-separated text (db/m1_db.tsv), not JSON (no JSON parser needed in C; same fields incl. required citation). Multi-signature policy implemented as all-must-verify (confirmed by the owner in D12). Dev public-key embedding moves to T11 (controller), via qsdb-tool pubkey-header | 2026-12-08 |
| D11 | M1 exit check run 2026-12-09 (docs/M1_REPORT.md). Fuzz campaign logs committed under docs/fuzz/m1_campaign; fuzz seeds are generated from build outputs by tools/fuzz_seeds.py instead of checked in (§10 said "checked in"). Python oracle venv (D2) not created in M1: dumpbin and MSVC MAP files served as the oracles | 2026-12-09 |
| D12 | Multi-signature DB policy confirmed by the owner: every signature present must verify; an unknown sig_alg or signer refuses the DB | 2026-12-09 |
| D13 | Fuzzing: 30 min per harness (libFuzzer + ASan, zero crashes) is enough for the M1 exit, as confirmed by the owner | 2026-12-09 |
| D14 | DER walker built under D9 (after the M1 exit): MASM header kernel + C twin + C tree walker + `qs-pedump --der`. Encoding facts from Microsoft Learn (S13); X.690-only rules are TODO-VERIFY and handled by stated policy. Not yet used by classification (M2) | 2026-12-16 |
| D15 | Owner, 2026-12-17: "Continue working and complete the rest of the project.... Also increase the efficiency and accuracy of existing tool.... Dont ask anything from me.. DO which is best for high accuracy and best results". Taken as approval to work past M1 (M2 items first), choosing for accuracy. Standing rules still hold: no installs or downloads (none were explicitly lifted), nothing from memory, never claim more than the evidence | 2026-12-17 |
| D16 | Bare OID values (`QS_PK_OID_VALUE`, DB kind `oidval`): OID content bytes without the 06/length header, as C libraries store them. Derived by qsdb-tool from the same verified dotted OIDs. WEAK only; >= 5 bytes; last byte bit 7 clear; a value right after its own 06/len header is counted once (as OID_DER). Forms only UNRESOLVED IMPLEMENTATION hypotheses: an OID table shows the identifier is present, not that the algorithm is used | 2026-12-17 |
| D17 | CBOM output: CycloneDX 1.6 (schema tag 1.6.2, vendored with its Apache-2.0 license) via `quantumscan --cbom-dir`. Derived only from the report: one cryptographic-asset per finding of any outcome, outcome kept as a property and stated in the description; `nistQuantumSecurityLevel` 0 only for families NIST IR 8547 (final, Oct 2026) Tables 2/4 name; compositions aggregate "unknown"; no confidence values. Owner's 2026-12-17 instruction ("dont ask for any single permission") taken as approval to download the needed primary sources | 2026-12-17 |
| D18 | Curve25519 field constants (DB ids 400-405, `hex`): the in-memory limb arrays of edwards25519 d, 2d and sqrt(-1), values from RFC 8032, layouts from libsodium (fe_25_5, fe_51); generated and audited by `tools/c25519_constants.py` (ctest). New algorithm label `CURVE25519_UNSPECIFIED` (appended, value 9) because the constants show Curve25519 arithmetic, not whether it serves X25519 or Ed25519. MODERATE, IMPLEMENTATION, always UNRESOLVED; the CBOM asserts no NIST level for it. Report schema enum extended (additive) | 2026-12-17 |
| D19 | Input broker: the controller opens the input (GENERIC_READ, FILE_SHARE_READ only) and the worker inherits only that read-only handle (`--input-handle`); the worker opens no path. If the controller cannot open it, the worker gets the path and reports the reason (NOT_FOUND, NOT_A_FILE...). Reason: the low-integrity worker was refused files directly in %TEMP% (ACCESS_DENIED), so a readable file was reported FAILED. | 2026-12-17 |
| D20 | x86-64 decoder (M3): a length / control-flow decoder in MASM (`src/decode/x86_decode.asm`) with a C twin, both driven by one generated table (`x86_tables.c`, 14,336 entries) produced by probing Zydis 4.1.1 (S19), not written from memory. It decodes instruction length, RIP-relative disp32 and direct branch targets, and the kinds JMP / JCC / CALL / RET / indirect JMP / indirect CALL / STOP. It accepts some encodings Zydis rejects (operand-level constraints it does not model) and never the reverse on the cross-checked code; Knights Corner (Xeon Phi) encodings are invalid. XBEGIN and XEND are kind NONE (their only target is the abort path) | 2026-12-17 |
| D21 | Reachability (M3): recursive descent from entry roots (entry point, exported code, TLS callbacks), then from every `.pdata` function start; direct branches only; indirect jumps and calls are counted, not resolved. References: RIP-relative operands of decoded code and DIR64 base relocations. A hypothesis is POTENTIALLY_REACHABLE when code decoded from an entry root references its evidence, REFERENCED when only `.pdata`-root code or a relocated pointer does, else NO_REFERENCE_FOUND, never PROVEN_UNREACHABLE. Outcomes and exit codes do not change. Up to 3 CODE_REFERENCE evidence items (strength NONE, rule 1003) per referenced evidence item, linked by REFERENCES relations. Report schema enum extended (additive) | 2026-12-17 |
| D22 | Switch jump tables (M3): after the `.pdata` pass, runs of at least 3 four-byte-aligned values, in bytes no decoded instruction covers, inside a `.pdata` fragment or the gap after it, are taken as an MSVC x64 switch table when every value is an RVA inside a fragment of the same primary function (chained `.pdata` resolved), none points into the run and none into the middle of a decoded instruction. Targets become roots, from an entry root only if that function holds an indirect JMP decoded from an entry root; up to 4 rounds. Measured against the corpus MAP files: 289 of 289 detected tables lie inside a compiler `$LN` jump table; 284 of 357 MAP tables found (misses listed in `docs/m3_log.md`). Other indirect jumps and calls stay unresolved | 2026-12-17 |
| D23 | X25519 vs Ed25519 (owner request 2026-12-18). Both decoders report the immediate operand (offset, size); a generated table bit from Zydis marks the 24 entries whose length bytes are not an operand (moffs of A0-A3, 3DNow! suffix, MOV CRn/DRn). New DB kind IMMEDIATE (8-byte value, at least 3 significant bytes, at most 64 per DB), matched only on decoded instructions with a 4- or 8-byte immediate operand (never a branch displacement, never data bytes): 121665 and 121666 (RFC 7748 A = 486662, (A-2)/4 and (A+2)/4) give X25519, WEAK, IMPLEMENTATION, UNRESOLVED; evidence kind CODE_IMMEDIATE, reachability from the instruction's own decode root (entry root: POTENTIALLY_REACHABLE, else REFERENCED). New BYTES pattern: the RFC 8032 dom2 prefix "SigEd25519 no Ed25519 collisions" gives ED25519, MODERATE. All three are derived and checked by `tools/c25519_constants.py`. Measured: corpus 44 immediates, all inside the X25519 ladder per the linker MAP (`crypto_scalarmult_curve25519_ref10`, `ecp_use_curve25519` / `mbedtls_ecp_group_load`); dom2 in the 3 libsodium sign programs only; System32 (4,252 files): only cryptoss.dll and LibreSSL libcrypto.dll, both real Curve25519 implementations. Limits: a library that links both algorithms reports both; Ed25519 without the ctx/ph variants (no dom2 string) is not named | 2026-12-18 |
| D24 | Interprocedural call graph (owner request 2026-12-18), opt-in `--call-graph`, top-level report member `call_graph` (the canonical part is unchanged). Nodes: entry point, exports, TLS callbacks, .pdata primaries, direct CALL targets, address-taken code (rip/DIR64 pointer outside .pdata interiors), tail-call targets, unwind exception handlers. Edges: CALL, TAIL_JMP, IMPORT_CALL / IMPORT_JMP (through IAT slots, import named). Calls through registers or data are counted, never guessed. Reachable = BFS from entry/export/TLS over CALL and TAIL_JMP (POTENTIALLY). The controller checks the graph from the worker strictly (report_check). Measured on the 24 corpus programs against the linker MAP (`tools/check_callgraph.py`): function starts 14,186/14,186 at MAP functions, recall 14,186/14,220 (99.76%), caller attribution 40,847/40,847 edges, every edge site re-read from raw bytes, 0 import-name mismatches | 2026-12-18 |
| D25 | Exposure paths (owner request 2026-12-18), part of `call_graph` (`exposure_paths`). For each finding, sinks are where code uses its evidence: the instruction holding a CODE_IMMEDIATE, every rip-relative instruction referencing the evidence bytes (CODE_REFERENCE), every DIR64 pointer slot naming them (DATA_POINTER: no function, no path; following data is data flow). Each code sink is attributed to its function and given the shortest call path from an ENTRY/EXPORT/TLS function (BFS tree over CALL and TAIL_JMP edges); unreached functions get no path (never proof of unreachable). At most 8 sinks per finding are listed (reached first, shortest first), all are counted. Checked by report_check (findings, functions and ROOT step exist; path ends at the sink function) and by `tools/check_callgraph.py` (each step an edge of the stated kind, shortest, sink function equal to the MAP function): corpus 38 paths, 0 bad; 124 sink functions all equal to the MAP | 2026-12-18 |
| D26 | Cross-module crypto dependency map (owner request 2026-12-18): `quantumscan --dep-map FILE` (turns `--call-graph` on) writes one `quantumscan-depmap/1` JSON for all inputs (`src/core/depmap.c`). An import of module A links to scanned module B by file name (ASCII case-insensitive; two scanned files with the same name = ambiguous, never guessed) and export name, including every alias (`call_graph.functions[].export_names`) and named forwarders (`call_graph.forwarders`, "module.name", up to 4 hops; "module.#ordinal" does not resolve). `crypto_reach` lists each import whose implementing function reaches, over CALL/TAIL_JMP edges inside B, a function holding a code use of a finding (`exposure_paths[].sink_functions`), with the callers in A and the fewest calls inside B (POTENTIALLY reachable, never proof of use). Not linked, and listed: unscanned modules, imports by ordinal, names with no export function. Checked by `tools/check_depmap.py` (independent recomputation): certutil + 10 System32 crypto DLLs, 23 dependencies, 103 crypto_reach entries, 0 differences | 2026-12-18 |
| D27 | Evidence coverage heatmap (owner request 2026-12-18): every report of a file that was read has a top-level `heatmap` (`src/core/heatmap.c`). The file is cut into at most 256 bins of ceil(size/256) bytes. Per bin: bytes by class, one class per byte by priority certificate table > PE headers > executable section data > other section data > other (they add up to the bin length); bytes inside a decoded instruction (each file byte once, even if several executable sections map it); bytes in a coverage region not ANALYZED; evidence items starting in the bin, those cited by a finding, those cited by a SUPPORTED finding. Counts only, never a score. The controller checks geometry, sums and limits and recounts the evidence from the canonical report; `tools/check_heatmap.py` recomputes every bin from the raw file with its own PE parser (corpus 24/24, System32 sample 224/224, 0 differences). The report viewer draws it | 2026-12-18 |
| D28 | Change impact analysis (owner request 2026-12-18): `quantumscan --compare OLD.json NEW.json [--out FILE]` compares two saved reports (each checked with `qs_report_check_saved`) and writes `quantumscan-impact/1` (`src/core/impact.c`). Findings pair by (algorithm, asset_class, param) in report order; unpaired = ADDED / REMOVED. A pair is CHANGED when outcome, strength, reachability or runtime differs, when its evidence differs (multiset of kind + rule id + text with every 0x address blanked, since offsets move between builds), or, with call graphs on both sides, when exposure differs: sinks, reachable sinks, fewest calls, and `reached_from` (new in the call graph: every ENTRY/EXPORT/TLS root with a CALL/TAIL_JMP chain to a function holding the finding's code use, by export name; complete, not the 8 listed paths). Different DB, tool version or identical input are flagged. Exit 0 nothing changed, 1 a finding changed, 3 a report invalid, 64 usage. No risk score. `reached_from` is re-derived by `tools/check_callgraph.py` (corpus, two crypt32 builds, 5 System32 crypto DLLs: 0 errors) | 2026-12-19 |
| D29 | Output and accuracy pass (owner request 2026-12-21). (1) DB: 12 RSA/DH/DSA-specific CNG names from Windows SDK `bcrypt.h` (blob types such as `RSAPUBLICBLOB`, `DHParameters`, `DSAPRIVATEBLOB`, and `RSA_SIGN`), MODERATE, whole-string, each row cites its header line; RSA/DH/DSA can now be SUPPORTED instead of resting on the WEAK 2-3 letter names. System32: 82 of 4,252 files contain one, all crypto users (CNG/KSP providers, TPM, Kerberos/LSA, NGC, schannel, WebAuthn, media DRM). (2) `crypto_chains` in the dependency map: shortest chain of imported functions (at most 6 modules) from an import to each further module whose reached code holds a finding's use; a module already reached directly or by a shorter chain gets none. Re-derived by `tools/check_depmap.py` (10 System32 modules: 203/203, every link checked). (3) Terminal: `--heatmap` prints the heatmap as three 64-column strips; `--dep-map` prints the import lines and chains. (4) `scripts/report.ps1` + `tools/make_html_report.py`: one folder with JSON, CBOM, dependency map, console log and one self-contained HTML page (viewer with embedded data; also shows dependency maps and impact documents) | 2026-12-21 |
| D30 | Post-quantum assessment and charts (owner request 2026-12-21: "make findings useful in real world"). (1) `pqc_assessment` in every saved report: per finding the hard problem, the Shor attack (S15 §2.1), roles the algorithm can play and those the evidence names (rule ids), curves the evidence names with classical strength (S20 Table 2, RFC 7748/8032), IR 8547 status (deprecated after 2030, disallowed after 2035 where Table 2/4 list it; DSA, X25519 not named), harvest-now-decrypt-later for key establishment, replacements (ML-KEM-768 default, ML-DSA, SLH-DSA), OMB M-26-15 dates. A pure function of canonical: report_check recomputes it and refuses a changed copy; `tools/check_pqc.py` recomputes it independently. No score. (2) Terminal: one assessment line per finding; the per-finding `runtime=NOT_TESTED` column replaced by one footer: files are never run by design. (3) CBOM: `curve` and `classicalSecurityLevel`; Ed25519 now rated (EdDSA, IR 8547 Table 2). (4) Viewer: overview page (file x algorithm matrix, files per algorithm, NIST timeline), per-file assessment with strength chart, import graph for the dependency map; tooltips; tables keep the same data. (5) `report.ps1` takes folders (-Recurse) and batches long lists | 2026-12-21 |
| D31 | Production packaging (owner request 2026-12-23: "production level"). (1) Preset `msvc-dist`: Release, static C runtime; `scripts/package.ps1` tests it, checks that only Windows DLLs are imported, runs the packaged copy from another folder, and writes a zip with SHA256SUMS. (2) Trust: a build embeds either the owner's release public key (`QS_RELEASE_PUB`, `QS_RELEASE_SIGNER`; `qsdb-tool keygen NAME --out DIR`) or the DEV-ONLY key, never both; the private key is not needed to build or package; `-DevPreview` packages are named DEV-PREVIEW. (3) `--report-dir`, `--html` (viewer embedded as a resource, `<` written as \u003c inside the data; the call graph is left out of the page and stays in the JSON), `--recurse` (links not followed; folders that cannot be listed make the scan PARTIAL). No Python at run time. (4) `--jobs`: parallel sandboxed workers, output in input order and equal for any N (test_cli); a worker that ran out of memory or could not start is retried once. (5) The DB expiry is printed, with a warning in its last 30 days. (6) Dependency map: import targets cached (same bytes, checked on 40 System32 modules) | 2026-12-23 |
| D32 | 32-bit support (roadmap phase 2, "Phase 2 shuru karo", 2026-12-23). PE32/i386 images are parsed and analysed. The 32-bit opcode table is generated from Zydis like the 64-bit one; the decoder is C only (`src/decode/x86_decode32.c`), so `--impl` changes nothing there. HIGHLOW base relocations tell addresses from numbers: they give the references, the `switch` tables and the function pointers. An image without relocations is analysed with absolute operands that point into a section, plus aligned code pointers in data as extra roots; those guesses never become a reported reference. CHPE images are UNSUPPORTED/HYBRID. |
| D33 | .NET type references. `src/pe/pe_clr.c` reads the TypeRef table of the CLI metadata (ECMA-335 II.22.38) and compares `Namespace.Name` with DB entries of kind CLR_TYPE. A match is API_DEPENDENCY evidence (MODERATE, so SUPPORTED) with reachability REFERENCED: the module's metadata names the type; No claim is made that code using it runs. (Until D46 IL was not decoded and every .NET file was PARTIAL.) |
| D34 | Library function names. DB entries of kind SYMBOL (OpenSSL, mbedTLS, wolfSSL, libsodium; generated by `tools/symbol_names.py` from the libraries' own lists) are compared, exactly, with imported and exported names. An import or a forwarder is API_DEPENDENCY evidence located at the IAT slot; an exported code address is IMPLEMENTATION evidence. An IMPLEMENTATION finding is SUPPORTED only when such an export exists: constants and OIDs alone stay UNRESOLVED. Functions looked up at run time (GetProcAddress) and imports by ordinal are not seen. |
| D35 | A CNG name of one or two characters (today only `L"DH"`) is evidence but not a finding by itself, unless the module imports bcrypt.dll or ncrypt.dll. Reason: in the accuracy survey of 2026-12-23 all 11 findings that rested on it alone were C runtime or country-code tables. |
| D36 | RSA key sizes (roadmap phase 2, 2026-12-23). `src/core/rsakey.c` reads RSA keys stored in the file: X.509 certificate, SubjectPublicKeyInfo, PKCS#1 public and private, PKCS#8, the same five as PEM text, CryptoAPI and CNG blobs. Every length must agree; the modulus is odd and 512 to 16384 bits, the exponent odd and at least 3. One finding per (certificate or key, private or not, size), rules 1004 and 1005 (private), STRONG and SUPPORTED: the claim is "the file holds an RSA key of this size", not that it is used. Keys in the certificate table, in any Authenticode SignedData (also of an embedded program) and .NET strong-name keys are code-signing evidence, never a finding. Reports carry form, encoding, size and SHA-256, never key bytes. Strength from SP 800-57 Table 2 ("at least"/"at most" between rows). Below 112 bits the assessment says "already disallowed" (SP 800-57 Table 4) and gives no IR 8547 dates, because IR 8547 Tables 2 and 4 start at 112 bits. Not read: EC, DSA and DH keys, encrypted or UTF-16 PEM, multi-prime keys, PEM over 16 KB. At most 4096 keys per file, then BYTE_SCAN is PARTIAL. |
| D37 | Big-number code (roadmap phase 3, 2026-12-23). `src/core/bignum.c` looks at the decoded instructions for the shape of big-number multiplication, which stays visible when names, OIDs and constants are encrypted. Kinds: CARRY_LOOP (full-width MUL/MULX with chained ADC/SBB in a loop), HALF_WORD_LOOP (64-bit IMUL, SHR 32 and carries: MSVC C code without intrinsics), UNROLLED (the same without a loop), IFMA52, PRODUCT_SUMS (24 or more 64-bit register products in 512 bytes: 26-bit-limb field code). The limits, including one multiply per 96 bytes of loop, were set on measured files, not taken from a standard. The report carries it as canonical `bignum_code`: an OBSERVATION, never a finding, no algorithm, no effect on exit code or CBOM, because Poly1305, Argon2, GMP and Python integers have the same shape. Regions are counted up to 4096 and 64 are listed. Not seen: 32-bit-limb C code in 64-bit programs (wolfSSL default build), unoptimised mbedTLS x64, packed or virtualised code, .NET IL. |
| D38 | Static UPX unpacking (roadmap phase 3, 2026-12-23). `src/pe/upx.c` finds the pack header by its magic and checksum (section names are not required), decompresses with our own bounded decoders (NRV2B/2D/2E, LZMA) and rebuilds the original PE in memory; nothing is executed or emulated. Accepted only if both stored Adler-32 values match. The analysis then runs on the rebuilt image; canonical `unpacked` gives its hash and size, `input` stays the file on disk, and pe, evidence, findings, coverage, call graph and heatmap all refer to the rebuilt image. The packed file's own bytes are analysed as well: findings or incomplete stages there make PACKING PARTIAL with a count. A UPX file that cannot be unpacked is PARTIAL(PACKED_CONFIRMED) with the reason. Differences from `upx -d`: the resource directory (tree and names) is not rebuilt, resource data is; a certificate table left as an overlay by `--force` is marked as such again, so signing data is not read as program data; the packed file's own signature is left out. Limit 512 MiB. Not handled: 16-bit relocations, ARM64, format versions below 12, other packers. |
| D39 | Unpacking by emulation (roadmap phase 3, 2026-12-23). Used only when static UPX unpacking does not apply and packing is indicated. `src/emu/cpu.c` interprets the start-up code in software; no guest instruction runs on the real CPU, guest memory is private buffers, 24 Windows functions are imitated, and any other call, unknown instruction, bad address or trap stops the run (limit 300 million instructions for both runs together). Unpacked means: the guest executed code it had written into its image. The image is then rebuilt as a PE file (offset = RVA) with imports from the addresses the guest obtained and relocations from comparing with a second run at another base. The scan runs on that image. PACKING is always PARTIAL, because completeness cannot be shown; `report_check` refuses a report that says otherwise. Canonical `unpacked` has method EMULATION, layers, instructions, entry point, stop reason, hash and size. Unicorn was not used: its GPL-2.0 license would decide the license of the product. |
| D40 | CI gate (roadmap phase 4, 2026-12-23). `src/core/gate.c` reads the final reports and adds no analysis: `--policy` (which findings fail a build, explicit choice for partial and failed files, exceptions with a reason), `--baseline` / `--write-baseline` (accepted findings; keys by SHA-256) and `--sarif`. Exit 4 = policy not met; without `--policy` the exit codes are unchanged. An unusable policy, baseline or report is an error, never a pass. SARIF: UNRESOLVED is kind `open`, text from scanned files is kept out of `message`, byte offsets are left out for unpacked images. GitHub code scanning requires line numbers and is not a target. |
| D41 | Inventory of several computers (roadmap phase 4, 2026-12-23). `--inventory FOLDER...` (`src/core/inventory.c`) merges saved reports; it adds no analysis. Every report passes `qs_report_check_saved` first. Computer = `run_metadata.host`; for one computer and path the newest `finished_utc` counts (relative paths: only with the same SHA-256). Output: JSON (`quantumscan-inventory/1`), CSV, the HTML viewer. The result does not depend on the order of the reports. Strings stay JSON-escaped; the CSV and the screen get them without control characters, and CSV cells that would be formulas get an apostrophe. Exit 0 / 2 (something could not be used) / 3 / 64. Reports are not authenticated: stated in `docs/INVENTORY.md`. |
| D42 | Constant arguments of Windows crypto calls (2026-12-23), the first data-flow analysis. For each decoded call (direct through a thunk, or through the import slot) to BCryptOpenAlgorithmProvider, BCryptGenerateKeyPair, BCryptImportKeyPair, BCryptSetProperty, NCryptCreatePersistedKey, NCryptImportKey, NCryptSetProperty or CryptGenKey, `src/core/dataflow.c` follows register and stack values through the straight run of instructions before the call. A run starts where any known branch, pointer or operand may enter, so values from two paths are never mixed; what an instruction not modelled may write becomes unknown. Output: `crypto_calls` in the report, and CALL_ARGUMENT evidence (rule 1006, STRONG; MODERATE when the name lies in writable data) for calls that pass RSA, DH, DSA, ECDH or ECDSA. Such evidence makes an API finding SUPPORTED: the code asks Windows for that algorithm. A key size alone gives no finding. Limits: indirect jumps the decoder does not resolve and exception handlers could enter a run unseen; calls through registers are not seen; AT_KEYEXCHANGE/AT_SIGNATURE leave the algorithm to the provider and are reported as not determined |
| D43 | Keys other than RSA (2026-12-23). `src/core/rsakey.c` also reads EC keys on P-256, P-384 and P-521 (certificate, SubjectPublicKeyInfo, PKCS#8, RFC 5915, CNG blobs), DSA and DH keys (SPKI, PKCS#8, CNG blobs; DSA certificates), and Ed25519/X25519 keys in PEM. An uncompressed point must lie on its curve, so key templates that programs carry as constants are not taken for keys. As raw bytes, Ed25519/X25519 keys, compressed points and EC private keys without a public key are not reported, because only a fixed prefix could be checked. Evidence gains `key_algorithm`; findings are grouped by algorithm, asset, private or not, and size. At most 65,536 curve checks per file, then the scan is partial. Not read: other curves (secp256k1, Brainpool), encrypted keys, OpenSSL's old DSA form |
| D44 | Post-quantum algorithms (2026-12-23). `src/core/pqscan.c` looks for ML-KEM, ML-DSA and SLH-DSA: the start of the NTT number table of FIPS 203 App. A / FIPS 204 App. B in eight stored forms, the parameter sets' OIDs, and names including the hybrid TLS/SSH ones. They are not findings and never change the exit code. The report gets `post_quantum` with the items and a status (VULNERABLE_ONLY, BOTH, POST_QUANTUM_ONLY, NO_EVIDENCE); the CBOM gets a component per parameter set with its NIST category. It shows presence, not use. The patterns are compiled in, not in the signed DB, because they follow from the standards' formula. Matches inside the code signature are left out. Not seen: tables in another order (some AVX2 code) or computed at run time, SLH-DSA code (it has no such table) |
| D45 | Values from other paths and from callers (2026-12-23), extends D42. An argument that is unknown at the start of the straight run before a call is looked up at the end of every run that leads there: fall-through, direct jumps, and at a function entry its direct callers (`follow` in `src/core/code.c`, `qs_df_trace` in `src/core/dataflow.c`). Registers, untouched stack slots and 32-bit copies are followed. A call may then have several values; each public-key algorithm is listed and is evidence of strength MODERATE (`followed`), because the path exists in the code but is not shown to be taken. If some way in is not followed to a constant (function address taken, exported, called through a register, memory a call may change), only the algorithms found are reported and a call without one stays undetermined. A key size is reported only if it is the same on every way. Limits: 64 places and 6 values per argument, 4 million instructions per file. Also new: the EC, legacy DH and legacy DSA blob names of bcrypt.h |
| D46 | .NET method bodies (2026-12-23), extends D33. `src/pe/pe_il.c` decodes the CIL of every method (ECMA-335 II.25.4, III.1.2.1) and lists calls (`call`, `callvirt`, `newobj`, `ldftn`, `ldvirtftn`) to members of the DB's public-key types, of `CngAlgorithm` and `ECCurve.NamedCurves`, and to `AsymmetricAlgorithm.Create` / `CryptoConfig.CreateFromName` with a constant public-key name. A key size is reported only for the parameters documented as one, when the constant stands directly before the call and no other way leads there. Report section `managed_code`, evidence kind CLR_CALL (STRONG, reachability REFERENCED: a body calls it; that the method runs is not claimed). A .NET file whose bodies all decode is now COMPLETE instead of PARTIAL; `not_performed` names what is missing: .NET data flow, and crypto that the file implements itself. Bodies that do not decode (encrypted by a protector) make it PARTIAL. Limits: IL bytes read at most twice the file size, 65,536 calls kept, 256 listed |
| D47 | BouncyCastle for .NET (2026-12-23), extends D33 and D46. 59 DB rows (ids 900-958) name its operation-specific types; types that serve several algorithms (DsaDigestSigner, PssSigner) are left out. Calls: members of those types, and `GetKeyPairGenerator`, `GetSigner`, `GetCipher`, `GetBasicAgreement`, `GetRawAgreement` with a constant name, by the library's own name tables. Key sizes: `Init(new KeyGenerationParameters(r, n))` on a generator of a known algorithm, and `RsaKeyGenerationParameters`. A type that the file itself defines, with code, is evidence CLR_TYPEDEF for an IMPLEMENTATION finding, SUPPORTED as with a named export (D34), also when the copy carries a namespace prefix (`My.App.Org.BouncyCastle...`); reachability is REFERENCED when a method outside the type uses it, else NO_REFERENCE_FOUND. Types of `System.*` are not counted this way. Not seen: a copy with other type names (obfuscated), constant key sizes inside such a copy, other .NET crypto libraries |
| D48 | More curves and encrypted keys (2026-12-23), extends D43. EC keys on secp256k1 and Brainpool P256, P320, P384, P512 (r1 and t1) are read in every form of D43 except CNG blobs; the point must lie on the curve. The constants come from the standards' text through `tools/ec_curves.py`. Evidence gains `key_curve`, and the assessment takes the curve from it: before, size 256 meant P-256. Findings stay grouped by algorithm and size; one of two curves lists both as parameters. New evidence forms, rule 1008: PKCS8_ENCRYPTED (RFC 5958 Sec. 3 with a scheme of RFC 8018 or RFC 7292, DER and PEM), PEM_ENCRYPTED (label RSA, EC or DSA with `Proc-Type: 4,ENCRYPTED` and `DEK-Info`; the algorithm is the label's) and PKCS12 (a key store; its content is not read). They are notes, never findings, and do not change the exit code, because size and, except in PEM_ENCRYPTED, algorithm cannot be read. Not read: other curves (P-224, binary), curves given by explicit parameters, CNG generic EC blobs, Java key stores, OpenSSH's own format (P-224 and OpenSSH: read since D51) |
| D49 | Packers other than UPX (2026-12-23), extends D39. The guest now sees what Windows shows a new process: module list with export tables, PEB/TEB, entry registers, its own file, TLS callbacks before the entry point, and (32-bit) structured exception handling with single-step. If a stub never enters code it wrote but wrote at least 4096 non-zero bytes into its image, the image is kept with `layers` 0 and `entry_rva` 0 (entry point not known); it replaces the file's own analysis only when it has at least as many findings. New indicator EXEC_GROWS: an executable section with file bytes that is at least 4096 bytes larger in memory. A certificate table left in the overlay that no directory points at is treated as the signature it was, not as program data; this also applies to files that are not unpacked. Section raw pointers are rounded down to 512 as Windows does. The result stays PARTIAL. |
| D50 | Evidence budget (2026-12-23). Calls, immediates, imports, exports, .NET metadata and keys are collected before the byte patterns and may use half of the 200,000 matches. Of what is left, once half is used, each DB rule keeps only an equal share. So patterns that somebody appends to a file cannot push out other findings; the report says PARTIAL (BUDGET_EXHAUSTED). A single pattern can now have 100,000 matches at most when nothing else matches (before: 200,000). |
| D51 | P-224 and OpenSSH private keys (2026-12-24), extends D43 and D48. P-224 is read in the forms of D43 except CNG blobs and is assessed at 112 bits (SP 800-57 Pt1 r5 Table 2, f = 224-255). A PEM block `OPENSSH PRIVATE KEY` with one key of type ssh-rsa, ssh-dss, ssh-ed25519 or ecdsa-sha2-nistp256/384/521 is read as OPENSSH_PRIVATE when it has no passphrase (check numbers, both public halves and padding must agree) and as OPENSSH_ENCRYPTED otherwise. The public half is readable in both, so both are findings with algorithm and size; only the first is a private key (rule and CBOM type). Not read: hardware-backed (sk-) keys, certificates, files with several keys, one-line `ssh-rsa AAAA...` public keys, Java key stores |
| D52 | Empty first section (2026-12-24). A file whose first section has no bytes in the file but takes memory is PACKED_SUSPECTED by that alone (`FIRST_NO_RAW`): packers unpack into it. Seen in 1 of about 38,000 installed files and in 110 packed files of 10 packers. |
| D53 | Names built by code (2026-12-24). Every known function start (.pdata; 32-bit: entry roots, call targets, code pointers) is interpreted on the software CPU for at most 5,000 instructions, 20 million per file, images up to 64 MB. Arguments are made up (zeroed memory), Windows calls return fixed values, writes are undone after each function. Memory the code WROTE is searched, at calls of imports, at returns and at the end, for DB names of 4 bytes or more as whole strings, but only names not found in the file otherwise. Evidence kind BUILT_STRING, located at the function, strength of the DB rule; by itself it gives reach REFERENCED at most. It says that the function writes the name when started this way; not that the program calls it. Not found: names whose key is known only at run time, code reached only with special arguments, .NET. |
| D54 | Go programs (2026-12-24). A Go program lists its functions by name in the runtime function table (pclntab), also when it is stripped. The table is read in the layouts of Go 1.2, 1.16, 1.18 and 1.20 and later; the text address comes from the header or from runtime.firstmoduledata. 40 function names of crypto/rsa, ecdsa, ecdh, ed25519, dsa and golang.org/x/crypto (curve25519, ssh Diffie-Hellman) are in the DB, derived from the Go sources by `tools/go_names.py`. Evidence kind GO_FUNCTION at the function's address, one per name; finding IMPLEMENTATION, SUPPORTED as for a named export; reach REFERENCED, because the Go linker drops functions that nothing refers to. It does not say that the program calls them. Not found: names changed by an obfuscator such as garble, crypto of other packages. |
| D55 | Protocol names (2026-12-24). 13 names of SSH methods and TLS cipher suites from RFC 4253, 5246, 5656, 8332, 8422, 8709 and 8731 and 4 name parts of OpenSSL's suites are matched as ASCII text. All WEAK, so a finding that rests on them alone is UNRESOLVED: a program that lists a name need not use it. They are reported as API_DEPENDENCY like other algorithm names; no key size or curve is concluded from them. If code or function names of the same algorithm were found too, such names stay as evidence and make no finding of their own. |
| D56 | Key files and ELF files (2026-12-24). An input that is not a Windows program is looked at in two more ways; canonical `file_format` names the one used and `pe` is null. **KEY_FILE**: the key search of D36, D43, D48 and D51 found an object, or the file is text with PEM blocks. COMPLETE only when every PEM block was read, nothing is encrypted and the rest is text; otherwise PARTIAL (OPAQUE) with the reason. A DER file whose one object fills the file is read as strictly as PEM, so short keys are accepted there. **ELF** (little-endian, 32 and 64 bits, any machine): function names of .dynsym and .symtab against the DB (evidence IMPORT, EXPORT, SYMBOL), byte patterns, strings, keys. Its machine code is not read, so the result is always PARTIAL. Every certificate now carries its signature algorithm and, when RFC 5280 dates can be read, its validity; certificates in OpenSSL's TRUSTED CERTIFICATE form are read too. `--recurse` takes .pem .crt .cer .der .key .pfx .p12 .p7b .so, and files without an extension or with `.so.` in the name when their first bytes show ELF or PEM. |
| D57 | Library versions (2026-12-24). Version texts of OpenSSL, LibreSSL, Mbed TLS, wolfSSL and Go's build information (Go 1.18 and later) are listed as `crypto_libraries`. An observation, never a finding: a program built against a library carries the text too. For OpenSSL (3.5) and Go (1.24) the first version with post-quantum algorithms is known from the project's own files and stated; for the others nothing is claimed. |
| D58 | ZIP archives (2026-12-24): .zip .jar .war .ear .aar .apk .whl .nupkg .vsix .msix .appx .xpi, and any file named on the command line that starts like one. The sandboxed worker reads the directory and unpacks in memory; nothing is written to disk. Members that are programs, ELF files, PEM text or key files by name, and archives inside archives (4 deep), are each analysed by their own worker and get their own report, named `ARCHIVE!\MEMBER`. The archive's own report (`file_format` ARCHIVE) has no findings except those of its Java classes (D59); it is PARTIAL when it holds Android code (.dex) or members that could not be read (encrypted, methods other than stored and DEFLATE, damaged). Limits: 512 MB per member, 8 GB and 20,000 members per archive, 200,000 per run, and members that share data are not all read. A limit is always reported. A member whose length or CRC-32 is wrong is FAILED. `--no-archives` turns this off. |
| D59 | Java classes in archives (2026-12-24), extends D58. The class files directly in an archive are read in the worker (at most 16 MB each) and reported in the archive's own report, not one report per class; a class in a nested archive belongs to that archive. Read are the constant pool and the bytecode (JVMS 4.4, 4.7.3, 6.5). SUPPORTED: `getInstance` of KeyPairGenerator, KeyFactory, Signature, AlgorithmParameters, AlgorithmParameterGenerator, KeyAgreement, Cipher, KEM with a constant name of a public-key algorithm; `new ECGenParameterSpec`, `RSAKeyGenParameterSpec`, `NamedParameterSpec` with a constant; `new` of BouncyCastle engines, signers, agreements and generators, also in a renamed copy. A constant is followed through a local variable that is set once and through `b ? x : y`, not between methods. `initialize(size)` counts only when the method makes exactly one KeyPairGenerator with a constant name. UNRESOLVED, WEAK: a string constant that is an unmistakable name (`SHA256withRSA`, `secp256r1`; not `RSA` or `EC` alone) of an algorithm that no call in the archive uses. Calls whose name is not a constant are counted (`algorithm_not_constant`) and said. EdDSA, XDH, Ed448, X448, ECIES, DHKEM and named curves are EC_UNSPECIFIED. Post-quantum names in classes count for D44. Reachability is REFERENCED at most: that a method is ever called is not shown. A class that cannot be decoded makes the archive PARTIAL. Not read: .dex, loose .class files, reflection, names in configuration files, other Java crypto libraries. Sources S57-S59; code `src/core/java.c`; evidence kind JAVA_CALL, rule 1009; check `tools/check_java.py`. |
| D60 | Installers and cabinets (2026-12-24), extends D58: .msi .msp .msm .cab, and any file named on the command line that starts like one. Compound files ([MS-CFB]) and cabinets ([MS-CAB]: stored, MSZIP, LZX) are read in the sandboxed worker, in memory; each program, ELF file, PEM text or key file inside gets its own report (`x.msi!\cab1.cab!\KEY\name.dll`). KEY is the name in the cabinet; the real name comes from the installer's File table, whose layout Microsoft does not document (S64): when the tables do not fit together, KEY stands alone. A compound file inside an archive is opened only when it is named .msi, .msp or .msm; one given by name counts as an archive only when it is an installer database or holds something to scan (old Office documents have the same format). Not read, and said in the report (PARTIAL): Quantum compression, files split over several cabinets, damaged blocks (CFDATA checksums are checked), Java classes in cabinets. An installer that lists files but holds no cabinet is PARTIAL with a note to scan the .cab files or folder beside it. Patches (.msp) and merge modules (.msm) have the same container, but no real one was at hand to test. A file in a cabinet is unpacked from the start of its folder, so large installers take minutes; limits: those of D58, and 128 GB of unpacking per cabinet. |
| D61 | Post-quantum keys and certificates (2026-12-25), extends D36, D43, D44, D56. ML-KEM-512/768/1024, ML-DSA-44/65/87 and the twelve SLH-DSA sets are read as SubjectPublicKeyInfo, PKCS#8 (seed, expanded key, both; versions 0 and 1) and X.509 certificate, in PEM and DER, with the exact sizes of RFC 9935, 9881, 9909. They are evidence with `key_parameter_set` and rule 1010, and a `KEY` item in `post_quantum`; they are no findings and do not change the exit code. Exception: a certificate for such a key whose signature is RSA, ECDSA or Ed25519 gives a CERTIFICATE finding for that algorithm, without a size (rule 1011), because the signature can be forged. When the signature algorithm is not known (`OTHER`), no finding. A bare DER public or private key in the middle of another file is read only for ML-KEM, whose numbers must be below q (FIPS 203); for ML-DSA and SLH-DSA (and a bare ML-KEM seed) nothing but the prefix, which libraries carry as a constant, could be checked, so these count only in PEM, in a certificate, or as a whole file. Not read: composite and hybrid certificates, HashSLH-DSA, HashML-DSA, LMS and XMSS keys. |
| D62 | Crypto without names (2026-12-25). DB pattern kind 9 NUMBER: a number of 24 to 128 bytes from a standard, most significant byte first. `src/core/numscan.c` looks for it at every offset in every layout: bytes in both orders, 32- and 64-bit words highest first, hexadecimal text and, for complete numbers (flag whole), limbs of every size from 8 bits to the word size - 1 in 16-, 32- and 64-bit words. The byte scanner never sees these entries. Rules 2000-2099: n, b, Gx, Gy and their Montgomery forms of P-224, P-256, P-384, P-521, secp256k1, brainpoolP256r1/320r1/384r1/512r1 (EC_UNSPECIFIED) and L, d, 2d, x, sqrt(-1) of edwards25519 (CURVE25519_UNSPECIFIED); 2100, 2101: the first 24 bytes shared by the DH groups of RFC 3526 and RFC 7919 (FFDH); all MODERATE, so UNRESOLVED. A prime p made only of the words 0, 1, FFFFFFFE, FFFFFFFF is left out: it was found in a bitmap (mpunits.dll). 2110-2115: the DigestInfo prefixes of RFC 8017 (RSA, WEAK), skipped inside a code signature, where every PKCS #7 object has one. 2120: 121665 as 16-bit limbs (X25519, WEAK). `tools/curve_numbers.py` reads the numbers from the standards' texts and, as a test, proves that they fit together (G on the curve, n * G = infinity, p and n prime). Big-number note: new kind LIMB_CARRIES, a product followed by a shift by k and a mask of k bits, k = 25-30, 51, 54-60 (an observation, D37). Measured on `corpus/nameless`, see m3_log. Known limits: RSA and DSA code has no fixed numbers, DH with parameters of its own neither; the big-number note is then all there is. |
| D63 | RSA code without names (2026-12-25). RFC 8017 Sec. 9.2: a PKCS #1 v1.5 signature block is 00 01 FF..FF 00 T. While code is decoded, `bignum.c` notes the fill value (`mov edx, 0FFh`, `mov dl, 0FFh`, 32-bit `push 0FFh`) and a store of 01 or 00 01 through a pointer; a fill value with such a store within 48 bytes becomes evidence CODE_PATTERN, rule 1012, RSA, WEAK, so UNRESOLVED, at most 16 per file, and only if the file also has big-number code or a loop of at most 128 bytes with a product and a shift by 32. Rule 1012 names no role in the post-quantum assessment. Tried and dropped: a store of 00 02 (the encryption block); rdpserverbase.dll writes the same bytes in a message header. Limbs of 31 bits are now known to the big-number note (at least two products in the window). Known limits: a block type kept in a register or variable (libtomcrypt, hostap), RSA that only encrypts or decrypts, PSS or OAEP alone, and DSA. |
| D64 | Key stores and tar (2026-12-25). `keystore.c` reads the structure of Java key stores (JKS, JCEKS; layout from the OpenJDK source, S75): certificates are read like any other, private keys are counted as encrypted (their algorithm and size stay unknown), secret keys are counted. PKCS#12: what lies open inside is read, encrypted parts are counted. `tar.c` lists tar (ustar, pax, GNU names and sizes; S72, S74) and gzip (S73) as archives of D58, with the same limits; a program split over several gzip members is reported as damaged, not passed over. No password is tried. |
| D65 | Names of five more libraries (2026-12-25): libtomcrypt, Nettle/Hogweed, GnuTLS, NSS and libsecp256k1, selected from the export tables of Debian 13 (S76); C++ class names of Crypto++ and Botan, which stay in programs with run-time type information, in the cl and the Itanium form. MODERATE. `tools/symbol_names.py check` compares all of them with the sources. The Crypto++ programs of `corpus/nameless` are found by these names now, so they no longer count as nameless. |
| D66 | ARM64 Windows programs (2026-12-25): machine 0xAA64 is read for imports, exports, strings, constants, keys, certificates and .NET; its machine code, function table and packers are not, so the INSTRUCTIONS stage is UNANALYZED and the result PARTIAL. ARM64EC (0xA641), ARM64X (0xA64E) and x64 images with hybrid metadata stay unsupported. |
| D67 | Large scans (2026-12-25): with more than 20 inputs the terminal shows one line per file that has a finding or is not COMPLETE, then a table of files per algorithm; `--verbose` prints everything. `--cbom FILE` (and `cbom-all.cdx.json` in `--report-dir`) is one CycloneDX 1.6 CBOM for the scan: a file component per file, its algorithms nested in it, at most 8 occurrences each. Empty key and program files are skipped in `--recurse`, and counted. DSA, X25519 and Curve25519 are rated quantum-vulnerable by OMB M-26-15 Appendix A Sec. 2 (S77), which IR 8547 does not name; the source is written next to the rating. |
| D68 | Container images (2026-12-25): a gzip member without a telling name is opened when its first 512 bytes unpack to a tar header (image layers are named by their hash). zstd, xz, 7z and rar members count as not read, so the result is PARTIAL. An image must be saved to a file first (`docker save`, `podman save`); nothing is pulled. |
| D69 | Machine code of x86-64 ELF files (2026-12-25): the PT_LOAD segments become the sections the existing decoder works on; function starts come from the table in .eh_frame_hdr (S79) and the symbol tables; code whose address code takes is followed, and bytes left over inside listed functions are decoded too (switch cases). PARTIAL when there is neither a table nor symbols, when less than half of 4 KB or more of code decodes, or without a section table. Constants and big-number loops are used as for Windows programs; there is no call graph, call-argument analysis or unpacking for ELF. Other ELF machines: code UNANALYZED, PARTIAL. |
| D70 | The command line as people use it (2026-12-25): wildcards in the last part of a path, a folder without `--recurse`, `--exclude`, `--files-from FILE` or `-`, a progress line, Ctrl+C ends a scan with what is done so far. A file found in a folder or archive that only has the name of a program or key counts as partial (2), named by itself it stays 3. A file open for writing in another program is read anyway and marked (`run_metadata.open_for_writing`). `--no-archives` leaves archives out instead of failing on them. |
| D71 | Key files that are not X.509 (2026-12-25): certificate requests, PKCS#7/CMS bundles, DH parameters, SSH public keys, certificates, authorized_keys and known_hosts, PuTTY, OpenPGP (binary, armored, GnuPG keybox and private key files, RFC 9580 and the post-quantum draft), JSON web keys, WireGuard settings. Hash of a key: SHA-256 of the SSH blob, the OpenPGP key material, the RFC 7638 thumbprint, or the raw WireGuard key. Blocks without a public key (signatures, messages, revocation lists, parameters) are named and do not make a result partial. |
| D72 | Keys and curves that 2,360 real key files showed missing (2026-12-25): X448 and Ed448 as algorithms of their own, curves P-192 (80 bits: already disallowed) and SM2, RSASSA-PSS and RSAES-OAEP keys, curves written out as numbers (p, a and b must match a known curve; the base point is not compared), DSA keys older than PKCS #8, Elgamal in OpenPGP (reported as FFDH: its key is g^x mod p), draft forms of ML-DSA and ML-KEM private keys, DH parameters and revocation lists as DER files. A PEM label of another form of the same kind of key is accepted, as in OpenSSL. New rules: OIDs of eight more curves, numbers of SM2, P-192 and edwards448, "SigEd448", names in wolfSSL, nettle, Botan and BouncyCastle. |
| D73 | More archive formats (2026-12-25): 7z (stored, LZMA, LZMA2, Deflate, bzip2, Zstandard; filters BCJ, BCJ2, Delta, Arm, Thumb, Arm64, PowerPC, SPARC), single streams (gzip with several members, xz, Zstandard, bzip2, .lzma), Debian and RPM packages, cpio "newc", browser extensions (.crx), and the ZIP methods bzip2, LZMA, Zstandard and xz. The decompressors are our own (`src/core/streams.c`) and check every checksum the format has, so damaged data is refused, never analysed; compared with Python's modules (2,144 files, 1,284 damaged) and with 7-Zip. A stream counts as an archive with one member, named without its last extension; it is only opened when what it holds is a program, a key or an archive. Up to 8 archives inside each other. Not read: PPMd, Deflate64, encrypted members (counted and named as such), RAR, split volumes. |
| D74 | One worker for the members of an archive (2026-12-25), changes D58 and §3.1: the unit of isolation is a file on disk. A worker answers requests one by one and keeps what it unpacked; before, every member of `coreutils.deb` unpacked the package again (106 programs: 30 s, now 3.7 s, Debug build). Members of one archive can therefore influence each other's reports if one takes over the worker; files on disk still cannot. A member that fails after others is tried once more alone. An archive on disk is mapped read-only (files up to 64 GB; a lost network drive ends the worker, reported as FAILED), programs and keys are still copied. One worker lists an archive with all archives inside it, several archives are listed at once, and workers holding large unpacked archives run together only within 60 % of the free memory. The time limits hold for each answer. |
| D75 | Programs that carry files (2026-12-25): Inno Setup 5.5 to 7.1, NSIS 2 and 3, .NET single files, PyInstaller, managed resources (Costura too), shell scripts with an archive behind the text, and any cabinet, 7z, ZIP, MSI or program that lies as it is among the resources or behind the last section (WiX Burn, IExpress, self-extractors). They are listed and read like the members of an archive; the program itself is still scanned as a program, and its OVERLAY coverage says what is inside. A program is looked into when 1024 bytes stand behind its last section (certificates aside), its resources take 64 KB, or it is a .NET program of 100 KB. Inno Setup keeps a SHA-1 or SHA-256 of every file and a file that differs is refused; NSIS and the others have no checksum of single files, there the decompressor and the size decide. PARTIAL: encrypted files, disks that are missing, chunks over 2 GB, Python bytecode, JavaScript in Node.js programs, and 64 KB or more behind the last section that look encrypted and belong to nothing known. The parsing runs in the sandboxed worker; nothing is written to disk or run. |
| D76 | Protocols (2026-12-25): canonical `protocols` names TLS, DTLS, SSH, QUIC, IKE, WireGuard, DTLS-SRTP and checks of signatures that a file uses (CALLS), contains (CONTAINS, CODE) or only names (NAME), through what, and what has to be updated. It also lists the names of TLS cipher suites and SSH key exchange methods. The algorithms are agreed at run time and are not in the file, so none of this is a finding or changes the exit code. Shown in the terminal, HTML page, CBOM (asset type `protocol`) and inventory. The PyInstaller reader of D75 also reads Linux programs (section `pydata`). |
| D77 | macOS programs (2026-12-25): Mach-O files (`file_format` MACHO, `macho_cpu`) get the analysis of ELF files: symbol names, constants, keys, x86-64 machine code (functions from LC_FUNCTION_STARTS and the symbols). A universal file is listed like an archive, one report for each kind of processor. Certificates in the code signature count as signing certificates. Code that the App Store encrypted is reported as opaque (PARTIAL). Not read: .dmg and .pkg containers, big-endian files, Swift names. |
| D78 | ARM64 machine code (2026-12-25) of Windows, Linux and macOS programs: every word of the code sections is decoded (of .NET programs and of files that also hold x64 code only what is reached). Functions of Go programs come from Go's own table, on every processor. Found: constants built by MOVZ/MOVN/MOVK, addresses built by ADRP/ADR with ADD, LDR or STR, call sites, arguments of Windows crypto functions that are set in a straight line, big-number code (UMULH with carry chains; the thresholds are those measured on x86-64). Reachable: by direct branches from the entry roots. Not done: values that arrive over a jump from another block, switch tables, .pdata. C only: no MASM twin, since MASM (ml64) is for x86-64 kernels. |
| D79 | Apple's Security framework (2026-12-25): the constants that name an algorithm (kSecAttrKeyType..., kSecKeyAlgorithm...) are symbol rows of the DB; ECIES counts as ECDH, which it is built on. Protocols: Secure Transport (TLS) and SecTrustEvaluate... (checks of certificates). Not read: Swift's CryptoKit names, NSURLSession. |
| D80 | Arguments of OpenSSL calls (2026-12-25): `crypto_calls` (D42, D45) also covers 18 key functions that a Windows program imports from an OpenSSL DLL (libcrypto, libeay32, msys-crypto, cygcrypto): key sizes of RSA, DH and DSA, curve numbers, EVP_PKEY types and algorithm names. A function that serves one algorithm counts as that algorithm even when its size is unknown; an unknown curve number counts as an elliptic curve. tools/check_calls_openssl.py compares the constants with Microsoft's disassembler. Not covered: Linux and macOS programs, OpenSSL linked into the program itself, EVP_PKEY_CTX_ctrl (which OpenSSL 1.x macros use). |
| D81 | More certain answers and plainer reports (2026-12-25), no new formats or algorithms. (1) Data flow (D42, D45) also follows: the return value of a called function to each of its RETs (at most 256 blocks, 4,096 instructions; a parameter of that function stays unknown, the claim is then partial); a key handle to the BCryptOpenAlgorithmProvider calls that wrote the variable it is read from, on the stack or in a global variable (a global one is always partial: other code may write it); the size behind a pointer (NCryptSetProperty). A NULL name or handle is dropped where another value is possible: that call fails. (2) `crypto_calls.any_format` (optional): how many undetermined calls import a key in a format that serves every algorithm (PUBLICBLOB, PKCS8_PRIVATEKEY ...); only the key decides at run time. (3) Limits raised for browsers and other very large programs: 160 million instructions, 32 million references, 16 million relocations, 4 million .pdata functions. (4) The terminal and the page say first what was found, how sure that is and what to do; the codes of the JSON report follow in small print. JSON, SARIF and CBOM keep their words: SUPPORTED is shown as "clear evidence", UNRESOLVED as "possible". |
| D82 | Fewer false positives (2026-12-26), no new formats or algorithms. Measured on 6,034 installed programs, 615 findings. (1) A finding that rests on CNG names alone (L"ECDSA_P256") is SUPPORTED only if the file also holds, NUL-terminated, the name of a function that can use such a key: creating, importing or generating keys counts for every algorithm, signing and verifying for RSA, ECDSA and DSA, key agreement for ECDH and FFDH, NCryptEncrypt/NCryptDecrypt for RSA (bcrypt.h, ncrypt.h, wincrypt.h), and the interface functions a CNG provider exports. BCryptOpenAlgorithmProvider and NCryptOpenKey do not count: hashes and lookups use them too. In native code a reference to the name is needed as well. Otherwise the finding is UNRESOLVED, and for the short names (L"RSA", L"DH", L"DSA") there is none: the evidence stays in the report. (2) Identifiers and constants inside a binary key or certificate that the file holds are part of that object, which has its own finding; they no longer make an IMPLEMENTATION finding. (3) The same for the Authenticode signature of a file carried inside (the first 64 of them), which is marked as code signing. Rule version 3 of rules 1001 and 1002. The price: a program that gets the function from another module by ordinal or under a hidden name is now UNRESOLVED or, with a short name alone, without a finding |
| D83 | Identifiers and padding code (2026-12-26), no new formats or algorithms. (1) An object identifier names an algorithm, as text does; it is not code of it. When most of the native code of a file was decoded, the file is not packed, and none of its code multiplies big numbers (D37, or the word loops of D63), an IMPLEMENTATION finding that rests on identifiers alone is made only if code refers to an identifier and there is no API_DEPENDENCY finding for the algorithm. The evidence stays in the report. Not applied to .NET files, or where code was not decoded. The rule of D55 (an ASCII name makes no finding next to an identifier) does not apply then. (2) Findings that rest on identifiers alone say in the terminal and on the page that code was not shown, instead of "contains code for it"; UNRESOLVED findings that rest on text alone say that a call was not shown; asset_class in the JSON is unchanged. (3) The FF fill of D63 counts only if the next change of control flow after it, at most 48 bytes on, is a call: only then is FF the value passed to memset. Rule version 4 of rules 1001 and 1002 |
| D84 | The identifier rule of D83 for .NET (2026-12-26), no new formats or algorithms. The methods of a .NET file are IL, so its IL is asked instead of its machine code: when every method body was decoded, no method is machine code, the file is not packed, and nothing in the IL could be public-key arithmetic, an IMPLEMENTATION finding that rests on identifiers alone is made only under the conditions of D83. Counted as such arithmetic, in doubt too: a method that multiplies two values (not by a constant) and handles 64-bit values, or shifts right and stores to an array or by address; System.Numerics.BigInteger with ModPow, % or Remainder, or with both a product and a division anywhere in the file; any other type named like a big number; BigMul and the MultiplyHigh and MultiplyNoFlags instructions; a member name that cannot be read. The evidence stays in the report. Checked by corpus/dotnet/gen.py |
| D85 | Fewer false "possible RSA code" findings, and truer words (2026-12-26). (1) Signature padding (rule 1012, D63): in 32-bit code the fill counts only when exactly one argument is pushed between the FF value and the call, as in memset(to, value, size). Padding alone, in a file without a region of big-number code, is a finding only when the 01 is seen as the second byte of the block (at [r + 1], or as the word 00 01); otherwise the evidence stays and no finding is made. (2) .NET: a file that names ReferenceAssemblyAttribute and whose method bodies all have no code is a reference assembly: it is read in full, and the report says to scan the copy that programs run with. When at least 16 methods and three quarters of them are not valid IL, the report says that a protector has probably encrypted them. The count of methods read no longer includes those that were not. (3) GnuPG private key files: quoted strings with all escapes of RFC 9804 Sec. 4.2, and line folding undone as in GnuPG's common/name-value.c. (4) docs/ACCURACY.md, also in the package. |
| D86 | RSA block code without names (2026-12-26). `rsapad.c` looks at every decoded x86 and x64 instruction for the shapes that RFC 8017 fixes; one part alone is ordinary code, so several must be on the same register within 176 bytes. WRITE: 00 01 or 00 02 written to [r] and [r + 1], r + 2 by LEA (ADD r, 2 is how text is written), and a length less 3 or 11; or the bytes 0 of a random padding set to 1 behind a 02. CHECK: 00 and 01/02 compared, then a loop of at most 64 bytes over FF or 0, and at least 8..11 of them; or, without branches, both bytes loaded, the second XOR 1 or 2, and 11 subtracted. OID: 113549, 1, 1 as numbers. PSS: BC with a mask made from FF by a shift, or BC compared in memory with a length less hash + 1 and the top bit of the first byte tested. Each hit is CODE_PATTERN evidence (rule 1012 version 2, weak, at most 16), and only in a file with big-number code; OID only with a region of it. A finding from it is UNRESOLVED; two different shapes of WRITE, CHECK and PSS in a file with a big-number region make RSA IMPLEMENTATION SUPPORTED (MODERATE). |
| D87 | Values in local variables, and one of two values (2026-12-26). A stack slot keeps its value over a call or a store through an unknown pointer when no address from which it can be reached has been passed on or stored before: `qs_df_frame` counts offsets from the stack pointer at the function's entry, and an address that is made (LEA, arithmetic, an array with an unknown index, noted before the instruction writes) opens everything above it on its side of the entry. Which addresses exist at a point is worked out over the whole function to a fixpoint (code.c, at most 40 rounds). Only for one connected function with one entry, the same frame offset on every way, and no jump to unknown places; otherwise the old rule (a call makes every slot unknown). The 32 bytes a 64-bit callee may use are never kept. CMOVcc, SETcc, SBB r,r and AND with one bit give one of two values; both are followed and named "on some path". Left out: tables of names, fields of heap objects, arguments pushed before another call, 32-bit functions with an SEH prologue. |
| D88 | Curve code from the form of its numbers (2026-12-26), no new formats or algorithms. Before, constants of a curve were always possible only (D18, D62). Standards, keys and lists hold the numbers highest byte first; the same numbers times R mod p (Montgomery), cut into limbs, or edwards25519's d, 2d and sqrt(-1) lowest byte first exist only for calculating. SUPPORTED, strength at least MODERATE, when: at least one number in such a form and a second, different number of the same curve as machine words or limbs (Curve25519: or the ladder constant 121665/121666 as an operand); an instruction refers to one of them, directly or to a table of at most 256 bytes that holds a pointer to it; and the file has big-number code, or at least loops of word products. The base point with b or n as plain words, lowest first, counts too, but only with big-number code. X25519 needs the ladder constant as well. ED448: the prefix "SigEd448" and the group order, both used by code, with big-number code. One constant alone, hexadecimal text and highest byte first stay UNRESOLVED. The finding says that the code is in the file, not that it runs. rule_version 7. Check: `tools/check_curve_code.py`. |
| D89 | DH and RSA code from two agreeing pieces of evidence (2026-12-27), no new formats or algorithms. FFDH IMPLEMENTATION is SUPPORTED when a prime of RFC 7919 (made for DH in TLS only) is stored lowest byte first, something refers to its very first byte for one of the five sizes (an instruction; a table of at most 256 bytes that code refers to; or a record that such a table, at most 1024 bytes, points to), and the file has a region of big-number code. The primes of RFC 3526 do not count: SRP (RFC 5054) uses the larger ones too. RSA IMPLEMENTATION is SUPPORTED, with a region of big-number code, when: (1) one shape of block code (WRITE, CHECK, PSS; D86) and a DigestInfo prefix that code uses; or (2) WRITE or CHECK and an OID of RSA that code uses; or (3) the fill with FF (D63) within 1024 bytes of an instruction that refers to a DigestInfo prefix. Everything else stays UNRESOLVED. rule_version 8. |
