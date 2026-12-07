# QuantumScan — Specification (DRAFT v0.1, not yet approved)

Status: draft for review. Nothing in this document is implemented yet.
Items marked **TODO-VERIFY** have not been checked against a primary source and
must not be coded as fact until they are.

---

## 1. Purpose and scope

QuantumScan statically scans compiled Windows x64 PE files (no source code) and
produces an evidence-backed inventory of quantum-vulnerable public-key
cryptography: RSA, finite-field DH, ECDH/ECDSA, X25519/Ed25519.

In scope (product): PE32+ / AMD64 images. Out of scope until M4+: ELF, ARM64,
.NET IL analysis, Go-specific adapters, runtime scanning, PQC fingerprints.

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
7. Samples are never executed. All input (PE, signature DB) is hostile.
8. Authenticode certificates are tagged `CODE_SIGNING_CONTEXT`, not app crypto.
9. Public-key crypto is the priority; symmetric/hash evidence is context only.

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

Process model: controller (CLI) spawns a low-privilege worker per file inside a
Job Object (memory, CPU-time and wall-clock limits, kill-on-close, no child
processes). Worker maps input read-only. Worker crash/timeout ⇒
`ANALYSIS_FAILED` for that file — never an empty or clean result.

## 4. Data model (C structs, sketch)

- `qs_location { u64 file_offset; u32 rva; u16 section_id; u16 validity; }`
  validity flags: `HAS_FILE_OFFSET`, `HAS_RVA`, `IN_OVERLAY`, `IN_HEADER`,
  `IN_SECTION_SLACK`.
- `qs_evidence { u32 id; qs_location loc; u16 kind; u16 subtype; u16 arch;
  u8 strength; u32 flags; u32 rule_id; u16 rule_version; u32 length; }`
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
  `NOT_IMPLEMENTED`.
- Provenance on every finding: evidence ids, rule id+version, scanner
  implementation+version, DB version/hash/signer id, tool version, input SHA-256.
- Canonical output order: file offset, then kind, then id. Output is
  byte-deterministic for the same input+DB+tool version.

## 5. PE parser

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
- `.pdata` RUNTIME_FUNCTION table; chained unwind entries treated as
  fragments of a parent function (UNW_FLAG_CHAININFO). **TODO-VERIFY** flag
  values against Microsoft x64 exception-handling docs.
- Strings: ANSI and UTF-16LE. Short algorithm names (e.g. `L"RSA"`) only as
  NUL-terminated whole-string matches, `WEAK` alone.
- Security directory: entry is a **file offset**, not an RVA, located in the
  overlay; WIN_CERTIFICATE parsed structurally; contents tagged
  `CODE_SIGNING_CONTEXT`.
- Overlay detection and scanning.
- Load config: detect ARM64EC/ARM64X hybrid images and refuse with
  `ARCH_UNSUPPORTED/HYBRID`. **TODO-VERIFY**: exact field (CHPE metadata
  pointer) and offset per load-config size version, against Microsoft PE docs
  and real hybrid test images.
- Outcome taxonomy per file: `VALID`, `VALID_EMPTY`, `MALFORMED(reason)`,
  `UNSUPPORTED(reason)`.

Packing assessment: `CONFIRMED` / `SUSPECTED` / `NOT_INDICATED` / `OPAQUE`
from multiple documented indicators (executable-section entropy, import-table
size, entry point outside first exec section or in writable section, TLS
callbacks, W+X sections, known packer section names/signatures). Entropy alone
never yields more than one indicator; `CONFIRMED` requires a signature match.
Thresholds are **TODO-VERIFY** / tuned only on the dev set.

## 6. Scanner ABI (v0, unfrozen until the M2 vertical slice works)

```c
qs_status qs_scan(const qs_scan_impl *impl, const uint8_t *input, uint64_t len,
                  const qs_db *db, qs_cursor *cur, qs_match *out,
                  uint32_t out_cap, uint32_t *out_count, uint64_t budget,
                  uint32_t *required_out_cap);
```
- Work unit: 4096-byte logical segments. A match belongs to the segment of its
  first byte; reading ahead into immutable input is allowed. All impls stop
  only on segment boundaries ⇒ identical cursors across scalar/SSE4.2/AVX2.
- Statuses and precedence: errors (`QS_ERR_BAD_ARG`, `QS_ERR_STATE_MISMATCH`,
  `QS_ERR_UNSUPPORTED`, `QS_ERR_OUT_CAP` with `out_count==0` and
  `required_out_cap` set) > `QS_OUTPUT_FULL` (progress, `out_count>0`) >
  `QS_BUDGET_EXHAUSTED` (progress) > `QS_DONE`.
- Every non-error return advances ≥1 segment. `out_count` reset per call.
  Budget is in implementation-independent units (bytes examined), never time.
- Cursor stores `len` and DB hash; mismatch ⇒ `QS_ERR_STATE_MISMATCH`.
  Implementation may change between calls.
- Caller-allocated output; no allocation, no hidden global state.
- AVX2 gating: CPUID.1:ECX.OSXSAVE, XGETBV(0) bits 1 and 2, CPUID.(7,0):EBX
  AVX2 bit. **TODO-VERIFY** bit positions against Intel SDM Vol. 2A.

## 7. Signature DB

- Binary container: header {magic, format_version, db_version (monotonic),
  created, expiry, sig_alg id, signer_id, payload_len, payload_hash
  (SHA-256)}, payload (TLV records), signature block(s). Format allows multiple
  signatures (hybrid classical+PQC later).
- Load = verify signature over header+payload ⇒ check expiry ⇒ check
  `db_version >= last_seen` (rollback) ⇒ parse with bounds ⇒ reject duplicate
  patterns. Any failure ⇒ refuse to load.
- M1 signature algorithm: **decision needed** (see §12). Verification via
  Windows CNG (BCrypt), no third-party crypto in the engine.
- Every pattern/OID/constant carries a `source` citation (standard + section,
  or reference implementation + version + file). Nothing populated from memory.

## 8. Reporting

- M1: canonical JSON report (schema in `schemas/report.schema.json`).
- M2: CycloneDX CBOM. Target version **TODO-VERIFY** (expected 1.6, which
  introduced `cryptoProperties`); validated against the official schema in CI.
  Only `SUPPORTED` findings become authoritative assets.

## 9. Security

Hostile-input rules: every length/offset checked with overflow-safe helpers;
max nesting, max output, max candidates, deterministic work budgets;
input mapped read-only; worker runs under a Job Object with restricted token;
samples are never executed, loaded with `LoadLibrary`, or opened with any
API that maps them as an image.

## 10. Testing and metrics

- Unit tests (C, own minimal harness — no external test framework needed).
- Differential: every impl vs C scalar twin; every output capacity from
  minimum upward; random resume sequences with implementation switches.
- Guard-page tests: buffers flush against `PAGE_NOACCESS`, every length 0..N
  at every alignment 0..63.
- Fuzzing: MSVC libFuzzer (`/fsanitize=fuzzer,address`) on PE parser and DB
  loader; seed corpora checked in; minimum run time stated in each report.
- Corpus: controlled builds of OpenSSL, mbedTLS, libsodium, wolfSSL at pinned
  versions + crypto-free negative controls; split dev / tuning / final-test
  (final-test is never used for tuning). Ground truth manifest per sample.
- Metrics: precision and recall separately for "implementation present" and
  "active", per class, with sample counts and Wilson intervals; no metric
  quoted below minimum n (proposed n ≥ 20, **decision**). Abstention rate,
  function-boundary coverage, decode coverage, unknown-byte rate (M3).

## 11. Milestones

M1 (P0) — foundation (detailed task list in `docs/M1_PLAN.md` after approval).
M2 (P1) — RSA/P-256 vertical slice, CBOM, MASM scanner + DER walker.
M3 (P2) — MASM decoder, Zydis oracle, recursive descent, RIP resolver.
M4+ (P3) — not started.

## 12. Open decisions (need owner input)

1. DB signing algorithm for M1 (ECDSA P-384 via CNG is verifiable with no
   dependencies; ML-DSA via CNG depends on Windows build — **TODO-VERIFY**).
2. Python test tooling packages (pytest, cryptography, pefile/lief as
   test-only oracles).
3. Corpus sources: downloading pinned library tarballs (needs approval);
   OpenSSL needs Perl + NASM (not installed).
4. Minimum sample size for metrics.
5. Repo location: currently under OneDrive (sync can lock build outputs).
