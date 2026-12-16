# M1 log

## T0 — Primary-source verification (2026-12-07)

Results are in docs/sources.md. Real outputs from this run follow.

### Compiler-computed offsets (tools/t0/offsets.c, MSVC 19.44, SDK 10.0.26100)
```
IMAGE_DOS_HEADER                         sizeof=64
IMAGE_DOS_HEADER                         e_lfanew                                 off= 60 size=4
IMAGE_FILE_HEADER                        sizeof=20
IMAGE_OPTIONAL_HEADER64                  sizeof=240
IMAGE_OPTIONAL_HEADER64                  NumberOfRvaAndSizes                      off=108 size=4
IMAGE_OPTIONAL_HEADER64                  DataDirectory                            off=112 size=128
IMAGE_SECTION_HEADER                     sizeof=40
IMAGE_IMPORT_DESCRIPTOR                  sizeof=20
IMAGE_EXPORT_DIRECTORY                   sizeof=40
IMAGE_DELAYLOAD_DESCRIPTOR               sizeof=32
IMAGE_TLS_DIRECTORY64                    sizeof=40
IMAGE_RUNTIME_FUNCTION_ENTRY             sizeof=12
IMAGE_BOUND_IMPORT_DESCRIPTOR            sizeof=8
IMAGE_BOUND_FORWARDER_REF                sizeof=8
IMAGE_BOUND_IMPORT_DESCRIPTOR            OffsetModuleName                         off=  4 size=2
IMAGE_BOUND_IMPORT_DESCRIPTOR            NumberOfModuleForwarderRefs              off=  6 size=2
WIN_CERTIFICATE                          sizeof=12
IMAGE_LOAD_CONFIG_DIRECTORY64            sizeof=328
IMAGE_LOAD_CONFIG_DIRECTORY64            GuardLongJumpTargetCount                 off=184 size=8
IMAGE_LOAD_CONFIG_DIRECTORY64            DynamicValueRelocTable                   off=192 size=8
IMAGE_LOAD_CONFIG_DIRECTORY64            CHPEMetadataPointer                      off=200 size=8
IMAGE_LOAD_CONFIG_DIRECTORY64            DynamicValueRelocTableOffset             off=224 size=4
IMAGE_LOAD_CONFIG_DIRECTORY64            DynamicValueRelocTableSection            off=228 size=2
BCRYPT_ECCKEY_BLOB                       sizeof=8
BCRYPT_ECCKEY_BLOB                       dwMagic                                  off=  0 size=4
BCRYPT_ECCKEY_BLOB                       cbKey                                    off=  4 size=4
IMAGE_ORDINAL_FLAG64 = 0x8000000000000000
IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16
WIN_CERT_REVISION_2_0 = 0x200  WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x2
UNW_FLAG_CHAININFO = 0x4
```

### Real-binary probe (tools/t0/pecheck.py; files read as bytes, never loaded)
```
== C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
 machine=0x8664 magic=0x20B nsec=7 NumberOfRvaAndSizes=16
 security dir: fileoff=0x82000 size=10584 (last section raw end=0x82000, filesize=0x84958)
  WIN_CERTIFICATE dwLength=10584 wRevision=0x200 wCertificateType=0x2
 loadconfig: dir.size=328 struct.Size=328 DynamicValueRelocTable=0x0 CHPEMetadataPointer=0x0
 .pdata: 1009 RUNTIME_FUNCTION entries, 0 with UNW_FLAG_CHAININFO
== C:\Windows\System32\kernel32.dll
 machine=0x8664 magic=0x20B nsec=8 NumberOfRvaAndSizes=16
 security dir: fileoff=0xCA000 size=34616 (last section raw end=0xCA000, filesize=0xD2738)
  WIN_CERTIFICATE dwLength=34616 wRevision=0x200 wCertificateType=0x2
 loadconfig: dir.size=328 struct.Size=328 DynamicValueRelocTable=0x0 CHPEMetadataPointer=0x0
 .pdata: 1529 RUNTIME_FUNCTION entries, 43 with UNW_FLAG_CHAININFO
== C:\Windows\System32\ntdll.dll
 machine=0x8664 magic=0x20B nsec=15 NumberOfRvaAndSizes=16
 security dir: fileoff=0x265000 size=64184 (last section raw end=0x265000, filesize=0x274AB8)
  WIN_CERTIFICATE dwLength=64184 wRevision=0x200 wCertificateType=0x2
 loadconfig: dir.size=328 struct.Size=328 DynamicValueRelocTable=0x0 CHPEMetadataPointer=0x0
 .pdata: 5668 RUNTIME_FUNCTION entries, 1673 with UNW_FLAG_CHAININFO
```
Cross-check with dumpbin 14.44: signtool certificates dir 82000 [2958]; load config size 0x148;
kernel32 /unwindinfo lines containing CHAININFO: 43 (the probe also counts 43).

### Outcome
- Verified: PE headers and sections, imports, delay imports, exports and forwarders,
  .pdata/UNWIND_INFO chaining, security directory, TLS, load-config offsets,
  OIDs, CNG ids and key blob, SHA-256/384 known-answer vectors.
- Partial: hybrid detection (offset only; no real hybrid image), bound-import offset base.
- Conflicted: 0xA641 as a final machine type (S1 vs S3); ML-DSA in CNG (docs vs SDK header).
- Open: packer indicator citations (T7), CNG ECDSA signature encoding (T9),
  CPUID bits and CycloneDX version (M2).

## T1 — Scaffolding (2026-12-07)

Built: CMakeLists.txt, CMakePresets.json (debug/release/asan/fuzz), scripts\build.cmd,
scripts\ci.cmd, tests/qs_test.h (header-only harness with self-tests), qs_core with a version
string, and two unit tests.

### scripts\ci.cmd (real output, filtered to the result lines)
```
================ msvc-debug ================
1/2 Test #1: test_harness .....................   Passed    0.02 sec
2/2 Test #2: test_version .....................   Passed    0.02 sec
100% tests passed out of 2
[build] OK
================ msvc-release ================
1/2 Test #1: test_harness .....................   Passed    0.02 sec
2/2 Test #2: test_version .....................   Passed    0.02 sec
100% tests passed out of 2
[build] OK
================ msvc-asan ================
1/2 Test #1: test_harness .....................   Passed    0.06 sec
2/2 Test #2: test_version .....................   Passed    0.06 sec
100% tests passed out of 2
[build] OK
[ci] NOTE: fuzz smoke not yet implemented (T10)
[ci] ALL PRESETS PASSED
```

### Harness and gate checks (real output, excerpts)
- Failing test turns CI red: with `"-DQS_SELFTEST_FAIL=ON"`, ctest reported
  `3 - test_must_fail (Failed)` / `check failed: one == 2 (0x1 vs 0x2)`, and build.cmd exited 8.
- ASan is live: the canary in the msvc-asan build reported
  `AddressSanitizer: heap-buffer-overflow ... WRITE of size 1 ... test_must_fail.c:15`, exit -1.
- link.exe guard: with the BusyBox shim first on PATH, build.cmd printed
  `first link.exe on PATH is "...\scoop\shims\link.exe", not MSVC` and exited 71.
- Usage guard: an unquoted `-DQS_SELFTEST_FAIL=ON` was rejected with exit 64.
- Hardening (dumpbin, release test_version.exe): High Entropy VA, Dynamic base, NX compatible,
  Control Flow Guard (Guard CF function table present).

### Not done / limitations
- The msvc-fuzz preset is defined but has not been configured or built yet (T10).
- No real CI service: ci.cmd is local only.
- /Brepro is set, but reproducible output has not been tested yet (byte-compare two builds: do this in T6).

## T2 — Safe primitives (2026-12-07)

Built:
- `include/qs/status.h`: core return codes (`qs_rc`).
- `include/qs/bytes.h`: `qs_buf` views, `qs_add_ovf`/`qs_mul_ovf`, an overflow-free `qs_range_ok`,
  LE readers u8/u16/u32/u64 that assemble bytes one at a time (no unaligned loads), `qs_rd_bytes`, `qs_buf_sub`.
- `include/qs/hash.h`: SHA-256/SHA-384 through CNG, hashed in 64 MiB chunks.
- `include/qs/input.h`: the loader opens with FILE_SHARE_READ only, rejects non-disk files and directories,
  enforces a 2 GiB maximum (which callers can lower, never raise), reads into a private VirtualAlloc buffer,
  requires EOF after reading the expected size, then sets PAGE_READONLY. SHA-256 is computed from that buffer.
  Never memory-mapped. `qs_input_from_memory` follows the same contract for tests and fuzzing.
- `tests/guardpage.h`: [NOACCESS][data][NOACCESS] regions with trailing-flush, leading-flush and
  alignment-gap placement, plus an SEH probe that proves the guards fault.

### scripts\ci.cmd (real output, filtered)
```
================ msvc-debug ================
1/6 Test #1: test_harness .....................   Passed    0.01 sec
2/6 Test #2: test_version .....................   Passed    0.01 sec
3/6 Test #3: test_bytes .......................   Passed    0.01 sec
4/6 Test #4: test_hash ........................   Passed    0.27 sec
5/6 Test #5: test_input .......................   Passed    0.07 sec
6/6 Test #6: test_guardpage ...................   Passed    0.08 sec
100% tests passed out of 6
[build] OK
================ msvc-release ================
1/6 Test #1: test_harness .....................   Passed    0.18 sec
2/6 Test #2: test_version .....................   Passed    0.20 sec
3/6 Test #3: test_bytes .......................   Passed    0.18 sec
4/6 Test #4: test_hash ........................   Passed    0.40 sec
5/6 Test #5: test_input .......................   Passed    0.26 sec
6/6 Test #6: test_guardpage ...................   Passed    0.20 sec
100% tests passed out of 6
[build] OK
================ msvc-asan ================
1/6 Test #1: test_harness .....................   Passed    0.24 sec
2/6 Test #2: test_version .....................   Passed    0.31 sec
3/6 Test #3: test_bytes .......................   Passed    0.29 sec
4/6 Test #4: test_hash ........................   Passed    0.60 sec
5/6 Test #5: test_input .......................   Passed    0.28 sec
6/6 Test #6: test_guardpage ...................   Passed    0.40 sec
100% tests passed out of 6
[build] OK
[ci] NOTE: fuzz smoke not yet implemented (T10)
[ci] ALL PRESETS PASSED
```

### Verification beyond "tests pass"
- Mutation test: making the reader's range check one byte too permissive (`qs_range_ok(b.len + 1, ...)`)
  crashed test_guardpage with 0xC0000005 in both trailing and leading mode. test_bytes also crashed.
  After restoring the file, everything was green again.
- The guard-fault self-test (read one byte past the end and one byte before the start ⇒ access violation)
  passes in debug, release and ASan.
- test_input leaves no temp directories behind (checked: 0 `qs_test_input_*` dirs after the run).
- Each test passes when run alone through its filter (test_guardpage: trailing / leading / alignment).

### Problems found and fixed during T2
- `far` is a macro in windows.h; a test variable named `far` broke compilation.
- Test-order dependencies: test_input set up its temp dir in a "setup test", so a filtered run could
  have pointed cleanup at the drive root. The dir is now created lazily with atexit cleanup.
  test_guardpage had the same pattern and now allocates lazily.
- Restoring a file with Copy-Item keeps the old mtime, so Ninja kept the mutant object. Touch after restoring.

### Not done / limitations
- Alignment: a buffer can't be both flush against a guard page and at any start alignment. Trailing-flush
  over lengths 0..320 covers every start residue mod 64. The explicit 0..63 alignment sweep (17 lengths)
  leaves a gap of up to 63 bytes before the guard (documented in tests/guardpage.h).
- A real 2 GiB read is not tested; the boundary is tested with a lowered max (99 vs 100 bytes), and
  over-2 GiB with a sparse file (refused from metadata).
- Size change during read is simulated through the internal reader, not a real concurrent writer
  (FILE_SHARE_READ prevents one), and a network-drive drop is not tested.
- SHA-256("") has no primary-source vector in sources.md, so it is only checked for consistency (NULL vs non-NULL).
## T3 — PE headers, sections, RVA mapping, file outcome (2026-12-08)

Parser: src/pe/pe.c (API include/qs/pe.h, include/qs/location.h). Every layout constant in
src/pe/pe_layout.h is checked against winnt.h at compile time (tests/unit/test_pe_constants.c).
Corpus: tools/make_test_pe.py (stdlib, run with `python -I`) generates 43 hand-crafted files at
build time; expected outcomes, reasons, anomalies and mappings are written by hand in that
script, never derived from the parser.

### Tests (scripts\ci.cmd: msvc-debug, msvc-release, msvc-asan, all 8 tests pass on each)
```
[ RUN  ] manifest_cases
    manifest: 43 cases, 24 rva maps, 16 offset maps
[ RUN  ] header_byte_mutations
    2360 mutated files parsed, 2271 still mappable
== 7 run, 7 passed, 0 failed
```
(first line counts are from the 43-file corpus; the pre-sections_96 run showed 42/23/15)
- truncation_sweep: every prefix length of valid_min, valid_overlay and hybrid_chpe_set,
  placed flush against a NOACCESS guard page; never VALID before the section table is complete.
- mapping round trips (offset -> RVA -> offset and back) on every mappable case and every
  mutated file the parser still accepts.

### Mutation check (mutant applied to pe.c, debug build + ctest; pe.c restored byte-identical)
```
vext ignores raw_size        KILLED  (manifest outcome mismatch)
backed not clamped to file   KILLED  (manifest flags mismatch; then 300 s ctest timeout)
hybrid test inverted         KILLED  (manifest outcome mismatch)
max sections off-by-one      SURVIVED -> added case sections_96 (exactly 96 = VALID) -> KILLED
ambiguity not flagged        KILLED  (omap flags 0xB vs 0x8B)
section table short by one   KILLED  (manifest outcome mismatch)
```

### Independent oracle: dumpbin /headers (MSVC 14.44) vs qs-pedump
tools/xcheck_dumpbin.py compares raw header fields, all 16 data directories, and every
section header field. Files are read as data only.
```
xcheck_dumpbin: 22/22 compared files agree; 2 not compared (dumpbin failed on them)
```
Compared: 8 generated cases (incl. sections_96, raw_overlap, empty_bss_only), 12 System32
binaries (kernel32, ntdll [15 sections], bcrypt, ncrypt, crypt32, rsaenh, schannel, user32,
notepad, cmd, shell32, combase) and 2 of our own executables.
Not compared: valid_numrva0 and valid_numrva_huge. dumpbin itself crashes (0xC0000005) on
NumberOfRvaAndSizes = 0 with SizeOfOptionalHeader = 112, and on NumberOfRvaAndSizes =
0xFFFFFFFF. Those two cases are covered only by the hand-written manifest expectations.

### Not done in T3 / known limits
- pefile/lief cross-check deferred (needs the hash-locked venv, not yet approved for install).
- Loader rounding (PointerToRawData, FileAlignment) is deliberately not emulated (SPEC; not in
  docs/sources.md). The mapping therefore describes the file as written, not as the loader maps it.
- UNSUPPORTED(HYBRID) is tested with synthetic load configs only; no real ARM64X/ARM64EC image
  (needs the VS ARM64EC build tools, an open decision).
## T4 — Imports, delay imports, bound imports, exports, API sets (2026-12-08)

Code: src/pe/pe_tables.c (API include/qs/pe_tables.h), text dump src/pe/pe_dump.c.
New layout constants (descriptors, thunks, export directory) static-asserted against winnt.h.
New facts, conflicts and walk policies: docs/sources.md §2 (S12 = Windows API sets page).
- Reads use image semantics: bytes in a section's zero fill read as 0 (sources.md §1), so a
  thunk array or name ending exactly at the end of a section's file bytes is terminated.
- Every walk is bounded (modules, thunks per module, total imports, exports, bound records,
  name length, string pool); hitting a limit gives PARTIAL(BUDGET_EXHAUSTED).
- Forwarders recorded verbatim, never resolved. API-set names only flagged by prefix.
  Bound-import module-name offsets recorded raw (meaning still TODO-VERIFY).

### Tests (scripts\ci.cmd: debug, release, asan; 9/9 tests pass on each)
```
[ RUN  ] expected_dumps
    20 table cases compared
[ RUN  ] mutations
    18240 mutated files, 18240 parsed as VALID, 18240 with entries, 0 invariant failures
== 4 run, 4 passed, 0 failed
```
(output above from the msvc-asan run). Expected dumps are hand-written per case in
tools/make_test_pe.py. Budget tests cover every limit. Mutations: each byte of the table
area of 5 cases set to 0x00/0xFF/0x7F, buffer flush against a NOACCESS guard page.
First run: 1 budget test failed. max_thunks_per_module fired before reading the terminator
of a module with exactly that many imports. Fixed: the limit now counts entries only.

### Mutation check (15 mutants of pe_tables.c)
First pass: 10 killed, 5 survived (forwarder range end, bit-31-only name thunk, `ext-`
prefix, case-insensitive API-set match, ordinal index == NumberOfFunctions). Added
tbl_imp_boundaries and tbl_exp_boundaries; all 5 then KILLED. pe_tables.c restored
byte-identical.

### Independent oracle: dumpbin /imports /exports on copies of 20 System32 binaries
Copies in build/msvc-debug/xcheck_copies (read as data only):
```
xcheck_tables_dumpbin: 20/20 compared files agree; 0 not compared; agreeing files hold 7332 imports, 3063 delay imports, 10315 exports
xcheck_dumpbin: 20/20 compared files agree; 0 not compared (dumpbin failed on them)
```
Compared: module order and names, every import as (hint, name) or ordinal, the set of
exports as (ordinal, name, RVA or forwarder). The first runs showed mismatches caused by my
script: dumpbin's unnamed-export rows have no hint column. Fixed by parsing dumpbin's fixed
columns. No parser change was needed.
Across the 20 files the only non-default kinds are 14 DATA exports. Spot-checked in ntdll:
NlsAnsiCodePage and NlsMbCodePageTag in .data, KiUserInvertedFunctionTable and
LdrSystemDllInitBlock in .mrdata (no execute bit).

### Not done in T4 / known limits
- pefile cross-check still deferred (venv not approved).
- VA-form delay descriptors (RvaBased clear) are UNSUPPORTED, not decoded.
- Bound-import module names not resolved (TODO-VERIFY in sources.md §2).
- Hints are recorded, not validated against the target DLL's exports (that would mean
  resolving other files).

## T5 — .pdata / UNWIND_INFO, strings, certificate table, overlay (2026-12-08)

Code: src/pe/pe_pdata.c (include/qs/pe_pdata.h), src/pe/pe_security.c
(include/qs/pe_security.h), src/core/strings.c (include/qs/strings.h). New
qs_pe_read_image() in pe.c (image semantics: zero fill reads as 0). qs-pedump gained
--pdata, --security and --strings. Facts: docs/sources.md §3, §4. Our policies (chains,
order, certificate flags, overlay composition, string classes): new §9.
- UNWIND_INFO version 1 only. Version 2 (undocumented, but present in shipping DLLs) is
  UNSUPPORTED(UNWIND_VERSION) for the unwind data; the RUNTIME_FUNCTION range stays ANALYZED.
- Chains are followed with a depth limit (32) and cycle detection. Nothing is emulated.
- Certificate table: structure only (no PKCS#7, no signature validation). SHA-256 of each
  bCertificate. Context is always CODE_SIGNING.

### Tests (scripts\ci.cmd: debug, release, asan; 11/11 tests pass on each)
```
test_pe_pdata:
    13 pdata cases, 10 security cases compared
    44384 mutated files, 44384 parsed as VALID/VALID_EMPTY, 173876 entries, 0 invariant failures
test_strings:
    4000 random buffers, 106551 hits, 0 disagreements with the naive reference
    520 guard-page runs
```
(output above from the msvc-asan run). Expected dumps are hand-written per case in
tools/make_test_pe.py; the SHA-256 values in them come from Python hashlib (an
implementation independent of our CNG path). The strings reference is a second
implementation by the same author: it catches slips, not policy mistakes.

### Mutation check (35 mutants of pe_pdata.c, pe_security.c, strings.c)
First pass: 30 killed, 5 survived. The survivors were: ALLOC_LARGE OpInfo 1 slot count,
an overrun off by exactly one, tail not rounded to an even slot, the certificate-header size
check, and dwLength > Size when the file holds the bytes. One kill was invalid: "flags
conflict ignored" died on a compiler warning (constant condition), so it was rewritten
as a non-constant mutant. Added pd_codes and made sec_len_past_size / sec_hdr_truncated
continue past Size; all 6 then KILLED by test failures. The three sources were restored
byte-identical (hash checked).

### Independent oracles (copies, read as data only)
20 System32 copies (build/msvc-debug/xcheck_copies) plus 6 embedded-signed toolchain
binaries copied from this machine (build/msvc-debug/xcheck_copies_signed: dumpbin, link,
cl, c1, c2, python):
```
xcheck_unwind_dumpbin: 20/20 compared files agree; 0 not compared; agreeing files hold 72719 entries (72719 headers compared, 0 without a header), 71656 v1 tails compared (8348 chained, 17631 with handler), 1063 not analyzed by us (header fields still compared)
xcheck_unwind_dumpbin: 6/6 compared files agree; 0 not compared; agreeing files hold 44075 entries (44075 headers compared, 0 without a header), 44075 v1 tails compared (9940 chained, 4931 with handler), 0 not analyzed by us (header fields still compared)
xcheck_security: 20/20 files agree; 16 with a certificate table (16 entries); Windows: 0 embedded, 20 catalog, 0 none
xcheck_security: 6/6 files agree; 6 with a certificate table (6 entries); Windows: 6 embedded, 0 catalog, 0 none
```
Windows reports every System32 copy as catalog-signed, so "embedded ⇒ type-2 entry" was
tested only on the 6 signed toolchain files. The first xcheck_security run failed on my
script (PowerShell -Command does not pass extra arguments into $args), not on the parser.

### Not done in T5 / known limits
- UNWIND_INFO v2 not decoded (owner decision: dumpbin decodes it, but there is no documentation).
- Unwind codes are slot-counted and validated, not decoded into operations.
- No string oracle beyond the same-author reference. Non-ASCII strings are not extracted.
- Overlay "other" ranges are reported, not classified.
## T5b — UNWIND_INFO version 2, tool-derived (2026-12-08, SPEC D8)

The owner decided to decode v2 from dumpbin's observed behaviour. Hypothesis first, code second:
tools/survey_unwind_v2.py predicts dumpbin's printed code lines and Chained/Handler lines
from raw bytes (v1 slot counts plus op 6 = EPILOG, 1 slot; same tail position):
```
codes_ok 1063   tail_ok 1063   v2 1063   op6 1546   epilog_later_info_nonzero 22
```
The first run reported 2 code mismatches; both came from my comparison (dumpbin prints
`PUSH_MACHFRAME without error code` with no comma), not from the hypothesis.
pe_pdata.c now decodes v1 and v2. Every v2 entry, or one whose chain passes through v2,
is flagged V2_TOOL_DERIVED; any other version stays UNSUPPORTED. New hand cases: v2
EPILOG with OpInfo high bits, v2 with op 7, a v2 chain parent, own v3, and a v3 chain parent.
```
xcheck_unwind_dumpbin: 20/20 compared files agree; 0 not compared; agreeing files hold 72719 entries (72719 headers compared, 0 without a header), 72719 tails compared (8658 chained, 17826 with handler), 0 not analyzed by us (header fields still compared)
xcheck_unwind_dumpbin: 6/6 compared files agree; 0 not compared; agreeing files hold 44075 entries (44075 headers compared, 0 without a header), 44075 tails compared (9940 chained, 4931 with handler), 0 not analyzed by us (header fields still compared)
```
For v2, agreement with dumpbin is consistency with the tool the layout came from, not
independent proof. Mutants: 6 new (v3 accepted, v2 EPILOG slot count x2, v2 flag x2, v2
count). Two first died on a compiler warning (unused parameter), so they were rewritten;
all 6 then KILLED by test failures.
## T6 — Evidence model, canonical JSON report, schema (2026-12-08)

Code: include/qs/model.h + src/core/model.c (evidence, relations, hypotheses with their
classification, coverage; canonical finalize), src/core/json.c (deterministic writer:
integers only; '"', '\\', controls and bytes >= 0x7F escaped as \u00XX, so output is always
ASCII), src/core/report.c, schemas/report.schema.json, tools/validate_reports.py.
- Final ids are assigned only after the canonical sort (SPEC §4.1); exact duplicate evidence
  is merged; relations and hypothesis evidence lists are remapped and sorted.
- KEY_MATERIAL evidence cannot carry text (refused by the model, never written, and the
  schema forbids it).
- Every report's canonical body has a `scope` statement: analyses performed / not performed
  (instruction decoding, reachability, DER walk, .NET IL, runtime, non-ASCII strings,
  signature validity). Coverage records describe regions within performed analyses. This is
  why M1 does not mark every file PARTIAL just because instruction decoding is an M3 item.

### Tests (msvc-debug: 13/13)
```
    1000 shuffled discovery orders: 1000 identical canonical outputs (44919 bytes)
validate_reports: 4/4 reports valid
```
Also: canonical output identical for two runs with different path, host and time (and free
of those strings); no 8-byte window of a synthetic 256-byte key appears raw or as hex in any
report; exit-class matrix; budget truncation => exit class 2.
First run failed one test: the JSON writer accepted `]` closing an object. Fixed by
tracking which bracket is open at each level. Negative check: the validator rejects a
report with text on KEY_MATERIAL and one with an invented outcome value (0/2 valid).
## T7 — Packing / obfuscation assessment (2026-12-08)

Code: include/qs/pe_packing.h, src/pe/pe_packing.c; `qs-pedump --packing`. Indicators and
thresholds are stated policy (sources.md §9, TODO-VERIFY), not facts. No packer names are
built in: CONFIRMED needs a cited DB signature (T9), so no file can be CONFIRMED yet.

### Tests (msvc-debug, release, asan: 14/14 each; scripts\ci.cmd "ALL PRESETS PASSED")
```
    14 packing cases compared
    18944 mutated files, 18771 VALID/VALID_EMPTY, 0 invariant failures
```
Expected values are hand-written in tools/make_test_pe.py; the section-0 entropy is computed
there with math.log2, independently of the C code. Boundary cases: entropy exactly 7200
(62 byte values x5 + 101 x2), 496 backed bytes, exactly 4 imports, EP at section end,
VirtualSize 0.
Mutants: 16 on pe_packing.c. The first run left 5 survivors (entropy threshold, minimum
size, few-imports bound, section end, VirtualSize 0) and one invalid kill (unused variable
warning). After the boundary cases and a rewritten mutant: 16/16 killed by test failures.

### Real files (consistency only, not accuracy: n=26, no packed samples)
20 System32 copies + 6 signed toolchain copies: 26/26 NOT_INDICATED. Max section entropy
5904-7100 milli-bits. Single indicators seen: ntdll FEW_IMPORTS; schannel, c2.dll
TLS_CALLBACKS. No claim about detection rate is possible until the T12 corpus has packed
samples.
## T8 — Scanner, MASM x64 kernel + C twin (2026-12-08)

Per D9 the kernel is MASM now, not M2. Code: include/qs/scan.h, src/scan/scan.c (driver +
C twin `qs_scan_seg_c`), src/scan/scan_seg.asm (`qs_scan_seg_asm`, one job-struct argument,
MASM STRUCTs mirror the C layouts; scan.c static_asserts every offset). AUTO selects
scalar-masm; SSE4.2/AVX2 return QS_ERR_UNSUPPORTED (CPUID bits still TODO-VERIFY, §6.1).
The driver owns cursor, output capacity, budget (bytes examined) and status precedence;
segments are all-or-nothing, so the cursor is identical whichever kernel runs. Budget 0 is
BAD_ARG (every non-error return must advance a segment). CMake: LANGUAGES C ASM_MASM; cl
flags are scoped to C, ml64 gets /W3 /WX.

### Tests (msvc-debug, release, asan: 15/15 each; scripts\ci.cmd "ALL PRESETS PASSED")
```
    18 direct kernel runs with output against a guard page
    300 random inputs, 936046 matches, 0 disagreements (naive vs C vs MASM)
    12474 out_cap values swept (per-segment matches 2051/2027/2108/49)
    200 resumed scans, 585 calls, 0 differ from single-call output
    2100 guard-page runs (both edges, both kernels), 0 mismatches
```
Plus hand cases (overlaps, straddling a segment boundary, a pattern running past the end,
a match in the last byte, (offset, id) order), API/db validation, cursor misuse (changed
len / db identity / db size / corrupted pos => STATE_MISMATCH; switching kernels between
calls), exact fill (last segment fills out_cap or uses the budget exactly => DONE).
ASan does not instrument MASM, so the guard-page runs are what cover the kernel's reads
and writes.
Mutants on scan_seg.asm: 13. First run: 11 killed, 2 survived (write one past cap; job.total
not stored), because no test put the output buffer against a guard page or read job.total.
Added kernel_direct; 13/13 then killed (the cap mutant by an access violation).
No speed numbers are claimed: nothing has been benchmarked.
## D9a — MASM kernels: byte histogram + text-run search (2026-12-08)

Code: src/core/histogram.asm (`qs_byte_histogram_asm`, used by qs_entropy_milli; the 256
log2 terms stay in C so results stay bit-identical), src/core/textrun.asm (`qs_next_run_asm`,
used by qs_strings_extract for ANSI and both UTF-16LE parities; MASM macros FITS_OR_JUMP and
TEXT_OR_JUMP). C twins in src/core/kernels.c; include/qs/kernels.h. Both are leaf functions
using only volatile registers (no prologue / unwind data needed).

### Tests (msvc-debug, release, asan: 16/16 each; "ALL PRESETS PASSED")
```
    400 histograms (lengths 0..4999, offsets 0..63), 0 disagreements (naive vs C vs MASM)
    602 guard-page histogram runs, 0 disagreements
    184706 text-run searches (every start position, both steps), 0 disagreements
    40896 guard-page text-run searches, 0 disagreements
    4000 random buffers, 106551 hits, 0 disagreements with the naive reference   (test_strings, now via MASM)
```
Histogram output was also placed flush against both guard pages. Regression: max section
entropy on the 26 real copies is identical to the T7 values (C-only histogram).
Mutants: 16 (7 histogram, 9 textrun): 14 killed, 2 survived, both equivalent (they cannot change
any result): `and r10,-8` (the tail loop counts the rest) and `jae`->`ja` on i<len (the
following len-i<step check exits at i==len). "not_found returns 1" was killed by the ctest
timeout (an infinite extraction loop), not by an assertion.
## T9 — Signed DB format, loader, qsdb-tool (2026-12-08)

Code: include/qs/ecdsa.h + src/core/ecdsa.c (CNG ECDSA P-384/SHA-384: generate, sign, verify),
include/qs/sigdb.h + src/core/sigdb.c (container, loader in SPEC §7 order, builder, OID DER
encoder), tools/qsdb/qsdb_tool.c, db/m1_db.tsv (26 cited entries). Loading is reentrant
(qsort_s with context, no globals). Decision D10: TSV manifest, all-signatures-must-verify.

### Encoding experiment (closes the sources.md §8 TODO-VERIFY)
```
    CNG ECDSA P-384 signature length: 96 bytes (2 x cbKey = 96)
    raw r||s verifies; 768 single-bit flips all rejected; DER-encoded (102 bytes) rejected
```

### Tests (msvc-debug, release, asan: 17/17 each; "ALL PRESETS PASSED")
```
    298-byte DB: 298 truncations, 0 loaded; 2384 bit flips, 0 loaded
    flip outcomes: TRUNCATED=29 BAD_MAGIC=64 BAD_FORMAT=64 BAD_LAYOUT=127 TOO_LARGE=40 SIG_MISSING=1 SIG_UNKNOWN_ALG=16 SIG_UNKNOWN_SIGNER=103 SIG_INVALID=1940
    15 record-level refusals checked
```
Also: wrong key, unknown signer, no trusted keys, expiry boundary (now == expiry refused,
expiry-1 accepted), rollback boundary, trailing byte, oversize payload_len, format 2,
created >= expiry, zero signatures, oversize signature, correctly signed DB with a wrong
payload hash, multi-signature (2 valid OK; valid + unknown alg, valid + invalid, 5 sigs:
refused). OID encoder: matches RFC 8017 App. C's printed pkcs-1 DER prefix, the X.690 2.999
example, and rejects 11 malformed strings.

### Real run (dev key in %LOCALAPPDATA%\QuantumScan\keys, outside the repo)
keygen 152-byte .key / 104-byte .pub (second keygen refuses to overwrite); build 26 entries,
2772 bytes; sign 2895 bytes; verify OK (sha256 a15d1e3a…f948, dev-key specific); inspect lists
all 26 with citations. Refusals, each exit 3: one flipped byte SIG_INVALID, --now 2100-01-01
EXPIRED, --last-seen 2 ROLLBACK, wrong signer SIG_UNKNOWN_SIGNER. pubkey-header refuses a
private key blob. CNG strings re-read from the local SDK bcrypt.h (line numbers in the
citations). OID DER encodings: 15/15 identical to .NET CryptoConfig.EncodeOID (independent).
## T11: controller, sandboxed worker, analysis pipeline (2026-12-09)

What: `quantumscan.exe` (controller) never parses input files. Per file it starts
`qs-worker.exe` suspended, under a restricted token (DISABLE_MAX_PRIVILEGE) at low integrity,
in a Job Object (memory, CPU time, ActiveProcessLimit 1, kill-on-close, die-on-unhandled-
exception, UI restrictions), with an explicit handle list. Wall-clock timeout =>
TerminateJobObject. The worker gets the signed DB over stdin ("QSDB" frame), verifies it with
the embedded key, analyses the file (PE parse, tables, .pdata, security, packing, MASM byte
scan, evidence, R1001/R1002 classification, coverage) and returns one "QSR1" frame. The
controller parses that frame as hostile (strict bounded JSON reader, enum checks, KEY_MATERIAL
has no text, exit class recomputed: a mismatch is WORKER_PROTOCOL) and adds run_metadata.
Debug builds embed the DEV-ONLY public key (generated header in build/, never committed) and
build + sign `build/<preset>/m1.qsdb` from db/m1_db.tsv. Release builds trust no key: every
DB is refused (exit 65, checked).

### Tests (msvc-debug 19/19, msvc-release 18/18, msvc-asan 19/19; "ALL PRESETS PASSED")
```
    test_analyze: synthetic (ECDH SUPPORTED, RSA WEAK UNRESOLVED, OID UNRESOLVED, xRSAx rejected)
                  cert_context (match in cert table: CODE_SIGNING evidence, 0 hypotheses)
                  100 corpus files: COMPLETE 17, PARTIAL 59, UNSUPPORTED 24, FAILED 0;
                  masm and c canonical JSON byte-identical; report_check accepts all
                  check_rejects: 4 tampers refused; 2955 truncations refused
    test_cli: 42/42 checks
```
test_cli (tools/test_cli.py, run with -I): exit matrix 0/1/2/3 single and mixed; masm == c;
worker faults crash, hang (3 s timeout), garbage, noframe, bigframe, trailing, lie,
oom (--mem-mb 256) each => FAILED, exit 3, no findings; sandbox probes: child process
blocked, write into a medium-IL temp dir blocked (file absent); control: the same probe
writing to LocalLow (allowed at low IL) succeeds and the controller turns it into exit 3, so
the probe is real. Missing DB, 4 single-byte tampers, rollback => 65; 4 usage errors => 64;
--json-dir reports validate against the schema.

### Real run: 20 System32 copies (build/msvc-debug/xcheck_copies), 1 s total
All 20 COMPLETE, 20/20 reports valid. SUPPORTED API_DEPENDENCY (ECDH, ECDSA) in bcrypt,
bcryptprimitives, crypt32, ncrypt, ncryptsslp, schannel (exit class 1); cryptsp and rsaenh
UNRESOLVED only. kernel32: 30 evidence items, all BYTE_PATTERN with CODE_SIGNING_CONTEXT
(OIDs in its Authenticode signature), 0 findings, as principle 8 requires.

### Not done / open
Multi-signature policy (all-must-verify) still awaits confirmation. No mutation run on
analyze.c yet. Fuzz harnesses for jsonv / report_check belong to T10.
## T10: fuzz harnesses (2026-12-09)

What: three libFuzzer harnesses (`fuzz/`, preset msvc-fuzz = libFuzzer + ASan, RelWithDebInfo;
that preset builds nothing but the harnesses):
- `fuzz_pe`: whole per-file pipeline (qs_analyze: PE parse, tables, .pdata, security,
  packing, MASM byte scan, classification, report). Invariants per input: MASM and C kernels
  give byte-identical canonical JSON; our own report passes qs_report_check; recomputed exit
  class == model exit class. DB built and signed in memory with a fresh key.
- `fuzz_db`: signature-DB loader with the signature and payload-hash checks bypassed
  (QS_SIGDB_FUZZ_NOVERIFY; sigdb.c #errors unless QS_FUZZING, which only the fuzz preset
  defines). Checked: a DB with a flipped signature byte reaches the same 88 features as the
  valid one. Invariants: patterns inside the owned copy, valid kind/length, ids increasing,
  scanning the DB's own bytes never fails.
- `fuzz_worker_proto`: the controller's frame check (now shared: qs_proto_check_report_frame
  in proto.h) + qs_report_check + the controller's wrap. Invariants: canonical span inside
  the text and re-parses; exit class 0..3; wrapped report re-parses.
Seeds (tools/fuzz_seeds.py, from build outputs, not committed): pe 100 test PEs, db 8
(m1.qsdb / m1.unsigned + flips + cut), proto 12. Runner: scripts/fuzz.ps1. CI (scripts/ci.cmd)
now also builds msvc-fuzz and runs each harness for 30 s.

### Crash found and fixed (smoke run, < 1 s into fuzz_pe)
`crash-e5589c68...` (4008 bytes): a PE with ImageBase = 0xFFFFFFFFFFFFFFFF. The worker's
report was valid JSON, but the strict reader refused it ("not strict JSON"): its overflow
bound `v > (UINT64_MAX - 9) / 10` rejected 18446744073709551610..615. In the product that
file would have ended as FAILED / WORKER_PROTOCOL (fail-safe, but wrong). Fix: exact bound
`v > (UINT64_MAX - d) / 10`. Regressions: tests/unit/test_jsonv.c (integer bounds both
sides, strictness, depth, width, node budget, truncations) and test_analyze max_u64_fields
(pk_plain.bin with ImageBase patched to 2^64-1); both FAIL before the fix and pass after.
Writing test_jsonv also showed the depth limit allowed 65 nested containers against the
documented 64; now exactly 64. The reproducer passes; it is kept out of git (build output).

### Campaign: 1800 s per harness, run in parallel (part of it alongside a CI run)
```
fuzz_pe            172,775 execs    95/s   ft 2798 -> 4999   corpus 948    0 crashes   peak 818 MB
fuzz_db        108,207,796 execs 60082/s   ft  244 ->  250   corpus 109    0 crashes   peak 502 MB
fuzz_worker_proto 46,384,126 execs 25754/s ft 1104 -> 1227   corpus 2762   0 crashes   peak 554 MB
```
"Done N runs in 1801 second(s)" for each. fuzz_pe is slow by design (two full analyses and
two reports per input). fuzz_db's coverage plateaued early: the loader is small.

### Tests: CI msvc-debug 20/20, msvc-release 19/19, msvc-asan 20/20, fuzz smoke 3 x 30 s, 0 crashes
## T12: controlled corpus and ground truth (2026-12-09)

Downloads (user approved: "Yes, download all three"; stored in E:\QuantumScan-downloads\<lib>\,
outside the repo; corpus/scripts/fetch.py, pins in corpus/manifests/sources.json):
```
mbedtls 3.6.8    5558127 B  sha256 bc54b818...9595b  == SHA-256 in the GitHub release notes
libsodium 1.0.22 2008529 B  sha256 adbdd8f1...b3349  minisign Ed25519 OK against the key on
                                                       doc.libsodium.org; a 1-bit-modified copy refused
wolfssl 5.9.4   36334939 B  sha256 9cd0d69d...cdf18  == SHA-256 on www.wolfssl.com/download/
```
(The Ed25519/minisign verifier is pure Python, RFC 8032 5.1.7; curve constants derived from
their definitions. Unpacking refuses absolute paths, "..", links and devices.)

Build (corpus/scripts/build.cmd -> build.py; nothing built is ever executed): each library
compiled from its own source list (libsodium and wolfSSL: their own vcxproj, incl. wolfSSL's
ml64 .asm commands; mbedTLS: library/*.c) at /Od, /O1, /O2 into a static lib; 2 drivers per
library (corpus/drivers/: RSA and ECC/X25519 paths) + 2 crypto-free negative controls, linked
with /MAP /DEBUG /OPT:REF. 24 samples in 0.8 min. Static only (DLL builds: not done).
wolfSSL's IDE/WIN settings have no RSA key generation, so its RSA driver decodes/encrypts/
verifies instead. Splits by library: mbedtls dev, libsodium tuning, wolfssl final, negatives dev.

Ground truth (corpus/scripts/truth.py, MSVC MAP files only; no pefile/lief, not our scanner):
image base, entry RVA, per-segment section RVA, imports (DLL, name, IAT slot RVA), linked
functions per library object -> corpus/manifests/<id>.json (24, committed).

Verification (corpus/scripts/verify.py build\msvc-debug), samples scanned by quantumscan.exe
(sandboxed worker) and parsed by qs-pedump:
```
24/24 samples match their manifests (1388 imports by IAT slot, 18 of them by ordinal,
72 section RVAs checked); quantumscan exit code 0
```
All 24 COMPLETE; sha256/size, image base, entry RVA, section RVAs, imports and the driver's
marker string all match. First run failed 6/24: ws2_32 imports recv/closesocket/
WSAGetLastError are ordinal imports (ord 3/16/111) with no name in the PE; the scanner was
right, the comparison was by name. Now matched by IAT slot (names checked where the PE has them).

What the M1 DB found: nothing, in all 24 (exit 0 = "complete, no SUPPORTED finding", NOT "no
crypto"). Checked why, on the O2 builds: mbedTLS and wolfSSL each contain the rsaEncryption
OID content octets (2A864886F70D010101) once but never the full DER encoding with tag and
length (06 09 ...) that the M1 DB matches; none contains the UTF-16 CNG names; libsodium
(Ed25519/X25519) holds neither. So the M1 DB covers Windows CNG identifiers and full DER OIDs
only; library-embedded crypto needs M2 (OID content with context, constants, code references).
No detection metrics are quoted (M1 plan).

Never executed: the samples are only read. qs-worker.exe imports no CreateProcess*/
ShellExecute*/WinExec (qs-pedump --tables), and the T11 sandbox probe shows the worker cannot
start a process. [Corrected at M1 exit: the debug worker does import
VCRUNTIME140D.dll!__vcrt_LoadLibraryExW, from the debug C runtime; the release worker imports
no LoadLibrary*. No project code calls a loader. The original sentence said neither build did.]

## M1 exit check (2026-12-09)

Full write-up: docs/M1_REPORT.md. Fresh runs on this date:
```
scripts\ci.cmd: msvc-debug 20/20, msvc-release 19/19, msvc-asan 20/20,
  fuzz smoke fuzz_pe/fuzz_db/fuzz_worker_proto exit=0 crashes=0; ALL PRESETS PASSED, exit 0
test_guardpage: 4/4 in all three presets
corpus/scripts/verify.py: 24/24 samples match their manifests (1388 imports by IAT slot,
  18 of them by ordinal, 72 section RVAs checked); quantumscan exit code 0
traceability (44 reports: 20 System32 copies + 24 corpus): evidence 551, findings 36,
  untraceable 0; 2 PACKING_INDICATOR items are file-level (rule id + value, no byte location)
imports (qs-pedump --tables): release qs-worker none of CreateProcess*/LoadLibrary*/
  ShellExecute*/WinExec/CreateFileMapping*/MapViewOfFile*; debug qs-worker only
  VCRUNTIME140D!__vcrt_LoadLibraryExW (debug CRT); CreateProcessW only in qs-worker-faulty
  (QS_WORKER_FAULTS)
```
Fuzz campaign logs (1801 s each, 0 crashes) committed in docs/fuzz/m1_campaign/.
All exit criteria met. Open with the owner: multi-signature policy (D10), whether 30 min of
fuzzing per harness is enough.

Decision (2026-12-09, owner: "Yes, all must verify"): multi-signature policy confirmed as
all-must-verify (SPEC D12). Already implemented in T9; test_sigdb multi_sig covers it (7/7 pass).

Decision (2026-12-09, owner: "30 min is enough"): 30 min of fuzzing per harness suffices for
the M1 exit (SPEC D13). M1 has no open owner questions left.

## D9b: DER walker, MASM x64 header kernel (2026-12-16)

What: `src/core/der_header.asm` (`qs_der_header_asm`, 162 lines, leaf, no stack) decodes one
DER TLV header: tag byte, short/long length, value bounds. C twin `qs_der_header_c` is the
oracle. `src/core/der.c` walks one element and everything nested in it (C, on top of either
kernel): each child is decoded with its parent's end as the limit, so it cannot reach past the
parent; depth cap 64, node budget from the caller. `qs-pedump --der HEXOFFSET FILE` prints the
tree (structure only; OID content in hex). Nothing in the scanner's findings uses it yet (M2).
Sources: S13 (Microsoft Learn DER pages, sources.md §7a). Rules S13 does not state (indefinite
length, minimal length, multi-byte tags, class values; ITU-T X.690) are TODO-VERIFY and the
walker's behaviour there is policy (§9): refuse 11111 tags, 0x80 and > 4 length bytes; flag
non-minimal lengths. X.690 was not downloaded (it would need your OK).

### Tests: test_der 7/7 (msvc-debug)
```
hand: 26 hand-written cases (every result code, both length forms, S13's "30 81 9F" example)
exhaustive_small: 67305984 (buffer, pos) pairs, 190960 decoded OK   (every 1-3 byte buffer, asm == C)
random_diff: 2,000,000 random headers, every reachable result code hit, asm == C
guard: 210 guarded decodes, no fault (header flush against a NOACCESS page, both sides)
walk_alg_id / walk_errors: AlgorithmIdentifier{rsaEncryption, NULL}, child past parent,
  bad header inside, depth limit, node budget, pos at end
walk_random: 200000 random walks, 76942 complete; asm walk == C walk; every child inside its parent
```
Mutation check (8 one-line mutants of der_header.asm, rebuilt and run one at a time): 8/8
killed. Mutants 4 (length-byte bound jae -> ja, an over-read) and 8 (pos == len -> BAD_POS)
made the full run so slow (millions of failure lines) that I stopped it; re-run with only the
`hand` cases, both fail normally (exit 1).

### CI (scripts\ci.cmd, after the build.cmd fix below)
```
msvc-debug 21/21, msvc-release 20/20, msvc-asan 21/21; fuzz smoke 4 x 30 s:
fuzz_pe / fuzz_db / fuzz_worker_proto / fuzz_der exit=0 crashes=0; ALL PRESETS PASSED, exit 0;
no "FAILED:" or "build stopped" line anywhere in the log
```

### Real data: Authenticode bCertificate of System32 copies (read as data)
```
kernel32 @CA008: der status=COMPLETE nodes=1260 maxdepth=33
bcrypt @2A008:   der status=COMPLETE nodes=1261 maxdepth=33
ntdll @265008:   der status=COMPLETE nodes=1260 maxdepth=33
crypt32 @177008: der status=COMPLETE nodes=1261 maxdepth=33
```
(offset = cert off + 8-byte WIN_CERTIFICATE header, sources.md §4). With depth 32 the walk
stopped at DEPTH_LIMIT, so qs-pedump uses the cap, 64.

### Fuzzing: fuzz_der (libFuzzer + ASan; input copied flush against a guard page, since ASan
does not instrument MASM). Invariants: asm == C per header for the first 256 offsets and for the
whole walk; every node inside the buffer and its parent; depth = parent + 1.
```
fuzz_der 28,148,747 execs 15629/s  ft 130 -> 267  corpus 73  0 crashes  "Done 28148747 runs in 1801 second(s)"
```
Log: docs/fuzz/d9b_der/. Seeds (tools/fuzz_seeds.py, not committed): 6 hand-made elements and
the bCertificate blobs of 6 System32 copies. ft counts only instrumented C code, not the MASM.

### CI defect found and fixed: build.cmd could report OK on a failed build
While the campaign held fuzz_der.exe open, CI's msvc-fuzz relink failed (LNK1104), yet
build.cmd printed "[build] OK". Reproduced: `cmake --build` returned errorlevel -1, and
`if errorlevel 1` is false for negative values. Fix: every check also tests
`if not errorlevel 0`, and a failure exit code is forced to >= 1. Same failure after the fix:
"[build] FAILED (exit 1)", exit 1; a normal build still exits 0. The M1 exit CI log is no
longer available, so I cannot re-check that run for a hidden failure of this kind; its
test counts and fuzz results were read from the test runs themselves.

## Report viewer (2026-12-16)

What: `tools/viewer/report-viewer.html`, one self-contained, read-only HTML page that opens the
JSON reports written by `quantumscan --json-dir`. Opened by double-click; no server, no install.
It shows per file: the exit-class meaning, hashes and DB signer, the scope statement, a map of
the file to scale (sections, overlay, a tick per located evidence item; code-signing-context
evidence drawn apart), findings with their evidence and dimensions, coverage, and the analyses
not performed. Not part of the scanner; it changes nothing in reports or exit codes.
Safety: Content-Security-Policy `default-src 'none'` (no fetch, no images, no external
scripts); every report value goes into the page as text (textContent), never as HTML.

Checked in the built-in browser (served from a scratch folder on 127.0.0.1, since the pane
does not run scripts in local files), report contents built from real reports and passed to
the page's loader, and once through the file input and a drop event:
```
fetch to the same server: blocked by CSP ("violates ... connect-src 'none'")
4 reports loaded; "not json" -> "junk.json: not valid JSON."; schema "other" -> refused
injection report (<img onerror>, <script>, <svg onload> in path, evidence text, algorithm,
  section name): window.PWNED unset, 0 img/script/svg elements, shown as literal text
FAILED report (input null, pe null): "The file was not read, so it has no hash or size.",
  no map, no "null" anywhere
375 px wide: document width 379 == viewport 379 (no sideways overflow)
```
Not checked: the real Windows file dialog itself, and browsers other than the built-in one.

## Mutation check of analyze.c (2026-12-16)

30 one-line mutants of `src/core/analyze.c` (scratch script; each applied, rebuilt, run, then
the file restored; `git diff src` empty afterwards). A mutant counts as caught if test_analyze
fails; otherwise the whole tree is rebuilt and test_cli + test_model run too.

First run, existing tests: 14 of 30 caught. 16 survived. They pointed at untested behavior:
- the table status -> coverage mapping for PARTIAL and MALFORMED tables;
- the whole-string rule: a non-zero byte before, a non-zero byte after, the 2-byte UTF-16 unit;
- the match budget boundary (200,000);
- code-signing context at the first and last byte of a certificate entry;
- IN_PACKED_REGION (packed outcome, matching section);
- BYTE_SCAN coverage when the budget runs out;
- the PACKING coverage reason for each outcome;
- the default FAILED reason "IO_ERROR".

Added to tests/unit/test_analyze.c (12 tests, all pass):
```
coverage_from_expectations  103 table statuses from the hand-written .tables/.pdata/.security
                            files: ABSENT 62, ANALYZED 27, MALFORMED 14 -> expected coverage
security_budget             64 entries: security 1/0 (ANALYZED/NONE), result 1
                            65 entries: security 2/8 (PARTIAL/BUDGET_EXHAUSTED), result 2
whole_string_edges          xRSA, RSAx and UTF-16 "A"+ECDH rejected (3), whole ECDH kept
signing_edges               match at 0x1614 (last byte of entry 0) signing, 0x1615 not;
                            a BYTES pattern on the header itself (0x1600) signing, 0 hypotheses
packed_region               pk_upx_like: match in .s1 IN_PACKED_REGION, in overlay not;
                            PACKING PARTIAL/PACKED_SUSPECTED, pk_opaque PARTIAL/OPAQUE,
                            pk_plain ANALYZED/NONE
match_budget                200000 matches: result 1, byte scan 1/0, rsa evidence 200000
                            200001 matches: result 2, byte scan 2/8, rsa evidence 200000
failed_input                reason "NOT_FOUND" kept, exit class 3; no reason -> "IO_ERROR"
```
Second run, same 30 mutants: 27 caught. The 3 survivors cannot change any output with the
current code:
- `for (alg = 1` -> `= 0`: group 0 is always empty, because the DB loader refuses
  algorithm 0 (sigdb.c).
- packing hit `section < num_sections` -> `<=`: a hit's section is a loop index below
  num_sections or 0xFFFF (pe_packing.c), never num_sections.
- `m->truncated = 1` -> `0` after a hypothesis add returns TOO_LARGE: unreachable.
  qs_analyze uses the default model budget (1,048,576 items per array). It stops at 200,000
  matches and adds at most 2 hypotheses per algorithm, so add_hypothesis cannot fail.

Build note: during the run, full rebuilds failed with LNK1102 "out of memory" and LNK1158
(cvtres could not start). The machine had 595 MB of free commit, used by other open apps, not
by the build. Rebuilding with 2 jobs (`-j 2`, or CMAKE_BUILD_PARALLEL_LEVEL=2 for ci.cmd) fixed
it. The 4 affected mutants were re-run with clean builds; the numbers above are from clean builds.

CI after adding the tests (`CMAKE_BUILD_PARALLEL_LEVEL=2 scripts\ci.cmd`):
```
msvc-debug   100% tests passed out of 21
msvc-release 100% tests passed out of 20
msvc-asan    100% tests passed out of 21
msvc-fuzz    built OK; fuzz smoke: FAILED (all 4 harnesses), CI exit 1
```
The fuzz failures are AddressSanitizer "out of memory" errors, not defects in the code. Three
harnesses failed on allocations of 0x68-0x7EAA bytes at 90-212 MB RSS, and fuzz_pe on a 56 MB
realloc in pe_pdata.c. The machine's free commit was 595 MB, later 75 MB of 28,588 MB, held by
other open applications (none of them started by this work). Each saved input, replayed alone:
fuzz_pe, fuzz_db, fuzz_worker_proto and fuzz_der all exit 0 (the fuzz_pe input takes 4.9 s).
A second smoke run, one harness at a time, failed the same way (ASan out of memory, 260-522 MB
peak RSS). The out-of-memory inputs were moved out of build\msvc-fuzz\smoke\artifacts so they
are not counted again. No fuzz harness or product source changed in this step; the last
passing fuzz smoke is the D9b run above. Fuzz smoke must be re-run when memory is free.

Re-run on 2026-12-17 after other applications were closed (free commit 1,896 MB):
```
msvc-debug 21/21, msvc-release 20/20, msvc-asan 21/21 passed
fuzz_db            exit=0 crashes=0  1,970,152 runs  peak 479 MB
fuzz_worker_proto  exit=0 crashes=0    765,372 runs  peak 434 MB
fuzz_der           exit=0 crashes=0    890,188 runs  peak 417 MB
fuzz_pe            exit=1  ASan out of memory at run 162 (56 MB realloc, pe_pdata.c grow)
fuzz_pe alone, 30 s (free commit 1,881 MB):  exit=0 crashes=0  1,442 runs  peak 581 MB
```
So the fuzz smoke passes when fuzz_pe is not competing for memory. The 4 harnesses run in
parallel need about 1.7-2 GB together, close to all the free commit on this machine.

Where the 56 MB comes from: a section can be larger in memory than in the file, and
qs_pe_read_image returns zeros for that part. A small file can point its exception directory
there, and the pdata parser then keeps up to max_functions (1,048,576) all-zero records, each
MALFORMED (begin >= end). That is the designed budget (pe_pdata.c), so the memory is bounded,
but a 53 KB file can make the parser use about 56 MB. Not changed here; a possible later
tightening is to stop on records that are only zero-fill.

## Corpus rebuilt by the owner (2026-12-16 23:37; checked 2026-12-17)

The owner re-ran `corpus/scripts/build.py`. All 24 manifests changed in one line only: the
sample's sha256. MSVC builds are not byte-reproducible (timestamps in the PE), so the bytes
differ while the layout does not. `python -I corpus/scripts/verify.py build/msvc-debug`:
```
24/24 samples match their manifests (1388 imports by IAT slot, 18 of them by ordinal,
72 section RVAs checked); quantumscan exit code 0
```
All 24 COMPLETE, no findings, as in T12.
