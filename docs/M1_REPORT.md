# QuantumScan: M1 milestone report (2026-12-09)

QuantumScan is a static scanner for Windows x64 PE files. It lists evidence of
quantum-vulnerable public-key cryptography (RSA, DH, DSA, ECDH, ECDSA) and states
exactly what it did and did not analyze. It never runs the file it scans.

Everything in this report comes from commands run on 2026-12-09 at commit `6c607a6`
plus this report's own commit. Raw output is quoted where it matters. The per-task
details are in `docs/m1_log.md`.

## 1. M1 exit check

| Criterion (docs/M1_PLAN.md) | Status | Evidence |
|---|---|---|
| `scripts\ci.cmd` green on msvc-debug and msvc-asan | **Met** | Fresh run: msvc-debug 20/20, msvc-release 19/19, msvc-asan 20/20, fuzz smoke 3 × 30 s with 0 crashes; `[ci] ALL PRESETS PASSED`, exit 0 (§3.1) |
| Guard-page suite clean | **Met** | `test_guardpage` passes 4/4 in all three presets. Inputs placed flush against `PAGE_NOACCESS` pages are also used by 7 other suites (PE parser, tables, .pdata, strings, scanner, MASM kernels, packing) |
| Each fuzz harness ≥ 30 min, zero crashes, logs committed | **Met** | 1801 s each, 0 crashes. Logs in `docs/fuzz/m1_campaign/` (§3.3). The one crash found earlier, in a smoke run, was fixed and has regression tests |
| Controlled corpus analyzed; structural evidence matches manifests; failed/packed/unsupported reported as such | **Met** (with a scope limit) | 24/24 samples match the linker MAP ground truth (§3.4). All 24 are COMPLETE: none was failed, packed or unsupported. The M1 DB found no crypto in them; see §4 |
| No sample ever executed | **Met** | Samples are only read (§3.5). The release worker imports none of CreateProcess\*, LoadLibrary\*, ShellExecute\*, WinExec, CreateFileMapping\*, MapViewOfFile\*. The debug worker imports only the debug CRT's `__vcrt_LoadLibraryExW`, and no project code calls a loader |
| Every evidence item traceable | **Met** | 44 reports, 551 evidence items, 36 findings, 0 untraceable (§3.6) |
| SPEC.md, PROJECT_RULES.md, sources.md, m1_log.md updated | **Met** | Updated in this commit |
| Milestone report | **Met** | This file |

Decided by the owner after the exit check: every DB signature must verify (SPEC D12), and
30 min of fuzzing per harness is enough for M1 (SPEC D13). Nothing is left open for M1.

## 2. What was built

| Part | Language | What it does |
|---|---|---|
| `quantumscan.exe` (controller) | C | Command line, exit codes, sandbox setup. Treats the worker's report as hostile input |
| `qs-worker.exe` (worker) | C + MASM | Reads one file into a private buffer and runs the analysis pipeline. Returns one framed JSON report |
| PE parser (`src/pe`) | C | Headers, sections, imports (incl. delay and bound), exports, API sets, .pdata/UNWIND_INFO v1 and v2, certificate table, overlay, packing indicators |
| Byte-pattern scanner | **MASM x64** (`src/scan/scan_seg.asm`, 172 lines) + C twin | Multi-pattern search over a segment. Resumable, with a work budget |
| Byte histogram (entropy input) | **MASM x64** (`src/core/histogram.asm`, 61 lines) + C twin | Counts the 256 byte values |
| Text-run finder (strings) | **MASM x64** (`src/core/textrun.asm`, 99 lines) + C twin | Next printable ASCII run |
| Evidence model and report | C | Evidence, findings, coverage. Canonical JSON with a schema |
| Signed signature DB | C + CNG | ECDSA P-384 container with expiry and rollback checks. `qsdb-tool` builds, signs, verifies and inspects it. The M1 DB has 26 entries, each with a citation |
| Fuzz harnesses | C | `fuzz_pe`, `fuzz_db`, `fuzz_worker_proto` (libFuzzer + ASan) |
| Corpus tooling | Python | Verified downloads, library builds, MAP ground truth, comparison |

Size (files in git): 332 lines of MASM in 3 files, 9,690 lines of C in 57 files,
2,167 lines of headers in 28 files, and 2,613 lines of Python in 15 files.

Each MASM routine sits behind the same C ABI as its C twin. Tests check that both
give identical results, and the report records which one ran
(`scanner scalar-masm`). The product can run on the C twins alone.

### The sandbox (T11)

For each input file, the controller starts the worker:
- created suspended, with a restricted token and at low integrity;
- inside a Job Object that limits memory and CPU time, allows one active process,
  kills on close, kills on unhandled exceptions, and restricts UI;
- with an explicit handle list;
- with a wall-clock timeout, after which the whole job is terminated.

A crash, hang, garbage output or memory-limit hit in the worker makes that file
`FAILED`, with exit code 3. It never produces an empty or clean result.

## 3. Tested (real output)

### 3.1 CI: `scripts\ci.cmd`, full run, 2026-12-09
```
msvc-debug    100% tests passed out of 20
msvc-release  100% tests passed out of 19      (no dev DB in release, so test_cli is not built)
msvc-asan     100% tests passed out of 20
fuzz_pe           exit=0 crashes=0 last: #1716     DONE ft: 3555
fuzz_db           exit=0 crashes=0 last: #519886   DONE ft: 244
fuzz_worker_proto exit=0 crashes=0 last: #323178   DONE ft: 1133
[ci] ALL PRESETS PASSED
CI_EXIT=0
```
Test suites: test_harness, test_version, test_bytes, test_hash, test_input,
test_guardpage, test_pe_constants, test_pe, test_pe_tables, test_pe_pdata,
test_strings, test_scan, test_kernels, test_sigdb, test_jsonv, test_analyze,
test_pe_packing, test_model, test_report_schema, test_cli.

`test_cli` runs 42 checks end to end:
- the exit-code matrix;
- MASM and C reports identical;
- 8 injected worker faults (crash, hang, garbage, missing frame, oversized frame,
  trailing bytes, lying exit class, out of memory), each giving FAILED and exit 3;
- sandbox probes (a child process is blocked, a write to a medium-integrity
  directory is blocked), plus a control probe proving the probes really run;
- a missing, tampered or rolled-back DB gives 65; usage errors give 64.

### 3.2 Independent oracles
- **PE parser:** checked against `dumpbin` on copies of 20 System32 binaries
  (T3 to T5).
- **UNWIND_INFO v2:** decoded as observed from dumpbin's behaviour, and labelled
  tool-derived (D8).
- **Mutation testing:** 35 mutants of `pe_pdata.c`, `pe_security.c` and `strings.c`
  (T5). Results are in m1_log.

### 3.3 Fuzzing (1800 s per harness, libFuzzer + ASan)
```
fuzz_pe             172,775 execs     95/s   ft 2798 -> 4999   0 crashes   "Done 172775 runs in 1801 second(s)"
fuzz_db         108,207,796 execs  60082/s   ft  244 ->  250   0 crashes   "Done 108207796 runs in 1801 second(s)"
fuzz_worker_proto 46,384,126 execs 25754/s   ft 1104 -> 1227   0 crashes   "Done 46384126 runs in 1801 second(s)"
```
The campaign was run once. Fuzzing found one real bug before that, in a smoke run:
- **Bug:** the strict JSON reader refused integers from 18446744073709551610 up to
  the u64 maximum. A PE with ImageBase = 2^64−1 would therefore have been reported
  as FAILED.
- **Fix:** an exact overflow bound.
- **Regression tests:** in `test_jsonv` and `test_analyze`. Both fail before the
  fix and pass after.

### 3.4 Controlled corpus (T12)
```
24/24 samples match their manifests (1388 imports by IAT slot, 18 of them by ordinal,
72 section RVAs checked); quantumscan exit code 0
```
(Re-run on 2026-12-09 against the CI-built binaries.)

The corpus:
- **Libraries:** mbedTLS 3.6.8, libsodium 1.0.22 and wolfSSL 5.9.4. Each download
  was verified by published SHA-256 or by minisign signature.
- **Programs:** 2 drivers per library plus 2 crypto-free negative controls, each
  built at /Od, /O1 and /O2. All are static executables.

The ground truth comes only from MSVC MAP files, never from the scanner. It covers
the image base, entry RVA, section RVAs, imports by IAT slot, and the driver's
marker string.

### 3.5 Real files: copies of 20 System32 binaries (read as data)
All 20 COMPLETE. Exit code 1, because at least one file has a SUPPORTED finding.
```
bcrypt, bcryptprimitives, crypt32, ncrypt, ncryptsslp, schannel   SUPPORTED: ECDH, ECDSA (API_DEPENDENCY)
cryptsp, rsaenh                                                     UNRESOLVED only
combase, kernel32, kernelbase, ntdll, oleaut32, shell32, user32,    0 findings; their 30 OID matches
  winhttp, ws2_32                                                   lie in the Authenticode table and are
                                                                    kept as CODE_SIGNING_CONTEXT evidence only
cmd.exe, notepad.exe, dpapi                                         0 evidence (no embedded signature)
```
"SUPPORTED API_DEPENDENCY" means the file contains at least one CNG
algorithm-identifier string of MODERATE strength (for example `ECDH_P256`,
UTF-16). It does not mean the code is shown to call that algorithm. Reachability
is reported as `NO_REFERENCE_FOUND` because it was not analyzed. That is not a
claim that the code is unreachable.

**Never executed (checked 2026-12-09 with `qs-pedump --tables`):**
- Release `qs-worker.exe` imports none of CreateProcess\*, LoadLibrary\*,
  ShellExecute\*, WinExec, CreateFileMapping\*, MapViewOfFile\*.
- Debug `qs-worker.exe` imports `VCRUNTIME140D.dll!__vcrt_LoadLibraryExW`, which
  the debug C runtime brings in, and nothing else from that list.
- `src/` and `include/` call no loader or mapping API. The only CreateProcess
  calls are:
  - the controller starting the worker (`CreateProcessAsUserW`);
  - the sandbox probe in `qs-worker-faulty.exe`. That probe is compiled only under
    `QS_WORKER_FAULTS`, so the real worker does not contain it.

*Correction:* the T12 log entry said the debug worker imports no `LoadLibrary*`.
That is wrong for the CRT import above, and the entry has been corrected.

### 3.6 Traceability check
Run on all 44 reports (20 System32 copies + 24 corpus samples):
```
reports 44 evidence 551 findings 36 results {'COMPLETE': 44}
kinds {'STRING_UTF16': 68, 'BYTE_PATTERN': 481, 'PACKING_INDICATOR': 2}
untraceable 0
```
Each report carries:
- the tool version;
- the DB version, SHA-256 and signer;
- the input SHA-256 and size;
- a rule id and version on every evidence item and every finding.

Every finding lists evidence ids, and every listed id exists. String and pattern
evidence also gives a file offset, RVA and section. The 2 packing indicators
(ntdll `FEW_IMPORTS value=0`, schannel `TLS_CALLBACKS value=2`) describe the whole
file, so they carry a rule id and value but no byte location.

## 4. What M1 does **not** detect: read this before the demo

- **The M1 DB covers only two kinds of identifier:**
  - Windows CNG algorithm-identifier strings;
  - complete DER-encoded OIDs, with tag and length.
- **No crypto was found in the corpus.** The three libraries carry their crypto
  inside the program, and the M1 DB finds none of it: all 24 corpus samples end
  with exit 0. Checked on the /O2 builds:
  - mbedTLS and wolfSSL contain the rsaEncryption OID bytes, but without the DER
    tag and length, so the M1 patterns do not match them.
  - libsodium contains neither kind of identifier.
- **Exit 0 means only** "complete, and no SUPPORTED finding in scope". It never
  means "no crypto".
- **The next step is M2:** OID content with context, algorithm constants, and code
  references.
- **No detection metrics are quoted.** Classification is M2 work, and
  the 24 builds count as at most 8 independent programs (6 drivers and 2 negative
  controls, each built 3 ways; SPEC §10, D4), far below n = 30.

## 5. Not done in M1

- **DER walker in MASM** (named in D9): not started. The MASM work in M1 is the
  scanner, the histogram and the text-run finder.
- **AVX2 / SSE4.2 kernels:** not implemented. Only scalar MASM and C run, and the
  CPUID bit positions are still TODO-VERIFY (SPEC §6.1).
- **Mutation testing of `analyze.c`:** not done at the exit; done afterwards (§8).
- **Corpus gaps:**
  - DLL builds of the corpus: not done.
  - OpenSSL: not built (it needs Perl and NASM, which are not approved).
  - Packed samples (for example UPX): none. The packing thresholds are untuned
    (TODO-VERIFY).
- **ARM64EC / ARM64X:**
  - Hybrid images are refused conservatively (`UNSUPPORTED(HYBRID)`).
  - The meaning of the hybrid field is unverified, and there is no real test image.
- **Python oracle venv (pefile, lief):** not created. dumpbin and the MSVC MAP
  files served as the oracles instead.
- **Release signing key:** none. Release builds refuse every DB with exit 65 (by
  design), so the working demo uses the debug build and its DEV-ONLY key.
- **Fuzz seed corpora:** generated from build outputs by `tools/fuzz_seeds.py`
  instead of checked in (SPEC D11). The fixed crash reproducer is not committed;
  its regression tests are.

## 6. Limitations

- **What a finding means:**
  - SUPPORTED is a hypothesis about an **API dependency** from strings in the file.
    It is not proof that the code uses the algorithm.
  - Reachability and runtime use are not analyzed.
  - R1002 OID findings are always UNRESOLVED in M1.
- **Coverage:**
  - Strings are ASCII and UTF-16LE printable characters only.
  - .NET IL, instruction decoding and the DER key walk are not performed. Every
    report lists these under `not_performed`.
- **DB signature:** it uses ECDSA P-384, which is itself quantum-vulnerable. This
  is accepted for a short-lived, expiring authenticity check (SPEC §7). The format
  keeps room for ML-DSA.
- **Speed:** `fuzz_pe` runs at about 95 executions per second, because each input
  is analyzed twice (MASM and C). Product runs are not benchmarked, and no speed
  numbers are claimed.

## 7. How to reproduce
```
scripts\ci.cmd                                                     :: build + all tests + fuzz smoke
build\msvc-debug\quantumscan.exe <file.exe|file.dll> ...           :: scan (exit code per SPEC §3.2)
build\msvc-debug\quantumscan.exe --json-dir <dir> <files>          :: also write per-file JSON reports
build\msvc-debug\quantumscan.exe --cbom-dir <dir> <files>          :: CycloneDX 1.6 CBOM per file (after M1, SPEC D17)
python -I tools\validate_cbom.py schemas\cyclonedx-1.6.2 <dir>     :: check CBOMs against the official schema
start tools\viewer\report-viewer.html                              :: view those reports (offline, read-only)
python -I corpus\scripts\verify.py build\msvc-debug                :: corpus vs MAP ground truth
powershell -File scripts\fuzz.ps1 -Seconds 1800                    :: fuzz campaign
```

## 8. Addendum after the M1 exit (2026-12-16): DER walker in MASM

The item "DER walker in MASM: not started" in §5 is now done (D9b, SPEC D14; details and real
output in `docs/m1_log.md`, section D9b):
- `src/core/der_header.asm`: decodes one DER Tag-Length-Value header, with a C twin.
- `src/core/der.c`: walks a whole DER structure on top of it; `qs-pedump --der OFFSET FILE`
  prints the tree. It decodes the real Authenticode signatures of 4 System32 copies completely
  (about 1,260 elements each, 33 levels deep).
- Tests: test_der 7/7; asm == C on every 1-3 byte input (67,305,984 cases); 8/8 mutants of the
  assembly caught; fuzz_der 30 min (28,148,747 inputs), 0 crashes.
- Assembly is now 4 routines, 494 lines: about 9% of the product source in `src/` (5,644 lines).

Not changed: the scanner's findings do not use the walker yet (M2). DER rules that only
ITU-T X.690 states are TODO-VERIFY; the walker refuses or flags those cases instead.

Also found and fixed: `scripts\build.cmd` could print "[build] OK" after a failed build,
because `cmake --build` can return -1 and `if errorlevel 1` misses negative codes.

Also added after the exit: `tools/viewer/report-viewer.html`, an offline, read-only page that
shows the JSON reports (findings, evidence, a map of where the evidence is in the file,
coverage). It is a viewer only; the scanner stays a command-line program.

Also done after the exit: mutation testing of `src/core/analyze.c` (details in `docs/m1_log.md`).
30 one-line mutants: the existing tests caught 14. Seven new tests in test_analyze (12/12 pass)
now catch 27. The other 3 cannot change any output with the current code, so no test can catch
them: the algorithm loop starting at 0 (the DB loader refuses algorithm 0), a packing-hit
section bound (hits are a section index or 0xFFFF, never `num_sections`), and the hypothesis
truncation flag (the model's per-array budget, 1,048,576, is never reached under the 200,000
match limit).
CI after this change: debug 21/21, release 20/20, asan 21/21. The fuzz smoke step failed
with AddressSanitizer out-of-memory errors because the machine had almost no free memory
(75 MB free commit); the saved inputs replay cleanly. Re-run on 2026-12-17 with apps closed:
all unit tests pass; fuzz_db, fuzz_worker_proto and fuzz_der pass; fuzz_pe ran out of memory
while all 4 ran together and passed alone (30 s, 1,442 runs, 0 crashes).
