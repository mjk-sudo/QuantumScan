# QuantumScan — project rules

Static scanner for quantum-vulnerable public-key crypto in Windows x64 PE files.
Spec: `docs/SPEC.md` (v0.2). Plan: `docs/M1_PLAN.md`. Current milestone: **M1 done (T0-T12, exit check 2026-12-09: `docs/M1_REPORT.md`)**. After M1: DER walker (D9b/D14: `src/core/der_header.asm`, `qs-pedump --der`). Since 2026-12-17 work past M1 is owner-approved (SPEC D15; log: `docs/m2_log.md`): bare OID values (D16), pdata zero-fill skip, MASM first-byte filter (scanner 12.8 -> 331 MB/s, measured with `qs-bench-scan`). CycloneDX 1.6 CBOM output (D17: `--cbom-dir`, `tools/validate_cbom.py`, schemas in `schemas/cyclonedx-1.6.2`). Curve25519 field constants (D18, `tools/c25519_constants.py`): libsodium now detected as CURVE25519_UNSPECIFIED. Input broker (D19): controller opens the input, worker gets only a read-only handle. M3 (D20/D21, log `docs/m3_log.md`): MASM x86-64 decoder `src/decode/x86_decode.asm` + C twin, table `src/decode/x86_tables.c` GENERATED from Zydis 4.1.1 by `scripts\x86tables.cmd ZYDIS_SRC ZYCORE_SRC` (never hand-edit; Zydis sources in E:\QuantumScan-downloads); cross-check `scripts\x86xcheck.cmd ZYDIS_SRC ZYCORE_SRC [--vectors tests\data\x86_vectors.txt] FILE|@list`; recursive descent + MSVC switch jump tables (D22; `qs-pedump --code FILE` lists tables and references) + references `src/core/code.c` give per-finding reachability; `tools/check_refs.py` (ctest test_refs) re-derives every reference and immediate from raw bytes. X25519 vs Ed25519 (D23): decoder reports immediates (table bit E_NOIMM from Zydis), DB kind `imm` (121665/121666, RFC 7748) matched on decoded code only -> CODE_IMMEDIATE evidence; Ed25519 dom2 prefix (RFC 8032) as `hex`. Call graph (D24): `src/core/callgraph.c`, `--call-graph` adds a top-level `call_graph` to reports; `tools/check_callgraph.py REPORTS SAMPLES MAPS` checks it against the corpus MAP files. Exposure paths (D25): `call_graph.exposure_paths`, shortest entry-to-sink call path per finding (sinks built in `write_call_graph`, analyze.c). Dependency map (D26): `--dep-map FILE`, `src/core/depmap.c`, checked by `tools/check_depmap.py MAP REPORT_DIR`. Heatmap (D27): top-level `heatmap` in every report of a read file, `src/core/heatmap.c`, checked by `tools/check_heatmap.py REPORT_DIR`; drawn in `tools/viewer/report-viewer.html`. Change impact (D28): `quantumscan --compare OLD.json NEW.json [--out FILE]`, `src/core/impact.c`; exposure compared through `exposure_paths[].reached_from`. Unpacking: static UPX (D38, `src/pe/upx.c`, `tools/check_upx.py`), emulation (D39, `src/emu/`, `qs-pedump --emulate`, `scripts\emucheck.cmd` against the real CPU). Viva: `docs/VIVA_NOTES.md`, `scripts/demo.ps1`. Corpus downloads live in E:\QuantumScan-downloads (outside the repo).

## Hard rules
- Never claim more than the evidence proves; scope every claim to its evidence class.
- Never execute, `LoadLibrary`, or image-map an analyzed sample. Treat PE files, the signature DB and worker output as hostile.
- Asset classes (implementation / API dependency / key material / certificate / protocol-config) are never merged.
- Outcomes: Supported / Unresolved / Conflicted. Reachability and runtime observation are separate dimensions. "No reference found" ≠ unreachable.
- Failure to analyze is a result; no negative claim without a coverage statement.
- Strength is ordinal; no probabilities or composite scores.
- **Reports never contain key bytes**: location, type, size, SHA-256 of DER only. Never log candidate secret content.
- No constants, OIDs or encodings from memory: cite a primary source or mark TODO-VERIFY.
- Never fabricate test output or benchmark numbers. Show real output.
- Do only the approved milestone. **Ask before any download or install.**

## Exit-code contract (CLI)
0 = analysis complete, no SUPPORTED findings in scope (coverage still printed; never means "no crypto") ·
1 = findings · 2 = partial/incomplete analysis · 3 = analysis failed or unsupported · 64+ = usage/config errors.
Multiple inputs: 64+ > 3 > 2 > 1 > 0.

## Git
- Repo lives at `E:\QuantumScan` (never under OneDrive). `build/` and corpus binaries are gitignored.
- Commit small and often. Never commit private keys (dev keys live outside the repo, named `*-DEV-ONLY*`).
- Corpus binaries and malware-like samples never go in git; commit manifests and build scripts only.

## Toolchain
- VS 2022 Community 17.14, MSVC 14.44 (cl 19.44, ml64 14.44), Windows SDK 10.0.26100, CMake 4.4.3, Ninja 1.13.2, Python 3.14, git 2.52.
- MSVC tools are NOT on PATH: always build through `scripts\build.cmd` (it calls vcvars64).
- WARNING: `link` on PATH is a BusyBox shim (scoop). Always use MSVC's link.exe via vcvars64 / CMake.
- Irvine library at `"E:\Irvine (1)\irvine"` (always quote). Reference only; never linked into the engine.

## MASM rules
- ml64 only, no CRT. `PROC FRAME` with correct unwind directives; preserve non-volatiles and XMM6–XMM15; `vzeroupper` before returning from AVX code; 16-byte stack alignment at calls.
- Each MASM routine has a C scalar twin behind the same ABI; product works C-only.
- AVX2 only if max CPUID leaf ≥ 7, OSXSAVE, AVX, XCR0[1,2] and CPUID.7 AVX2 (bit positions verified against Intel SDM).

## Build and test
```
scripts\build.cmd msvc-debug                 :: configure + build
scripts\build.cmd msvc-debug test            :: configure + build + ctest
scripts\build.cmd msvc-debug test "-DQS_X=ON" :: extra -D args MUST be quoted (cmd splits at '=')
scripts\ci.cmd                               :: debug + release + asan, build + test
```
- Presets: `msvc-debug`, `msvc-release` (RelWithDebInfo), `msvc-asan`, `msvc-fuzz` (libFuzzer + ASan harnesses only; run with `scripts\fuzz.ps1`).
- build.cmd exit codes: 0 ok, 64 usage, 70 VS not found, 71 wrong link.exe, 72 wrong cl.exe, otherwise the failing step's code.
- `-D` options are cached per preset. If you pass `"-DQS_SELFTEST_FAIL=ON"`, reset it with `"-DQS_SELFTEST_FAIL=OFF"`.
- New unit test: add `tests/unit/test_<name>.c` ending in `QS_TEST_MAIN(QS_T(fn), ...)` and register it with `qs_add_unit_test` in CMakeLists.txt.
- Scanner benchmark: `build\msvc-release\qs-bench-scan.exe DB PUBFILE SIGNER [--reps N] FILE...` (Release build; DB from the Debug build dir; checks kernels give identical matches).
- Build with `CMAKE_BUILD_PARALLEL_LEVEL=2` when memory is short (LNK1102 / ASan out-of-memory seen with ~600 MB free).
- CI gate (D40): `docs/CI.md`; SARIF is checked by `tools/validate_sarif.py`; unit test `test_gate`, fuzzer `fuzz_gate`.
- Report viewer: `tools/viewer/report-viewer.html` (offline; CSP blocks all network; insert report values with textContent only, never innerHTML).
- PE test corpus: `tools/make_test_pe.py` runs at build time into `build/<preset>/testdata/pe`. Expectations are hand-written there; never derive them from the parser's output.
- PE parser oracle: `python -I tools\xcheck_dumpbin.py --pedump build\msvc-debug\qs-pedump.exe --dumpbin <MSVC bin>\dumpbin.exe FILE...` (dumpbin crashes on some NumberOfRvaAndSizes edge cases; those are reported as NO-ORACLE).
- Tables oracle: same arguments with `tools\xcheck_tables_dumpbin.py` (uses `qs-pedump --tables`). Run it on *copies* of system DLLs, never on files in place of use. Totals in its summary line are computed by the script; quote them, don't add them up by hand.
- Flags: `/W4 /WX /sdl /guard:cf /Brepro`; link `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF`. ASan builds drop `/guard:cf` and `/RTC1`.
