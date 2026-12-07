# QuantumScan — project rules

Static scanner for quantum-vulnerable public-key crypto in Windows x64 PE files.
Spec: `docs/SPEC.md` (v0.2). Plan: `docs/M1_PLAN.md`. Current milestone: **M1 (spec approved; plan awaiting approval)**.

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

## Build and test (valid once M1 scaffolding lands)
```
scripts\build.cmd msvc-debug          :: configure + build
scripts\build.cmd msvc-debug test     :: configure + build + ctest
```
Presets: `msvc-debug`, `msvc-release`, `msvc-asan`, `msvc-fuzz`.
