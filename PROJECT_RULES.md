# QuantumScan — project rules

Static scanner for quantum-vulnerable public-key crypto in Windows x64 PE files.
Spec: `docs/SPEC.md`. Current milestone: **M1 (not yet approved)**.

## Hard rules
- Never claim more than the evidence proves; scope every claim to its evidence class.
- Never execute, `LoadLibrary`, or image-map an analyzed sample. Treat PE files and the signature DB as hostile.
- Asset classes (implementation / API dependency / key material / certificate / protocol-config) are never merged.
- Outcomes: Supported / Unresolved / Conflicted. Reachability and runtime observation are separate dimensions. "No reference found" ≠ unreachable.
- Failure to analyze is a result; no negative claim without a coverage statement.
- Strength is ordinal; no probabilities or composite scores.
- No constants, OIDs or encodings from memory: cite a primary source or mark TODO-VERIFY.
- Never fabricate test output or benchmark numbers. Show real output.
- Do only the approved milestone. Do not install anything without asking.

## Toolchain
- VS 2022 Community 17.14, MSVC 14.44 (cl 19.44, ml64 14.44), Windows SDK 10.0.26100, CMake 4.4.3, Ninja 1.13.2, Python 3.14, git 2.52.
- MSVC tools are NOT on PATH: run builds from a vcvars64 environment.
- WARNING: `link` on PATH is a BusyBox shim (scoop). Always use MSVC's link.exe via vcvars64 / CMake.
- Irvine library at `"E:\Irvine (1)\irvine"` (always quote). Reference only; never linked into the engine.

## MASM rules
- ml64 only, no CRT. `PROC FRAME` with correct unwind directives; preserve non-volatiles and XMM6–XMM15; `vzeroupper` before returning from AVX code; 16-byte stack alignment at calls.
- Each MASM routine has a C scalar twin behind the same ABI; product works C-only.
- AVX2 only if OSXSAVE + XCR0[1,2] + CPUID.7 AVX2.

## Build and test (planned; commands become valid once M1 scaffolding lands)
```
cmd /c "\"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat\" && cmake --preset msvc-debug && cmake --build --preset msvc-debug && ctest --preset msvc-debug"
```
Presets: `msvc-debug`, `msvc-release`, `msvc-asan`, `msvc-fuzz`.
