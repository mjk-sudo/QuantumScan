# QuantumScan

A static scanner that finds **quantum-vulnerable public-key cryptography** (RSA, DH, DSA,
ECDH, ECDSA, X25519, Ed25519) in Windows programs and DLLs (64-bit, 32-bit and .NET). It never runs the files it
scans: each file is read by a sandboxed worker process and every report is checked again by
the main program.

![A QuantumScan report of the Windows file ci.dll](docs/images/report.png)

It is a development preview: read [docs/ACCURACY.md](docs/ACCURACY.md) for what it finds and what it misses.
It started as a project for a COAL (Computer Organization and Assembly Language) course. Its core
routines are written in **MASM x64** (1,118 lines in 5 files), each with a C twin that the
tests compare it against:

| Routine | File | What it does |
|---|---|---|
| Byte scanner | `src/scan/scan_seg.asm` | finds signature patterns; a 256-bit first-byte filter (`bt`) |
| Histogram | `src/core/histogram.asm` | byte counts for entropy (packing detection) |
| Text runs | `src/core/textrun.asm` | ASCII / UTF-16 string runs |
| DER header | `src/core/der_header.asm` | one tag-length-value header of a certificate |
| x86-64 decoder | `src/decode/x86_decode.asm` | instruction length, branches, RIP-relative operands, immediates |

## Build

Needs Visual Studio 2022 (C and MASM) and CMake. Run this from a normal command prompt; the
script sets up the Visual Studio environment itself:

```
scripts\build.cmd msvc-debug
```

Use the **Debug** build for scanning: the signature DB is signed with a development key that
only Debug builds trust. Release builds refuse it on purpose; for a zip that runs on any 64-bit
Windows 10/11 PC, see [docs/RELEASE.md](docs/RELEASE.md) (`scripts\package.ps1`).

## Use

```
cd build\msvc-debug
quantumscan.exe --db m1.qsdb C:\Windows\System32\bcrypt.dll
```

| Option | Adds |
|---|---|
| `--report-dir DIR` | everything in one folder: JSON, CBOM, dependency map and `report.html` (no Python needed) |
| `--no-archives` | do not look inside archives (.zip, .jar, .whl, .nupkg, .msix, .msi, .cab, .tar, .tar.gz, ...) |
| `--recurse` | a folder argument stands for every program file below it (`.exe`, `.dll`, `.sys`, `.pyd`, `.node`, `.ocx`, `.cpl`, `.scr`, `.drv`, `.ax`, `.acm`, `.efi`, `.com`) |
| `--html FILE` | only the self-contained HTML page |
| `--cbom FILE` | one CycloneDX 1.6 CBOM for the whole scan (`--report-dir` writes it as `cbom-all.cdx.json`) |
| `--verbose` | the evidence of every file, also for more than 20 files (otherwise one line per file and a table) |
| `--jobs N` | files analysed at the same time (default: from CPU count and free memory); same output for any N |
| `--json-dir DIR` / `--jsonl` | a JSON report per file (always with a coverage **heatmap**) |
| `--cbom-dir DIR` | a CycloneDX 1.6 CBOM per file |
| `--call-graph` | the interprocedural call graph and **exposure paths** (entry point to crypto code) |
| `--dep-map FILE` | the **cross-module** map: which imports lead to crypto in the other scanned DLLs, and the **dependency chains** through further DLLs (printed in the terminal too) |
| `--policy FILE` `--baseline FILE` | build check: exit 4 when a finding is neither allowed nor known ([docs/CI.md](docs/CI.md)) |
| `--write-baseline FILE` | records the findings accepted today |
| `--sarif FILE` | all findings as SARIF 2.1.0 |
| `--inventory FOLDER...` `--csv FILE` `--html FILE` `--out FILE` | merge the saved reports of several computers ([docs/INVENTORY.md](docs/INVENTORY.md)) |
| `--heatmap` | prints the **coverage heatmap** of each file in the terminal |
| `--impl masm\|c` | the MASM routines (default) or their C twins: same results |

Every report also carries a **post-quantum assessment** of each finding, printed in the
terminal too: what breaks it (Shor), the curve and its classical strength where the evidence
names one, the NIST IR 8547 dates (deprecated after 2030, disallowed after 2035), whether
"harvest now, decrypt later" applies, and the NIST replacement (ML-KEM-768, ML-DSA, SLH-DSA).
Each statement cites its standard; nothing is a score. Runtime behaviour is not tested by design:
QuantumScan never runs a scanned file.

Compare two builds of a program (**change impact**):

```
quantumscan.exe --compare old\report.json new\report.json --out impact.json
```

**All outputs in one folder, plus one HTML page** (opens when done):

```
powershell -ExecutionPolicy Bypass -File scripts\report.ps1 C:\Windows\System32\certutil.exe C:\Windows\System32\crypt32.dll
powershell -ExecutionPolicy Bypass -File scripts\report.ps1 "C:\Program Files\SomeApp" -Recurse
```

A folder stands for its program files. The HTML page has an **overview**
(which file holds which algorithm, files per algorithm, the NIST timeline), a post-quantum
assessment per file, and the dependency map drawn as an **import graph**. Hover any mark for
its numbers; each chart has a table with the same data.

It writes `report.html`, `console.txt`, `json\`, `cbom\` and `dependency-map.json` to
`E:\QuantumScan-reports\<date-time>\` (or `-Out DIR`). Reports can also be opened in
`tools\viewer\report-viewer.html`.

Exit codes: 0 complete, no SUPPORTED finding (this is **not** "no crypto"); 1 SUPPORTED
finding; 2 partial; 3 failed or not a PE; 64 usage; 65 signature DB refused. `--compare`:
0 nothing changed, 1 something changed, 3 invalid report.

## Demo and tests

```
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Pause
scripts\ci.cmd
```

The demo runs 13 steps on real files. `ci.cmd` builds Debug, Release and ASan, runs all unit,
command-line and schema tests in each, and runs every fuzzer for 30 seconds.

## Documents

- `docs/USER_GUIDE.md`: how to use the scanner and read a report; `CHANGELOG.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.txt`
- `docs/ACCURACY.md`: how accurate it is, how that was measured, and where it fails
- `docs/VIVA_NOTES.md`: the assembly routines explained, and likely questions
- `docs/SPEC.md`: the specification and decision log
- `docs/M1_REPORT.md`: milestone 1 report; `docs/m2_log.md`, `docs/m3_log.md`: later work, with measured results

## Accuracy

Measured with `tools/accuracy_survey.py` on installed software kept out of rule writing (16,530 files):
56 of 56 known (file, algorithm) pairs found, no finding in 1,207 files without crypto. How the truth was
made, and what it does not cover, is in `docs/m3_log.md` ("Phase 2").

## Limits

Static analysis only. Calls through function pointers are counted, not followed. Data flow is followed only
for the arguments of eight Windows crypto functions: back through jumps and into direct callers (then the report says
"followed": the value is passed on some path). A value that comes from a handle, a variable or an indirect call is
reported as not determined. For .NET files the calls of every
method to public-key types are read, with a key size if it is a constant right at the call; values from variables and
most crypto written in .NET itself are not followed. BouncyCastle is recognised, as a library, in callers and copied into a program. Key sizes are reported for RSA, elliptic-curve (P-256, P-384,
P-521, secp256k1, Brainpool P256 to P512), DSA and DH keys and certificates stored in the file, and for Ed25519/X25519 keys in PEM text; not for keys on
other curves or keys made or loaded at run time. Encrypted private keys and PKCS#12 key stores are noted, without algorithm and size. ML-KEM, ML-DSA and SLH-DSA are reported as present,
which does not show that the program uses them. Imports by ordinal and functions looked up at run time are not named. A finding means the evidence is present in the file, not that the
program uses that algorithm at run time.

If names and constants are encrypted, a report can still note "big-number multiplication code": RSA, DH and
elliptic-curve code has this shape, but so do Poly1305, Argon2 and big-integer libraries, so it is a note and
never a finding.

Files packed with UPX are unpacked in memory without running them (NRV2B, NRV2D, NRV2E and LZMA; 32- and 64-bit,
also with renamed sections), and the original program is analysed. The report then has an `unpacked` entry, and all
offsets are in the unpacked image. A UPX file that was damaged or altered so that its checksums fail is reported as
PARTIAL with the reason.

For other packed files the scanner interprets the start-up code in software (it never runs on the PC) until the
program has unpacked itself, and analyses the result. This is always reported as PARTIAL. It works for stubs that
only need the usual loader functions. Tried on 267 files of 24 packers: most ASPack, FSG, MEW, MPRESS, NSPack, Neolite,
PECompact, PEtite, RLPack, WinUpack and similar files open; Alienyze, Molebox, TELock, Themida, VMProtect,
Yoda-Protector and other stubs that detect an emulator or carry a whole virtual file system do not
(numbers in `docs/m3_log.md`).

## Licence

Apache License 2.0, see [LICENSE.txt](LICENSE.txt). Parts by others are listed in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
