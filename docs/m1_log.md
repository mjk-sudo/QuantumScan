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