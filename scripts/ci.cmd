@echo off
rem QuantumScan local CI: build + test every testable preset. Stops at the first failure.
rem Then builds the libFuzzer harnesses (msvc-fuzz) and runs each for 30 s on fresh seeds (T10).
setlocal EnableExtensions
set "HERE=%~dp0"
if not defined CTEST_PARALLEL_LEVEL set "CTEST_PARALLEL_LEVEL=3"

for %%p in (msvc-debug msvc-release msvc-asan) do (
  echo ================ %%p ================
  call "%HERE%build.cmd" %%p test
  if errorlevel 1 (
    echo [ci] FAILED in preset %%p 1>&2
    exit /b 1
  )
)
echo ================ msvc-fuzz (smoke) ================
call "%HERE%build.cmd" msvc-fuzz
if errorlevel 1 (
  echo [ci] FAILED building msvc-fuzz 1>&2
  exit /b 1
)
python -I "%HERE%..\tools\fuzz_seeds.py" "%HERE%..\build\msvc-debug" "%HERE%..\build\msvc-fuzz\seeds"
if errorlevel 1 exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File "%HERE%fuzz.ps1" -Seconds 30 -Work smoke
if errorlevel 1 (
  echo [ci] FAILED: fuzz smoke found a crash or a harness failed 1>&2
  exit /b 1
)
echo [ci] ALL PRESETS PASSED
exit /b 0
