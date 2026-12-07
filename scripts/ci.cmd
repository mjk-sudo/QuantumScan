@echo off
rem QuantumScan local CI: build + test every testable preset. Stops at the first failure.
rem Fuzz smoke runs are added in T10; until then this script says so instead of skipping silently.
setlocal EnableExtensions
set "HERE=%~dp0"

for %%p in (msvc-debug msvc-release msvc-asan) do (
  echo ================ %%p ================
  call "%HERE%build.cmd" %%p test
  if errorlevel 1 (
    echo [ci] FAILED in preset %%p 1>&2
    exit /b 1
  )
)
echo [ci] NOTE: fuzz smoke not yet implemented (T10)
echo [ci] ALL PRESETS PASSED
exit /b 0
