@echo off
rem Builds qs-x86xcheck (needs Zydis, see scripts\x86tables.cmd) and runs it on the given files.
rem   scripts\x86xcheck.cmd ZYDIS_SRC_DIR ZYCORE_SRC_DIR [--vectors OUT] FILE...
setlocal EnableExtensions
rem save the repo root now: SHIFT below also shifts %0, so %~dp0 would change
set "ROOT=%~dp0.."
if "%~3"=="" (
  echo usage: scripts\x86xcheck.cmd ZYDIS_SRC_DIR ZYCORE_SRC_DIR [--vectors OUT] FILE... 1>&2
  exit /b 64
)
call "%~dp0vsenv.cmd" || exit /b 70
pushd "%~dp0.."
cmake -S . -B build\msvc-zydis -G Ninja -DCMAKE_C_COMPILER=cl -DCMAKE_BUILD_TYPE=Release "-DQS_ZYDIS_SRC=%~1" "-DQS_ZYCORE_SRC=%~2"
if errorlevel 1 goto :fail
cmake --build build\msvc-zydis --target qs-x86xcheck
if errorlevel 1 goto :fail
popd
shift
shift
set "ARGS="
:collect
if "%~1"=="" goto :run
set ARGS=%ARGS% "%~1"
shift
goto :collect
:run
"%ROOT%\build\msvc-zydis\qs-x86xcheck.exe" %ARGS%
exit /b %ERRORLEVEL%
:fail
popd
echo [x86xcheck] build FAILED 1>&2
exit /b 1
