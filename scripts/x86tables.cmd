@echo off
rem Regenerates src\decode\x86_tables.c and x86_tables32.c from Zydis (developer step; the output is committed).
rem   scripts\x86tables.cmd ZYDIS_SRC_DIR ZYCORE_SRC_DIR
rem Zydis 4.1.1 and its pinned Zycore: docs/sources.md S19. Builds in build\msvc-zydis.
setlocal EnableExtensions
if "%~2"=="" (
  echo usage: scripts\x86tables.cmd ZYDIS_SRC_DIR ZYCORE_SRC_DIR 1>&2
  exit /b 64
)
call "%~dp0vsenv.cmd" || exit /b 70
pushd "%~dp0.."
cmake -S . -B build\msvc-zydis -G Ninja -DCMAKE_C_COMPILER=cl -DCMAKE_BUILD_TYPE=Release "-DQS_ZYDIS_SRC=%~1" "-DQS_ZYCORE_SRC=%~2"
if errorlevel 1 goto :fail
cmake --build build\msvc-zydis --target qs-x86gen
if errorlevel 1 goto :fail
build\msvc-zydis\qs-x86gen.exe src\decode\x86_tables.c src\decode\x86_tables32.c
if errorlevel 1 goto :fail
popd
echo [x86tables] OK
exit /b 0
:fail
popd
echo [x86tables] FAILED 1>&2
exit /b 1
