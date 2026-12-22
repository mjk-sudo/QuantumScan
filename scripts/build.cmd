@echo off
rem QuantumScan build wrapper: locate VS, enter a vcvars64 environment, verify the
rem toolchain, then configure / build / (optionally) test one CMake preset.
rem
rem   scripts\build.cmd [preset] [build|test] [extra -D cmake args...]
rem   preset: msvc-debug (default) | msvc-release | msvc-asan | msvc-fuzz | msvc-dist (docs\RELEASE.md)
rem
rem Exit codes: 0 ok, otherwise the failing step's code; 70 VS not found,
rem 71 wrong link.exe, 72 wrong cl.exe, 64 usage error.
setlocal EnableExtensions DisableDelayedExpansion

set "PRESET=%~1"
if "%PRESET%"=="" set "PRESET=msvc-debug"
set "ACTION=%~2"
if "%ACTION%"=="" set "ACTION=build"

for %%p in (msvc-debug msvc-release msvc-asan msvc-fuzz msvc-dist) do if /i "%PRESET%"=="%%p" goto :preset_ok
echo [build] ERROR: unknown preset "%PRESET%" 1>&2
exit /b 64
:preset_ok
if /i not "%ACTION%"=="build" if /i not "%ACTION%"=="test" (
  echo [build] ERROR: action must be build or test, got "%ACTION%" 1>&2
  exit /b 64
)

rem Collect extra configure args (3rd onward). cmd splits arguments at '=', so each
rem -D argument must be quoted: scripts\build.cmd msvc-debug test "-DQS_SELFTEST_FAIL=ON"
set "EXTRA="
:collect
if "%~3"=="" goto :collected
set "ARG=%~3"
if not "%ARG:~0,2%"=="-D" (
  echo [build] ERROR: extra argument "%ARG%" is not a -D option; quote -D args containing '=' 1>&2
  exit /b 64
)
set "EXTRA=%EXTRA% "%ARG%""
shift /3
goto :collect
:collected

rem ---- Visual Studio environment -------------------------------------------
if defined VSCMD_VER goto :have_env
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo [build] ERROR: vswhere.exe not found 1>&2
  exit /b 70
)
set "VSINSTALL="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
if not defined VSINSTALL (
  echo [build] ERROR: no Visual Studio with x64 C++ tools found 1>&2
  exit /b 70
)
rem vcvars64 itself calls vswhere by name, so make it findable.
set "PATH=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer;%PATH%"
call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
  echo [build] ERROR: vcvars64.bat failed 1>&2
  exit /b 70
)
:have_env

rem ---- Toolchain sanity: first link.exe / cl.exe on PATH must be MSVC --------
rem (A scoop BusyBox shim named link.exe exists on this machine.)
set "FIRSTLINK="
for /f "delims=" %%l in ('where link.exe 2^>nul') do if not defined FIRSTLINK set "FIRSTLINK=%%l"
if not defined FIRSTLINK set "FIRSTLINK=(none)"
if "%FIRSTLINK:\VC\Tools\MSVC\=%"=="%FIRSTLINK%" (
  echo [build] ERROR: first link.exe on PATH is "%FIRSTLINK%", not MSVC 1>&2
  exit /b 71
)
set "FIRSTCL="
for /f "delims=" %%c in ('where cl.exe 2^>nul') do if not defined FIRSTCL set "FIRSTCL=%%c"
if not defined FIRSTCL set "FIRSTCL=(none)"
if "%FIRSTCL:\VC\Tools\MSVC\=%"=="%FIRSTCL%" (
  echo [build] ERROR: cl.exe not found in MSVC tools: "%FIRSTCL%" 1>&2
  exit /b 72
)
echo [build] preset=%PRESET% action=%ACTION% VS=%VSCMD_VER% link=%FIRSTLINK%

rem ---- Configure / build / test ---------------------------------------------
pushd "%~dp0.."
rem A failing step can leave a NEGATIVE errorlevel (cmake --build returned -1 when link.exe
rem could not write its output), and "if errorlevel 1" is false for negative values: test both.
cmake --preset %PRESET% %EXTRA%
if errorlevel 1 goto :fail
if not errorlevel 0 goto :fail
cmake --build --preset %PRESET%
if errorlevel 1 goto :fail
if not errorlevel 0 goto :fail
if /i "%ACTION%"=="test" (
  if /i "%PRESET%"=="msvc-fuzz" (
    echo [build] msvc-fuzz has no ctest preset; run fuzz harnesses directly
  ) else (
    ctest --preset %PRESET%
    if errorlevel 1 goto :fail
    if not errorlevel 0 goto :fail
  )
)
popd
echo [build] OK
exit /b 0

:fail
set "RC=%ERRORLEVEL%"
rem keep the exit code positive so callers testing "if errorlevel 1" see the failure
if %RC% LSS 1 set "RC=1"
popd
echo [build] FAILED (exit %RC%) 1>&2
exit /b %RC%
