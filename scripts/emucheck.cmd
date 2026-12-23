@echo off
rem Builds tools/emucheck for x64 and x86 and compares the emulator with this PC's CPU (SPEC D39).
setlocal
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
set R=%~dp0..
set OUT=%R%\build\emucheck
if not exist "%OUT%" mkdir "%OUT%"
for %%a in (64 32) do (
  setlocal
  call "%VS%\VC\Auxiliary\Build\vcvars%%a.bat" >nul 2>nul
  cl /nologo /std:c17 /O2 /W4 /WX /I"%R%\include" /I"%R%\src" /Fo"%OUT%\\" /Fe"%OUT%\emucheck%%a.exe" "%R%\tools\emucheck\emucheck.c" "%R%\src\emu\cpu.c" "%R%\src\decode\x86_decode.c" "%R%\src\decode\x86_decode32.c" "%R%\src\decode\x86_tables.c" "%R%\src\decode\x86_tables32.c" || exit /b 1
  endlocal
)
"%OUT%\emucheck64.exe" %* || exit /b 1
"%OUT%\emucheck32.exe" %* || exit /b 1
