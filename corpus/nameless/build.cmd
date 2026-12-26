@echo off
rem Usage: corpus\nameless\build.cmd x64^|x86^|2^|3 [LIBRARY...]
setlocal
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
if "%1"=="x86" (call "%VS%\VC\Auxiliary\Build\vcvarsamd64_x86.bat" >nul) else (call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul)
if "%1"=="4" (python -I "%~dp0build4.py" %*) else if "%1"=="3" (python -I "%~dp0build3.py" %*) else if "%1"=="2" (python -I "%~dp0build2.py" %*) else (python -I "%~dp0build.py" %*)
