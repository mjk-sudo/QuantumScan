@echo off
rem Usage: corpus\nameless\build.cmd x64^|x86 [LIBRARY...]
setlocal
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath`) do set VS=%%i
if "%1"=="x86" (call "%VS%\VC\Auxiliary\Build\vcvarsamd64_x86.bat" >nul) else (call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul)
python -I "%~dp0build.py" %*
