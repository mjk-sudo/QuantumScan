@echo off
rem Drag files or folders onto this file: scans them (folders with everything below), then opens the report.
setlocal EnableExtensions DisableDelayedExpansion
if "%~1"=="" (
  echo Drag .exe or .dll files, or a folder, onto this file.
  pause
  exit /b 64
)
for /f %%t in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%t"
set "ROOT=%USERPROFILE%\QuantumScan-reports"
if not exist "%ROOT%" mkdir "%ROOT%"
set "OUT=%ROOT%\%STAMP%"
"%~dp0quantumscan.exe" --recurse --report-dir "%OUT%" %*
set "RC=%ERRORLEVEL%"
if exist "%OUT%\report.html" start "" "%OUT%\report.html"
echo.
echo Exit code %RC%. Reports: %OUT%
pause
exit /b %RC%
