@echo off
rem build_random.cmd DIR COUNT SEED
if not exist "%~1" mkdir "%~1"
cd /d "%~1"
python -I "%~dp0gen_random.py" %2 %3 || exit /b 1
for %%A in (x64 x86) do (
  setlocal
  call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" %%A >nul 2>nul
  for %%O in (Od O1 O2) do cl /nologo /%%O /W1 /MT /Fe:%%A_%%O.exe /Fo:%%A_%%O.obj /Fm:%%A_%%O.map r.c /link /OPT:NOICF bcrypt.lib ncrypt.lib >%%A_%%O.log 2>&1 || type %%A_%%O.log
  endlocal
)
