@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scan_all.ps1" %*
