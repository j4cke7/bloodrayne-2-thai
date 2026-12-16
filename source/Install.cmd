@echo off
set "THAI_MOD_PICK=1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Patch.ps1" -Action Install %*
set "THAI_MOD_EXIT=%errorlevel%"
pause
exit /b %THAI_MOD_EXIT%
