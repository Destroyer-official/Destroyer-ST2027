@echo off
setlocal
cd /d "%~dp0" || exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "scripts\start_station.ps1" -Station bravo
exit /b %errorlevel%
