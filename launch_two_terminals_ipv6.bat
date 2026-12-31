@echo off
setlocal
cd /d "%~dp0" || exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "scripts\start_station.ps1" -Pair -Station alpha -IPv6 -Preflight || exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "scripts\start_station.ps1" -Pair -Station bravo -IPv6 -Preflight || exit /b 2
start "Station alpha" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "scripts\start_station.ps1" -Pair -Station alpha -IPv6 || exit /b 2
"%SystemRoot%\System32\timeout.exe" /t 3 /nobreak >nul
start "Station bravo" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "scripts\start_station.ps1" -Pair -Station bravo -IPv6 || exit /b 2
echo Station processes requested. Check both windows for session status.
