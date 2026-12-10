@echo off
setlocal EnableExtensions
title Threat Sandbox - Live Shutdown
cd /d "%~dp0"

set "PID_FILE=%CD%\.threat-sandbox-live-pids"
set "BACKEND_PID="
set "TUNNEL_PID="

if not exist "%PID_FILE%" (
    echo [INFO] No launcher state found; no project process was stopped.
    echo This avoids terminating unrelated Python or Cloudflare processes.
    pause
    exit /b 0
)

for /f "tokens=1,* delims==" %%A in (%PID_FILE%) do (
    if /I "%%A"=="backend" set "BACKEND_PID=%%B"
    if /I "%%A"=="tunnel" set "TUNNEL_PID=%%B"
)

if not defined BACKEND_PID (
    echo [ERROR] Launcher state is invalid: backend PID is missing.
    echo Inspect "%PID_FILE%" and remove it after verifying the listed processes.
    exit /b 1
)

if defined TUNNEL_PID (
    echo Stopping the Cloudflare Tunnel started by this project launcher...
    powershell -NoProfile -Command "$p=Get-CimInstance Win32_Process -Filter 'ProcessId = %TUNNEL_PID%' -ErrorAction SilentlyContinue; if($p -and $p.Name -eq 'cloudflared.exe' -and $p.CommandLine -match 'tunnel.*127\.0\.0\.1:5000'){Stop-Process -Id %TUNNEL_PID% -Force -ErrorAction SilentlyContinue; exit 0}; exit 2"
    if errorlevel 1 (
        echo [INFO] The recorded PID is not this project's tunnel process; it was left untouched.
    ) else (
        echo [+] Project tunnel stopped.
    )
)

echo Stopping the Flask backend started by this project launcher...
powershell -NoProfile -Command "$p=Get-CimInstance Win32_Process -Filter 'ProcessId = %BACKEND_PID%' -ErrorAction SilentlyContinue; if($p -and $p.ExecutablePath -and $p.ExecutablePath.StartsWith('%CD%\', [System.StringComparison]::OrdinalIgnoreCase) -and $p.CommandLine -match 'app\.py'){Stop-Process -Id %BACKEND_PID% -Force -ErrorAction SilentlyContinue; exit 0}; exit 2"
if errorlevel 1 (
    echo [INFO] The recorded PID is no longer the project's app.py process; it was left untouched.
) else (
    echo [+] Project backend stopped.
)

del "%PID_FILE%" >nul 2>&1
if exist "%PID_FILE%" (
    echo [WARNING] Could not remove launcher state file.
    exit /b 1
)

echo Done.
pause
exit /b 0
