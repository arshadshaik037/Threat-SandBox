@echo off
setlocal EnableExtensions
title Threat Sandbox - Live Launcher
cd /d "%~dp0"

echo ================================================================
echo   Threat Sandbox - Local Server and Cloudflare Quick Tunnel
echo ================================================================

set "PYTHON=%CD%\.venv\Scripts\python.exe"
set "CLOUDFLARED=%LOCALAPPDATA%\cloudflared.exe"
set "PID_FILE=%CD%\.threat-sandbox-live-pids"
set "TRUST_PROXY=true"
"%PYTHON%" -c "import sandbox_controller as sc; raise SystemExit(0 if sc.check_local_vm() is None else 1)" >nul 2>&1
if errorlevel 1 (
    set "THREAT_SANDBOX_VM_MODE=static"
    echo [INFO] VirtualBox preflight not ready; starting live tunnel in static mode.
) else (
    set "THREAT_SANDBOX_VM_MODE=auto"
    echo [INFO] VirtualBox preflight passed; starting live tunnel in auto ^(VM detonation^) mode.
)

if not exist "%PYTHON%" (
    echo [ERROR] Project Python environment not found: "%PYTHON%"
    echo Create it and install requirements before starting the live server.
    exit /b 1
)

if not exist "%CLOUDFLARED%" (
    echo [ERROR] cloudflared.exe not found: "%CLOUDFLARED%"
    echo Install Cloudflare cloudflared to LocalAppData and retry.
    exit /b 1
)

"%PYTHON%" -c "import flask_socketio, playwright, lightgbm" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Required Python packages are missing from .venv.
    echo Run: "%PYTHON%" -m pip install -r requirements.txt
    exit /b 1
)

"%PYTHON%" -c "from playwright.sync_api import sync_playwright; from url_scanner import _chromium_options; p=sync_playwright().start(); b=p.chromium.launch(**_chromium_options(p.chromium.executable_path)); b.close(); p.stop()" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Playwright Chromium could not start.
    echo Run: "%PYTHON%" -m playwright install chromium
    exit /b 1
)

if exist "%PID_FILE%" (
    echo [ERROR] Launcher state already exists at "%PID_FILE%".
    echo Run stop_live.bat first, then retry.
    exit /b 1
)

netstat -aon -p tcp | findstr /R /C:":5000 .*LISTENING" >nul
if not errorlevel 1 (
    echo [ERROR] Port 5000 is already in use. Stop that application before continuing.
    exit /b 1
)

echo [1/2] Starting the Flask backend...
for /f %%P in ('powershell -NoProfile -Command "$p = Start-Process -FilePath $env:PYTHON -ArgumentList 'app.py' -WorkingDirectory $env:CD -PassThru; $p.Id"') do set "BACKEND_PID=%%P"
if not defined BACKEND_PID (
    echo [ERROR] Could not start the Flask backend.
    exit /b 1
)
>"%PID_FILE%" echo backend=%BACKEND_PID%

echo Waiting for the local server to become healthy...
powershell -NoProfile -Command "$ready=$false; for($i=0;$i -lt 30;$i++){try{$r=Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:5000/' -TimeoutSec 2; if($r.StatusCode -eq 200){$ready=$true; break}}catch{}; Start-Sleep -Seconds 1}; if(-not $ready){exit 1}"
if errorlevel 1 (
    echo [ERROR] Flask did not become healthy. Stopping the backend started by this script.
    powershell -NoProfile -Command "Stop-Process -Id %BACKEND_PID% -Force -ErrorAction SilentlyContinue"
    del "%PID_FILE%" >nul 2>&1
    exit /b 1
)

echo [2/2] Starting the temporary HTTPS tunnel.
echo Copy the https://*.trycloudflare.com URL printed below.
for /f %%P in ('powershell -NoProfile -Command "$p=Start-Process -FilePath $env:CLOUDFLARED -ArgumentList @('tunnel','--protocol','http2','--url','http://127.0.0.1:5000') -WorkingDirectory $env:CD -PassThru -NoNewWindow; if($p){$p.Id}"') do set "TUNNEL_PID=%%P"
if not defined TUNNEL_PID (
    echo [ERROR] Tunnel process started but its PID could not be recorded.
    echo Stop the tunnel from its own console before retrying.
    exit /b 1
)
>>"%PID_FILE%" echo tunnel=%TUNNEL_PID%
echo Cloudflare tunnel PID: %TUNNEL_PID%
echo Press Ctrl+C to exit this window; run stop_live.bat to stop both services.
powershell -NoProfile -Command "while(Get-Process -Id %TUNNEL_PID% -ErrorAction SilentlyContinue){Start-Sleep -Seconds 2}"
set "TUNNEL_EXIT=%ERRORLEVEL%"

echo Cloudflare Tunnel stopped.
echo The local backend remains available until stop_live.bat is run.
pause
exit /b %TUNNEL_EXIT%
