@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Install the Windows environment described in README.md.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -u vm_worker.py --listen
if errorlevel 1 (
    echo Check the worker message above.
    echo Diagnostic log: "%LOCALAPPDATA%\ThreatSandbox\worker.log"
    pause
    exit /b 1
)
