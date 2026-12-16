@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "PYTHON=%CD%\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
    echo [ERROR] Install the project .venv using the Windows steps in README.md.
    exit /b 1
)
if /I "%~1"=="--check" goto check
"%PYTHON%" -u local_dashboard.py
if errorlevel 1 (
    echo The local VM dashboard could not start.
    pause
    exit /b 1
)
exit /b 0

:check
"%PYTHON%" -u local_dashboard.py --check
exit /b %errorlevel%
