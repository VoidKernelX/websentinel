@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo ==========================================
echo   WebSentinel - Installation
echo ==========================================
where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python was not found in PATH.
  echo Install Python 3.11+ from https://www.python.org/downloads/ and enable "Add Python to PATH".
  pause
  exit /b 1
)
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)"
if errorlevel 1 (
  echo [ERROR] Python 3.11+ is required.
  python --version
  pause
  exit /b 1
)
if not exist .venv (
  echo Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 (
    echo [ERROR] Failed to create virtual environment.
    pause
    exit /b 1
  )
)
echo Installing dependencies...
call .venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 goto :fail
call .venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto :fail
echo.
echo [OK] Installation completed.
echo Run START.bat or: .venv\Scripts\python.exe main.py
pause
exit /b 0
:fail
echo [ERROR] Installation failed.
pause
exit /b 1
