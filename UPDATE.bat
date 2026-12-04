@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo ==========================================
echo   WebSentinel - Local Update
echo ==========================================
if not exist .venv\Scripts\python.exe (
  echo Virtual environment not found. Run INSTALL.bat first.
  pause
  exit /b 1
)
echo Updating pip and dependencies from local requirements...
call .venv\Scripts\python.exe -m pip install --upgrade pip
if errorlevel 1 goto :fail
call .venv\Scripts\python.exe -m pip install --upgrade -r requirements.txt
if errorlevel 1 goto :fail
echo [OK] Local dependencies updated.
pause
exit /b 0
:fail
echo [ERROR] Update failed.
pause
exit /b 1
