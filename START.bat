@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Virtual environment not found. Running INSTALL.bat...
  call INSTALL.bat
  if errorlevel 1 exit /b 1
)
call .venv\Scripts\python.exe main.py %*
if errorlevel 1 (
  echo.
  echo WebSentinel exited with an error.
)
