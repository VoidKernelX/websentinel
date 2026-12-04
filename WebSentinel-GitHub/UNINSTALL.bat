@echo off
setlocal EnableExtensions
cd /d "%~dp0"
echo ==========================================
echo   WebSentinel - Uninstall
echo ==========================================
echo This will remove the local .venv virtual environment.
set /p CONFIRM=Proceed? (Y/N): 
if /I not "%CONFIRM%"=="Y" (
  echo Cancelled.
  pause
  exit /b 0
)
if exist .venv (
  rmdir /s /q .venv
  echo Removed .venv
) else (
  echo .venv not found.
)
set /p DATA=Also remove local reports/history in %%APPDATA%%\WebSentinel? (Y/N): 
if /I "%DATA%"=="Y" (
  if exist "%APPDATA%\WebSentinel" (
    rmdir /s /q "%APPDATA%\WebSentinel"
    echo Removed %APPDATA%\WebSentinel
  )
)
echo [OK] Uninstall complete.
pause
exit /b 0
