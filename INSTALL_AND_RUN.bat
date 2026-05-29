@echo off
cd /d "%~dp0"
title GhostNet - Setup
echo.
echo  =================================================
echo   GhostNet - Windows Network Privacy Dashboard
echo  =================================================
echo.

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Python not found. Install from https://python.org
    echo          Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)

echo  [OK] Python found
echo  [..] Installing required packages...
pip install psutil --quiet

echo  [OK] Dependencies installed
echo.
echo  =================================================
echo   IMPORTANT: Run as Administrator for MAC spoofing
echo  =================================================
echo.
echo  Right-click this file and choose:
echo  "Run as administrator"
echo.
echo  Starting GhostNet...
echo.

python ghost_net_windows.py
pause
