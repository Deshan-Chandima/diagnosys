@echo off
setlocal
title System Freeze ^& Hardware Diagnostic Monitor

:: Check for Administrator privileges; self-elevate via UAC if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for PDH kernel counters and Windows Event Logs...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "C:\SystemFreezeMonitor"

:: Verify Python is available
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not on PATH. Please install Python 3.10+ and check "Add Python to PATH".
    pause
    exit /b 1
)

:: Check if required packages are installed; install automatically if missing
python -c "import psutil, matplotlib, customtkinter, win32pdh, win32evtlog, wmi" >nul 2>&1
if %errorlevel% neq 0 (
    echo Installing missing Python dependencies from requirements.txt...
    python -m pip install --upgrade -r "C:\SystemFreezeMonitor\requirements.txt"
    if %errorlevel% neq 0 (
        echo [WARNING] Some packages failed to install. Attempting to launch with fallback drivers...
    )
)

echo Launching System Freeze ^& Hardware Diagnostic Monitor...
python "C:\SystemFreezeMonitor\main.py"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Application exited with error code %errorlevel%.
    pause
)
endlocal
