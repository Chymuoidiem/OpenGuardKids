@echo off
title OpenGuard Kids - 1-Click Launcher
echo ========================================================
echo        DANG KHOI DONG HE THONG OPENGUARD KIDS
echo ========================================================
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_app.ps1"

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [LOI] Da xay ra loi khi khoi dong.
    pause
)