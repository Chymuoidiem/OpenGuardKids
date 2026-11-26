@echo off
title OpenGuard Kids - LAN/VM Server Launcher
setlocal EnableExtensions
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

echo ========================================================
echo     OPENGUARD KIDS - KHOI CHAY SERVER QUA LAN / VM
echo ========================================================

if not exist "run_lan_server.py" goto :NO_SCRIPT
if exist ".venv\Scripts\python.exe" goto :RUN_VENV

where uv >nul 2>nul
if not errorlevel 1 goto :SYNC_UV
if exist "%USERPROFILE%\.local\bin\uv.exe" goto :SYNC_LOCAL_UV
echo [LOI] Chua co .venv va khong tim thay uv. Hay chay run_app.bat mot lan truoc de cai thu vien.
pause
exit /b 1

:SYNC_UV
uv sync --locked --no-install-project
if errorlevel 1 goto :CHECK_ERR
goto :RUN_VENV

:SYNC_LOCAL_UV
"%USERPROFILE%\.local\bin\uv.exe" sync --locked --no-install-project
if errorlevel 1 goto :CHECK_ERR

:RUN_VENV
if not exist ".venv\Scripts\python.exe" goto :NO_VENV
".venv\Scripts\python.exe" "run_lan_server.py" %*
goto :CHECK_ERR

:NO_VENV
echo [LOI] Khong tim thay Python trong .venv\Scripts\python.exe.
pause
exit /b 1

:NO_SCRIPT
echo [LOI] Khong tim thay file run_lan_server.py trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
echo.
echo [LOI] Chuong trinh ket thuc voi loi (%ERRORLEVEL%).
pause
exit /b %ERRORLEVEL%
