@echo off
title OpenGuard Kids - Python Test Runner
setlocal EnableExtensions
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
echo ========================================================
echo        OPENGUARD KIDS - PYTHON MENU VA TEST RUNNER
echo ========================================================
cd /d "%~dp0"

if not exist "run_openguardkids.py" goto :NO_SCRIPT
if exist ".venv\Scripts\python.exe" goto :USE_VENV

where python >nul 2>nul
if not errorlevel 1 goto :USE_PYTHON

where py >nul 2>nul
if not errorlevel 1 goto :USE_PY

echo [LOI] Khong tim thay Python tren may. Hay cai Python 3.11 tro len.
pause
exit /b 1

:USE_VENV
".venv\Scripts\python.exe" "run_openguardkids.py"
goto :CHECK_ERR

:USE_PYTHON
python "run_openguardkids.py"
goto :CHECK_ERR

:USE_PY
py "run_openguardkids.py"
goto :CHECK_ERR

:NO_SCRIPT
echo [LOI] Khong tim thay file run_openguardkids.py trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if errorlevel 1 (
    echo.
    echo [LOI] Chuong trinh Python ket thuc voi loi.
    pause
)