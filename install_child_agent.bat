@echo off
title OpenGuard Kids - Child PC Installer
setlocal EnableExtensions
set "PYTHONUTF8=1"
cd /d "%~dp0"

echo ========================================================
echo     OPENGUARD KIDS - CAI DAT TREN MAY CUA TRE
echo ========================================================

if not exist "install_child_agent.py" goto :NO_SCRIPT

rem Double-click (no arguments) opens the installer window, which needs Administrator rights.
if not "%~1"=="" goto :FIND_PY
net session >nul 2>nul
if not errorlevel 1 goto :FIND_PY
echo Dang xin quyen Administrator... Hay bam "Yes" trong hop thoai cua Windows.
set "OGK_SELF=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:OGK_SELF -Verb RunAs" >nul 2>nul
if errorlevel 1 goto :NO_ADMIN
exit /b 0

:FIND_PY
if not exist ".venv\Scripts\python.exe" goto :CHECK_PF
".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PF
".venv\Scripts\python.exe" "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_PF
set "PF_PY="
for /f "delims=" %%D in ('dir /b /ad /o-n "%ProgramFiles%\Python3*" 2^>nul') do call :TRY_PF "%ProgramFiles%\%%D\python.exe"
if defined PF_PY goto :USE_PF_PY
if not defined ProgramW6432 goto :CHECK_PYTHON
for /f "delims=" %%D in ('dir /b /ad /o-n "%ProgramW6432%\Python3*" 2^>nul') do call :TRY_PF "%ProgramW6432%\%%D\python.exe"
if defined PF_PY goto :USE_PF_PY
goto :CHECK_PYTHON

:TRY_PF
if defined PF_PY exit /b 0
if not exist "%~1" exit /b 0
"%~1" -I -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if not errorlevel 1 set "PF_PY=%~1"
exit /b 0

:USE_PF_PY
"%PF_PY%" "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_PYTHON
where python >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_PY_LAUNCHER
where py >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_UV
where uv >nul 2>nul
if not errorlevel 1 goto :USE_UV
if exist "%USERPROFILE%\.local\bin\uv.exe" goto :USE_LOCAL_UV
goto :NO_PYTHON

:USE_UV
uv run --no-project python "install_child_agent.py" %*
goto :CHECK_ERR

:USE_LOCAL_UV
"%USERPROFILE%\.local\bin\uv.exe" run --no-project python "install_child_agent.py" %*
goto :CHECK_ERR

:NO_PYTHON
if not "%~1"=="" goto :NO_PYTHON_MSG
if defined OGK_PREREQ_DONE goto :NO_PYTHON_MSG
if not exist "scripts\Install-Prerequisites.ps1" goto :NO_PYTHON_MSG
echo.
echo May nay chua co Python 3.11+ (can de chay trinh cai dat OpenGuard Kids).
echo Trinh cai dat co the tu tai ban Python chinh thuc tu python.org (khoang 30 MB,
echo co kiem tra chu ky so) va cai cho moi nguoi dung. Can ket noi Internet.
choice /c YN /m "Tai va cai Python ngay bay gio"
if errorlevel 2 goto :NO_PYTHON_MSG
set "OGK_PREREQ_DONE=1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\Install-Prerequisites.ps1" -Apply
if errorlevel 1 goto :PREREQ_FAIL
goto :CHECK_PF

:NO_PYTHON_MSG
echo [LOI] Khong tim thay Python 3.11+ tren may nay.
echo Hay cai Python 3.11+ x64 (chon "Install Python for all users" vao Program Files, kem Tcl/Tk).
pause
exit /b 1

:PREREQ_FAIL
echo.
echo [LOI] Chua cai duoc Python. Kiem tra ket noi Internet roi chay lai tep nay.
pause
exit /b 1

:NO_ADMIN
echo.
echo [LOI] Can quyen Administrator de cai dat. Hay chay lai va bam "Yes" khi Windows hoi.
pause
exit /b 1

:NO_SCRIPT
echo [LOI] Khong tim thay file install_child_agent.py trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
echo.
echo [LOI] Chuong trinh cai dat ket thuc voi loi (%ERRORLEVEL%).
pause
exit /b %ERRORLEVEL%
