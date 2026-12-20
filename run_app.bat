@echo off
title OpenGuard Kids - Launcher & Control Center
setlocal EnableExtensions
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

rem Find Python 3.11+ x64 and uv even when they are not on PATH, then add them to PATH for this window.
call :DISCOVER_PYTHON
call :DISCOVER_UV

if /i "%~1"=="--lan" goto :MODE_LAN
if /i "%~1"=="--child" goto :MODE_CHILD
if /i "%~1"=="--test" goto :PROJECT_PYTHON

set "DIRECT_MODE="
set "PS_ARGS="

:PARSE_ARGS
if "%~1"=="" goto :ARGS_DONE
if /i "%~1"=="--direct" goto :FLAG_DIRECT
if /i "%~1"=="-Direct" goto :FLAG_DIRECT
for %%P in (-ListenHost -Port -PublicHost -CertFile -KeyFilePem -CaFile -SkipCertGen -NoBrowser) do (
    if /i "%~1"=="%%P" set "DIRECT_MODE=1"
)
set "PS_ARGS=%PS_ARGS% %1"
shift
goto :PARSE_ARGS

:FLAG_DIRECT
set "DIRECT_MODE=1"
shift
goto :PARSE_ARGS

:ARGS_DONE
if defined DIRECT_MODE goto :RUN_DIRECT
if not exist "start_openguardkids.py" goto :RUN_DIRECT

echo ========================================================
echo   OPENGUARD KIDS - TRUNG TAM DIEU KHIEN VA GHEP DOI
echo ========================================================
call :SHOW_TOOLS
set "TARGET_SCRIPT=start_openguardkids.py"
set "TARGET_ARGS="
set "USE_STAR_ARGS=1"
set "ALLOW_DIRECT_FALLBACK=1"
if exist "ui\index.html" goto :ENSURE_DESKTOP_VENV
goto :FIND_STDLIB_PYTHON

:ENSURE_DESKTOP_VENV
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys, webview; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
    if not errorlevel 1 (
        set "PY_RUN_CMD=.venv\Scripts\python.exe"
        goto :EXEC_PY
    )
)
if not exist "uv.lock" goto :FIND_STDLIB_PYTHON
call :ENSURE_UV
if errorlevel 1 goto :FIND_STDLIB_PYTHON
echo [THONG BAO] Dang dong bo moi truong Desktop WebView2 ^(.venv + pywebview^)...
call :UV_SYNC
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -c "import sys, webview; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
    if not errorlevel 1 (
        set "PY_RUN_CMD=.venv\Scripts\python.exe"
        goto :EXEC_PY
    )
)
goto :FIND_STDLIB_PYTHON

:MODE_CHILD
shift
set "TARGET_SCRIPT=install_child_agent.py"
set "TARGET_ARGS="
set "USE_STAR_ARGS="
set "ALLOW_DIRECT_FALLBACK="
:COLLECT_CHILD_ARGS
if "%~1"=="" goto :CHILD_READY
set "TARGET_ARGS=%TARGET_ARGS% %1"
shift
goto :COLLECT_CHILD_ARGS

:CHILD_READY
echo ========================================================
echo     OPENGUARD KIDS - CAI DAT TREN MAY CUA TRE
echo ========================================================
call :SHOW_TOOLS
if not exist "install_child_agent.py" goto :NO_CHILD_SCRIPT
goto :FIND_STDLIB_PYTHON

:MODE_LAN
shift
set "LAN_ARGS="
:COLLECT_LAN_ARGS
if "%~1"=="" goto :RUN_LAN
set "LAN_ARGS=%LAN_ARGS% %1"
shift
goto :COLLECT_LAN_ARGS

:RUN_LAN
echo ========================================================
echo     OPENGUARD KIDS - KHOI CHAY SERVER QUA LAN / VM
echo ========================================================
call :SHOW_TOOLS
if not exist "run_lan_server.py" goto :NO_LAN_SCRIPT

:PROJECT_PYTHON
if exist ".venv\Scripts\python.exe" goto :RUN_PROJECT
call :ENSURE_UV
if errorlevel 1 goto :NO_UV
call :UV_SYNC
if errorlevel 1 exit /b %ERRORLEVEL%

:RUN_PROJECT
if not exist ".venv\Scripts\python.exe" goto :NO_VENV
if /i "%~1"=="--test" goto :RUN_TEST
".venv\Scripts\python.exe" "run_lan_server.py"%LAN_ARGS%
goto :CHECK_ERR

:RUN_TEST
rem Forward the original command line so cmd's SHIFT does not split option=value.
".venv\Scripts\python.exe" -c "import sys, pytest; sys.exit(pytest.main(sys.argv[2:] or ['-q']))" %*
exit /b %ERRORLEVEL%

:FIND_STDLIB_PYTHON
if not exist ".venv\Scripts\python.exe" goto :CHECK_PF
".venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PF
set "PY_RUN_CMD=.venv\Scripts\python.exe"
goto :EXEC_PY

:CHECK_PF
rem An all-users Python in Program Files comes first: the child agent service must run from there.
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
set "PY_RUN_CMD=%PF_PY%"
goto :EXEC_PY

:CHECK_PYTHON
rem Python found on PATH, by the py launcher, under %LOCALAPPDATA%\Programs\Python or C:\PythonXY.
if not defined PY_EXE goto :CHECK_UV
set "PY_RUN_CMD=%PY_EXE%"
goto :EXEC_PY

:CHECK_UV
if defined UV_EXE goto :USE_UV
if defined ALLOW_DIRECT_FALLBACK goto :FALLBACK_DIRECT
goto :NO_PYTHON

:FALLBACK_DIRECT
echo [THONG BAO] Chua tim thay Python 3.11+ / uv san sang, chuyen sang run_app.ps1...
goto :RUN_DIRECT

:USE_UV
if defined USE_STAR_ARGS goto :USE_UV_STAR
"%UV_EXE%" run --no-project python "%TARGET_SCRIPT%"%TARGET_ARGS%
goto :CHECK_ERR

:USE_UV_STAR
"%UV_EXE%" run --no-project python "%TARGET_SCRIPT%" %*
goto :CHECK_ERR

:EXEC_PY
if defined USE_STAR_ARGS goto :EXEC_PY_STAR
"%PY_RUN_CMD%" "%TARGET_SCRIPT%"%TARGET_ARGS%
goto :CHECK_ERR

:EXEC_PY_STAR
"%PY_RUN_CMD%" "%TARGET_SCRIPT%" %*
goto :CHECK_ERR

:RUN_DIRECT
echo ========================================================
echo        DANG KHOI DONG HE THONG OPENGUARD KIDS
echo ========================================================
if not exist "%~dp0run_app.ps1" goto :NO_PS1
set "PS_EXE=powershell"
where powershell >nul 2>nul
if errorlevel 1 if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_app.ps1"%PS_ARGS%
goto :CHECK_ERR

rem ---------------------------------------------------------------------------
rem Python / uv discovery (subroutines; every path is quoted, nothing runs in a block)
rem ---------------------------------------------------------------------------
:DISCOVER_PYTHON
set "PY_EXE="
set "PY_DIR="
for /f "delims=" %%P in ('where python 2^>nul') do call :TRY_PY "%%P"
if not defined PY_EXE for /f "delims=" %%P in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do call :TRY_PY "%%P"
if not defined PY_EXE call :TRY_PY_ROOT "%ProgramW6432%"
if not defined PY_EXE call :TRY_PY_ROOT "%ProgramFiles%"
if not defined PY_EXE call :TRY_PY_ROOT "%LOCALAPPDATA%\Programs\Python"
if not defined PY_EXE call :TRY_PY_ROOT "%SystemDrive%"
if not defined PY_EXE exit /b 0
set "PATH=%PY_DIR%;%PY_DIR%Scripts;%PATH%"
exit /b 0

:TRY_PY_ROOT
if defined PY_EXE exit /b 0
if "%~1"=="" exit /b 0
if not exist "%~1\" exit /b 0
for /f "delims=" %%D in ('dir /b /ad /o-n "%~1\Python3*" 2^>nul') do call :TRY_PY "%~1\%%D\python.exe"
exit /b 0

:TRY_PY
rem The Microsoft Store alias (WindowsApps\python.exe) fails this probe and is skipped.
rem Only .exe: running a python.bat/.cmd shim (pyenv-win...) without CALL would end this script.
if defined PY_EXE exit /b 0
if /i not "%~x1"==".exe" exit /b 0
if not exist "%~1" exit /b 0
"%~1" -I -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) and sys.maxsize > 2**32 else 1)" >nul 2>nul
if errorlevel 1 exit /b 0
set "PY_EXE=%~f1"
set "PY_DIR=%~dp1"
exit /b 0

:DISCOVER_UV
set "UV_EXE="
for /f "delims=" %%U in ('where uv 2^>nul') do if not defined UV_EXE if /i "%%~xU"==".exe" set "UV_EXE=%%U"
if not defined UV_EXE if exist "%USERPROFILE%\.local\bin\uv.exe" set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
if not defined UV_EXE if defined PY_DIR if exist "%PY_DIR%Scripts\uv.exe" set "UV_EXE=%PY_DIR%Scripts\uv.exe"
if not defined UV_EXE for /f "delims=" %%D in ('dir /b /ad /o-n "%APPDATA%\Python\Python3*" 2^>nul') do if not defined UV_EXE if exist "%APPDATA%\Python\%%D\Scripts\uv.exe" set "UV_EXE=%APPDATA%\Python\%%D\Scripts\uv.exe"
if not defined UV_EXE exit /b 0
for %%F in ("%UV_EXE%") do set "UV_DIR=%%~dpF"
set "PATH=%UV_DIR%;%PATH%"
exit /b 0

:ENSURE_UV
rem uv.exe, else "python -m uv", else install uv with pip (same as run_app.ps1).
set "UV_VIA_PY="
if defined UV_EXE exit /b 0
if not defined PY_EXE exit /b 1
"%PY_EXE%" -m uv --version >nul 2>nul
if not errorlevel 1 goto :UV_MODULE_READY
echo [THONG BAO] Chua co uv. Dang cai uv cho %PY_EXE% bang pip...
"%PY_EXE%" -m pip install --user --disable-pip-version-check uv || "%PY_EXE%" -m pip install --disable-pip-version-check uv
if errorlevel 1 exit /b 1
call :DISCOVER_UV
if defined UV_EXE exit /b 0
"%PY_EXE%" -m uv --version >nul 2>nul
if errorlevel 1 exit /b 1
:UV_MODULE_READY
set "UV_VIA_PY=1"
exit /b 0

:UV_SYNC
if defined UV_EXE goto :UV_SYNC_EXE
"%PY_EXE%" -m uv sync --locked --no-install-project
exit /b %ERRORLEVEL%
:UV_SYNC_EXE
"%UV_EXE%" sync --locked --no-install-project
exit /b %ERRORLEVEL%

:SHOW_TOOLS
if defined PY_EXE echo [Python] %PY_EXE%
if not defined PY_EXE echo [Python] Chua tim thay Python 3.11+ 64-bit.
if defined UV_EXE echo [uv] %UV_EXE%
if not defined UV_EXE echo [uv] Chua tim thay uv.exe (se dung "python -m uv" hoac tu cai bang pip khi can).
exit /b 0

:NO_PS1
echo [LOI] Khong tim thay file run_app.ps1 trong thu muc hien tai.
pause
exit /b 1

:NO_CHILD_SCRIPT
echo [LOI] Khong tim thay file install_child_agent.py trong thu muc hien tai.
pause
exit /b 1

:NO_LAN_SCRIPT
echo [LOI] Khong tim thay file run_lan_server.py trong thu muc hien tai.
pause
exit /b 1

:NO_VENV
echo [LOI] Khong tim thay Python trong .venv\Scripts\python.exe.
pause
exit /b 1

:NO_UV
echo [LOI] Khong tim thay uv va khong tu cai duoc.
echo Hay cai Python 3.11+ x64 roi chay lenh: python -m pip install uv
pause
exit /b 1

:NO_PYTHON
echo [LOI] Khong tim thay Python 3.11+ tren may nay.
echo Hay cai Python 3.11+ x64 (chon "Install Python for all users" vao Program Files, kem Tcl/Tk).
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
set "EXIT_CODE=%ERRORLEVEL%"
echo.
echo [LOI] Chuong trinh ket thuc voi loi (%EXIT_CODE%).
pause
exit /b %EXIT_CODE%
