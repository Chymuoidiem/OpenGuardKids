@echo off
title OpenGuard Kids - Launcher & Control Center
setlocal EnableExtensions
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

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
set "DESK_UV="
where uv >nul 2>nul
if not errorlevel 1 set "DESK_UV=uv"
if not defined DESK_UV if exist "%USERPROFILE%\.local\bin\uv.exe" set "DESK_UV=%USERPROFILE%\.local\bin\uv.exe"
if not defined DESK_UV goto :FIND_STDLIB_PYTHON
echo [THONG BAO] Dang dong bo moi truong Desktop WebView2 ^(.venv + pywebview^)...
"%DESK_UV%" sync --locked --no-install-project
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
if not exist "run_lan_server.py" goto :NO_LAN_SCRIPT

:PROJECT_PYTHON
if exist ".venv\Scripts\python.exe" goto :RUN_PROJECT
set "UV_EXE=uv"
where uv >nul 2>nul
if not errorlevel 1 goto :SYNC_PROJECT
set "UV_EXE=%USERPROFILE%\.local\bin\uv.exe"
if exist "%UV_EXE%" goto :SYNC_PROJECT
echo [LOI] Khong tim thay uv. Hay chay python -m pip install uv.
exit /b 1

:SYNC_PROJECT
"%UV_EXE%" sync --locked --no-install-project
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
where python >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
set "PY_RUN_CMD=python"
goto :EXEC_PY

:CHECK_PY_LAUNCHER
where py >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_UV
if defined USE_STAR_ARGS goto :EXEC_PY3_STAR
py -3 "%TARGET_SCRIPT%"%TARGET_ARGS%
goto :CHECK_ERR

:EXEC_PY3_STAR
py -3 "%TARGET_SCRIPT%" %*
goto :CHECK_ERR

:CHECK_UV
where uv >nul 2>nul
if not errorlevel 1 goto :USE_UV
if exist "%USERPROFILE%\.local\bin\uv.exe" goto :USE_LOCAL_UV
if defined ALLOW_DIRECT_FALLBACK goto :FALLBACK_DIRECT
goto :NO_PYTHON

:FALLBACK_DIRECT
echo [THONG BAO] Chua tim thay Python 3.11+ / uv san sang, chuyen sang run_app.ps1...
goto :RUN_DIRECT

:USE_UV
if defined USE_STAR_ARGS goto :USE_UV_STAR
uv run --no-project python "%TARGET_SCRIPT%"%TARGET_ARGS%
goto :CHECK_ERR

:USE_UV_STAR
uv run --no-project python "%TARGET_SCRIPT%" %*
goto :CHECK_ERR

:USE_LOCAL_UV
if defined USE_STAR_ARGS goto :USE_LOCAL_UV_STAR
"%USERPROFILE%\.local\bin\uv.exe" run --no-project python "%TARGET_SCRIPT%"%TARGET_ARGS%
goto :CHECK_ERR

:USE_LOCAL_UV_STAR
"%USERPROFILE%\.local\bin\uv.exe" run --no-project python "%TARGET_SCRIPT%" %*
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
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_app.ps1"%PS_ARGS%
goto :CHECK_ERR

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
