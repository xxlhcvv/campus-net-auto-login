@echo off
REM ============================================================
REM CampusNetAutoLogin - install scheduled task
REM Runs with normal (limited) privileges; no elevation needed.
REM Note: netsh WiFi connect/add-profile for the current user works
REM without elevation on typical setups.
REM Creates a task that launches the guardian (run_hidden.vbs)
REM 20s after user logon so the watchdog auto-restarts on crash.
REM The interpreter is verified to import requests/bs4/psutil,
REM same check as run_hidden.vbs, before the task is created.
REM 注意：与 Startup 文件夹自启二选一即可，同时启用会重复拉起。
REM 路径全部相对本脚本目录，项目可自由移动。
REM ============================================================
set "BASE=%~dp0"
set "VBS=%BASE%run_hidden.vbs"
set "SCRIPT=%BASE%campus_login.py"
set "PYW=%BASE%.venv\Scripts\pythonw.exe"
if not exist "%VBS%" (
    echo [FAIL] run_hidden.vbs not found next to this script.
    pause
    exit /b 1
)
if not exist "%SCRIPT%" (
    echo [FAIL] campus_login.py not found next to this script.
    pause
    exit /b 1
)
if exist "%PYW%" goto :check_deps
goto :find_path_python

:check_deps
"%PYW%" -c "import requests, bs4, psutil" >nul 2>nul
if %errorlevel%==0 goto :have_python
echo [WARN] Project .venv python cannot import requests/bs4/psutil, trying PATH pythonw.
goto :find_path_python

:find_path_python
set "PYW="
for /f "delims=" %%I in ('where pythonw.exe 2^>nul') do if not defined PYW set "PYW=%%I"
if not defined PYW goto :no_python
if not exist "%PYW%" goto :no_python
"%PYW%" -c "import requests, bs4, psutil" >nul 2>nul
if %errorlevel%==0 goto :have_python
echo [FAIL] Found pythonw but it cannot import requests/bs4/psutil: %PYW%
echo [FAIL] Install dependencies first: python -m pip install -r "%BASE%requirements.txt"
pause
exit /b 1

:no_python
echo [FAIL] pythonw.exe not found. Create .venv or add Python to PATH.
pause
exit /b 1

:have_python
echo [INFO] Using interpreter: %PYW%
echo [INFO] Using guardian:    %VBS%

schtasks /create /tn "CampusNetAutoLogin" /tr "wscript.exe //B //Nologo \"%VBS%\"" /sc onlogon /delay 0000:20 /rl limited /f
if %errorlevel%==0 (
    echo [OK] Scheduled task "CampusNetAutoLogin" installed.
) else (
    echo [FAIL] Could not create the task. Check Task Scheduler service and try again.
)
pause
