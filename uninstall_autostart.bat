@echo off
REM ============================================================
REM CampusNetAutoLogin - remove all autostart entries and stop processes
REM 1) Deletes the scheduled task (needs administrator).
REM 2) Deletes the Startup-folder launcher (shortcut or vbs copy).
REM 3) Stops the running guardian/watchdog (only processes whose
REM    command line mentions campus_login.py / CampusNetAutoLogin).
REM ============================================================
schtasks /delete /tn "CampusNetAutoLogin" /f 2>nul
if %errorlevel%==0 (echo [OK] Scheduled task removed.) else (echo [INFO] No scheduled task found or not admin.)

set "STARTUP=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
if exist "%STARTUP%\CampusNetAutoLogin.vbs" (
    del "%STARTUP%\CampusNetAutoLogin.vbs"
    echo [OK] Startup-folder launcher (vbs) removed.
) else (
    echo [INFO] No Startup-folder vbs launcher found.
)
if exist "%STARTUP%\CampusNetAutoLogin.lnk" (
    del "%STARTUP%\CampusNetAutoLogin.lnk"
    echo [OK] Startup-folder shortcut removed.
) else (
    echo [INFO] No Startup-folder shortcut found.
)

echo [INFO] Stopping running guardian/watchdog...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter 'Name=''wscript.exe''' | Where-Object { $_.CommandLine -like '*CampusNetAutoLogin*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter 'Name=''pythonw.exe''' | Where-Object { $_.CommandLine -like '*campus_login.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo [OK] Done.
pause
