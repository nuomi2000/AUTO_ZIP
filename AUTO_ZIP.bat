@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul 2>&1

rem ===== CONFIG =====
rem Optional: set BZ path explicitly (leave blank for automatic discovery)
set "BZ="
set "PWDFILE=%~dp0passwords.txt"
set "MAXFILES=10"
set "MINARCHSIZE_MB=10"
set "MAX_DEPTH=15"
set "PARALLEL_WORKERS=8"
set "LOGDIR=%~dp0logs"
rem ==================

set "SCRIPTDIR=%~dp0"
set "EXE=%~dp0AUTO_ZIP.exe"

if not exist "%EXE%" (
    echo [ERROR] AUTO_ZIP.exe not found: "%EXE%"
    pause
    exit /b 1
)

"%EXE%" %*
set "EXITCODE=%ERRORLEVEL%"
if not "%EXITCODE%"=="0" pause
exit /b %EXITCODE%
