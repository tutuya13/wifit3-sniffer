@echo off
rem NOTE: keep this file ASCII-only. cmd re-reads the file by byte offset after
rem "chcp 65001" + goto, so multi-byte chars here would corrupt parsing.
chcp 65001 >nul
title wifit3 wireless capture tool
cd /d "%~dp0"

set "PY=%~dp0wifit3-master\.venv\Scripts\python.exe"
set "VENV_OK="

rem Existence check is not enough: a venv whose pyvenv.cfg points at a deleted
rem base interpreter still has python.exe, but it exits immediately (code 103).
if exist "%PY%" (
    "%PY%" -c "import sys" >nul 2>nul
    if not errorlevel 1 set "VENV_OK=1"
)
if defined VENV_OK goto :run

echo.
echo [ERROR] Python virtualenv is missing or broken (base interpreter gone).
echo.
set "BOOT="
where py >nul 2>nul
if not errorlevel 1 set "BOOT=py -3"
if not defined BOOT (
    where python >nul 2>nul
    if not errorlevel 1 set "BOOT=python"
)
if not defined BOOT goto :nopy

echo [*] Trying to rebuild the environment automatically...
echo.
%BOOT% "%~dp0env_fix.py"
if errorlevel 1 goto :fail
if not exist "%PY%" goto :fail
"%PY%" -c "import sys" >nul 2>nul
if errorlevel 1 goto :fail
echo.

:run
"%PY%" "%~dp0wifit3_menu.py"
set "RC=%ERRORLEVEL%"
rem -1073741510 (0xC000013A) = interrupted by Ctrl+C: not an error, just leave quietly.
if "%RC%"=="-1073741510" exit /b 0
if "%RC%"=="3221225786" exit /b 0
if not "%RC%"=="0" (
    echo.
    echo [exit code %RC%]
    if "%RC%"=="103" echo 103 = interpreter path invalid - run env_fix.py to rebuild.
    pause
)
exit /b %RC%

:fail
echo.
echo [ERROR] Environment repair failed, see messages above.
pause
exit /b 1

:nopy
echo [ERROR] No Python found. Install Python 3.11+ and tick "Add python.exe to PATH".
echo         https://www.python.org/downloads/
pause
exit /b 1
