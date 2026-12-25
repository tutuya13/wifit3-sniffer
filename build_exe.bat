@echo off
rem Build wifit3-menu.exe (single file). Pure ASCII on purpose: cmd.exe mis-parses
rem a UTF-8 .bat that mixes chcp with goto/block labels.
setlocal
cd /d "%~dp0"

set "PY=%~dp0wifit3-master\.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo [ERROR] venv not found: %PY%
    echo         Run wifit3_menu.bat once so env_fix.py can rebuild it.
    pause
    exit /b 1
)

"%PY%" -c "import PyInstaller" 1>nul 2>nul
if errorlevel 1 (
    echo [*] Installing PyInstaller ...
    "%PY%" -m pip install --disable-pip-version-check pyinstaller
    if errorlevel 1 (
        echo [ERROR] pip install failed - check your network / proxy.
        pause
        exit /b 1
    )
)

echo [*] Building dist\wifit3-menu.exe ...
"%PY%" -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyi wifit3-menu.spec
if errorlevel 1 (
    echo [ERROR] build failed - see the log above.
    pause
    exit /b 1
)

echo.
echo [OK] dist\wifit3-menu.exe
echo      Self-test: dist\wifit3-menu.exe --selftest
pause
