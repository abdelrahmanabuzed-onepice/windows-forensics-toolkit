@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PY_EXE="
set "PY_ARG="
if exist "C:\Program Files\Python312\python.exe" (
    set "PY_EXE=C:\Program Files\Python312\python.exe"
) else (
    py -3.12 --version >nul 2>nul
    if not errorlevel 1 (
        set "PY_EXE=py"
        set "PY_ARG=-3.12"
    ) else if exist "C:\Program Files\Python311\python.exe" (
        set "PY_EXE=C:\Program Files\Python311\python.exe"
    ) else (
        py -3.11 --version >nul 2>nul
        if not errorlevel 1 (
            set "PY_EXE=py"
            set "PY_ARG=-3.11"
        ) else (
            where py >nul 2>nul
            if not errorlevel 1 (
                set "PY_EXE=py"
                set "PY_ARG=-3"
            ) else (
                where python >nul 2>nul
                if not errorlevel 1 set "PY_EXE=python"
            )
        )
    )
)

if not defined PY_EXE (
    echo [ERROR] Python 3.11 or 3.12 was not found on this system.
    pause
    exit /b 1
)

if "%~1"=="" (
    echo ============================================================
    echo  Windows Forensics ^& Incident Response Toolkit -- CLI Help
    echo ============================================================
    echo.
    "!PY_EXE!" !PY_ARG! main.py --help
    echo.
    echo Example:
    echo   START_FORENSICS_HELP.bat --audit-all --json
    echo.
    pause
    exit /b 0
) else (
    "!PY_EXE!" !PY_ARG! main.py %*
    exit /b !errorlevel!
)
