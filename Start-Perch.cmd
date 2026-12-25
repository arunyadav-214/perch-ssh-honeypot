@echo off
setlocal
cd /d "%~dp0"
py -3 -c "import sys;sys.exit(sys.version_info < (3,11))" >nul 2>nul
if not errorlevel 1 (
    py -3 -m perch --open
) else (
    python -c "import sys;sys.exit(sys.version_info < (3,11))" >nul 2>nul
    if errorlevel 1 (
        echo The live sensor needs Python 3.11 or newer from https://www.python.org/downloads/
        if exist "Perch-Demo-v2.html" (
            echo Opening the offline demo instead. No sensor is running.
            start "" "Perch-Demo-v2.html"
        )
        pause
        exit /b 1
    )
    python -m perch --open
)
if errorlevel 1 pause
