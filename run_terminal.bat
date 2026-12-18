@echo off
REM ====================================================================
REM  Apex Bank Management System - Run in Terminal
REM  Starts Flask server directly at http://127.0.0.1:5000
REM ====================================================================

cd /d "C:\gowtham\bank"
echo ====================================================================
echo  APEX BANK - TERMINAL LAUNCHER
echo ====================================================================
echo [*] Testing MySQL database connectivity...
python test_db_connection.py
if %ERRORLEVEL% neq 0 (
    echo [-] Database connection verification failed.
    echo [*] Please verify MySQL is running and check your password in .env
    pause
    exit /b 1
)

echo.
echo [*] Starting Flask web server on http://127.0.0.1:5000 ...
python app.py
pause

