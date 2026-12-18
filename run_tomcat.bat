@echo off
REM ====================================================================
REM  Apex Bank Management System - Run in Apache Tomcat
REM  Starts Apache Tomcat 10 and opens http://localhost:8080/bank/
REM ====================================================================

set "CATALINA_HOME=C:\Tomcat\apache-tomcat-10.1.59"

echo ====================================================================
echo  APEX BANK - APACHE TOMCAT LAUNCHER
echo ====================================================================
echo [*] Checking Tomcat bin directory: %CATALINA_HOME%\bin
if not exist "%CATALINA_HOME%\bin\startup.bat" (
    echo [-] Error: startup.bat not found at %CATALINA_HOME%\bin
    pause
    exit /b 1
)

echo [*] Starting Apache Tomcat Server...
call "%CATALINA_HOME%\bin\startup.bat"

echo.
echo [OK] Tomcat started on port 8080.
echo [*] Opening Apex Bank on Tomcat: http://localhost:8080/bank/
start http://localhost:8080/bank/
pause

