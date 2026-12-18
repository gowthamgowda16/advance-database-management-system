@echo off
REM ====================================================================
REM  Apex Bank Management System - Tomcat Deployer
REM  Compiles BankTomcatProxyServlet and deploys bank.war to Tomcat 10
REM ====================================================================

set "TOMCAT_HOME=C:\Tomcat\apache-tomcat-10.1.59"
set "PROJECT_HOME=C:\gowtham\bank"

echo [*] Target Tomcat Home: %TOMCAT_HOME%
echo [*] Project Home:       %PROJECT_HOME%

if not exist "%TOMCAT_HOME%\lib\servlet-api.jar" (
    echo [-] Error: servlet-api.jar not found at %TOMCAT_HOME%\lib
    pause
    exit /b 1
)

echo [*] Compiling Java Gateway Servlet...
javac -cp "%TOMCAT_HOME%\lib\servlet-api.jar" -d "%PROJECT_HOME%\tomcat\WEB-INF\classes" "%PROJECT_HOME%\tomcat\src\com\bank\tomcat\BankTomcatProxyServlet.java"
if %ERRORLEVEL% neq 0 (
    echo [-] Compilation failed.
    pause
    exit /b 1
)

echo [*] Building bank.war package...
cd /d "%PROJECT_HOME%\tomcat"
jar -cvf "%PROJECT_HOME%\bank.war" WEB-INF

echo [*] Deploying to %TOMCAT_HOME%\webapps\bank.war ...
copy /y "%PROJECT_HOME%\bank.war" "%TOMCAT_HOME%\webapps\bank.war"
if not exist "%TOMCAT_HOME%\webapps\bank\WEB-INF" mkdir "%TOMCAT_HOME%\webapps\bank\WEB-INF"
xcopy /s /e /y "%PROJECT_HOME%\tomcat\WEB-INF\*" "%TOMCAT_HOME%\webapps\bank\WEB-INF\"

echo.
echo [OK] Successfully deployed to Apache Tomcat!
echo [OK] You can now access: http://localhost:8080/bank/
echo ====================================================================
pause

