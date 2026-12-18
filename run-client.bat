@echo off
setlocal
set "ROOT=%~dp0"
set "JAR=%ROOT%dist\e2ee-chat.jar"

if not exist "%JAR%" (
    echo Building runnable client JAR...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%build-jar.ps1"
    if errorlevel 1 exit /b %errorlevel%
)

java -jar "%JAR%" %*
exit /b %errorlevel%
