@echo off
setlocal
set "ROOT=%~dp0"
set "JAR=%ROOT%dist\e2ee-server.jar"

if not exist "%JAR%" (
    echo Building runnable server JAR...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%build-jar.ps1"
    if errorlevel 1 exit /b %errorlevel%
)

java -jar "%JAR%" %*
exit /b %errorlevel%
