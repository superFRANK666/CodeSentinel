@echo off
setlocal
where.exe pwsh.exe >nul 2>&1
if errorlevel 1 (
    echo CodeSentinel requires PowerShell 7. Install pwsh and add it to PATH. 1>&2
    exit /b 1
)
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0codesentinel.ps1" %*
exit /b %errorlevel%
