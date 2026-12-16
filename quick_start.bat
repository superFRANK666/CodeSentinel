@echo off
setlocal
if not "%~1"=="" goto wrapper
pushd "%~dp0" || exit /b 1
".\CodeSentinel.exe" --gui
set "result=%errorlevel%"
popd
exit /b %result%
:wrapper
"%~dp0codesentinel.cmd" %*
