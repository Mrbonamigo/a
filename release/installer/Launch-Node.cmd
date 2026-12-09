@echo off
setlocal
set "AIPC_ROOT=%~dp0"
pushd "%AIPC_ROOT%components\node"
call start-aipc-node.cmd %*
set "AIPC_EXIT=%ERRORLEVEL%"
popd
endlocal & exit /b %AIPC_EXIT%
