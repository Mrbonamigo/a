@echo off
setlocal
set "AIPC_ROOT=%~dp0"
set "DOTNET_ROOT=%AIPC_ROOT%runtime\dotnet"
"%DOTNET_ROOT%\dotnet.exe" "%AIPC_ROOT%components\workbench\Aipc.Workbench.App.dll" %*
endlocal
