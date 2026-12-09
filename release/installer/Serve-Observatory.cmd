@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\Serve-AIPC-Static.ps1" -Root "%~dp0components\observatory" -Port 8765 -OpenBrowser
