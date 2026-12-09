@echo off
setlocal
cd /d "%~dp0"
node factory\generate-learning-content.mjs || exit /b 1
start "" http://127.0.0.1:4178
node lab\server.mjs
