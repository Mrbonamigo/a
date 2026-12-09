@echo off
setlocal
cd /d "%~dp0"
node factory\generate-learning-content.mjs || exit /b 1
node factory\build-packages.mjs || exit /b 1
node factory\audit-packages.mjs || exit /b 1
node factory\verify-r002.mjs || exit /b 1
echo R002 verification completed successfully.
