@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "AppNetLimiter.exe" (
    start "" "AppNetLimiter.exe"
) else if exist "dist\AppNetLimiter.exe" (
    start "" "dist\AppNetLimiter.exe"
) else (
    start "" ".venv\Scripts\pythonw.exe" "main.py"
)
