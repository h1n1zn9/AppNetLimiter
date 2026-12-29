@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "AppNetLimiter.exe" (
    "AppNetLimiter.exe" --unregister-deskband
) else if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "main.py" --unregister-deskband
) else (
    python "main.py" --unregister-deskband
)
pause
