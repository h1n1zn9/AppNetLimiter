@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "AppNetLimiter.exe" (
    "AppNetLimiter.exe" --register-deskband --restart-explorer
) else (
    ".venv\Scripts\python.exe" "main.py" --register-deskband --restart-explorer
)
echo.
echo 已更新並重新整理 Windows 工作列！
echo 若工作列尚未顯示，請在下方工作列空白處按「滑鼠右鍵」-^>「工具列(T)」-^> 勾選「AppNetLimiter」。
pause
