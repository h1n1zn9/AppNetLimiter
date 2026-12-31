@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0" || exit /b 1
if exist "AppNetLimiter.exe" (
    "AppNetLimiter.exe" --register-deskband --restart-explorer
) else (
if not exist ".venv\Scripts\python.exe" (
echo 請安裝 Python 並在專案目錄執行
echo python -m venv .venv
echo .venv\Scripts\python.exe -m pip install -r requirements.txt
pause
exit /b 1
)
    ".venv\Scripts\python.exe" "main.py" --register-deskband --restart-explorer
)
if errorlevel 1 (
    echo 工作列工具列註冊命令失敗，請檢查上方錯誤訊息。
    pause
    exit /b 1
)
echo.
echo 已更新並重新整理 Windows 工作列！
echo 若工作列尚未顯示，請在下方工作列空白處按「滑鼠右鍵」-^>「工具列(T)」-^> 勾選「AppNetLimiter」。
pause
