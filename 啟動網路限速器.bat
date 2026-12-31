@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0" || exit /b 1
if exist ".venv\Scripts\pythonw.exe" if exist "main.py" (
    start "" ".venv\Scripts\pythonw.exe" "main.py"
    exit /b
)
for %%E in ("dist\AppNetLimiter.exe" "AppNetLimiter.exe") do (
    if exist "%%~E" (
        start "" "%%~fE"
        exit /b
    )
)
if not exist "main.py" (
    echo 找不到 main.py，請下載完整原始碼或 AppNetLimiter.exe。
    pause
    exit /b 1
)
for %%P in (pyw.exe pythonw.exe) do (
    if not "%%~$PATH:P"=="" (
        start "" "%%~$PATH:P" "main.py"
        exit /b
    )
)
echo 請安裝 Python 並在專案目錄執行
echo python -m venv .venv
echo .venv\Scripts\python.exe -m pip install -r requirements.txt
pause
exit /b 1
