@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
echo 請安裝 Python 並在專案目錄執行
echo python -m venv .venv
echo .venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
pause
exit /b 1
)
echo [1/2] 編譯 Windows 工作列即時網速工具列 (AppNetLimiterDeskBand.dll)...
powershell -NoProfile -ExecutionPolicy Bypass -File "deskband\build_deskband.ps1"
if errorlevel 1 (
    echo 編譯工具列元件失敗！
    pause
    exit /b 1
)

echo [2/2] 使用 PyInstaller 打包為單一獨立執行檔 (AppNetLimiter.exe)...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean AppNetLimiter.spec
if errorlevel 1 (
    echo PyInstaller 打包失敗！
    pause
    exit /b 1
)

copy /y "dist\AppNetLimiter.exe" "AppNetLimiter.exe" >nul
if errorlevel 1 (
    echo 複製失敗，AppNetLimiter.exe 可能正在執行或被鎖定。請關閉程式後重試。
    pause
    exit /b 1
)

echo.
echo 單檔版打包完成！只需單獨一顆檔案即可隨處執行：
echo   - AppNetLimiter.exe
echo   - dist\AppNetLimiter.exe
pause
