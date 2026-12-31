# ⚡ AppNetLimiter — 指定應用網路限速器 & Windows 工作列即時網速工具列

專為 Windows 打造的**單檔免安裝**網路頻寬控制與即時網速監控工具。支援直接於 **Windows 工作列即時查看上傳與下載速度**，並可針對**指定應用程式 (`.exe`)** 個別限制下載／上傳頻寬或一鍵封鎖連線。

👉 **詳細圖文步驟與排解說明請參閱：[📖 完整使用教學 (使用教學.md)](./使用教學.md)**

---

## ✨ 核心功能

- **📊 Windows 工作列即時上下載網速工具列（`工具列(T)` → `AppNetLimiter`）**：
  - 在下方 Windows 工作列空白處按右鍵 →「**工具列(T)**」→ 勾選「**AppNetLimiter**」，即可直接嵌入工作列即時顯示 **`↑ 上傳`** 與 **`↓ 下載`** 速度。
  - **原生獨立運作**：無須保持主程式開啟、無須管理員權限，並自動排除 VPN／虛擬機虛擬網卡避免流量重複計算，且自動避開 `WirelessBattery` 等第三方工作列圖示防止重疊。
  - **右鍵快速選單**：檢視本次累計流量與最高峰值、切換指定監控網卡、調整 `↑/↓` 上下顯示順序、低速顯示 `B/s` 與 `0.5 秒` 高頻更新。
- **🎯 指定應用程式雙向限速與斷網**：
  - 依執行檔名稱（如 `chrome.exe`、`steam.exe`、`discord.exe`）或瀏覽任意 `.exe` 設定獨立下載與上傳上限（`KB/s` / `MB/s`），亦支援單一應用完全斷網封鎖。
- **⚙️ 平滑封包排程核心（WinDivert）**：
  - 透過 `Layer.FLOW` 即時追蹤程序連線 Port 與 PID 對應，搭配 **Virtual-Time Token Pacing + Bounded Tail-Drop** 演算法，相容 Windows 大封包合併（RSC/LSO），限速精準平滑；被動統計持續運作，僅在有目標埠時才開啟主動攔截。
- **📌 系統匣常駐與桌面懸浮流量窗**：
  - 支援關閉視窗自動縮至右下角系統匣背景執行，以及可自由拖曳的置頂迷你「懸浮流量窗」。

---

## 🚀 快速開始

1. **直接執行單一獨立執行檔（免安裝、無須 Python 環境）**：
   前往 **[GitHub Releases](https://github.com/h1n1zn9/AppNetLimiter/releases/latest)** 下載最新單一獨立執行檔 **`AppNetLimiter.exe`**，雙擊即可使用（單一檔案內已完整封裝核心驅動與工作列元件）。
2. **查看詳細操作步驟**：
   請閱讀 **[使用教學.md](./使用教學.md)**。

---

## 🗂 專案結構

| 檔案 / 目錄 | 說明 |
| :--- | :--- |
| `AppNetLimiter.exe`（Releases） | 單一獨立免安裝執行檔，於 [GitHub Releases](https://github.com/h1n1zn9/AppNetLimiter/releases) 發布（不納入 Git 追蹤） |
| `使用教學.md` | 完整功能操作教學、CLI 參數與常見問題排解 |
| `main.py` | 應用程式進入點、單一實例鎖、UAC 提權與 CLI 參數處理 |
| `gui.py` | CustomTkinter 主視窗、規則編輯器、系統匣與桌面懸浮流量窗 |
| `limiter_engine.py` | WinDivert 封包攔截、Virtual-Time Pacer 排程與流量統計核心 |
| `process_scanner.py` | 高速 Socket Port 對 PID / `.exe` 映射與活躍網路應用掃描 |
| `config_store.py` | 執行緒安全的規則與偏好設定 JSON 持久化管理 |
| `deskband_manager.py` | Windows 工作列 DeskBand 部署、登錄檔管理與工作列重整橋接 |
| `deskband/` | C# 原生 `IDeskBand2` 即時上下載測速工具列原始碼與編譯腳本 |
| `tests/` | 封包解析、限速排程器、統計器與設定模組自動化單元測試 |
| `打包執行檔.bat` | 一鍵重新編譯 C# 工具列 DLL 並透過 PyInstaller 封裝單一 `.exe` |

## 執行時建立的檔案與登錄項目

實際建立的項目取決於使用的功能與權限。

- `%LOCALAPPDATA%\AppNetLimiter\` 存放設定 `limiter_config.json`、備份 `limiter_config.json.bak` 和暫存檔 `limiter_config.json.tmp`。主程式與工具列使用 `launcher_path.txt`、`telemetry.txt`、`ipc_cmd.txt`、`toolbar_settings.ini`，寫入時可能有 `.tmp`。非單檔模式也可能建立 `app_net_limiter.ico`。
- 使用者工具列位於同目錄下的 `DeskBand\AppNetLimiterDeskBand.dll`，另有 `AppNetLimiterDeskBand.dll.fullname` 和更新時保留的 `AppNetLimiterDeskBand.old.<ts>.dll`。
- 以系統管理員啟動單檔版時，程式會將 `WinDivert64.dll` 和 `WinDivert64.sys` 部署至 `%ProgramData%\AppNetLimiter\Driver\` 並鎖定 ACL。執行期間使用 `WinDivert` 核心驅動服務。
- 以系統管理員註冊工具列時，另將 `AppNetLimiterDeskBand.dll` 部署至 `%ProgramFiles%\AppNetLimiter\DeskBand\` 並鎖定 ACL。
- 工具列註冊會寫入 `HKCU\Software\Classes\CLSID\{9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1}` 和 `HKCU\Software\Classes\AppNetLimiter.DeskBand`。全機註冊另寫入 `HKLM\Software\Classes\CLSID\{9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1}` 和 `HKLM\Software\Classes\AppNetLimiter.DeskBand`。

## 完整移除步驟

1. 從系統匣選擇「完全結束程式」。如需保留規則，先備份 `limiter_config.json`。
2. 在工作列的「工具列」取消勾選 AppNetLimiter。**刪除 DLL 前**，在主程式目錄開啟 PowerShell，執行 `.\AppNetLimiter.exe --unregister-deskband`，確認取消註冊成功。曾以系統管理員註冊者也須以系統管理員執行。
3. 在工作管理員中重新啟動「Windows 檔案總管」（Explorer），讓它釋放 DLL。
4. 刪除 `%LOCALAPPDATA%\AppNetLimiter\`、`%ProgramData%\AppNetLimiter\Driver\`、`%ProgramFiles%\AppNetLimiter\DeskBand\` 與主程式 `AppNetLimiter.exe`。受保護的目錄需要管理員權限。若驅動仍被占用，請重新開機後再試。
