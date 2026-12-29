"""Windows Taskbar DeskBand ('工具列(T)') installer, registry manager, and live IPC bridge."""

from __future__ import annotations

import ctypes
import glob
import os
import shutil
import subprocess
import sys
import time
import winreg
from typing import List, Optional, Tuple

import psutil

from config_store import AppRule
from limiter_engine import is_user_admin

DESKBAND_CLSID = "{9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1}"
DESKBAND_PROGID = "AppNetLimiter.DeskBand"
DESKBAND_CLASS = "AppNetLimiterDeskBand.DeskBand"
DESKBAND_DISPLAY_NAME = "AppNetLimiter"
DESKBAND_VERSION = "2.1.0.0"
CATID_DESKBAND = "{00021492-0000-0000-C000-000000000046}"


def get_shared_ipc_dir() -> str:
    """Return %LOCALAPPDATA%\\AppNetLimiter shared between Explorer DeskBand and AppNetLimiter."""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    path = os.path.join(base, "AppNetLimiter")
    os.makedirs(path, exist_ok=True)
    return path


def get_bundled_deskband_dll() -> str:
    """Locate compiled AppNetLimiterDeskBand.dll whether running from source, onedir, or onefile."""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "deskband", "AppNetLimiterDeskBand.dll"))
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        candidates.append(os.path.join(exe_dir, "deskband", "AppNetLimiterDeskBand.dll"))
        candidates.append(os.path.join(exe_dir, "_internal", "deskband", "AppNetLimiterDeskBand.dll"))
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "deskband", "AppNetLimiterDeskBand.dll"))
    candidates.append(os.path.join(get_shared_ipc_dir(), "DeskBand", "AppNetLimiterDeskBand.dll"))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return candidates[0]


def get_deployed_deskband_dll() -> str:
    """Permanent user-local path loaded by explorer.exe so app rebuilds never conflict."""
    target_dir = os.path.join(get_shared_ipc_dir(), "DeskBand")
    os.makedirs(target_dir, exist_ok=True)
    return os.path.join(target_dir, "AppNetLimiterDeskBand.dll")


def _cleanup_old_dlls(target_dir: str) -> None:
    """Best-effort cleanup of previously renamed old DeskBand DLLs that are no longer locked."""
    for old_file in glob.glob(os.path.join(target_dir, "AppNetLimiterDeskBand.old.*.dll")):
        try:
            os.remove(old_file)
        except OSError:
            pass


def deploy_deskband_dll(src_dll: str) -> str:
    """Copy updated DeskBand DLL into %LOCALAPPDATA%\\AppNetLimiter\\DeskBand even if Explorer holds a lock."""
    dst_dll = get_deployed_deskband_dll()
    dst_dir = os.path.dirname(dst_dll)
    _cleanup_old_dlls(dst_dir)

    if os.path.normcase(os.path.abspath(src_dll)) == os.path.normcase(os.path.abspath(dst_dll)):
        return dst_dll

    try:
        shutil.copy2(src_dll, dst_dll)
    except OSError:
        # Explorer currently has dst_dll mapped; rename locked file in-place (allowed on NTFS) and write fresh copy
        rotated = os.path.join(dst_dir, f"AppNetLimiterDeskBand.old.{int(time.time() * 1000)}.dll")
        try:
            if os.path.exists(dst_dll):
                os.replace(dst_dll, rotated)
            shutil.copy2(src_dll, dst_dll)
        except OSError:
            alt_dll = os.path.join(dst_dir, f"AppNetLimiterDeskBand_{DESKBAND_VERSION}.dll")
            try:
                shutil.copy2(src_dll, alt_dll)
                dst_dll = alt_dll
            except OSError:
                if not os.path.isfile(dst_dll):
                    dst_dll = src_dll

    if os.path.isfile(src_dll + ".fullname"):
        try:
            shutil.copy2(src_dll + ".fullname", dst_dll + ".fullname")
        except OSError:
            pass

    return dst_dll


def write_launcher_metadata() -> None:
    """Record current executable/launcher path so double-clicking DeskBand can open the main window."""
    ipc_dir = get_shared_ipc_dir()
    if getattr(sys, "frozen", False):
        launcher = os.path.abspath(sys.executable)
    else:
        root_dir = os.path.dirname(os.path.abspath(__file__))
        exe_single = os.path.join(root_dir, "AppNetLimiter.exe")
        exe_dist_single = os.path.join(root_dir, "dist", "AppNetLimiter.exe")
        exe_dist = os.path.join(root_dir, "dist", "AppNetLimiter", "AppNetLimiter.exe")
        bat_candidate = os.path.join(root_dir, "啟動網路限速器.bat")
        if os.path.isfile(exe_single):
            launcher = exe_single
        elif os.path.isfile(exe_dist_single):
            launcher = exe_dist_single
        elif os.path.isfile(bat_candidate):
            launcher = bat_candidate
        elif os.path.isfile(exe_dist):
            launcher = exe_dist
        else:
            launcher = os.path.abspath(sys.argv[0])

    meta_file = os.path.join(ipc_dir, "launcher_path.txt")
    try:
        with open(meta_file, "w", encoding="utf-8") as f:
            f.write(launcher)
    except OSError:
        pass


def publish_telemetry(
    state: str,
    active_count: int,
    global_enabled: bool,
    dl_str: str,
    ul_str: str,
    rules: List[AppRule],
    telemetry_path: Optional[str] = None,
) -> None:
    """Write live state to %LOCALAPPDATA%\\AppNetLimiter\\telemetry.txt for IPC presence detection."""
    tel_path = os.fspath(telemetry_path) if telemetry_path else os.path.join(get_shared_ipc_dir(), "telemetry.txt")
    now_ms = int(time.time() * 1000)

    active_summaries = []
    if global_enabled:
        for r in rules:
            if r.has_active_constraint:
                if r.block_all:
                    active_summaries.append(f"{r.app_key}(封鎖)")
                else:
                    active_summaries.append(f"{r.app_key}")
    summary_line = "受控: " + ", ".join(active_summaries[:4]) if active_summaries else ""

    line1 = f"{now_ms}|{state}|{active_count}|{'1' if global_enabled else '0'}|{dl_str}|{ul_str}"
    payload = (line1 + "\n" + summary_line + "\n").encode("utf-8")

    try:
        try:
            with open(tel_path, "rb") as f:
                stamp, _, content = f.read().partition(b"|")
            # Explorer considers the GUI offline after 4.5 seconds.
            if content == payload.partition(b"|")[2] and 0 <= now_ms - int(stamp) < 3000:
                return
        except (FileNotFoundError, ValueError):
            pass
        tmp = tel_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(payload)
        os.replace(tmp, tel_path)
    except OSError:
        pass


def clear_telemetry() -> None:
    """Mark main GUI offline cleanly when application exits."""
    tel_path = os.path.join(get_shared_ipc_dir(), "telemetry.txt")
    try:
        if os.path.exists(tel_path):
            os.remove(tel_path)
    except OSError:
        pass


class DeskBandIpcPoller:
    """Polls %LOCALAPPDATA%\\AppNetLimiter\\ipc_cmd.txt for commands from the Taskbar DeskBand."""

    def __init__(self) -> None:
        self._cmd_path = os.path.join(get_shared_ipc_dir(), "ipc_cmd.txt")
        self._last_token = self._read_raw()

    def _read_raw(self) -> str:
        try:
            if not os.path.isfile(self._cmd_path):
                return ""
            with open(self._cmd_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""

    def poll_command(self) -> Optional[str]:
        raw = self._read_raw()
        if not raw or raw == self._last_token:
            return None
        self._last_token = raw
        parts = raw.split("|", 1)
        return parts[0].strip() if parts else None


def _file_url(path: str) -> str:
    norm = os.path.abspath(path).replace("\\", "/")
    return "file:///" + norm


def _get_assembly_full_name(dll_path: str) -> str:
    """Read PublicKeyToken/FullName or fall back to standard strong/unsigned name."""
    token_file = dll_path + ".fullname"
    if os.path.isfile(token_file):
        try:
            with open(token_file, "r", encoding="utf-8-sig") as f:
                val = f.read().lstrip("\ufeff").strip()
                if val:
                    return val
        except OSError:
            pass
    return f"AppNetLimiterDeskBand, Version={DESKBAND_VERSION}, Culture=neutral, PublicKeyToken=null"


def _delete_reg_tree(hive, subkey: str) -> None:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
            while True:
                try:
                    child = winreg.EnumKey(k, 0)
                except OSError:
                    break
                _delete_reg_tree(hive, f"{subkey}\\{child}")
        winreg.DeleteKeyEx(hive, subkey, winreg.KEY_WOW64_64KEY, 0)
    except OSError:
        pass


def _write_deskband_keys(root_hive, dll_path: str, asm_full_name: str) -> None:
    codebase = _file_url(dll_path)
    clsid_base = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}"

    # Remove stale version subkeys (e.g. 1.0.0.0 / 2.0.0.0) before writing current version
    for old_ver in ("1.0.0.0", "2.0.0.0"):
        _delete_reg_tree(root_hive, f"{clsid_base}\\InprocServer32\\{old_ver}")

    with winreg.CreateKeyEx(root_hive, clsid_base, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, DESKBAND_DISPLAY_NAME)
        winreg.SetValueEx(k, "MenuText", 0, winreg.REG_SZ, DESKBAND_DISPLAY_NAME)
        winreg.SetValueEx(k, "HelpText", 0, winreg.REG_SZ, "即時上傳及下載網速監控工具列")

    inproc_path = f"{clsid_base}\\InprocServer32"
    with winreg.CreateKeyEx(root_hive, inproc_path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "mscoree.dll")
        winreg.SetValueEx(k, "ThreadingModel", 0, winreg.REG_SZ, "Both")
        winreg.SetValueEx(k, "Class", 0, winreg.REG_SZ, DESKBAND_CLASS)
        winreg.SetValueEx(k, "Assembly", 0, winreg.REG_SZ, asm_full_name)
        winreg.SetValueEx(k, "RuntimeVersion", 0, winreg.REG_SZ, "v4.0.30319")
        winreg.SetValueEx(k, "CodeBase", 0, winreg.REG_SZ, codebase)

    with winreg.CreateKeyEx(
        root_hive, f"{inproc_path}\\{DESKBAND_VERSION}", 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    ) as k:
        winreg.SetValueEx(k, "Class", 0, winreg.REG_SZ, DESKBAND_CLASS)
        winreg.SetValueEx(k, "Assembly", 0, winreg.REG_SZ, asm_full_name)
        winreg.SetValueEx(k, "RuntimeVersion", 0, winreg.REG_SZ, "v4.0.30319")
        winreg.SetValueEx(k, "CodeBase", 0, winreg.REG_SZ, codebase)

    cat_path = f"{clsid_base}\\Implemented Categories\\{CATID_DESKBAND}"
    with winreg.CreateKeyEx(root_hive, cat_path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY):
        pass

    progid_path = f"Software\\Classes\\{DESKBAND_PROGID}"
    with winreg.CreateKeyEx(root_hive, progid_path, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, DESKBAND_CLASS)
    with winreg.CreateKeyEx(root_hive, f"{progid_path}\\CLSID", 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, DESKBAND_CLSID)


def flush_explorer_deskband_cache() -> None:
    """Clear Explorer's cached CATID_DeskBand list so '工具列(T)' shows AppNetLimiter immediately."""
    cache_subkeys = [
        f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Discardable\\PostSetup\\Component Categories\\{CATID_DESKBAND}\\Enum",
        f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Discardable\\PostSetup\\Component Categories64\\{CATID_DESKBAND}\\Enum",
    ]
    for sub in cache_subkeys:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
        except OSError:
            pass


def is_deskband_registered(require_machine: bool = False) -> bool:
    """Check whether current-version AppNetLimiter DeskBand is registered."""
    cat_path = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}\\Implemented Categories\\{CATID_DESKBAND}"
    ver_path = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}\\InprocServer32\\{DESKBAND_VERSION}"
    # Note: HKCU\Software\Classes overrides HKLM\Software\Classes in Explorer's HKEY_CLASSES_ROOT view
    hives = (winreg.HKEY_LOCAL_MACHINE,) if require_machine else (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE)
    for hive in hives:
        try:
            with winreg.OpenKey(hive, cat_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                pass
            with winreg.OpenKey(hive, ver_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
                return True
        except OSError:
            continue
    return False


def register_deskband() -> Tuple[bool, str]:
    """Deploy AppNetLimiterDeskBand.dll and register it into Windows '工具列(T)' menu."""
    src_dll = get_bundled_deskband_dll()
    if not os.path.isfile(src_dll):
        return (False, f"找不到工具列元件檔案：{src_dll}")

    dst_dll = deploy_deskband_dll(src_dll)
    asm_full_name = _get_assembly_full_name(src_dll)
    write_launcher_metadata()

    try:
        _write_deskband_keys(winreg.HKEY_CURRENT_USER, dst_dll, asm_full_name)
        if is_user_admin():
            try:
                _write_deskband_keys(winreg.HKEY_LOCAL_MACHINE, dst_dll, asm_full_name)
            except OSError:
                pass
        flush_explorer_deskband_cache()
        return (True, "已成功註冊即時上下載網速工具列至 Windows 工作列「工具列(T)」選單！")
    except OSError as exc:
        return (False, f"註冊失敗：{exc}")


def unregister_deskband() -> Tuple[bool, str]:
    """Remove AppNetLimiter DeskBand registration from Windows Taskbar '工具列(T)' menu."""
    clsid_base = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}"
    progid_base = f"Software\\Classes\\{DESKBAND_PROGID}"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        _delete_reg_tree(hive, clsid_base)
        _delete_reg_tree(hive, progid_base)
    flush_explorer_deskband_cache()
    return (True, "已從 Windows 工作列「工具列(T)」選單移除網速工具列。")


def is_explorer_holding_stale_deskband() -> bool:
    """Return True if explorer.exe has an older DeskBand/CLR instance cached in memory from before deployment."""
    if os.name != "nt":
        return False
    dst_dll = get_deployed_deskband_dll()
    if not os.path.isfile(dst_dll):
        return False
    # If a rotated .old.*.dll is still locked on disk, explorer.exe definitely holds the old DLL in memory!
    dst_dir = os.path.dirname(dst_dll)
    for old_file in glob.glob(os.path.join(dst_dir, "AppNetLimiterDeskBand.old.*.dll")):
        try:
            os.remove(old_file)
        except OSError:
            return True

    dll_mtime = os.path.getmtime(dst_dll)
    try:
        for proc in psutil.process_iter(["name", "create_time"]):
            if (proc.info.get("name") or "").lower() == "explorer.exe":
                ctime = proc.info.get("create_time") or 0.0
                if ctime > 0 and ctime + 5.0 < dll_mtime:
                    try:
                        for mmap in proc.memory_maps():
                            p_low = (mmap.path or "").lower()
                            if "appnetlimiterdeskband" in p_low or "clr.dll" in p_low:
                                return True
                    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                        pass
    except Exception:
        pass
    return False


def restart_explorer_shell() -> bool:
    """Gracefully restart explorer.exe so Windows Taskbar reloads the updated COM DeskBand DLL."""
    if os.name != "nt":
        return False
    try:
        subprocess.run(
            ["taskkill", "/f", "/im", "explorer.exe"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=6,
        )
        # Wait up to 2.0s for Winlogon AutoRestartShell to respawn explorer.exe under normal user token
        for _ in range(10):
            time.sleep(0.2)
            if any((p.info.get("name") or "").lower() == "explorer.exe" for p in psutil.process_iter(["name"])):
                return True

        explorer_exe = os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "explorer.exe")
        ctypes.windll.shell32.ShellExecuteW(None, "open", explorer_exe, None, None, 1)
        return True
    except Exception:
        return False
