"""Windows Taskbar DeskBand ('工具列(T)') installer, registry manager, and live IPC bridge."""

from __future__ import annotations

import ctypes
import filecmp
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
from limiter_engine import is_user_admin, protected_directory, install_verified
from win_handles import kernel32

DESKBAND_CLSID = "{9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1}"
DESKBAND_PROGID = "AppNetLimiter.DeskBand"
DESKBAND_CLASS = "AppNetLimiterDeskBand.DeskBand"
DESKBAND_DISPLAY_NAME = "AppNetLimiter"
DESKBAND_VERSION = "2.2.0.0"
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


def _same_content(src, dst):
    try:
        return filecmp.cmp(src, dst, shallow=False)
    except OSError:
        return False


def deploy_deskband_dll(src_dll: str) -> str:
    """Copy updated DeskBand DLL into %LOCALAPPDATA%\\AppNetLimiter\\DeskBand even if Explorer holds a lock."""
    dst_dll = get_deployed_deskband_dll()
    dst_dir = os.path.dirname(dst_dll)
    _cleanup_old_dlls(dst_dir)

    if os.path.normcase(os.path.abspath(src_dll)) == os.path.normcase(os.path.abspath(dst_dll)):
        return dst_dll

    if not _same_content(src_dll, dst_dll):
        try:
            shutil.copy2(src_dll, dst_dll)
        except OSError:
            # Explorer currently has dst_dll mapped; rename locked file in-place (allowed on NTFS) and write fresh copy
            rotated = os.path.join(dst_dir, f"AppNetLimiterDeskBand.old.{int(time.time() * 1000)}.dll")
            if os.path.exists(dst_dll):
                os.replace(dst_dll, rotated)
            shutil.copy2(src_dll, dst_dll)

    if os.path.isfile(src_dll + ".fullname"):
        try:
            if not _same_content(src_dll + ".fullname", dst_dll + ".fullname"):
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
        if os.path.isfile(exe_single):
            launcher = exe_single
        elif os.path.isfile(exe_dist_single):
            launcher = exe_dist_single
        elif os.path.isfile(exe_dist):
            launcher = exe_dist
        else:
            return

    if (os.path.basename(launcher).lower() != "appnetlimiter.exe"
            or launcher.startswith(("\\", "/")) or not os.path.isfile(launcher)):
        return

    meta_file = os.path.join(ipc_dir, "launcher_path.txt")
    try:
        with open(meta_file, "w", encoding="utf-8") as f:
            f.write(launcher)
    except OSError:
        pass


_telemetry_cache = {}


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

    key = os.path.normcase(os.path.abspath(tel_path))
    content = payload.partition(b"|")[2]
    cached = _telemetry_cache.get(key)
    if cached and cached[1] == content and 0 <= now_ms - cached[0] < 3000:
        return
    tmp = tel_path + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(payload)
        os.replace(tmp, tel_path)
        _telemetry_cache[key] = (now_ms, content)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass


def clear_telemetry() -> None:
    """Mark main GUI offline cleanly when application exits."""
    _telemetry_cache.clear()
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
        self._signature = None
        self._last_token = self._read_raw()

    def _read_raw(self) -> str:
        try:
            stat = os.stat(self._cmd_path)
            signature = (stat.st_mtime_ns, stat.st_size)
            if signature != self._signature:
                with open(self._cmd_path, "r", encoding="utf-8") as f:
                    self._raw = f.read().strip()
                self._signature = signature
            return self._raw
        except (OSError, UnicodeError):
            self._signature = None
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


def _delete_reg_tree(hive, subkey: str) -> bool:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY) as k:
            while True:
                try:
                    child = winreg.EnumKey(k, 0)
                except OSError:
                    break
                if not _delete_reg_tree(hive, f"{subkey}\\{child}"):
                    return False
        winreg.DeleteKeyEx(hive, subkey, winreg.KEY_WOW64_64KEY, 0)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _write_deskband_keys(root_hive, dll_path: str, asm_full_name: str) -> None:
    codebase = _file_url(dll_path)
    clsid_base = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}"

    # Remove stale version subkeys (e.g. 1.0.0.0 / 2.0.0.0) before writing current version
    for old_ver in ("1.0.0.0", "2.0.0.0", "2.1.0.0"):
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


def machine_registration_needs_upgrade() -> bool:
    """Repair an old machine CodeBase even if HKCU already has the new version."""
    path = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}\\InprocServer32"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY):
            return not is_deskband_registered(require_machine=True)
    except OSError:
        return False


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
            with winreg.OpenKey(hive, ver_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as version:
                base = os.environ.get("ProgramFiles" if hive == winreg.HKEY_LOCAL_MACHINE else "LOCALAPPDATA")
                if not base:
                    continue
                expected = _file_url(os.path.join(base, "AppNetLimiter", "DeskBand", "AppNetLimiterDeskBand.dll"))
                if winreg.QueryValueEx(version, "CodeBase")[0].lower() != expected.lower():
                    continue
            with winreg.OpenKey(hive, os.path.dirname(ver_path), 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as server:
                if winreg.QueryValueEx(server, "CodeBase")[0].lower() == expected.lower():
                    return True
        except OSError:
            continue
    return False


def register_deskband() -> Tuple[bool, str]:
    """Deploy AppNetLimiterDeskBand.dll and register it into Windows '工具列(T)' menu."""
    src_dll = get_bundled_deskband_dll()
    if not os.path.isfile(src_dll):
        return (False, f"找不到工具列元件檔案：{src_dll}")

    try:
        dst_dll = deploy_deskband_dll(src_dll)
    except OSError as exc:
        return False, f"部署失敗：{exc}"
    asm_full_name = _get_assembly_full_name(src_dll)
    write_launcher_metadata()

    try:
        _write_deskband_keys(winreg.HKEY_CURRENT_USER, dst_dll, asm_full_name)
        if is_user_admin():
            try:
                folder = protected_directory("ProgramFiles", "DeskBand")
                machine_dll = os.path.join(folder, "AppNetLimiterDeskBand.dll")
                install_verified(src_dll, machine_dll)
                _write_deskband_keys(winreg.HKEY_LOCAL_MACHINE, machine_dll, asm_full_name)
            except OSError as exc:
                flush_explorer_deskband_cache()
                return True, f"僅註冊目前使用者，全機部署失敗：{exc}"
        flush_explorer_deskband_cache()
        return (True, "已成功註冊即時上下載網速工具列至 Windows 工作列「工具列(T)」選單！")
    except OSError as exc:
        return (False, f"註冊失敗：{exc}")


def unregister_deskband() -> Tuple[bool, str]:
    """Remove AppNetLimiter DeskBand registration from Windows Taskbar '工具列(T)' menu."""
    clsid_base = f"Software\\Classes\\CLSID\\{DESKBAND_CLSID}"
    progid_base = f"Software\\Classes\\{DESKBAND_PROGID}"
    failed = set()
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for key in (clsid_base, progid_base):
            if _delete_reg_tree(hive, key) is False:
                failed.add(hive)
    flush_explorer_deskband_cache()
    if is_deskband_registered(require_machine=True) or winreg.HKEY_LOCAL_MACHINE in failed:
        return False, "目前缺少系統管理員權限，無法移除全機工作列註冊（HKLM），請以系統管理員身分執行。"
    if failed or is_deskband_registered():
        return False, "目前使用者的工作列註冊尚未完全移除。"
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

    try:
        dll_mtime = os.path.getmtime(dst_dll)
    except OSError:
        return False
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


def _session_id(pid):
    session = ctypes.c_ulong()
    if not kernel32.ProcessIdToSessionId(pid, ctypes.byref(session)):
        raise ctypes.WinError(ctypes.get_last_error())
    return session.value


def restart_explorer_shell() -> bool:
    """Restart only the interactive shell in our session."""
    try:
        session = _session_id(os.getpid())

        def explorers():
            for proc in psutil.process_iter(["name"]):
                if (proc.info.get("name") or "").lower() == "explorer.exe":
                    try:
                        proc_session = _session_id(proc.pid)
                    except OSError:
                        continue
                    if proc_session == session:
                        yield proc

        old = list(explorers())
        for proc in old:
            proc.kill()
        for _ in range(10):
            time.sleep(0.2)
            if any(proc not in old for proc in explorers()):
                return True
        if is_user_admin():
            return False
        subprocess.Popen([os.path.join(os.environ["WINDIR"], "explorer.exe")])
        return True
    except (OSError, psutil.Error, KeyError):
        return False
