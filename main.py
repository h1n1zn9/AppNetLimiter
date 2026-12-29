"""Entry point for AppNetLimiter desktop application."""

from __future__ import annotations

import argparse
import atexit
import ctypes
import os
import subprocess
import sys
import time

from win_handles import SECURITY_ATTRIBUTES, descriptor, kernel32, shell32
from config_store import ConfigStore
from deskband_manager import (
    clear_telemetry,
    is_deskband_registered,
    machine_registration_needs_upgrade,
    register_deskband,
    restart_explorer_shell,
    unregister_deskband,
    write_launcher_metadata,
)
from limiter_engine import NetworkLimiterEngine, is_user_admin

APP_USER_MODEL_ID = "Antigravity.AppNetLimiter.Desktop.1.0"
MUTEX_NAME = "Local\\Antigravity_AppNetLimiter_SingleInstance"
WAKE_EVENT_NAME = "Local\\Antigravity_AppNetLimiter_WakeEvent"


def set_taskbar_app_id() -> None:
    """Ensure Windows Taskbar groups and displays our custom .ico icon properly."""
    if os.name == "nt":
        try:
            shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
        except Exception:
            pass


def request_uac_elevation(extra_args: list[str] | None = None) -> bool:
    """Launch an elevated Administrator instance via standard Windows UAC prompt.

    Returns True if the elevated process was successfully spawned.
    """
    if os.name != "nt":
        return False

    args_list = [*(extra_args or []), "--handoff"]
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline(args_list)
    else:
        exe = sys.executable
        script = os.path.abspath(__file__)
        params = subprocess.list2cmdline([script] + args_list)

    cwd = os.path.dirname(os.path.abspath(exe if getattr(sys, "frozen", False) else __file__))
    try:
        ret = shell32.ShellExecuteW(None, "runas", exe, params, cwd, 1)
        return int(ret) > 32
    except Exception:
        return False


def acquire_single_instance_mutex(signal_wake: bool = True):
    sddl = "D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;0x00100002;;;AU)S:(ML;;NW;;;ME)"
    with descriptor(sddl) as sd:
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(ctypes.byref(sa), False, MUTEX_NAME)
        err = ctypes.get_last_error()
        if not handle or err in (183, 5):
            if handle:
                kernel32.CloseHandle(handle)
            if signal_wake:
                event = kernel32.OpenEventW(0x0002, False, WAKE_EVENT_NAME)
                if event:
                    try:
                        kernel32.SetEvent(event)
                    finally:
                        kernel32.CloseHandle(event)
            return "ALREADY_RUNNING", None
        event = kernel32.CreateEventW(ctypes.byref(sa), False, False, WAKE_EVENT_NAME)
        if not event:
            error = ctypes.get_last_error()
            kernel32.CloseHandle(handle)
            raise ctypes.WinError(error)
        return handle, event


def release_handles(mutex_handle, wake_event) -> None:
    if os.name == "nt":
        for h in (wake_event, mutex_handle):
            if h and h != "ALREADY_RUNNING":
                try:
                    kernel32.CloseHandle(h)
                except Exception:
                    pass


def run_self_test() -> int:
    """Headless smoke check verifying modules, config, icon, engine, and GUI imports."""
    import tempfile
    from app_icon import create_app_image, ensure_ico_file
    from config_store import AppRule

    with tempfile.TemporaryDirectory() as tmp:
        ico = ensure_ico_file(os.path.join(tmp, "test.ico"))
        assert os.path.exists(ico) and os.path.getsize(ico) > 0
        img = create_app_image(64, state="active")
        assert img.size == (64, 64)

        cfg = ConfigStore(os.path.join(tmp, "cfg.json"))
        cfg.upsert_rule(AppRule(app_key="chrome", display_name="Chrome", dl_limit_kbps=500, ul_limit_kbps=128))
        assert len(cfg.list_rules()) == 1
        assert cfg.get_rule("chrome.exe").dl_bytes_per_sec == 500 * 1024.0

    if sys.stdout is not None:
        print("SELF_TEST_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AppNetLimiter - 指定應用網路限速工具")
    parser.add_argument("--no-elevate", action="store_true", help="不自動請求系統管理員權限")
    parser.add_argument("--minimized", action="store_true", help="啟動後直接縮至工作列系統匣")
    parser.add_argument("--register-deskband", action="store_true", help="註冊至 Windows 工作列『工具列(T)』選單")
    parser.add_argument("--unregister-deskband", action="store_true", help="從 Windows 工作列『工具列(T)』選單移除")
    parser.add_argument("--restart-explorer", action="store_true", help="註冊後重新整理 Windows 工作列以立即套用")
    parser.add_argument("--self-test", action="store_true", help="執行啟動自我檢測後退出")
    parser.add_argument("--handoff", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.register_deskband:
        ok, msg = register_deskband()
        if ok and args.restart_explorer and not restart_explorer_shell():
            ok = False
            msg += " 請手動重新啟動 explorer.exe。"
        if sys.stdout is not None:
            print(msg)
        return 0 if ok else 1

    if args.unregister_deskband:
        ok, msg = unregister_deskband()
        if sys.stdout is not None:
            print(msg)
        return 0 if ok else 1

    for attempt in range(101 if args.handoff else 1):
        mutex_handle, wake_event = acquire_single_instance_mutex(signal_wake=not args.handoff)
        if mutex_handle != "ALREADY_RUNNING":
            break
        if args.handoff:
            time.sleep(0.1)
    else:
        return 0

    set_taskbar_app_id()
    write_launcher_metadata()
    if not is_deskband_registered() or (is_user_admin() and machine_registration_needs_upgrade()):
        register_deskband()
    store = ConfigStore()

    # Auto-request UAC elevation if configured and not already elevated
    if not is_user_admin() and not args.no_elevate and store.settings.auto_request_admin:
        forward_args = ["--no-elevate"]
        if args.minimized:
            forward_args.append("--minimized")
        if request_uac_elevation(forward_args):
            release_handles(mutex_handle, wake_event)
            return 0
        # If user declined UAC, continue gracefully in preview/config mode!

    if args.minimized:
        store.settings.start_minimized = True

    engine = NetworkLimiterEngine()
    atexit.register(engine.stop)
    engine.sync_rules(store.list_rules(), global_enabled=store.settings.global_enabled)
    engine.start()

    from gui import AppNetLimiterGUI

    app_ref: list[AppNetLimiterGUI] = []

    def handle_manual_elevate() -> None:
        # Keep both handles until mainloop exits and cleanup completes.
        if request_uac_elevation(["--no-elevate"]):
            if app_ref:
                app_ref[0].quit_application()

    app = AppNetLimiterGUI(
        store=store,
        engine=engine,
        on_request_elevate=handle_manual_elevate,
        wake_event_handle=wake_event,
    )
    app_ref.append(app)

    try:
        app.mainloop()
    finally:
        clear_telemetry()
        engine.stop()
        release_handles(mutex_handle, wake_event)

    return 0


if __name__ == "__main__":
    sys.exit(main())
